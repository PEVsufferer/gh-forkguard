# SPDX-License-Identifier: GPL-3.0-or-later
"""Ancestry confidence scoring (0-100) between an upstream repo and a candidate fork."""
from __future__ import annotations

import builtins
import hashlib
import math
import os
import re
import subprocess
from array import array
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

K = 12  # normalized tokens per k-gram
W = 4   # winnowing window
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "target", "__pycache__", ".venv", "venv", "dist", "build"}
BOILERPLATE = re.compile(
    r"^(licen[cs]e|copying|notice|authors|contributors|changelog|code_of_conduct|security)(\..*)?$"
    r"|^\.(gitignore|gitattributes|editorconfig|npmignore|dockerignore)$"
    r"|^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|cargo\.lock|poetry\.lock|uv\.lock)$",
    re.I,
)
MIN_BYTES = 32

LANG_BY_EXT = {
    ".py": "py", ".pyi": "py",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hxx": "c", ".hh": "c",
    ".cs": "cs",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mts": "js",
    ".rs": "rs",
}
KEYWORDS = {
    "py": set("""False None True and as assert async await break class continue def del elif else except
        finally for from global if import in is lambda nonlocal not or pass raise return try while with yield
        match case self""".split()),
    "c": set("""auto break case char const continue default do double else enum extern float for goto if
        inline int long register return short signed sizeof static struct switch typedef union unsigned void
        volatile while bool class namespace template typename public private protected virtual override new
        delete this try catch throw using nullptr include define ifdef ifndef endif constexpr consteval
        constinit noexcept static_cast dynamic_cast reinterpret_cast const_cast operator friend explicit
        mutable decltype final concept requires co_await co_return co_yield alignas alignof thread_local
        static_assert export import module""".split()),
    "cs": set("""abstract as base bool break byte case catch char checked class const continue decimal default
        delegate do double else enum event explicit extern false finally fixed float for foreach goto if
        implicit in int interface internal is lock long namespace new null object operator out override params
        private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct
        switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while
        var async await dynamic get set init value yield record where partial nameof when not and or with
        required file global""".split()),
    "js": set("""break case catch class const continue debugger default delete do else export extends finally
        for function if import in instanceof let new return super switch this throw try typeof var void while
        with yield async await of null undefined true false interface type enum implements readonly""".split()),
    "rs": set("""as async await break const continue crate dyn else enum extern false fn for if impl in let loop
        match mod move mut pub ref return self Self static struct super trait true type unsafe use where while
        Some None Ok Err""".split()),
}
_NUM = r"0[xXbBoO][0-9a-fA-F_]+|\d[\d_]*\.?\d*(?:[eE][+-]?\d+)?"
_ID = r"[A-Za-z_$][\w$]*"
_OP = r"[^\s\w]"
_LEXERS = {
    "py": re.compile(
        r"(?P<doc>[rRbBuUfF]{0,2}(?:'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"))"
        r"|(?P<com>#[^\n]*)"
        r"|(?P<str>[rRbBuUfF]{0,2}(?:'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"))"
        rf"|(?P<num>{_NUM})|(?P<id>{_ID})|(?P<op>{_OP})"
    ),
    "c": re.compile(
        r"(?P<com>//[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<str>[LuU8]{0,2}(?:R\"(?P<d>[^()\\\s]{0,16})\([\s\S]*?\)(?P=d)\""  # C++11 raw string
        r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'))"
        rf"|(?P<num>{_NUM})|(?P<id>{_ID})|(?P<op>{_OP})"
    ),
    "cs": re.compile(
        r"(?P<com>//[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<str>\$*\"\"\"[\s\S]*?\"\"\""            # raw string literal (C# 11)
        r"|(?:\$@|@\$|@)\"(?:\"\"|[^\"])*\""         # verbatim, "" escapes
        r"|\$?\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+')"
        rf"|(?P<num>{_NUM})|(?P<id>@?[A-Za-z_]\w*)|(?P<op>{_OP})"
    ),
    "js": re.compile(
        r"(?P<com>//[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<str>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"
        rf"|(?P<num>{_NUM})|(?P<id>{_ID})|(?P<op>{_OP})"
    ),
    "rs": re.compile(
        r"(?P<com>//[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<str>b?r(?P<h>#*)\"[\s\S]*?\"(?P=h)|b?\"(?:\\.|[^\"\\])*\"|b?'(?:\\.|[^'\\\n])')"
        rf"|(?P<num>{_NUM})|(?P<id>{_ID})|(?P<op>{_OP})"
    ),
}


def tokenize(text: str, lang: str) -> list[str]:
    """Normalized token stream: comments/docstrings dropped, identifiers -> I, literals -> S/N."""
    kw = KEYWORDS[lang]
    out = []
    for m in _LEXERS[lang].finditer(text):
        kind = m.lastgroup or "op"
        if kind in ("com", "doc"):
            continue
        tok = m.group(kind)
        if kind == "id":
            out.append(tok if tok in kw else "I")
        elif kind == "str":
            out.append("S")
        elif kind == "num":
            out.append("N")
        else:
            out.append(tok)
    return out


def _h64(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode(), digest_size=8).digest(), "big")


def winnow(tokens: list[str], k: int = K, w: int = W) -> set[int]:
    """Winnowing (Schleimer et al. 2003): keep the minimum k-gram hash of every window of w."""
    hashes = [_h64(" ".join(tokens[i:i + k])) for i in range(len(tokens) - k + 1)]
    if not hashes:
        return set()
    if len(hashes) <= w:
        return {min(hashes)}
    picked = set()
    for i in range(len(hashes) - w + 1):
        win = hashes[i:i + w]
        picked.add(min(win))
    return picked


def byte_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0-8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


@dataclass
class FileFP:
    sha256: str
    size: int
    entropy: float
    winnow: set[int] = field(default_factory=set)

    @property
    def weight(self) -> float:
        # Big, information-dense files are stronger evidence than tiny or repetitive ones.
        return math.log2(1 + self.size) * (self.entropy / 8)


@dataclass
class RepoFP:
    files: dict[str, FileFP] = field(default_factory=dict)  # rel posix path -> fingerprint
    commits: set[str] = field(default_factory=set)
    root_trees: set[str] = field(default_factory=set)

    def winnow_all(self) -> set[int]:
        return set().union(*(f.winnow for f in self.files.values())) if self.files else set()


def is_boilerplate(rel: str, size: int) -> bool:
    return size < MIN_BYTES or bool(BOILERPLATE.match(rel.rsplit("/", 1)[-1]))


def iter_files(root: str | Path):
    root = Path(root)
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            p = Path(dirpath, n)
            if p.is_file() and not p.is_symlink():
                yield p.relative_to(root).as_posix(), p


def fingerprint_dir(root: str | Path, commits=(), root_trees=()) -> RepoFP:
    fp = RepoFP(commits=set(commits), root_trees=set(root_trees))
    for rel, p in iter_files(root):
        data = p.read_bytes()
        f = FileFP(hashlib.sha256(data).hexdigest(), len(data), byte_entropy(data))
        lang = LANG_BY_EXT.get(p.suffix.lower())
        if lang:
            f.winnow = winnow(tokenize(data.decode("utf-8", "replace"), lang))
        fp.files[rel] = f
    return fp


def git_history(repo: str | Path) -> tuple[set[str], set[str]]:
    """(commit SHAs, root tree SHAs of parentless commits) from a local clone; empty if not a git repo."""
    def run(*args):
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
        return r.stdout.split() if r.returncode == 0 else []
    try:
        commits = set(run("rev-list", "--all"))
        roots = set(run("log", "--all", "--max-parents=0", "--format=%T"))
    except FileNotFoundError:  # git not installed
        return set(), set()
    return commits, roots


@dataclass
class Score:
    total: int
    graph: float
    exact: float
    winnow: float
    topology: float


def _jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 0.0


def exact_overlap(up: RepoFP, cand: RepoFP) -> float:
    """Weighted share of upstream non-boilerplate file content that appears byte-identical in the candidate."""
    cand_hashes = {f.sha256 for f in cand.files.values()}
    files = [(r, f) for r, f in up.files.items() if not is_boilerplate(r, f.size)]
    total = sum(f.weight for _, f in files)
    return sum(f.weight for _, f in files if f.sha256 in cand_hashes) / total if total else 0.0


def winnow_overlap(up: RepoFP, cand: RepoFP) -> float:
    """Share of upstream winnow fingerprints contained in the candidate (survives renames/rebrands)."""
    a = up.winnow_all()
    return len(a & cand.winnow_all()) / len(a) if a else 0.0


def topology_similarity(up: RepoFP, cand: RepoFP) -> float:
    """Path-set Jaccard blended with (depth, basename) Jaccard, which survives package-dir renames."""
    pa, pb = {p.lower() for p in up.files}, {p.lower() for p in cand.files}
    shape = lambda ps: {(p.count("/"), p.rsplit("/", 1)[-1]) for p in ps}
    return 0.5 * _jaccard(pa, pb) + 0.5 * _jaccard(shape(pa), shape(pb))


def score(up: RepoFP, cand: RepoFP) -> Score:
    if (up.commits & cand.commits) or (up.root_trees & cand.root_trees):
        return Score(100, 1.0, 1.0, 1.0, 1.0)
    e, w, t = exact_overlap(up, cand), winnow_overlap(up, cand), topology_similarity(up, cand)
    total = round(100 * (0.8 * max(e, w) + 0.2 * t))
    return Score(min(100, total), 0.0, e, w, t)


def extract_seeds(root: str | Path, limit: int = 20, exclude: tuple[str, ...] = ()) -> list[str]:
    """Distinctive upstream string literals / identifiers, ranked for later code-search queries.

    Seeds appearing in many files are generic; `exclude` drops seeds containing e.g. the project name,
    which a rebrander would replace.
    """
    str_re = re.compile(r"\"((?:\\.|[^\"\\\n]){12,120})\"|'((?:\\.|[^'\\\n]){12,120})'")
    id_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{9,}\b")
    all_kw = set().union(*KEYWORDS.values())
    seen: Counter[str] = Counter()
    for _, p in iter_files(root):
        if p.suffix.lower() not in LANG_BY_EXT:
            continue
        text = p.read_text("utf-8", "replace")
        found = {a or b for a, b in str_re.findall(text)} | set(id_re.findall(text)) - all_kw
        seen.update(found)
    excl = [x.lower() for x in exclude if x]

    def rank(s: str) -> float:
        return len(set(s)) * byte_entropy(s.encode()) / seen[s]

    cands = [s for s in seen if seen[s] <= 3 and not any(x in s.lower() for x in excl) and len(set(s)) > 5]
    return sorted(cands, key=lambda s: (-rank(s), s))[:limit]



# Long identifiers/strings common to unrelated codebases; matching them in code search only adds noise.
GENERIC_SEEDS = {g.lower() for g in dir(builtins) if len(g) >= 10} | set("""
    addeventlistener removeeventlistener queryselector queryselectorall getelementbyid createelement
    appendchild textcontent innerhtml preventdefault stoppropagation hasownproperty constructor prototype
    staticmethod classmethod dataclass abstractmethod setuptools unittest assertequal assertraises
    assertisnone assertin settimeout setinterval cleartimeout jsonstringify parseint stringbuilder
    tostring ienumerable cancellationtoken configureawait argumentexception invalidoperationexception
    notimplementedexception argumentnullexception system.collections.generic unique_ptr shared_ptr
    make_unique make_shared std::string std::vector std::move size_type value_type const_iterator
    emplace_back nullptr_t uint32_t uint64_t int32_t int64_t
    """.split())
SEARCH_MAX_LEN = 256   # GitHub search: query length limit
SEARCH_MAX_OPS = 5     # GitHub search: at most five AND/OR/NOT operators


def _squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def build_search_queries(seeds: list[str], exclude: tuple[str, ...] = (), max_queries: int = 3) -> list[str]:
    """Group extract_seeds() output into OR-ed /search/code queries within GitHub's query limits.

    Drops generic tokens and anything containing an excluded name (owner, project) in any
    spelling ("acme-calc", "AcmeCalc", "acme_calc"), because a rebrander would have replaced those.
    """
    excl = [x for x in map(_squash, exclude) if len(x) >= 3]
    terms = []
    for seed in seeds:
        t = " ".join(seed.split())
        if ('"' in t or "\\" in t or t.lower() in GENERIC_SEEDS or len(_squash(t)) < 8
                or any(x in _squash(t) for x in excl) or len(t) + 2 > SEARCH_MAX_LEN):
            continue
        terms.append(f'"{t}"')
    queries: list[list[str]] = []
    for t in terms:
        q = queries[-1] if queries else None
        if q is None or len(q) > SEARCH_MAX_OPS or len(" OR ".join(q + [t])) > SEARCH_MAX_LEN:
            if len(queries) == max_queries:
                break
            queries.append([t])
        else:
            q.append(t)
    return [" OR ".join(q) for q in queries]


def pack_winnow(h: set[int]) -> bytes:
    return array("Q", sorted(h)).tobytes()


def unpack_winnow(b: bytes) -> set[int]:
    a = array("Q")
    a.frombytes(b)
    return set(a)
