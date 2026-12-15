# SPDX-License-Identifier: GPL-3.0-or-later
"""License and attribution compliance audit of a fork against its upstream."""
from __future__ import annotations

import difflib
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from .fingerprint import LANG_BY_EXT, iter_files

LICENSE_FILE = re.compile(r"^(licen[cs]e|copying)([-_.].*)?$", re.I)
README_FILE = re.compile(r"^readme(\..*)?$", re.I)
MANIFESTS = ("pyproject.toml", "package.json", "Cargo.toml", "CMakeLists.txt")
VCXPROJ = ".vcxproj"  # every *.vcxproj in the repo is merged under this key (project files get renamed)
HEADER_LINES = 30
GPL2 = ("GPL-2.0-only", "GPL-2.0-or-later")
COPYLEFT = {*GPL2, "GPL-3.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0"}
# These cannot be relabelled as one another; a mismatch is an incompatibility, not a "downgrade".
GPL_FAMILY = {*GPL2, "GPL-3.0"}
# Licenses a work under the key may lawfully be redistributed under.
COMPATIBLE = {
    "GPL-2.0-only": {"GPL-2.0-only"},
    "GPL-2.0-or-later": {*GPL2, "GPL-3.0"},
    "GPL-3.0": {"GPL-3.0", "AGPL-3.0"},
    "AGPL-3.0": {"AGPL-3.0"},
    "LGPL-2.1": {"LGPL-2.1", "LGPL-3.0", *GPL2, "GPL-3.0"},
    "LGPL-3.0": {"LGPL-3.0", "GPL-3.0"},
    "MPL-2.0": {"MPL-2.0", *GPL2, "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0"},
}
# GPL-2.0 preamble granting later versions ("either version 2 of the License, or (at your option) ...").
OR_LATER_RE = re.compile(r"version 2(?:\.0)?(?: of the license)?,? or \(at your option\) any later version")
# The license texts' own "How to Apply" appendix quotes that preamble; it is not the project's grant.
LICENSE_APPENDIX = "end of terms and conditions"
# Ordered: more specific signatures first (AGPL/LGPL text also says "GENERAL PUBLIC LICENSE").
SIGNATURES = [
    ("AGPL-3.0", ["GNU AFFERO GENERAL PUBLIC LICENSE"]),
    ("LGPL-3.0", ["GNU LESSER GENERAL PUBLIC LICENSE", "Version 3"]),
    ("LGPL-2.1", ["GNU LESSER GENERAL PUBLIC LICENSE", "Version 2.1"]),
    ("GPL-3.0", ["GNU GENERAL PUBLIC LICENSE", "Version 3"]),
    ("GPL-2.0", ["GNU GENERAL PUBLIC LICENSE", "Version 2"]),
    ("MPL-2.0", ["Mozilla Public License", "2.0"]),
    ("Apache-2.0", ["Apache License", "Version 2.0"]),
    ("MIT", ["Permission is hereby granted, free of charge"]),
    ("BSD-3-Clause", ["Redistribution and use in source and binary forms", "Neither the name"]),
    ("BSD-2-Clause", ["Redistribution and use in source and binary forms"]),
    ("ISC", ["Permission to use, copy, modify, and/or distribute this software"]),
    ("Unlicense", ["This is free and unencumbered software released into the public domain"]),
]
# A notice line: optional comment marker, then "Copyright"/SPDX tag, then a (c)/© or a year, then the holder.
COPYRIGHT_RE = re.compile(
    r"^\s*(?:[#/*;!-]+\s*)?(?:SPDX-FileCopyrightText:|Copyright)\s*(?P<mark>\(c\)|©)?\s*"
    r"(?P<year>\d{4}(?:\s*[-,]\s*\d{4})*)?,?\s*(?P<holder>.+)", re.I
)
TEMPLATE_HOLDERS = ("free software foundation", "<")  # license-text authors and fill-in placeholders
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([\w.+-]+)")


@dataclass(frozen=True)
class Finding:
    kind: str       # license_removed | license_altered | license_downgrade | license_incompatible | relicensed |
                    # manifest_license_changed | copyright_stripped | attribution_removed | author_replaced
    severity: str   # error | warning | info
    path: str
    detail: str


def normalize_spdx(s: str | None) -> str | None:
    """'GPL-3.0-or-later', 'GPLv3', 'MIT License' -> base id used for comparison."""
    if not s:
        return None
    t = s.strip().upper().replace(" ", "-")
    # GPL-2.0 keeps its variant: bare "GPL-2.0" (variant unknown) is resolved per repo by RepoText.resolve.
    if m := re.match(r"GPL-?V?2(?:\.0)?(-ONLY|-OR-LATER|\+)?(?:-LICENSE)?$", t):
        return {"-ONLY": "GPL-2.0-only", None: "GPL-2.0"}.get(m[1], "GPL-2.0-or-later")
    for lid, _ in SIGNATURES:
        base = lid.upper()
        if t.startswith(base):
            return lid
    aliases = {"GPLV3": "GPL-3.0", "GPLV2": "GPL-2.0", "AGPLV3": "AGPL-3.0", "LGPLV3": "LGPL-3.0",
               "APACHE": "Apache-2.0", "MIT-LICENSE": "MIT", "BSD": "BSD-3-Clause"}
    for k, v in aliases.items():
        if t.startswith(k):
            return v
    return s.strip()


def identify_license(text: str) -> str | None:
    flat = " ".join(text.split())
    for lid, needles in SIGNATURES:
        if all(n in flat for n in needles):
            return lid
    m = SPDX_RE.search(text)
    return normalize_spdx(m.group(1)) if m else None


def _norm(text: str) -> str:
    return " ".join(text.split()).lower()


def _holder(line: str) -> str | None:
    m = COPYRIGHT_RE.search(line)
    if not m or not (m["mark"] or m["year"]):  # prose mentioning "Copyright" is not a notice
        return None
    h = re.sub(r"[*/#\-\s]+$", "", m["holder"]).strip(" .,")
    h = re.sub(r"\s*<[^>]*>", "", h)  # drop emails
    h = h.lower()
    return h if len(h) >= 3 and not h.startswith(TEMPLATE_HOLDERS) else None


def _read(p: Path) -> str:
    return p.read_text("utf-8", "replace")


@dataclass
class RepoText:
    license_files: dict[str, str]
    manifests: dict[str, dict]
    headers: dict[str, set[str]]   # rel path -> copyright holders found in its header
    corpus: str                    # lowercased text of README + manifests + licenses + headers
    spdx: dict[str, str]           # rel path -> normalized SPDX id from its header
    gpl2: str                      # how this repo grants GPL-2.0: GPL-2.0-only | GPL-2.0-or-later

    def resolve(self, lid: str | None) -> str | None:
        return self.gpl2 if lid == "GPL-2.0" else lid

    @property
    def license_id(self) -> str | None:
        for t in self.license_files.values():
            if lid := identify_license(t):
                return self.resolve(lid)
        return None


def _gpl2_variant(spdx_ids: set[str], notice_text: str) -> str:
    """Explicit SPDX ids win (any -only is binding); else the 'or any later version' preamble; else strict -only."""
    if "GPL-2.0-only" in spdx_ids:
        return "GPL-2.0-only"
    if "GPL-2.0-or-later" in spdx_ids or OR_LATER_RE.search(notice_text):
        return "GPL-2.0-or-later"
    return "GPL-2.0-only"


def _split_names(v: str) -> list[str]:
    return [x for x in re.split(r"\s*(?:,|;|\band\b|&)\s*", v) if x]


def parse_cmake(text: str) -> dict:
    """Top-level CMakeLists.txt: project() name, author/maintainer/copyright comments, CPack vendor/contact/license."""
    out: dict = {"authors": []}
    if m := re.search(r"^\s*project\s*\(\s*\"?([\w.+-]+)", text, re.I | re.M):
        out["project"] = m[1]
    for line in text.splitlines():
        if m := re.match(r"\s*#+\s*(?:authors?|maintainers?|written by|created by)\s*:?\s+(.+)", line, re.I):
            out["authors"] += _split_names(m[1])
        elif h := _holder(line):
            out["authors"].append(h)
        if m := re.search(r"set\s*\(\s*CPACK_(?:PACKAGE_VENDOR|PACKAGE_CONTACT|DEBIAN_PACKAGE_MAINTAINER)\s+\"([^\"]+)\"", line, re.I):
            out["authors"].append(m[1])
        if m := re.search(r"set\s*\(\s*CPACK_RPM_PACKAGE_LICENSE\s+\"?([^\")]+)", line, re.I):
            out.setdefault("license", m[1].strip())
    if "license" not in out and (m := SPDX_RE.search(text)):
        out["license"] = m[1]
    return out


def parse_vcxproj(text: str) -> dict:
    """MSBuild project metadata: Authors/Company/Copyright, license expression, project name."""
    out: dict = {"authors": []}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    for el in root.iter():
        tag, v = el.tag.rsplit("}", 1)[-1], (el.text or "").strip()
        if not v:
            continue
        if tag in ("Authors", "Company"):
            out["authors"] += _split_names(v)
        elif tag == "Copyright" and (h := _holder(v)):
            out["authors"].append(h)
        elif tag in ("PackageLicenseExpression", "License"):
            out.setdefault("license", v)
        elif tag in ("ProjectName", "RootNamespace", "AssemblyName"):
            out.setdefault("project", v)
    return out


def load(root: str | Path) -> RepoText:
    root = Path(root)
    lic, man, heads, corpus, spdx, notices = {}, {}, {}, [], {}, []
    for rel, p in iter_files(root):
        name = p.name
        top = "/" not in rel
        if top and LICENSE_FILE.match(name):
            lic[rel] = _read(p)
            corpus.append(lic[rel])
            notices.append(_norm(lic[rel]).split(LICENSE_APPENDIX)[0])
        elif top and README_FILE.match(name):
            corpus.append(_read(p))
            notices.append(_norm(corpus[-1]))
        elif top and name in MANIFESTS:
            text = _read(p)
            corpus.append(text)
            try:
                man[name] = (json.loads(text) if name.endswith(".json") else parse_cmake(text)
                             if name == "CMakeLists.txt" else tomllib.loads(text))
            except (ValueError, tomllib.TOMLDecodeError):
                man[name] = {}
        elif name.lower().endswith(VCXPROJ):
            text = _read(p)
            corpus.append(text)
            m, acc = parse_vcxproj(text), man.setdefault(VCXPROJ, {"authors": []})
            acc["authors"] += m.pop("authors")
            acc.update({k: v for k, v in m.items() if k not in acc})
        if p.suffix.lower() in LANG_BY_EXT:
            head = "\n".join(_read(p).splitlines()[:HEADER_LINES])
            corpus.append(head)
            notices.append(_norm(head))
            holders = {h for line in head.splitlines() if (h := _holder(line))}
            if holders:
                heads[rel] = holders
            if (m := SPDX_RE.search(head)) and (sid := normalize_spdx(m[1])):
                spdx[rel] = sid
    declared = set(spdx.values()) | {normalize_spdx(manifest_license(m, n)) for n, m in man.items()}
    for t in lic.values():
        declared |= {normalize_spdx(x) for x in SPDX_RE.findall(t)}
    gpl2 = _gpl2_variant({d for d in declared if d}, " ".join(notices))
    return RepoText(lic, man, heads, _norm("\n".join(corpus)), {r: (gpl2 if v == "GPL-2.0" else v)
                    for r, v in spdx.items()}, gpl2)


def manifest_license(m: dict, name: str) -> str | None:
    if name == "pyproject.toml":
        v = m.get("project", {}).get("license") or m.get("tool", {}).get("poetry", {}).get("license")
        return v.get("text") or v.get("file") if isinstance(v, dict) else v
    if name == "Cargo.toml":
        return m.get("package", {}).get("license")
    v = m.get("license")  # package.json, CMakeLists.txt, .vcxproj
    return v.get("type") if isinstance(v, dict) else v


def manifest_authors(m: dict, name: str) -> set[str]:
    if name == "pyproject.toml":
        raw = m.get("project", {}).get("authors", []) + m.get("project", {}).get("maintainers", [])
        raw += m.get("tool", {}).get("poetry", {}).get("authors", [])
    elif name == "Cargo.toml":
        raw = m.get("package", {}).get("authors", [])
    elif name in ("CMakeLists.txt", VCXPROJ):
        raw = m.get("authors", [])
    else:
        raw = [m.get("author")] + list(m.get("contributors", []))
    out = set()
    for a in raw:
        if isinstance(a, dict):
            a = a.get("name") or a.get("email")
        if isinstance(a, str) and (a := re.sub(r"\s*[<(].*$", "", a).strip()):
            out.add(a.lower())
    return out


def _match_path(rel: str, fork_paths: set[str]) -> str | None:
    """Same path, else same path below a renamed top-level dir, else unique same basename."""
    if rel in fork_paths:
        return rel
    tail = rel.split("/", 1)[-1]
    by_tail = [p for p in fork_paths if p.split("/", 1)[-1] == tail and "/" in p]
    if len(by_tail) == 1:
        return by_tail[0]
    base = rel.rsplit("/", 1)[-1]
    by_base = [p for p in fork_paths if p.rsplit("/", 1)[-1] == base]
    return by_base[0] if len(by_base) == 1 else None


def audit(upstream: str | Path, fork: str | Path, upstream_slug: str | None = None) -> list[Finding]:
    """Compare fork against upstream; upstream_slug ('owner/repo') is checked as an attribution too."""
    up, fk = load(upstream), load(fork)
    out: list[Finding] = []

    # 1. License file presence, identity and text.
    up_id, fk_id = up.license_id, fk.license_id
    if up.license_files and not fk.license_files:
        out.append(Finding("license_removed", "error", next(iter(up.license_files)),
                           f"upstream {up_id or 'license'} file missing from fork"))
    elif up_id and fk_id and up_id != fk_id:
        out.append(_relicense(up_id, fk_id, next(iter(fk.license_files))))
    elif up.license_files:
        for rel, text in up.license_files.items():
            if (ft := fk.license_files.get(rel)) is not None and _norm(ft) != _norm(text):
                ratio = difflib.SequenceMatcher(None, _norm(text).split(), _norm(ft).split(), autojunk=False).ratio()
                out.append(Finding("license_altered", "error" if ratio < 0.98 else "warning", rel,
                                   f"license text differs from upstream ({ratio:.0%} similar)"))

    # 2. Manifest-declared license and authors.
    for name, um in up.manifests.items():
        fm = fk.manifests.get(name)
        if fm is None:
            continue
        ul = up.resolve(normalize_spdx(manifest_license(um, name)))
        fl = fk.resolve(normalize_spdx(manifest_license(fm, name)))
        if ul and ul != fl and not (fl is None and fk_id == ul):
            sev, detail = ("warning", f"declared license {ul} removed") if not fl else (
                (f := _relicense(ul, fl, name)).severity, f.detail)
            out.append(Finding("manifest_license_changed", sev, name, detail))
        ua, fa = manifest_authors(um, name), manifest_authors(fm, name)
        if ua and not ua & fa:
            credited = any(a in fk.corpus for a in ua)
            out.append(Finding("author_replaced", "warning" if credited else "error", name,
                               f"upstream authors {sorted(ua)} replaced by {sorted(fa) or 'nothing'}"))

    # 3. Per-file copyright headers.
    fork_paths = {r for r, _ in iter_files(fork)}
    for rel, holders in up.headers.items():
        target = _match_path(rel, fork_paths)
        if target is None:
            continue
        missing = holders - fk.headers.get(target, set())
        if missing:
            out.append(Finding("copyright_stripped", "error", target,
                               f"header copyright for {sorted(missing)} removed (upstream {rel})"))
    # 3b. Per-file SPDX relabelling, e.g. a GPL-2.0-only file re-tagged GPL-3.0-or-later.
    for rel, sid in up.spdx.items():
        target = _match_path(rel, fork_paths)
        if target and (fid := fk.spdx.get(target)) and fid != sid:
            f = _relicense(sid, fid, target)
            if f.kind in ("license_incompatible", "license_downgrade"):
                out.append(Finding(f.kind, f.severity, target, f"SPDX header: {f.detail} (upstream {rel})"))

    # 4. Repo-wide attribution: every upstream holder/author/slug should survive somewhere.
    names = set().union(*up.headers.values()) if up.headers else set()
    for t in up.license_files.values():
        names |= {h for line in t.splitlines() if (h := _holder(line))}
    for name, m in up.manifests.items():
        names |= manifest_authors(m, name)
        if name in ("CMakeLists.txt", VCXPROJ) and m.get("project"):
            names.add(m["project"].lower())  # project() / ProjectName: a rename must still credit the original
    if upstream_slug:
        names.add(upstream_slug.lower())
    for n in sorted(names):
        if n not in fk.corpus:
            out.append(Finding("attribution_removed", "error", "*", f"no attribution to '{n}' anywhere in fork"))
    return out


def _relicense(up_id: str, fk_id: str, path: str) -> Finding:
    if up_id in COPYLEFT:
        if fk_id in COMPATIBLE[up_id]:
            return Finding("relicensed", "info", path, f"{up_id} -> {fk_id} (compatible upgrade)")
        if up_id in GPL_FAMILY and fk_id in GPL_FAMILY:
            why = ("GPL-2.0-only grants no 'or any later version' option" if up_id == "GPL-2.0-only"
                   else f"{up_id} terms cannot be replaced by {fk_id}")
            return Finding("license_incompatible", "error", path, f"{up_id} code relabelled {fk_id}: {why}")
        return Finding("license_downgrade", "error", path, f"copyleft {up_id} relicensed as {fk_id}")
    return Finding("relicensed", "warning", path, f"permissive {up_id} relicensed as {fk_id}; notice must be kept")
