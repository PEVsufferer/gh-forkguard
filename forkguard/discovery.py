# SPDX-License-Identifier: GPL-3.0-or-later
"""Find derivatives of an upstream repo: the GitHub fork network plus detached/hard forks via search."""
from __future__ import annotations

import tempfile
from collections import Counter, deque
from dataclasses import asdict
from pathlib import Path

from . import compliance, fingerprint as fp
from .github_api import GitHub, GitHubError
from .store import Store

MIN_SCORE = 40       # inferred (non-network) candidates below this are not recorded
CANDIDATE_SECONDS = 60  # a scan skips candidates that take longer to download; trace has no limit
MAX_MATCHED = 200    # matched-file rows kept per edge


def _slug_dir(root: Path, full: str) -> Path:
    return root / full.replace("/", "__")


def materialize(gh: GitHub, store: Store, full: str, root: Path) -> tuple[Path, fp.RepoFP]:
    """Download + fingerprint a repo, caching the fingerprint in the store."""
    dest = gh.download(full, _slug_dir(root, full))
    commits, roots = gh.history(full)
    rfp = fp.fingerprint_dir(dest, commits, roots)
    store.put_fingerprint(full, rfp)
    return dest, rfp


def crawl_forks(gh: GitHub, full: str, max_depth: int = 3, limit: int = 500) -> list[tuple[str, str]]:
    """BFS over the fork network: (parent, child) pairs, including forks-of-forks."""
    edges, seen, queue = [], {full}, deque([(full, 0)])
    while queue and len(edges) < limit:
        parent, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for f in gh.forks(parent):
            child = f["full_name"]
            if child in seen:
                continue
            seen.add(child)
            gh.store.put_repo(child, f)
            edges.append((parent, child))
            if f.get("forks_count", 1):  # skip the API call for leaves we already know are leaves
                queue.append((child, depth + 1))
    return edges[:limit]


def search_candidates(gh: GitHub, upstream: str, up_dir: Path, known: set[str],
                      seeds: int = 24, max_queries: int = 8, log=lambda *_: None) -> list[str]:
    """Repos outside the fork network that contain distinctive upstream code, most hits first.

    Each seed is its own code-search query; the client paces them ~6.5 s apart.
    """
    owner, name = upstream.split("/")
    hits: Counter[str] = Counter()
    seed_list = fp.extract_seeds(up_dir, limit=seeds, exclude=(owner, name))
    for q in fp.build_search_queries(seed_list, exclude=(owner, name), max_queries=max_queries):
        try:
            for item in gh.search_code(q):
                hits[item["repository"]["full_name"]] += 1
        except GitHubError as e:
            log(f"code search skipped for {q!r}: {e}")
    try:  # ZIP-inits often keep the name; rebrands are caught by the code seeds above
        for r in gh.search_repos(f"{name} in:name,description,readme fork:false"):
            hits[r["full_name"]] += 1
    except GitHubError as e:
        log(f"repo search skipped: {e}")
    # The owner's other repos may reuse their own code legitimately; they are not license violations.
    return [r for r, _ in hits.most_common() if r.split("/")[0].lower() != owner.lower() and r not in known]


def classify(in_network: bool, shared_history: bool, s: fp.Score) -> str:
    if in_network:
        return "fork"
    if shared_history:
        return "detached"
    return "zip-init" if s.exact >= 0.5 else "rebrand"


def evaluate(gh: GitHub, store: Store, upstream: str, up_dir: Path, up_fp: fp.RepoFP, candidate: str,
             workdir: Path, parent: str | None = None, in_network: bool = False,
             max_seconds: float = float("inf")) -> dict | None:
    """Score + audit one candidate against the upstream; records the lineage edge and audit."""
    commits, roots = gh.history(candidate)
    # History overlap is checked against the cache first: a shared commit settles ancestry before any download.
    shared = upstream in store.repos_sharing_history(fp.RepoFP(commits=commits, root_trees=roots))
    cand_dir = gh.download(candidate, _slug_dir(workdir, candidate), max_seconds=max_seconds)
    cand_fp = fp.fingerprint_dir(cand_dir, commits, roots)
    store.put_fingerprint(candidate, cand_fp)
    s = fp.score(up_fp, cand_fp)
    if not (in_network or shared) and s.total < MIN_SCORE:
        return None
    by_sha = {f.sha256: p for p, f in cand_fp.files.items()}
    matched = [[p, by_sha[f.sha256], f.sha256] for p, f in sorted(up_fp.files.items())
               if f.sha256 in by_sha and not fp.is_boilerplate(p, f.size)][:MAX_MATCHED]
    up_text, cand_text = compliance.load(up_dir), compliance.load(cand_dir)
    evidence = {
        "type": classify(in_network, shared, s),
        "upstream": upstream,
        "score": asdict(s),
        "matched": matched,
        "files": {"upstream": len(up_fp.files), "candidate": len(cand_fp.files)},
        "license": {"upstream": up_text.license_id, "fork": cand_text.license_id,
                    "upstream_text": next(iter(up_text.license_files.values()), "")[:4000],
                    "fork_text": next(iter(cand_text.license_files.values()), "")[:4000]},
    }
    store.put_edge(parent or upstream, candidate, 100 if in_network else s.total, evidence)
    findings = compliance.audit(up_dir, cand_dir, upstream)
    store.add_audit(candidate, upstream, s.total, findings)
    return {"repo": candidate, "parent": parent or upstream, "score": s.total, "type": evidence["type"],
            "violations": sum(f.severity == "error" for f in findings)}


def scan(gh: GitHub, store: Store, upstream: str, depth: int = 3, search: bool = True,
         max_candidates: int = 20, log=print) -> list[dict]:
    results = []
    with tempfile.TemporaryDirectory(prefix="forkguard-") as tmp:
        work = Path(tmp)
        up_dir, up_fp = materialize(gh, store, upstream, work)
        network = crawl_forks(gh, upstream, depth)
        log(f"{upstream}: {len(network)} forks in network")
        for i, (parent, child) in enumerate(network, 1):
            log(f"  [{i}/{len(network)}] checking {child}...")
            if r := _safe_eval(gh, store, upstream, up_dir, up_fp, child, work, parent, True, log):
                results.append(r)
        if search:
            known = {c for _, c in network}
            cands = search_candidates(gh, upstream, up_dir, known, log=log)[:max_candidates]
            log(f"{upstream}: {len(cands)} search candidates")
            for i, c in enumerate(cands, 1):
                log(f"  [{i}/{len(cands)}] checking {c}...")
                if r := _safe_eval(gh, store, upstream, up_dir, up_fp, c, work, None, False, log):
                    results.append(r)
    store.add_audit(upstream, upstream, None, [])  # marks the scan done, so clean upstreams still get a report
    return results


def trace(gh: GitHub, store: Store, upstream: str, suspect: str) -> dict | None:
    with tempfile.TemporaryDirectory(prefix="forkguard-") as tmp:
        work = Path(tmp)
        up_dir, up_fp = materialize(gh, store, upstream, work)
        meta = gh.repo(suspect)
        in_net = meta.get("fork") and upstream in {(meta.get("parent") or {}).get("full_name"),
                                                   (meta.get("source") or {}).get("full_name")}
        parent = (meta.get("parent") or {}).get("full_name") if in_net else None
        return evaluate(gh, store, upstream, up_dir, up_fp, suspect, work, parent, bool(in_net))


def _safe_eval(gh, store, upstream, up_dir, up_fp, cand, work, parent, in_net, log):
    try:
        r = evaluate(gh, store, upstream, up_dir, up_fp, cand, work, parent, in_net, CANDIDATE_SECONDS)
        if r:
            log(f"  {r['repo']}: {r['score']}% {r['type']}, {r['violations']} violation(s)")
        return r
    except (GitHubError, OSError) as e:  # one broken/deleted/slow repo, or a file name this OS refuses, must not abort the whole scan
        log(f"  {cand}: skipped ({e})")
        return None
