# SPDX-License-Identifier: GPL-3.0-or-later
"""Command line: scan, trace, report, ui."""
from __future__ import annotations

import argparse
import functools
import os
import re
import sys
from pathlib import Path

from . import discovery, report
from .github_api import GitHub
from .store import Store

# GitHub owners: alnum + hyphen; repo names: [\w.-] but never "." or "..". Used in API URL paths.
SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.{1,2}$)[\w.-]{1,100}$")


def slug(s: str) -> str:
    if not SLUG.match(s):
        raise argparse.ArgumentTypeError(f"expected owner/repo, got {s!r}")
    return s


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="forkguard", description="Find hard forks and audit license compliance.")
    p.add_argument("--db", default=os.environ.get("FORKGUARD_DB", "forkguard.db"), help="SQLite state file")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="crawl the fork network and search for hard forks")
    s.add_argument("repo", type=slug)
    s.add_argument("--depth", type=int, default=3, help="fork-of-fork depth (default 3)")
    s.add_argument("--no-search", action="store_true", help="skip code/repo search")
    s.add_argument("--max-candidates", type=int, default=20)
    t = sub.add_parser("trace", help="score and audit one suspect against an upstream")
    t.add_argument("upstream", type=slug)
    t.add_argument("suspect", type=slug)
    r = sub.add_parser("report", help="write Markdown, JSON and compliance notices")
    r.add_argument("repo", nargs="?", type=slug, help="upstream (default: every scanned upstream)")
    r.add_argument("--format", choices=("md", "json", "notice"), default="md")
    r.add_argument("-o", "--out", help="output directory: writes report.md, report.json, notices/*.txt")
    u = sub.add_parser("ui", help="local web dashboard")
    u.add_argument("--host", default="127.0.0.1")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--no-open", action="store_true", help="do not open a browser")
    return p


def main(argv: list[str] | None = None, github_factory=None) -> int:
    args = build_parser().parse_args(argv)
    factory = github_factory or (lambda st: GitHub(st))
    if args.cmd == "ui":
        from . import ui
        return ui.serve(args.db, args.host, args.port, open_browser=not args.no_open, github_factory=factory)
    with Store(args.db) as st:
        if args.cmd == "scan":
            res = discovery.scan(factory(st), st, args.repo, args.depth, not args.no_search, args.max_candidates,
                                 log=functools.partial(print, flush=True))
            print(f"{len(res)} derivatives recorded, {sum(r['violations'] > 0 for r in res)} with violations")
        elif args.cmd == "trace":
            r = discovery.trace(factory(st), st, args.upstream, args.suspect)
            print(f"{args.suspect}: {r['score']}% {r['type']}, {r['violations']} violation(s)" if r
                  else f"{args.suspect}: no meaningful ancestry from {args.upstream}")
        else:
            ups = [args.repo] if args.repo else report.roots(st)
            if not ups:
                print("nothing scanned yet; run `forkguard scan owner/repo` first", file=sys.stderr)
                return 1
            datas = [report.collect(st, u) for u in ups]
            if args.out:
                _write_all(Path(args.out), datas)
            elif args.format == "json":
                print(report.to_json(datas[0] if args.repo else {"reports": datas}))
            elif args.format == "notice":
                print("\n\n---\n\n".join(d["notice"] for x in datas for d in x["derivatives"] if d["violation"]))
            else:
                print("\n".join(report.to_markdown(d) for d in datas))
    return 0


def _write_all(out: Path, datas: list[dict]):
    (out / "notices").mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text("\n".join(report.to_markdown(d) for d in datas), "utf-8")
    (out / "report.json").write_text(report.to_json({"reports": datas}), "utf-8")
    for d in (d for x in datas for d in x["derivatives"] if d["violation"]):
        (out / "notices" / (d["repo"].replace("/", "__") + ".txt")).write_text(d["notice"], "utf-8")
    print(f"wrote {out / 'report.md'}, {out / 'report.json'} and notices/")
