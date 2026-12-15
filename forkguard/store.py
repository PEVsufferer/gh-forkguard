# SPDX-License-Identifier: GPL-3.0-or-later
"""SQLite state cache: ETags, repo metadata, commits/trees, file fingerprints, lineage, audit history."""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

from .fingerprint import FileFP, RepoFP, pack_winnow, unpack_winnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS http_cache (
    url TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, body TEXT, fetched_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS repos (
    full_name TEXT PRIMARY KEY, meta TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS commits (
    repo TEXT NOT NULL, sha TEXT NOT NULL, tree_sha TEXT, is_root INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo, sha));
CREATE INDEX IF NOT EXISTS commits_sha ON commits(sha);
CREATE INDEX IF NOT EXISTS commits_tree ON commits(tree_sha) WHERE is_root = 1;
CREATE TABLE IF NOT EXISTS files (
    repo TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
    entropy REAL NOT NULL, winnow BLOB NOT NULL, PRIMARY KEY (repo, path));
CREATE INDEX IF NOT EXISTS files_sha ON files(sha256);
CREATE TABLE IF NOT EXISTS lineage (
    parent TEXT NOT NULL, child TEXT NOT NULL, score INTEGER NOT NULL, evidence TEXT NOT NULL,
    updated_at REAL NOT NULL, PRIMARY KEY (parent, child));
CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT NOT NULL, upstream TEXT NOT NULL,
    score INTEGER, findings TEXT NOT NULL, created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS audits_repo ON audits(repo, created_at);
"""


class Store:
    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        if str(path) != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")  # no fsync per cached blob; WAL stays consistent
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # --- HTTP conditional-request cache ---
    def put_http(self, url: str, etag: str | None, body: str, last_modified: str | None = None):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO http_cache VALUES (?,?,?,?,?)",
                            (url, etag, last_modified, body, time.time()))

    def get_http(self, url: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM http_cache WHERE url=?", (url,)).fetchone()

    # --- repo metadata ---
    def put_repo(self, full_name: str, meta: dict):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO repos VALUES (?,?,?)",
                            (full_name, json.dumps(meta), time.time()))

    def get_repo(self, full_name: str) -> dict | None:
        r = self.db.execute("SELECT meta FROM repos WHERE full_name=?", (full_name,)).fetchone()
        return json.loads(r["meta"]) if r else None

    # --- fingerprints (files + commits + root trees) ---
    def put_fingerprint(self, repo: str, fp: RepoFP):
        """Replaces the repo's stored files and commits with fp."""
        with self.db:
            self.db.execute("DELETE FROM files WHERE repo=?", (repo,))
            self.db.execute("DELETE FROM commits WHERE repo=?", (repo,))
            self.db.executemany("INSERT INTO files VALUES (?,?,?,?,?,?)", [
                (repo, p, f.sha256, f.size, f.entropy, pack_winnow(f.winnow)) for p, f in fp.files.items()])
            self.db.executemany("INSERT INTO commits (repo, sha) VALUES (?,?)", [(repo, c) for c in fp.commits])
            # Root trees are stored as pseudo-commits keyed by the tree sha so both fit one table.
            self.db.executemany("INSERT OR REPLACE INTO commits VALUES (?,?,?,1)",
                                [(repo, "tree:" + t, t) for t in fp.root_trees])

    def get_fingerprint(self, repo: str) -> RepoFP | None:
        files = self.db.execute("SELECT * FROM files WHERE repo=?", (repo,)).fetchall()
        commits = self.db.execute("SELECT sha, tree_sha, is_root FROM commits WHERE repo=?", (repo,)).fetchall()
        if not files and not commits:
            return None
        return RepoFP(
            files={r["path"]: FileFP(r["sha256"], r["size"], r["entropy"], unpack_winnow(r["winnow"])) for r in files},
            commits={r["sha"] for r in commits if not r["is_root"]},
            root_trees={r["tree_sha"] for r in commits if r["is_root"]},
        )

    def repos_sharing_history(self, fp: RepoFP) -> set[str]:
        """Repos already cached that share any commit or root tree with fp (graph-overlap shortcut)."""
        out = set()
        for chunk in _chunks(list(fp.commits), 500):
            q = f"SELECT DISTINCT repo FROM commits WHERE is_root=0 AND sha IN ({','.join('?' * len(chunk))})"
            out |= {r[0] for r in self.db.execute(q, chunk)}
        for chunk in _chunks(list(fp.root_trees), 500):
            q = f"SELECT DISTINCT repo FROM commits WHERE is_root=1 AND tree_sha IN ({','.join('?' * len(chunk))})"
            out |= {r[0] for r in self.db.execute(q, chunk)}
        return out

    # --- lineage graph ---
    def put_edge(self, parent: str, child: str, score: int, evidence: dict):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO lineage VALUES (?,?,?,?,?)",
                            (parent, child, score, json.dumps(evidence), time.time()))

    def children(self, parent: str, min_score: int = 0) -> list[tuple[str, int]]:
        return [(r["child"], r["score"]) for r in self.db.execute(
            "SELECT child, score FROM lineage WHERE parent=? AND score>=? ORDER BY score DESC", (parent, min_score))]

    def get_edge(self, parent: str, child: str) -> dict | None:
        r = self.db.execute("SELECT * FROM lineage WHERE parent=? AND child=?", (parent, child)).fetchone()
        return {**dict(r), "evidence": json.loads(r["evidence"])} if r else None

    def all_edges(self) -> list[dict]:
        return [{**dict(r), "evidence": json.loads(r["evidence"])}
                for r in self.db.execute("SELECT * FROM lineage ORDER BY parent, score DESC, child")]

    def parents(self, child: str) -> list[tuple[str, int]]:
        return [(r["parent"], r["score"]) for r in self.db.execute(
            "SELECT parent, score FROM lineage WHERE child=? ORDER BY score DESC", (child,))]

    # --- audit history ---
    def add_audit(self, repo: str, upstream: str, score: int | None, findings: list) -> int | None:
        rows = [asdict(f) if hasattr(f, "__dataclass_fields__") else f for f in findings]
        with self.db:
            cur = self.db.execute("INSERT INTO audits (repo, upstream, score, findings, created_at) VALUES (?,?,?,?,?)",
                                  (repo, upstream, score, json.dumps(rows), time.time()))
        return cur.lastrowid

    def audits(self, repo: str) -> list[dict]:
        return [{**dict(r), "findings": json.loads(r["findings"])} for r in self.db.execute(
            "SELECT * FROM audits WHERE repo=? ORDER BY created_at DESC, id DESC", (repo,))]


    def scanned(self) -> list[str]:
        """Upstreams with a completed scan (a self-audit row), including clean ones with no derivatives."""
        return [r[0] for r in self.db.execute("SELECT DISTINCT repo FROM audits WHERE repo = upstream ORDER BY repo")]

    def latest_audit(self, repo: str, upstream: str) -> dict | None:
        return next((a for a in self.audits(repo) if a["upstream"] == upstream), None)


def _chunks(xs: list, n: int):
    for i in range(0, len(xs), n):
        yield xs[i:i + n]
