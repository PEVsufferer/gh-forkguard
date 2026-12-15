# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory GitHub REST fake usable as GitHub(opener=...): ETags, Link pagination, trees, blobs, search."""
import base64
import email.message
import hashlib
import io
import json
import re
import urllib.error
import urllib.parse
import zipfile

from tests.fixtures import UNRELATED, UPSTREAM, rebrand

BASE = "https://api.github.test"


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers = status, headers
        buf = io.BytesIO(body)
        self.read, self.read1 = buf.read, buf.read1

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def _headers(d):
    m = email.message.Message()
    for k, v in d.items():
        m[k] = v
    return m


class FakeGitHub:
    """repos: full_name -> {files, commits: [(sha, tree, [parents])] newest first, fork_of, stars, description}."""

    def __init__(self, repos, page_cap=100):
        self.repos, self.page_cap = repos, page_cap
        self.requests = []      # (url, headers) seen
        self.search_queries = []  # raw q= of each search request
        self.not_modified = 0

    def __call__(self, req, timeout=None):
        url = req.full_url
        hdrs = {k.lower(): v for k, v in req.header_items()}
        self.requests.append((url, hdrs))
        u = urllib.parse.urlsplit(url)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        status, data, extra = self.route(u.path.split("/")[1:], q, u.path)
        if status != 200:
            raise urllib.error.HTTPError(url, status, "err", _headers({}), io.BytesIO(json.dumps(data).encode()))
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        etag = '"%s"' % hashlib.md5(body).hexdigest()
        if hdrs.get("if-none-match") == etag:
            self.not_modified += 1
            raise urllib.error.HTTPError(url, 304, "not modified", _headers({"ETag": etag}), io.BytesIO(b""))
        return Resp(200, _headers({"ETag": etag, **extra}), body)

    def meta(self, full):
        r = self.repos[full]
        m = {"full_name": full, "name": full.split("/")[1], "default_branch": "main", "fork": bool(r.get("fork_of")),
             "stargazers_count": r.get("stars", 0), "description": r.get("description", ""),
             "forks_count": sum(x.get("fork_of") == full for x in self.repos.values())}
        if r.get("fork_of"):
            m["parent"] = {"full_name": r["fork_of"]}
            root = r["fork_of"]
            while self.repos[root].get("fork_of"):
                root = self.repos[root]["fork_of"]
            m["source"] = {"full_name": root}
        return m

    def page(self, items, q, path):
        per = min(int(q.get("per_page", 30)), self.page_cap)
        n = int(q.get("page", 1))
        last = max(1, -(-len(items) // per))
        links = []
        for rel, p in (("next", n + 1), ("last", last)):
            if p <= last and n < last:
                links.append(f'<{BASE}{path}?{urllib.parse.urlencode({**q, "page": p})}>; rel="{rel}"')
        return 200, items[(n - 1) * per:n * per], ({"Link": ", ".join(links)} if links else {})

    def route(self, parts, q, path):
        if parts[0] == "search":
            self.search_queries.append(q["q"])
            needle = q["q"].split(" in:")[0].strip('"').lower()
            if parts[1] == "code":  # like the live API: OR is not honoured, one file must hold every quoted term
                terms = [t.lower() for t in re.findall(r'"([^"]+)"', q["q"])] or [needle]
                hits = [{"repository": {"full_name": f}} for f, r in self.repos.items()
                        if any(all(n in t.lower() for n in terms) for t in r["files"].values())]
            else:
                hits = [self.meta(f) for f, r in self.repos.items() if needle in f.lower() and not r.get("fork_of")]
            return 200, {"total_count": len(hits), "items": hits}, {}
        full = "/".join(parts[1:3])
        if parts[0] != "repos" or full not in self.repos:
            return 404, {"message": "Not Found"}, {}
        r, rest = self.repos[full], parts[3:]
        if not rest:
            return 200, self.meta(full), {}
        if rest == ["forks"]:
            return self.page([self.meta(f) for f, x in sorted(self.repos.items()) if x.get("fork_of") == full], q, path)
        if rest == ["commits"]:
            if not r["commits"]:
                return 409, {"message": "Git Repository is empty."}, {}
            items = [{"sha": s, "commit": {"tree": {"sha": t}}, "parents": [{"sha": p} for p in ps]}
                     for s, t, ps in r["commits"]]
            return self.page(items, q, path)
        if rest[:2] == ["git", "trees"]:
            tree = [{"path": p, "type": "blob", "sha": git_blob_sha(t.encode()), "size": len(t.encode())}
                    for p, t in r["files"].items()] + r.get("extra_tree", [])
            return 200, {"sha": "tree", "tree": tree, "truncated": False}, {}
        if rest[:1] == ["zipball"]:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for p, t in {**r["files"], **r.get("zip_extra", {})}.items():
                    z.writestr(f"{full.replace('/', '-')}-abc1234/{p}", t)
            return 200, buf.getvalue(), {}
        if rest[:2] == ["git", "blobs"]:
            for t in r["files"].values():
                if git_blob_sha(t.encode()) == rest[2]:
                    return 200, {"content": base64.encodebytes(t.encode()).decode(), "encoding": "base64"}, {}
            return 404, {"message": "Not Found"}, {}
        return 404, {"message": "Not Found"}, {}


def chain(prefix, n, root_tree, base=()):
    """n new commits on top of base (newest first)."""
    commits = list(base)
    for i in range(1, n + 1):
        parent = [commits[0][0]] if commits else []
        commits.insert(0, (f"{prefix}{i:02d}" + "0" * 30, root_tree if not parent else f"{prefix}tree{i}", parent))
    return commits


def world() -> dict:
    up = chain("u", 5, "T-upstream")
    alice = chain("a", 1, "", up)
    no_license = {k: v for k, v in UPSTREAM.items() if k != "LICENSE"}
    stripped = rebrand(UPSTREAM)
    del stripped["LICENSE"]
    stripped["README.md"] = "# ZenCalc\n\nThe fastest ledger calculator. By Evil Corp.\n"
    stripped["pyproject.toml"] = stripped["pyproject.toml"].replace("GPL-3.0-or-later", "MIT").replace(
        "Jane Doe", "Evil Corp").replace("jane@example.org", "sales@evil.test")
    return {
        "janedoe/acmecalc": {"files": UPSTREAM, "commits": up, "stars": 412, "description": "Ledger calculator"},
        "alice/acmecalc": {"files": {**UPSTREAM, "NOTES.md": "alice's tweaks\n"}, "commits": alice,
                           "fork_of": "janedoe/acmecalc", "stars": 3, "description": "Fork with tweaks"},
        "bob/acmecalc": {"files": no_license, "commits": chain("b", 1, "", alice), "fork_of": "alice/acmecalc"},
        "zipper/acmecalc-copy": {"files": dict(UPSTREAM), "commits": chain("z", 1, "T-zip"),
                                 "description": "Imported from a zip"},
        "evilcorp/zencalc": {"files": stripped, "commits": chain("e", 3, "T-evil"), "stars": 1200,
                             "description": "ZenCalc - the ledger engine"},
        "mirror/ledger-mirror": {"files": dict(UPSTREAM), "commits": chain("m", 1, "", up),
                                 "description": "Pushed clone"},
        "someone/acmecalc-docs": {"files": UNRELATED, "commits": chain("d", 1, "T-docs")},
    }


def seed(db: str) -> list[dict]:
    """Populate a store by running a full scan against the fake world (used by tests and UI demos)."""
    from forkguard import discovery
    from forkguard.github_api import GitHub
    from forkguard.store import Store

    fake = FakeGitHub(world())
    with Store(db) as st:
        return discovery.scan(GitHub(st, token="t", base=BASE, opener=fake, sleep=lambda s: None),
                              st, "janedoe/acmecalc", log=lambda *a: None)
