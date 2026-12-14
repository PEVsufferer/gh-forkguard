# SPDX-License-Identifier: GPL-3.0-or-later
"""Local dashboard: static workbench + JSON API over the SQLite store, with background scan/trace jobs."""
from __future__ import annotations

import difflib
import itertools
import json
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import discovery, report
from .cli import SLUG
from .store import Store

STATIC = Path(__file__).parent / "static"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
MAX_BODY = 4096
# Pinned: on Windows `mimetypes` reads the registry, which may serve .js as text/plain (blocked under nosniff).
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}


def graph(st: Store, root: str) -> dict:
    meta = st.get_repo(root) or {}
    nodes = [{"id": root, "root": True, "type": "upstream", "score": 100, "violation": False,
              "stars": meta.get("stargazers_count"), "description": meta.get("description")}]
    edges = []
    for e in report.lineage(st, root):
        m = st.get_repo(e["child"]) or {}
        ev = e["evidence"]
        nodes.append({"id": e["child"], "root": False, "type": ev["type"], "score": e["score"],
                      "violation": e["violation"], "stars": m.get("stargazers_count"),
                      "description": m.get("description"), "license": ev.get("license", {}).get("fork"),
                      "errors": sum(f["severity"] == "error" for f in e["findings"])})
        edges.append({"source": e["parent"], "target": e["child"], "score": e["score"], "type": ev["type"]})
    return {"root": root, "nodes": nodes, "edges": edges}


def edge_detail(st: Store, root: str, child: str) -> dict | None:
    for e in report.lineage(st, root):
        if e["child"] == child:
            lic = e["evidence"].get("license", {})
            up_t, fk_t = lic.get("upstream_text", ""), lic.get("fork_text", "")
            diff = list(difflib.unified_diff(up_t.splitlines(), fk_t.splitlines(), "upstream", "fork",
                                             lineterm="", n=1))[:300] if up_t and fk_t else []
            return {**e, "upstream": root, "notice": report.notice(root, e), "license_diff": diff}
    return None


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, db: str, github_factory):
        super().__init__(addr, Handler)
        self.db, self.github_factory = db, github_factory
        self.jobs: dict[int, dict] = {}
        self.job_ids = itertools.count(1)
        self.lock = threading.Lock()
        Store(db).close()  # create schema up front so read endpoints never race on it

    def start_job(self, kind: str, args: list[str]) -> dict:
        job = {"id": next(self.job_ids), "kind": kind, "args": args, "status": "running",
               "log": [], "result": None, "started": time.time()}
        with self.lock:
            self.jobs[job["id"]] = job
        threading.Thread(target=self._run, args=(job,), daemon=True).start()
        return job

    def _run(self, job: dict):
        log = job["log"].append
        try:
            with Store(self.db) as st:
                gh = self.github_factory(st)
                if job["kind"] == "scan":
                    job["result"] = discovery.scan(gh, st, job["args"][0], log=log)
                else:
                    job["result"] = discovery.trace(gh, st, *job["args"])
            job["status"] = "done"
        except Exception as e:  # surfaced to the UI; the server keeps running
            log(f"error: {e}")
            log(traceback.format_exc(limit=3))
            job["status"] = "failed"


class Handler(BaseHTTPRequestHandler):
    server: Dashboard  # type: ignore[assignment]

    def log_message(self, format, *args):  # keep test/CLI output quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _err(self, code: int, msg: str):
        self._json({"error": msg}, code)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        path = url.path
        if path in ("/", "/index.html"):
            return self._static("index.html")
        if path.startswith("/static/"):
            return self._static(path.removeprefix("/static/"))
        if path == "/api/jobs":
            with self.server.lock:
                return self._json({"jobs": list(self.server.jobs.values())})
        if path.startswith("/api/jobs/"):
            job = self.server.jobs.get(int(path.rsplit("/", 1)[1])) if path.rsplit("/", 1)[1].isdigit() else None
            return self._json(job) if job else self._err(404, "no such job")
        with Store(self.server.db) as st:
            if path == "/api/roots":
                return self._json({"roots": report.roots(st)})
            if path == "/api/graph":
                root = q.get("root") or next(iter(report.roots(st)), None)
                return self._json(graph(st, root)) if root else self._json({"root": None, "nodes": [], "edges": []})
            if path == "/api/edge":
                d = edge_detail(st, q.get("root", ""), q.get("child", ""))
                return self._json(d) if d else self._err(404, "no such edge")
        self._err(404, "not found")

    def do_POST(self):
        if self.path != "/api/jobs":
            return self._err(404, "not found")
        # Same-machine only: a foreign Host means DNS rebinding; non-JSON content types skip CORS preflight.
        if self.headers.get("Host", "").rsplit(":", 1)[0] not in LOCAL_HOSTS:
            return self._err(403, "forbidden host")
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self._err(415, "expected application/json")
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            return self._err(413, "body too large")
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._err(400, "invalid JSON")
        kind = body.get("kind")
        args = [body.get("repo")] if kind == "scan" else [body.get("upstream"), body.get("suspect")]
        if kind not in ("scan", "trace") or not all(isinstance(a, str) and SLUG.match(a) for a in args):
            return self._err(400, "expected {kind: scan, repo} or {kind: trace, upstream, suspect} as owner/repo")
        self._json(self.server.start_job(kind, args), 202)

    def _static(self, name: str):
        p = (STATIC / name).resolve()
        if STATIC.resolve() not in p.parents or not p.is_file():
            return self._err(404, "not found")
        self._send(200, p.read_bytes(), TYPES.get(p.suffix, "application/octet-stream"))


def make_server(db: str, host: str = "127.0.0.1", port: int = 8765, github_factory=None) -> Dashboard:
    if github_factory is None:
        from .github_api import GitHub
        github_factory = GitHub
    return Dashboard((host, port), db, github_factory)


def serve(db: str, host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True,
          github_factory=None) -> int:
    srv = make_server(db, host, port, github_factory)
    url = f"http://{host}:{srv.server_address[1]}/"
    print(f"forkguard dashboard on {url} (db: {db}); Ctrl+C to stop", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
