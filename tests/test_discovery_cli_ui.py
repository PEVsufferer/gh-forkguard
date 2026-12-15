# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
import io
import json
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from forkguard import cli, discovery, report, ui
from forkguard.github_api import GitHub
from forkguard.store import Store
from tests.fakegh import BASE, FakeGitHub, seed, world

UP = "janedoe/acmecalc"


def factory_for(fake):
    return lambda st: GitHub(st, token="t", base=BASE, opener=fake, sleep=lambda s: None)


class TmpDB(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = str(self.tmp / "fg.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class DiscoveryTests(TmpDB):
    def test_scan_finds_network_detached_and_hard_forks(self):
        res = {r["repo"]: r for r in seed(self.db)}
        self.assertEqual(set(res), {"alice/acmecalc", "bob/acmecalc", "zipper/acmecalc-copy",
                                    "mirror/ledger-mirror", "evilcorp/zencalc"})
        self.assertNotIn("someone/acmecalc-docs", res, "unrelated name-match must fall below MIN_SCORE")
        self.assertEqual((res["bob/acmecalc"]["parent"], res["bob/acmecalc"]["type"]), ("alice/acmecalc", "fork"))
        self.assertEqual(res["mirror/ledger-mirror"]["type"], "detached")
        self.assertEqual(res["zipper/acmecalc-copy"]["type"], "zip-init")
        self.assertEqual(res["evilcorp/zencalc"]["type"], "rebrand")
        self.assertGreaterEqual(res["evilcorp/zencalc"]["score"], 70)
        self.assertEqual({r for r, x in res.items() if x["violations"]}, {"bob/acmecalc", "evilcorp/zencalc"})
        with Store(self.db) as st:
            ev = st.get_edge(UP, "zipper/acmecalc-copy")["evidence"]
            self.assertTrue(any(m[0] == "acmecalc/ledger.py" for m in ev["matched"]))
            self.assertEqual(ev["license"]["fork"], "GPL-3.0")
            self.assertEqual(st.get_edge(UP, "evilcorp/zencalc")["evidence"]["matched"], [])
            self.assertEqual(st.latest_audit("bob/acmecalc", UP)["findings"][0]["kind"], "license_removed")

    def test_trace_single_suspect_and_network_parent(self):
        fake = FakeGitHub(world())
        with Store(self.db) as st:
            r = discovery.trace(factory_for(fake)(st), st, UP, "evilcorp/zencalc")
            self.assertEqual(r["type"], "rebrand")
            r = discovery.trace(factory_for(fake)(st), st, UP, "bob/acmecalc")
            self.assertEqual((r["type"], r["parent"]), ("fork", "alice/acmecalc"))
            self.assertIsNone(discovery.trace(factory_for(fake)(st), st, UP, "someone/acmecalc-docs"))

    def test_scan_survives_search_errors_and_deleted_forks(self):
        w = world()
        w["alice/acmecalc"]["commits"] = []  # empty fork repo (409 on commits)
        fake = FakeGitHub(w)
        orig = fake.route
        fake.route = lambda parts, q, path: (403, {"message": "Must have push access"}, {}) \
            if parts[:2] == ["search", "code"] else orig(parts, q, path)
        logs = []
        with Store(self.db) as st:
            res = discovery.scan(factory_for(fake)(st), st, UP, log=logs.append)
        self.assertTrue(any("code search skipped" in l for l in logs))
        self.assertIn("  [1/2] checking alice/acmecalc...", logs)
        self.assertTrue(any(l.endswith("checking zipper/acmecalc-copy...") for l in logs), logs)
        self.assertIn("zipper/acmecalc-copy", {r["repo"] for r in res})  # still found by repo search

    def test_stalled_candidate_is_skipped_and_the_scan_goes_on(self):
        fake = FakeGitHub(world())

        def opener(req, timeout=None):
            if "/evilcorp/zencalc/git/" in req.full_url:
                raise TimeoutError("timed out")
            return fake(req, timeout)

        logs = []
        with Store(self.db) as st:
            res = discovery.scan(factory_for(opener)(st), st, UP, log=logs.append)
            self.assertIn(UP, st.scanned())
        self.assertTrue(any("evilcorp/zencalc: skipped" in l and "timed out" in l for l in logs), logs)
        self.assertEqual(len(res), 4)


class ReportCliTests(TmpDB):
    def run_cli(self, *argv, fake=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--db", self.db, *argv], github_factory=factory_for(fake or FakeGitHub(world())))
        return code, out.getvalue()

    def test_scan_trace_report_commands(self):
        code, out = self.run_cli("report")
        self.assertEqual(code, 1)
        self.assertIn("nothing scanned", out)
        code, out = self.run_cli("scan", UP)
        self.assertEqual(code, 0)
        self.assertIn("5 derivatives recorded, 2 with violations", out)
        code, out = self.run_cli("trace", UP, "evilcorp/zencalc")
        self.assertIn("evilcorp/zencalc: ", out)
        self.assertIn("rebrand", out)

        _, md = self.run_cli("report", UP)
        self.assertIn("| evilcorp/zencalc | janedoe/acmecalc |", md)
        _, js = self.run_cli("report", UP, "--format", "json")
        data = json.loads(js)
        self.assertEqual(data["upstream"], UP)
        self.assertEqual(len(data["derivatives"]), 5)
        _, notices = self.run_cli("report", "--format", "notice")
        self.assertIn("Restore the upstream LICENSE file unchanged.", notices)
        self.assertIn("derived from janedoe/acmecalc", notices)

        self.run_cli("report", "-o", str(self.tmp / "out"))
        self.assertTrue((self.tmp / "out/report.md").exists())
        self.assertEqual(sorted(p.name for p in (self.tmp / "out/notices").iterdir()),
                         ["bob__acmecalc.txt", "evilcorp__zencalc.txt"])

    def test_bad_slug_rejected(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--db", self.db, "scan", "not-a-slug"])

    def test_notice_for_clean_fork(self):
        seed(self.db)
        with Store(self.db) as st:
            e = next(e for e in report.lineage(st, UP) if e["child"] == "alice/acmecalc")
            self.assertIn("No license or attribution issues", report.notice(UP, e))


class UiTests(TmpDB):
    def setUp(self):
        super().setUp()
        seed(self.db)
        self.srv = ui.make_server(self.db, port=0, github_factory=factory_for(FakeGitHub(world())))
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def req(self, path, data=None, headers=None, method=None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers or {},
                                   method=method)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, e.read()

    def test_static_assets(self):
        code, h, body = self.req("/")
        self.assertEqual(code, 200)
        self.assertIn(b'id="graph"', body)
        code, h, _ = self.req("/static/app.js")
        self.assertEqual((code, h["Content-Type"]), (200, "text/javascript; charset=utf-8"))
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        for p in ("/static/../ui.py", "/static/%2e%2e/ui.py", "/static/nope.css"):
            self.assertEqual(self.req(p)[0], 404, p)

    def test_graph_and_edge_endpoints(self):
        roots = json.loads(self.req("/api/roots")[2])
        self.assertEqual(roots, {"roots": [UP]})
        g = json.loads(self.req("/api/graph")[2])
        self.assertEqual(len(g["nodes"]), 6)
        self.assertEqual(len(g["edges"]), 5)
        bob = next(n for n in g["nodes"] if n["id"] == "bob/acmecalc")
        self.assertTrue(bob["violation"])
        self.assertIn({"source": "alice/acmecalc", "target": "bob/acmecalc", "score": 100, "type": "fork"}, g["edges"])
        code, _, body = self.req(f"/api/edge?root={UP}&child=evilcorp/zencalc")
        d = json.loads(body)
        self.assertEqual(code, 200)
        self.assertIn("Subject: License compliance for evilcorp/zencalc", d["notice"])
        self.assertEqual(d["license_diff"], [])  # fork has no license file
        alt = json.loads(self.req(f"/api/edge?root={UP}&child=zipper/acmecalc-copy")[2])
        self.assertEqual(alt["license_diff"], [])  # identical license
        self.assertEqual(self.req(f"/api/edge?root={UP}&child=nobody/x")[0], 404)

    def test_job_post_guards_and_run(self):
        js = {"Content-Type": "application/json"}
        self.assertEqual(self.req("/api/jobs", b'{"kind":"scan","repo":"a/b"}',
                                  {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("/api/jobs", b'{"kind":"scan","repo":"a/b"}',
                                  {**js, "Host": "evil.example:80"})[0], 403)
        for bad in ("../x", "a/..", "a/.", "a", "a/b/c", "-a/b"):
            body = json.dumps({"kind": "scan", "repo": bad}).encode()
            self.assertEqual(self.req("/api/jobs", body, js)[0], 400, bad)
        self.assertEqual(self.req("/api/jobs", b"not json", js)[0], 400)
        self.assertEqual(self.req("/api/jobs", b"x" * 5000, js)[0], 413)

        code, _, body = self.req("/api/jobs", json.dumps(
            {"kind": "trace", "upstream": UP, "suspect": "evilcorp/zencalc"}).encode(), js)
        self.assertEqual(code, 202)
        job_id = json.loads(body)["id"]
        for _ in range(100):
            job = json.loads(self.req(f"/api/jobs/{job_id}")[2])
            if job["status"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(job["status"], "done", job["log"])
        self.assertEqual(job["result"]["type"], "rebrand")
        self.assertEqual(self.req("/api/jobs/999")[0], 404)
        self.assertEqual(len(json.loads(self.req("/api/jobs")[2])["jobs"]), 1)

    def test_failed_job_reports_error(self):
        code, _, body = self.req("/api/jobs", b'{"kind":"scan","repo":"ghost/repo"}',
                                 {"Content-Type": "application/json"})
        job_id = json.loads(body)["id"]
        for _ in range(100):
            job = json.loads(self.req(f"/api/jobs/{job_id}")[2])
            if job["status"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(job["status"], "failed")
        self.assertTrue(any("404" in line for line in job["log"]))


if __name__ == "__main__":
    unittest.main()
