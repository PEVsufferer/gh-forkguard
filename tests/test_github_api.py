# SPDX-License-Identifier: GPL-3.0-or-later
import email.message
import io
import json
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path

from forkguard.github_api import CODE_SEARCH_INTERVAL, GitHub, GitHubError, Pacer, parse_link, safe_relpath
from forkguard.store import Store
from tests.fakegh import BASE, FakeGitHub, Resp, world


def http_error(code, headers=None, body=b"{}"):
    m = email.message.Message()
    for k, v in (headers or {}).items():
        m[k] = v
    return urllib.error.HTTPError("u", code, "x", m, io.BytesIO(body))


class Scripted:
    """Opener that replays a list of responses/exceptions."""

    def __init__(self, *steps):
        self.steps, self.calls = list(steps), 0

    def __call__(self, req, timeout=None):
        self.calls += 1
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def ok(data):
    m = email.message.Message()
    return Resp(200, m, json.dumps(data).encode())


class GitHubClientTests(unittest.TestCase):
    def setUp(self):
        self.st = Store()
        self.fake = FakeGitHub(world(), page_cap=2)
        self.sleeps = []
        self.gh = GitHub(self.st, token="tok", base=BASE, opener=self.fake, sleep=self.sleeps.append, now=lambda: 1000)

    def tearDown(self):
        self.st.close()

    def test_headers_and_etag_revalidation(self):
        first = self.gh.repo("janedoe/acmecalc")
        url, hdrs = self.fake.requests[-1]
        self.assertEqual(hdrs["authorization"], "Bearer tok")
        self.assertNotIn("if-none-match", hdrs)
        again = self.gh.repo("janedoe/acmecalc")
        self.assertIn("if-none-match", self.fake.requests[-1][1])
        self.assertEqual(self.fake.not_modified, 1)
        self.assertEqual(first, again)
        self.assertEqual(self.st.get_repo("janedoe/acmecalc")["stargazers_count"], 412)

    def test_pagination_follows_link_next_and_caches_links(self):
        forks = self.gh.forks("janedoe/acmecalc")  # page_cap=2 forces several pages
        self.assertEqual([f["full_name"] for f in forks], ["alice/acmecalc"])
        commits = list(self.gh.paginate("/repos/janedoe/acmecalc/commits"))
        self.assertEqual(len(commits), 5)
        again = list(self.gh.paginate("/repos/janedoe/acmecalc/commits"))  # served from 304s
        self.assertEqual(commits, again)
        self.assertGreaterEqual(self.fake.not_modified, 3)

    def test_history_uses_last_page_for_root_tree(self):
        commits, roots = self.gh.history("janedoe/acmecalc")
        self.assertEqual(roots, {"T-upstream"})
        self.assertIn("u01" + "0" * 30, commits)
        self.assertEqual(self.gh.history("janedoe/acmecalc")[1], {"T-upstream"})

    def test_empty_repo_history_and_missing_repo(self):
        self.fake.repos["x/empty"] = {"files": {}, "commits": []}
        self.assertEqual(self.gh.history("x/empty"), (set(), set()))
        with self.assertRaises(GitHubError) as cm:
            self.gh.repo("nobody/nothing")
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(self.sleeps, [])

    def test_primary_rate_limit_waits_until_reset(self):
        op = Scripted(http_error(403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1030"}), ok({"a": 1}))
        gh = GitHub(self.st, base=BASE, opener=op, sleep=self.sleeps.append, now=lambda: 1000)
        self.assertEqual(gh.get("/rate"), {"a": 1})
        self.assertEqual(self.sleeps, [31])

    def test_secondary_rate_limit_retry_after_then_exponential(self):
        msg = b'{"message": "You have exceeded a secondary rate limit."}'
        op = Scripted(http_error(403, {"retry-after": "7"}, msg), http_error(403, {}, msg),
                      http_error(429), ok([]))
        gh = GitHub(self.st, base=BASE, opener=op, sleep=self.sleeps.append, code_search_pacer=Pacer(0))
        self.assertEqual(gh.get("/search/code"), [])
        self.assertEqual(self.sleeps, [7.0, 120, 240])

    def test_gives_up_after_max_retries_and_plain_403_is_final(self):
        op = Scripted(*[http_error(502) for _ in range(3)])
        gh = GitHub(self.st, base=BASE, opener=op, sleep=self.sleeps.append, max_retries=2)
        with self.assertRaises(GitHubError):
            gh.get("/x")
        self.assertEqual(op.calls, 3)
        op = Scripted(http_error(403, {}, b'{"message":"Resource not accessible"}'))
        with self.assertRaises(GitHubError):
            GitHub(self.st, base=BASE, opener=op, sleep=self.sleeps.append).get("/y")
        self.assertEqual(op.calls, 1)

    def test_blobs_cached_by_sha_across_repos(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.gh.download("janedoe/acmecalc", tmp / "a")
        n = len(self.fake.requests)
        self.gh.download("zipper/acmecalc-copy", tmp / "b")  # identical content: no blob requests
        self.assertFalse(any("/git/blobs/" in u for u, _ in self.fake.requests[n:]))
        self.assertEqual((tmp / "a/acmecalc/ledger.py").read_bytes(), (tmp / "b/acmecalc/ledger.py").read_bytes())

    def test_download_refuses_unsafe_paths(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        bad = [{"path": p, "type": "blob", "sha": "0" * 40, "size": 1}
               for p in ("../escape.txt", "/abs.txt", "C:/win.txt", "a/../../b.txt", "node_modules/x.js")]
        self.fake.repos["janedoe/acmecalc"]["extra_tree"] = bad
        self.gh.download("janedoe/acmecalc", tmp / "dl")
        self.assertFalse((tmp / "escape.txt").exists())
        self.assertFalse((tmp / "dl" / "node_modules").exists())
        self.assertTrue((tmp / "dl" / "LICENSE").exists())

    def test_download_budget_prefers_source(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        data = [{"path": f"data/run{i}.csv", "type": "blob", "sha": f"{i:040d}", "size": 400} for i in range(50)]
        self.fake.repos["janedoe/acmecalc"]["extra_tree"] = data
        n = len(self.fake.requests)
        budget = sum(len(t.encode()) for t in self.fake.repos["janedoe/acmecalc"]["files"].values())
        self.gh.download("janedoe/acmecalc", tmp / "dl", max_total=budget)
        self.assertTrue((tmp / "dl/acmecalc/ledger.py").exists())
        self.assertFalse((tmp / "dl/data").exists())
        self.assertFalse(any("/git/blobs/0000" in u for u, _ in self.fake.requests[n:]))

    def big_repo(self, **extra):
        """A repo with enough uncached files for the zipball path; returns (download dir, requested URLs since)."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        files = {"LICENSE": "GPL text\n", **{f"src/m{i}.py": f"value_{i} = {i}\n" * 50 for i in range(30)}}
        self.fake.repos["big/repo"] = {"files": files, "commits": [], **extra}
        return tmp / "dl", lambda: [u for u, _ in self.fake.requests]

    def test_download_uses_one_zipball_then_the_blob_cache(self):
        dl, urls = self.big_repo()
        self.gh.download("big/repo", dl)
        self.assertEqual((dl / "src/m7.py").read_bytes(), b"value_7 = 7\n" * 50)  # archive prefix dropped
        self.assertEqual(sorted(p.name for p in dl.iterdir()), ["LICENSE", "src"])
        self.assertEqual(sum("/zipball/main" in u for u in urls()), 1)
        self.assertFalse(any("/git/blobs/" in u for u in urls()))
        self.gh.download("big/repo", dl.with_name("again"))  # all cached: no second archive
        self.assertEqual(sum("/zipball/" in u for u in urls()), 1)

    def test_zipball_members_never_escape_or_replace_tree_files(self):
        dl, _ = self.big_repo(zip_extra={"../../escape.txt": "x", "/abs.txt": "x", "C:/win.txt": "x",
                                         "not/in/tree.py": "x", "src/m1.py": "tampered\n"})
        self.gh.download("big/repo", dl)
        self.assertEqual(sorted(p.relative_to(dl.parent).as_posix() for p in dl.parent.rglob("*") if p.is_file()),
                         sorted(f"dl/{p}" for p in self.fake.repos["big/repo"]["files"]))
        self.assertEqual((dl / "src/m1.py").read_bytes(), b"value_1 = 1\n" * 50)  # SHA mismatch: refetched as a blob

    def test_zipball_crlf_conversion_is_undone(self):
        dl, urls = self.big_repo(zip_extra={f"src/m{i}.py": f"value_{i} = {i}\r\n" * 50 for i in range(30)})
        self.gh.download("big/repo", dl)
        self.assertEqual((dl / "src/m7.py").read_bytes(), b"value_7 = 7\n" * 50)
        self.assertFalse(any("/git/blobs/" in u for u in urls()))

    def test_zipball_stream_stops_at_the_cap_and_falls_back_to_blobs(self):
        class Endless:
            status, headers, sent = 200, {}, 0
            __enter__, __exit__ = lambda s: s, lambda s, *a: None

            def read1(self, n):
                self.sent += n
                return b"x" * n

        dl, urls = self.big_repo()
        stream = Endless()
        self.gh.opener = lambda req, timeout=None: stream if "/zipball/" in req.full_url else self.fake(req, timeout)
        self.gh.download("big/repo", dl, max_total=1 << 20)
        self.assertLessEqual(stream.sent, (1 << 20) + (1 << 16))
        self.assertEqual(len(list((dl / "src").iterdir())), 30)
        self.assertEqual(sum("/git/blobs/" in u for u in urls()), 31)

    def test_socket_timeout_is_set_and_becomes_a_github_error(self):
        seen = []

        def opener(req, timeout=None):
            seen.append(timeout)
            raise TimeoutError("timed out")

        self.gh.opener = opener
        with self.assertRaisesRegex(GitHubError, "timed out"):
            self.gh.repo("big/repo")
        self.assertEqual(seen, [15])

    def test_unwritable_file_name_skips_only_that_file(self):
        dl, _ = self.big_repo()
        self.fake.repos["big/repo"]["files"]["src"] = "a file where a directory already is"
        self.gh.download("big/repo", dl)
        self.assertEqual(len(list((dl / "src").iterdir())), 30)

    def test_truncated_body_is_a_network_error(self):
        short = ok({"id": 1})
        short.length = 5  # bytes http.client still expected when the connection closed
        self.gh.opener = Scripted(short)
        with self.assertRaisesRegex(GitHubError, "network error"):
            self.gh.repo("big/repo")

    def test_download_gives_up_at_the_deadline(self):
        dl, _ = self.big_repo()
        with self.assertRaisesRegex(GitHubError, "deadline|time limit"):
            self.gh.download("big/repo", dl, max_seconds=-1)

    def test_deadline_covers_rate_limit_waits_and_trickling_bodies(self):
        class Trickle(Resp):
            def __init__(self):
                super().__init__(200, {}, b"")
                self.read1 = lambda n: b"x"  # never ends

        self.gh.opener = Scripted(http_error(429, {"Retry-After": "90"}), Trickle())
        for _ in range(2):
            with self.assertRaisesRegex(GitHubError, "deadline"):
                self.gh.download("big/repo", "unused", max_seconds=0.05)
        self.assertEqual(self.sleeps, [])
        self.assertEqual(self.gh.deadline, float("inf"))  # later requests may wait again

    def test_zipball_redirect_does_not_carry_the_token(self):
        seen = []
        self.gh.opener = lambda req, timeout=None: (seen.append(req), self.fake(req, timeout))[1]
        dl, _ = self.big_repo()
        self.gh.download("big/repo", dl)
        req = next(r for r in seen if "/zipball/" in r.full_url)
        self.assertEqual(req.get_header("Authorization"), "Bearer tok")
        self.assertNotIn("Authorization", req.headers)  # .headers is what urllib copies onto redirects

    def test_download_limits_keep_the_license(self):
        dl, _ = self.big_repo()
        files = self.fake.repos["big/repo"]["files"]
        files["LICENSE"] = files.pop("LICENSE")  # last in tree order
        self.gh.download("big/repo", dl, max_files=5)
        self.assertTrue((dl / "LICENSE").exists())

    def test_helpers(self):
        self.assertEqual(parse_link('<https://a/x?page=2>; rel="next", <https://a/x?page=9>; rel="last"'),
                         {"next": "https://a/x?page=2", "last": "https://a/x?page=9"})
        self.assertEqual(parse_link(None), {})
        for p in ("..", "a/./b", "a\\b", "", "x:y"):
            self.assertIsNone(safe_relpath(p), p)
        self.assertEqual(safe_relpath("src/a.py"), "src/a.py")


if __name__ == "__main__":
    unittest.main()
