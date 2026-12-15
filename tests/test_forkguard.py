# SPDX-License-Identifier: GPL-3.0-or-later
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from forkguard import compliance as C
from forkguard import fingerprint as F
from forkguard.store import Store
from tests.fixtures import MIT, UNRELATED, UPSTREAM, clone, rebrand, write


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.up = write(self.tmp / "upstream", UPSTREAM)
        self.up_fp = F.fingerprint_dir(self.up, commits={"a1", "b2", "c3"}, root_trees={"t0"})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make(self, name, files):
        return write(self.tmp / name, files)

    def kinds(self, findings, severity=None):
        return {f.kind for f in findings if severity is None or f.severity == severity}


class TokenizerTests(unittest.TestCase):
    def test_python_drops_comments_docstrings_and_normalizes(self):
        a = 'def total(xs):\n    """Sum."""\n    # loop\n    return sum(xs) + 1  # inline\n'
        b = "def grand(items):\n  return sum(items) + 42\n"
        self.assertEqual(F.tokenize(a, "py"), F.tokenize(b, "py"))
        self.assertEqual(F.tokenize(a, "py"), ["def", "I", "(", "I", ")", ":", "return", "I", "(", "I", ")", "+", "N"])

    def test_c_family_and_rust(self):
        c = '/* hdr */ int f(int a) { return a + 1; } // x\nchar *s = "hi";'
        self.assertNotIn("hdr", " ".join(F.tokenize(c, "c")))
        self.assertEqual(F.tokenize(c, "c")[:4], ["int", "I", "(", "int"])
        js = "const x = `tpl ${y}`; // c\nlet z = 'q';"
        self.assertEqual(F.tokenize(js, "js"), ["const", "I", "=", "S", ";", "let", "I", "=", "S", ";"])
        rs = 'fn f<\'a>(s: &\'a str) -> u8 { let r = r#"raw "x""#; b\'z\' }'
        toks = F.tokenize(rs, "rs")
        self.assertEqual(toks.count("S"), 2)
        self.assertEqual(toks[:2], ["fn", "I"])

    def test_winnow_is_deterministic_and_subset_preserving(self):
        toks = [str(i % 7) for i in range(100)] + ["x"] * 3
        self.assertEqual(F.winnow(toks), F.winnow(list(toks)))
        self.assertLessEqual(F.winnow(toks[:60]), F.winnow(toks) | F.winnow(toks[:60]))
        self.assertEqual(F.winnow(["a"] * 3), set())


class FingerprintTests(Base):
    def test_normal_fork_shared_history_is_100(self):
        fork = clone(self.up, self.tmp / "fork")
        (fork / "acmecalc" / "extra.py").write_text("x = 1\n")
        s = F.score(self.up_fp, F.fingerprint_dir(fork, commits={"c3", "d4"}))
        self.assertEqual((s.total, s.graph), (100, 1.0))
        s = F.score(self.up_fp, F.fingerprint_dir(fork, root_trees={"t0"}))
        self.assertEqual(s.total, 100)

    def test_zip_init_hard_fork_without_history(self):
        fork = clone(self.up, self.tmp / "zip")
        s = F.score(self.up_fp, F.fingerprint_dir(fork, commits={"zz"}))
        self.assertEqual(s.graph, 0.0)
        self.assertGreater(s.exact, 0.99)
        self.assertGreaterEqual(s.total, 95)

    def test_rebranded_renamed_fork(self):
        fork = self.make("rebrand", rebrand(UPSTREAM))
        s = F.score(self.up_fp, F.fingerprint_dir(fork))
        self.assertLess(s.exact, 0.2, "rebrand changes every source file's bytes")
        self.assertGreater(s.winnow, 0.8, s)
        self.assertGreaterEqual(s.total, 70, s)

    def test_unrelated_repo_scores_low(self):
        s = F.score(self.up_fp, F.fingerprint_dir(self.make("other", UNRELATED)))
        self.assertLess(s.total, 15, s)

    def test_boilerplate_only_overlap_is_ignored(self):
        other = dict(UNRELATED, LICENSE=UPSTREAM["LICENSE"], **{".gitignore": UPSTREAM[".gitignore"]})
        s = F.score(self.up_fp, F.fingerprint_dir(self.make("bp", other)))
        self.assertEqual(s.exact, 0.0)
        self.assertLess(s.total, 15, s)

    def test_seeds_are_distinctive_and_exclusions_apply(self):
        seeds = F.extract_seeds(self.up, limit=50)
        self.assertIn("amortization_schedule", seeds)
        self.assertTrue(any("zero-amount posting" in s for s in seeds))
        self.assertNotIn("__init__", seeds)
        filtered = F.extract_seeds(self.up, limit=50, exclude=("acmecalc", "acme_"))
        self.assertFalse(any("acme" in s.lower() for s in filtered))

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_history_reads_local_clone(self):
        def git(*a):
            subprocess.run(["git", "-C", str(self.up), "-c", "user.name=t", "-c", "user.email=t@t",
                            "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
        git("init", "-q")
        git("add", "-A")
        git("commit", "-qm", "init")
        commits, roots = F.git_history(self.up)
        self.assertEqual((len(commits), len(roots)), (1, 1))
        self.assertEqual(F.git_history(self.tmp / "missing"), (set(), set()))


class ComplianceTests(Base):
    def test_clean_normal_fork_has_no_findings(self):
        self.assertEqual(C.audit(self.up, clone(self.up, self.tmp / "f"), "janedoe/acmecalc"), [])

    def test_clean_compliant_rebrand(self):
        files = rebrand(UPSTREAM, strip_comments=False)
        files["README.md"] += "\nZenCalc is a fork of janedoe/acmecalc by Jane Doe.\n"
        findings = C.audit(self.up, self.make("ok", files), "janedoe/acmecalc")
        self.assertEqual(self.kinds(findings, "error"), set(), findings)

    def test_license_stripped_rebrand(self):
        files = rebrand(UPSTREAM)
        del files["LICENSE"]
        files["README.md"] = "# ZenCalc\n\nA ledger calculator by Evil Corp.\n"
        files["pyproject.toml"] = files["pyproject.toml"].replace("GPL-3.0-or-later", "MIT").replace(
            "Jane Doe", "Evil Corp").replace("jane@example.org", "x@evil.test")
        findings = C.audit(self.up, self.make("bad", files), "janedoe/acmecalc")
        kinds = self.kinds(findings, "error")
        for k in ("license_removed", "manifest_license_changed", "author_replaced",
                  "copyright_stripped", "attribution_removed"):
            self.assertIn(k, kinds, findings)
        stripped = {f.path for f in findings if f.kind == "copyright_stripped"}
        self.assertIn("zencalc/ledger.py", stripped)
        self.assertIn("core/src/lib.rs", stripped)

    def test_gpl_relicensed_as_mit(self):
        fork = clone(self.up, self.tmp / "mit")
        (fork / "LICENSE").write_text(MIT)
        self.assertIn("license_downgrade", self.kinds(C.audit(self.up, fork)))

    def test_license_text_altered(self):
        fork = clone(self.up, self.tmp / "alt")
        lic = fork / "LICENSE"
        lic.write_text(lic.read_text().replace("You may convey verbatim copies", "You may NOT convey copies"))
        f = [x for x in C.audit(self.up, fork) if x.kind == "license_altered"]
        self.assertEqual(len(f), 1)

    def test_compatible_relicense_is_info_only(self):
        mit_up = self.make("mitup", {"LICENSE": MIT, "a.py": "# Copyright (c) 2025 Evil Corp\nx = 1\n"})
        gpl_fork = self.make("gplfork", {"LICENSE": UPSTREAM["LICENSE"] + "\nCopyright (c) 2025 Evil Corp\n",
                                         "a.py": "# Copyright (c) 2025 Evil Corp\nx = 1\n"})
        self.assertEqual(self.kinds(C.audit(mit_up, gpl_fork), "error"), set())
        f = C._relicense("GPL-2.0-or-later", "GPL-3.0", "LICENSE")
        self.assertEqual(f.severity, "info")

    def test_identify_and_normalize(self):
        self.assertEqual(C.identify_license(UPSTREAM["LICENSE"]), "GPL-3.0")
        self.assertEqual(C.identify_license(MIT), "MIT")
        self.assertEqual(C.normalize_spdx("GPL-3.0-or-later"), "GPL-3.0")
        self.assertEqual(C.normalize_spdx("GPLv3"), "GPL-3.0")
        self.assertEqual(C.normalize_spdx("MIT License"), "MIT")

    def test_package_json_and_cargo_manifests(self):
        up = self.make("jsup", {"package.json": '{"name":"a","license":"GPL-3.0","author":"Jane Doe <j@x>"}',
                                "Cargo.toml": '[package]\nname="a"\nlicense="GPL-3.0"\nauthors=["Jane Doe"]\n'})
        fk = self.make("jsfk", {"package.json": '{"name":"b","license":"MIT","author":"Mallory"}',
                                "Cargo.toml": '[package]\nname="b"\nlicense="Apache-2.0"\nauthors=["Mallory"]\n'})
        f = C.audit(up, fk)
        self.assertEqual({x.path for x in f if x.kind == "manifest_license_changed"}, {"package.json", "Cargo.toml"})
        self.assertEqual({x.path for x in f if x.kind == "author_replaced"}, {"package.json", "Cargo.toml"})


class StoreTests(Base):
    def test_roundtrip_and_queries(self):
        with Store(self.tmp / "state.db") as st:
            st.put_http("https://api.github.com/repos/a/b", '"etag1"', "{}", "Mon")
            self.assertEqual(st.get_http("https://api.github.com/repos/a/b")["etag"], '"etag1"')
            st.put_repo("a/b", {"stars": 3})
            self.assertEqual(st.get_repo("a/b"), {"stars": 3})
            self.assertIsNone(st.get_repo("x/y"))

            st.put_fingerprint("janedoe/acmecalc", self.up_fp)
            back = st.get_fingerprint("janedoe/acmecalc")
            self.assertEqual(back.commits, self.up_fp.commits)
            self.assertEqual(back.root_trees, self.up_fp.root_trees)
            self.assertEqual(back.files.keys(), self.up_fp.files.keys())
            self.assertEqual(back.winnow_all(), self.up_fp.winnow_all())
            self.assertEqual(F.score(back, self.up_fp).total, 100)
            st.put_fingerprint("janedoe/acmecalc", self.up_fp)  # idempotent replace

            self.assertEqual(st.repos_sharing_history(F.RepoFP(commits={"b2"})), {"janedoe/acmecalc"})
            self.assertEqual(st.repos_sharing_history(F.RepoFP(root_trees={"t0"})), {"janedoe/acmecalc"})
            self.assertEqual(st.repos_sharing_history(F.RepoFP(commits={"t0"})), set())

            st.put_edge("janedoe/acmecalc", "evil/zencalc", 88, {"winnow": 0.9})
            st.put_edge("janedoe/acmecalc", "bob/acmecalc", 100, {"graph": 1})
            self.assertEqual(st.children("janedoe/acmecalc"), [("bob/acmecalc", 100), ("evil/zencalc", 88)])
            self.assertEqual(st.parents("evil/zencalc"), [("janedoe/acmecalc", 88)])

            findings = [C.Finding("license_removed", "error", "LICENSE", "x")]
            st.add_audit("evil/zencalc", "janedoe/acmecalc", 88, findings)
            st.add_audit("evil/zencalc", "janedoe/acmecalc", 90, [])
            hist = st.audits("evil/zencalc")
            self.assertEqual([h["score"] for h in hist], [90, 88])
            self.assertEqual(hist[1]["findings"][0]["kind"], "license_removed")
        with Store(self.tmp / "state.db") as st:  # persisted
            self.assertEqual(st.get_repo("a/b"), {"stars": 3})


if __name__ == "__main__":
    unittest.main()
