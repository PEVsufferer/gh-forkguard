# SPDX-License-Identifier: GPL-3.0-or-later
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from forkguard import compliance as C
from forkguard import discovery, report
from forkguard import fingerprint as F
from forkguard.github_api import CODE_SEARCH_INTERVAL, GitHub, Pacer
from forkguard.store import Store
from tests.fakegh import BASE, FakeGitHub, world
from tests.fixtures import GPL3, clone, write

GPL2 = """GNU GENERAL PUBLIC LICENSE
Version 2, June 1991

TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION
0. This License applies to any program which contains a notice placed by the copyright holder.

END OF TERMS AND CONDITIONS

How to Apply These Terms to Your New Programs

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.
"""
OR_LATER = ("// This program is free software; you can redistribute it and/or modify it under the terms of\n"
            "// the GNU General Public License as published by the Free Software Foundation; either\n"
            "// version 2 of the License, or (at your option) any later version.\n")
HDR = "// Copyright (c) 2023 Jane Doe\n"

NATIVE = {
    "COPYING": GPL2,
    "README.md": "# AcmeGeo\n\nComputational geometry kernel by Jane Doe.\n",
    "CMakeLists.txt": """# Copyright (c) 2023 Jane Doe
# Author: Jane Doe
cmake_minimum_required(VERSION 3.20)
project(AcmeGeo VERSION 1.4 LANGUAGES CXX)
set(CPACK_PACKAGE_VENDOR "Jane Doe")
set(CPACK_RPM_PACKAGE_LICENSE "GPL-2.0-or-later")
add_library(acmegeo src/hull.cpp)
""",
    "win/AcmeGeo.vcxproj": """<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup Label="Globals">
    <ProjectName>AcmeGeo</ProjectName>
    <RootNamespace>AcmeGeo</RootNamespace>
    <Authors>Jane Doe</Authors>
    <Copyright>Copyright (c) 2023 Jane Doe</Copyright>
  </PropertyGroup>
</Project>
""",
    "include/acmegeo/hull.hpp": HDR + OR_LATER + """#pragma once
#include <vector>
/* Planar point with integer coordinates. */
namespace acmegeo {
struct Point { long long x, y; };
constexpr long long cross(const Point& o, const Point& a, const Point& b) noexcept {
    return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
}
std::vector<Point> convex_hull(std::vector<Point> pts);
inline const char* acmegeo_banner() { return R"geo(AcmeGeo "hull" kernel)geo"; }
}  // namespace acmegeo
""",
    "src/hull.cpp": HDR + OR_LATER + """#include "acmegeo/hull.hpp"
#include <algorithm>
namespace acmegeo {
// Andrew's monotone chain, O(n log n).
std::vector<Point> convex_hull(std::vector<Point> pts) {
    std::sort(pts.begin(), pts.end(), [](const Point& a, const Point& b) {
        return a.x < b.x || (a.x == b.x && a.y < b.y);
    });
    if (pts.size() < 3) return pts;
    std::vector<Point> hull(2 * pts.size());
    size_t k = 0;
    for (size_t i = 0; i < pts.size(); ++i) {
        while (k >= 2 && cross(hull[k - 2], hull[k - 1], pts[i]) <= 0) --k;
        hull[k++] = pts[i];
    }
    for (size_t i = pts.size() - 1, t = k + 1; i > 0; --i) {
        while (k >= t && cross(hull[k - 2], hull[k - 1], pts[i - 1]) <= 0) --k;
        hull[k++] = pts[i - 1];
    }
    hull.resize(k - 1);
    return hull;
}
}  // namespace acmegeo
""",
    "dotnet/AcmeGeo/Polygon.cs": HDR + OR_LATER + '''using System;
using System.Collections.Generic;

namespace AcmeGeo
{
    /// <summary>Simple polygon with shoelace area.</summary>
    public sealed class Polygon
    {
        private readonly List<(double X, double Y)> _vertices = new();
        public string Label { get; init; } = @"Acme ""polygon""";

        public void Add(double x, double y) => _vertices.Add((x, y));

        public double SignedArea()
        {
            double sum = 0;
            for (int i = 0, j = _vertices.Count - 1; i < _vertices.Count; j = i++)
            {
                sum += (_vertices[j].X + _vertices[i].X) * (_vertices[j].Y - _vertices[i].Y);
            }
            return sum / 2.0;
        }

        public override string ToString() => $"Polygon[{_vertices.Count}] area={Math.Abs(SignedArea()):F3}";
    }
}
''',
}


def native_rebrand(files):
    """Rename AcmeGeo -> ZenShape, credit Evil Corp, strip every comment and the license preamble."""
    out = {}
    for rel, text in files.items():
        for a, b in (("AcmeGeo", "ZenShape"), ("acmegeo", "zenshape"), ("Acme", "Zen"), ("Jane Doe", "Evil Corp"),
                     ("convex_hull", "outer_ring"), ("Polygon", "Shape"), ("cross", "orient")):
            text, rel = text.replace(a, b), rel.replace(a, b)
        if rel.endswith((".hpp", ".cpp", ".cs")):
            text = re.sub(r"(?m)^\s*//.*\n|/\*[\s\S]*?\*/", "", text)
            text = text.replace("    ", "\t")
        out[rel] = text
    return out


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make(self, name, files):
        return write(self.tmp / name, files)


class NativeTokenizerTests(Tmp):
    def test_extensions_are_mapped(self):
        for ext, lang in ((".cpp", "c"), (".cxx", "c"), (".cc", "c"), (".hpp", "c"), (".hxx", "c"),
                          (".h", "c"), (".cs", "cs")):
            self.assertEqual(F.LANG_BY_EXT[ext], lang, ext)

    def test_cpp_raw_strings_comments_and_identifiers_normalize(self):
        a = 'constexpr auto banner() noexcept { return R"x(Acme "q" )\n)x"; } // acme\n/* doc */ int n = 0x1F;'
        b = 'constexpr auto label() noexcept { return R"(Zen)"; }\nint m = 7;'
        self.assertEqual(F.tokenize(a, "c"), F.tokenize(b, "c"))
        self.assertIn("constexpr", F.tokenize(a, "c"))

    def test_csharp_verbatim_raw_interpolated_and_doc_comments(self):
        a = ('/// <summary>Acme</summary>\npublic sealed class Acme { string s = @"a ""b"" c"; '
             'string r = """\n raw "x" \n"""; string i = $"{n} items"; int @class = 1; }')
        b = 'public sealed class Zen { string t = "z"; string u = "y"; string j = $"none"; int other = 2; }'
        self.assertEqual(F.tokenize(a, "cs"), F.tokenize(b, "cs"))
        self.assertEqual(F.tokenize(a, "cs")[:3], ["public", "sealed", "class"])

    def test_native_rebrand_scores_as_derivative(self):
        up = F.fingerprint_dir(self.make("up", NATIVE))
        fork = self.make("fork", native_rebrand(NATIVE))
        s = F.score(up, F.fingerprint_dir(fork))
        self.assertLess(s.exact, 0.2, s)
        self.assertGreater(s.winnow, 0.8, s)
        self.assertGreaterEqual(s.total, 70, s)
        self.assertTrue({"include/zenshape/hull.hpp", "dotnet/ZenShape/Shape.cs"} <= set(F.fingerprint_dir(fork).files))


class NativeManifestTests(Tmp):
    def test_cmake_and_vcxproj_parsing(self):
        cm = C.parse_cmake(NATIVE["CMakeLists.txt"])
        self.assertEqual((cm["project"], cm["license"]), ("AcmeGeo", "GPL-2.0-or-later"))
        self.assertEqual(C.manifest_authors(cm, "CMakeLists.txt"), {"jane doe"})
        vx = C.parse_vcxproj(NATIVE["win/AcmeGeo.vcxproj"])
        self.assertEqual(vx["project"], "AcmeGeo")
        self.assertEqual(C.manifest_authors(vx, ".vcxproj"), {"jane doe"})
        self.assertEqual(C.parse_vcxproj("<Project><unclosed></Project>"), {"authors": []})
        loaded = C.load(self.make("up", NATIVE))
        self.assertEqual(set(loaded.manifests), {"CMakeLists.txt", ".vcxproj"})

    def test_clean_native_fork_has_no_findings(self):
        up = self.make("up", NATIVE)
        self.assertEqual(C.audit(up, clone(up, self.tmp / "clone")), [])

    def test_rebrand_replacing_cmake_and_vcxproj_authors(self):
        up, fork = self.make("up", NATIVE), self.make("fork", native_rebrand(NATIVE))
        found = C.audit(up, fork, "janedoe/acmegeo")
        replaced = {f.path for f in found if f.kind == "author_replaced"}
        self.assertEqual(replaced, {"CMakeLists.txt", ".vcxproj"})
        missing = {f.detail for f in found if f.kind == "attribution_removed"}
        self.assertTrue(any("'acmegeo'" in d for d in missing), missing)
        self.assertTrue(any("'jane doe'" in d for d in missing), missing)
        stripped = {f.path for f in found if f.kind == "copyright_stripped"}
        # Shape.cs was renamed in a renamed dir, so no path pairs it; it is covered by attribution_removed above.
        self.assertEqual(stripped, {"include/zenshape/hull.hpp", "src/hull.cpp"})

    def test_cmake_license_change_is_reported(self):
        up = self.make("up", NATIVE)
        fork_files = dict(NATIVE, **{"CMakeLists.txt": NATIVE["CMakeLists.txt"].replace("GPL-2.0-or-later", "MIT")})
        found = C.audit(up, self.make("fork", fork_files))
        self.assertEqual([(f.kind, f.severity) for f in found], [("manifest_license_changed", "error")])


class Gpl2VariantTests(Tmp):
    def test_normalize_spdx_keeps_gpl2_variant(self):
        self.assertEqual(C.normalize_spdx("GPL-2.0-only"), "GPL-2.0-only")
        self.assertEqual(C.normalize_spdx("GPL-2.0-or-later"), "GPL-2.0-or-later")
        self.assertEqual(C.normalize_spdx("GPL-2.0+"), "GPL-2.0-or-later")
        self.assertEqual(C.normalize_spdx("GPLv2"), "GPL-2.0")
        self.assertEqual(C.normalize_spdx("LGPL-2.1-or-later"), "LGPL-2.1")
        self.assertEqual(C.normalize_spdx("GPL-3.0-only"), "GPL-3.0")

    def test_variant_resolution(self):
        bare = {"COPYING": GPL2, "a.c": HDR + "int a(void) { return 1; }\n"}
        # The license text's own "How to Apply" appendix must not count as an "or later" grant.
        self.assertEqual(C.load(self.make("bare", bare)).license_id, "GPL-2.0-only")
        later = dict(bare, **{"a.c": HDR + OR_LATER + "int a(void) { return 1; }\n"})
        self.assertEqual(C.load(self.make("later", later)).license_id, "GPL-2.0-or-later")
        spdx_plus = dict(bare, **{"a.c": HDR + "// SPDX-License-Identifier: GPL-2.0+\nint a;\n"})
        self.assertEqual(C.load(self.make("plus", spdx_plus)).license_id, "GPL-2.0-or-later")
        pinned = dict(later, **{"b.c": "// SPDX-License-Identifier: GPL-2.0-only\nint b;\n"})
        self.assertEqual(C.load(self.make("pinned", pinned)).license_id, "GPL-2.0-only")
        self.assertEqual(C.load(self.make("native", NATIVE)).license_id, "GPL-2.0-or-later")  # via CMake/headers

    def repo(self, name, license_name, license_text, spdx):
        return self.make(name, {license_name: license_text,
                                "src/a.c": f"{HDR}// SPDX-License-Identifier: {spdx}\nint a(void) {{ return 1; }}\n"})

    def test_gpl2_only_relicensed_gpl3_is_incompatible(self):
        up = self.repo("up", "COPYING", GPL2, "GPL-2.0-only")
        fork = self.repo("fork", "LICENSE", GPL3, "GPL-3.0-or-later")
        found = C.audit(up, fork)
        bad = {(f.path, f.severity) for f in found if f.kind == "license_incompatible"}
        self.assertEqual(bad, {("LICENSE", "error"), ("src/a.c", "error")})
        self.assertNotIn("relicensed", {f.kind for f in found})

    def test_gpl3_relicensed_gpl2_only_is_incompatible(self):
        up = self.repo("up", "LICENSE", GPL3, "GPL-3.0-or-later")
        fork = self.repo("fork", "COPYING", GPL2, "GPL-2.0-only")
        kinds = {(f.kind, f.severity) for f in C.audit(up, fork)}
        self.assertIn(("license_incompatible", "error"), kinds)
        self.assertNotIn(("license_downgrade", "error"), kinds)

    def test_gpl2_or_later_to_gpl3_is_allowed(self):
        up = self.repo("up", "COPYING", GPL2, "GPL-2.0-or-later")
        fork = self.repo("fork", "LICENSE", GPL3, "GPL-3.0-or-later")
        found = C.audit(up, fork)
        self.assertEqual([(f.kind, f.severity) for f in found], [("relicensed", "info")])

    def test_gpl2_only_cannot_gain_or_later(self):
        up = self.repo("up", "COPYING", GPL2, "GPL-2.0-only")
        fork = self.repo("fork", "COPYING", GPL2, "GPL-2.0-or-later")
        found = [f for f in C.audit(up, fork) if f.kind == "license_incompatible"]
        self.assertEqual({f.path for f in found}, {"COPYING", "src/a.c"})
        self.assertIn("no 'or any later version' option", found[0].detail)


class SearchQueryTests(Tmp):
    def test_queries_hold_one_seed_each_within_github_limits(self):
        seeds = [f"distinctive_symbol_{i:02d}_value" for i in range(20)]
        qs = F.build_search_queries(seeds, max_queries=3)
        self.assertEqual(len(qs), 3)
        self.assertEqual(qs[0], '"distinctive_symbol_00_value"')
        self.assertEqual(F.build_search_queries(["x" * F.SEARCH_MAX_LEN]), [])

    def test_seeds_are_literals_not_the_code_between_them(self):
        src = ('// don\'t pair this "quote with code\n'
               'auto s = L"Found " + second.filename().wstring() + L" beside the proxy loader";\n')
        seeds = F.extract_seeds(self.make("q", {"a.cpp": src}), limit=50)
        self.assertEqual(seeds, [" beside the proxy loader"])

    def test_generic_and_project_name_seeds_are_dropped(self):
        seeds = ["isinstance", "addEventListener", "NotImplementedError", "AcmeCalcEngine", "acme_calc_total",
                 "JANEDOE_KEY_PREFIX", 'has "quote" inside', "back\\slash path", "a-b-c", "compound_interest"]
        qs = F.build_search_queries(seeds, exclude=("janedoe", "acme-calc"))
        self.assertEqual(qs, ['"compound_interest"'])
        self.assertEqual(F.build_search_queries([]), [])

    def test_queries_from_real_seeds(self):
        up = self.make("up", NATIVE)
        seeds = F.extract_seeds(up, limit=30, exclude=("janedoe", "AcmeGeo"))
        qs = F.build_search_queries(seeds, exclude=("janedoe", "AcmeGeo"))
        self.assertTrue(qs)
        joined = " ".join(qs).lower()
        self.assertNotIn("acmegeo", joined)
        self.assertNotIn("std::vector", joined)


class Clock:
    def __init__(self):
        self.t, self.sleeps = 1000.0, []

    def now(self):
        return self.t

    def sleep(self, d):
        self.sleeps.append(round(d, 3))
        self.t += d


class PacerTests(unittest.TestCase):
    def setUp(self):
        self.st = Store()
        self.addCleanup(self.st.close)
        self.clock = Clock()

    def gh(self, pacer, fake=None):
        return GitHub(self.st, token="t", base=BASE, opener=fake or FakeGitHub(world()), sleep=self.clock.sleep,
                      now=self.clock.now, code_search_pacer=pacer)

    def test_interval_respects_ten_per_minute(self):
        self.assertGreaterEqual(CODE_SEARCH_INTERVAL, 6.0)
        self.assertLessEqual(CODE_SEARCH_INTERVAL, 7.0)

    def test_code_search_requests_are_spaced(self):
        gh = self.gh(Pacer(CODE_SEARCH_INTERVAL))
        for q in ('"a"', '"b"', '"c"'):
            gh.search_code(q)
        self.assertEqual(self.clock.sleeps, [6.5, 6.5])
        gh.repo("janedoe/acmecalc")
        gh.search_repos("acmecalc in:name")
        self.assertEqual(self.clock.sleeps, [6.5, 6.5], "other endpoints are not paced")
        self.clock.t += 4
        gh.search_code('"d"')
        self.assertEqual(self.clock.sleeps[-1], 2.5, "only the remainder of the interval is waited")

    def test_pacer_is_shared_across_clients(self):
        pacer = Pacer(CODE_SEARCH_INTERVAL)
        self.gh(pacer).search_code('"a"')
        self.gh(pacer).search_code('"b"')
        self.assertEqual(self.clock.sleeps, [6.5])

    def test_search_skips_upstream_owners_own_repos(self):
        class Stub:
            def search_code(self, q):
                return [{"repository": {"full_name": n}} for n in ("JaneDoe/other", "evil/copy", "janedoe/acmecalc")]
            def search_repos(self, q):
                return [{"full_name": "janedoe/acmecalc-docs"}, {"full_name": "known/fork"}]
        up = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, up, True)
        write(up, {"calc.py": "def compound_interest_schedule(principal_amount):\n    return principal_amount\n"})
        got = discovery.search_candidates(Stub(), "janedoe/acmecalc", up, known={"known/fork"})
        self.assertEqual(got, ["evil/copy"])

    def test_discovery_uses_paced_single_seed_queries(self):
        fake = FakeGitHub(world())
        pacer = Pacer(CODE_SEARCH_INTERVAL)
        res = discovery.scan(self.gh(pacer, fake), self.st, "janedoe/acmecalc", log=lambda *_: None)
        self.assertIn("evilcorp/zencalc", {r["repo"] for r in res}, "rebrand still found via code search")
        code_qs = [q for q in fake.search_queries if " in:" not in q]
        self.assertTrue(1 < len(code_qs) <= 8, code_qs)
        self.assertFalse(any(" OR " in q for q in code_qs), code_qs)
        self.assertFalse(any(n in q.lower() for q in code_qs for n in ("acmecalc", "janedoe")), code_qs)
        self.assertEqual(self.clock.sleeps.count(6.5), len(code_qs) - 1)
        self.assertEqual(self.st.scanned(), ["janedoe/acmecalc"])

    def test_clean_scan_is_still_reported(self):
        self.st.add_audit("solo/clean", "solo/clean", None, [])
        self.assertEqual(report.roots(self.st), ["solo/clean"])
        self.assertEqual(report.collect(self.st, "solo/clean")["derivatives"], [])


if __name__ == "__main__":
    unittest.main()
