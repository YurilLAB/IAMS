from pathlib import Path
import tempfile
import unittest

import coverage_report as report


class CoverageTests(unittest.TestCase):
    def test_file_totals_keep_expansions_and_changes_use_unique_line_numbers(self):
        files = {"crates/a/src/lib.rs", "crates/b/src/nested/b.rs"}
        rows = """
SF:/work/crates/a/src/lib.rs
DA:4,7
DA:5,1
LF:3
LH:2
end_of_record
SF:crates/a/tests/helper.rs
DA:4,100
end_of_record
SF:crates/b/src/nested/b.rs
DA:4,0
LF:1
LH:0
end_of_record"""
        hits = report.measured(rows.splitlines(), Path("/work"), files)
        self.assertEqual(set(hits), files)
        text = report.table(files, hits, {"crates/b/src/nested/b.rs": {3, 4}})
        self.assertIn("Total | 2/2 | 2/4 (50.0%) | 0/1 (0.0%) | 1 |", text)

    def test_native_summary_validates_file_counts_even_when_more_positions_were_hit(self):
        # The OIDC and grant modules have both directions of this difference.
        files = {"crates/a/src/lib.rs"}
        root = Path("/work")
        name = next(iter(files))
        record = [f"SF:{name}", "DA:4,1", "DA:5,1", "LH:1", "LF:3", "end_of_record"]
        hits = report.measured(record, root, files)
        entry = {"filename": str(root / name), "summary": {"lines": {"count": 3, "covered": 1}}}

        def verify(entries):
            native = {"type": "llvm.coverage.json.export", "data": [{"files": entries}]}
            report.cross_check(hits, native, root, files)

        verify([entry])
        self.assertIn("1/3 (33.3%) | 2/2 (100.0%)", report.table(files, hits, {name: {4, 5}}))
        for bad in [[], [entry, entry]]:
            with self.assertRaises(ValueError):
                verify(bad)
        entry["summary"]["lines"]["covered"] = 2
        with self.assertRaises(ValueError):
            verify([entry])

    def test_no_fabricated_totals_or_double_counted_sources(self):
        record = ["SF:a", "DA:1,1", "LH:1", "LF:1", "end_of_record"]
        for bad in [record + record, record[:2] + record[-1:], ["SF:a", "LH:2", "LF:1", "end_of_record"]]:
            with self.assertRaises(ValueError):
                report.measured(bad, Path("/work"), {"a"})

    def test_patch_includes_only_added_lines_in_known_files(self):
        patch = """diff --git a/old b/new
+++ b/new
@@ -2 +2,2 @@
-a
+b
+++ b/other
@@ -7,0 +9 @@
+x
@@ -9 +10,0 @@
-y
diff --git a/foreign b/foreign
+++ b/foreign
@@ -0,0 +1,30 @@
"""
        self.assertEqual(report.additions(patch, {"new", "other"}), {"new": {2, 3, 9}})

    def test_missing_crate_and_truncated_reports_do_not_produce_percentages(self):
        with self.assertRaises(ValueError):
            report.table({"crates/a/src/mod.rs"}, {}, {})
        for raw in [["SF:a", "DA:2,1"], ["DA:1,1"], ["SF:a", "DA:3,-1", "end_of_record"]]:
            with self.assertRaises(ValueError):
                report.measured(raw, Path("/work"), {"a"})

    def test_changed_line_gaps_keep_zero_hits_separate_from_unmapped_positions(self):
        name = "crates/server/src/parser.rs"
        hits = {name: (1, 5, {1: False, 2: False, 3: True, 4: False, 5: False})}
        text = report.gaps(hits, {name: {1, 2, 3, 5, 6, 9}, "crates/other/unmapped.rs": {3}})
        self.assertIn(f"`{name}` | 3 | 1–2, 5 |", text)
        self.assertNotIn("unmapped.rs", text)
        self.assertEqual(report.gaps(hits, {}), "")

    def test_changed_line_report_is_bounded_and_escapes_filenames(self):
        bad = "crates/a/src/|<arbitrary>.rs"
        good = "crates/b/src/a.rs"
        hits = {bad: (0, 3, {1: False, 2: False, 3: False}), good: (0, 1, {1: False})}
        text = report.gaps(hits, {bad: {1, 2, 3}, good: {1}}, limit=1)
        self.assertNotIn(bad, text)
        self.assertNotIn(good, text)
        self.assertIn("other source", text)
        self.assertIn("1–3", text)
        self.assertEqual(report.intervals([1, 2, 4, 5, 8], limit=2), "1–2, 4–5, …")


class WorkerInputsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="workspace with spaces ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.binary = self.root / "target" / "iams"
        self.binary.parent.mkdir()
        self.binary.touch()
        self.inputs = {"crates/iams-server/src/main.rs", "crates/iams-server/src/lib.rs",
                       "crates/iams-core/src/lib.rs"}
        self.extra = "crates/iams-core/src/tests.rs"
        self.files = self.inputs | {self.extra}
        for path in self.files | {"crates/iams-server/src/app.js", "crates/iams-core/src/untracked.rs"}:
            source = self.root / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.touch()
        self.depfile = self.binary.with_suffix(".d")

    def read(self, files, *, name="iams", after=""):
        paths = [f"{self.binary.with_name(name)}:", *[str(self.root / f) for f in files]]
        self.depfile.write_text(" ".join(p.replace(" ", "\\ ") for p in paths) + "\n" + after)
        return report.worker_sources(self.root, self.binary, self.files)

    def test_dedicated_tests_cannot_inflate_the_worker_file_total(self):
        inputs = self.read(self.inputs | {"crates/iams-server/src/app.js"})
        self.assertEqual(inputs, self.inputs)
        hits = {f: (0, 1, {4: False}) for f in inputs}
        hits[self.extra] = (97, 97, {4: True})
        changes = {f: {4} for f in self.files}
        self.assertIn("3/3 | 0/3 (0.0%) | 0/3 (0.0%)", report.table(inputs, hits, changes))
        self.assertIn("4/4 | 97/100 (97.0%) | 1/4 (25.0%)", report.table(self.files, hits, changes))
        # Cargo, rather than a filename convention, determines inclusion.
        self.assertEqual(self.read(self.files), self.files)

    def test_wrong_target_missing_files_and_truncated_dependencies_fail(self):
        with self.assertRaises(FileNotFoundError):
            report.worker_sources(self.root, self.binary, self.files)
        with self.assertRaisesRegex(ValueError, "different binary"):
            self.read(self.inputs, name="other")
        with self.assertRaisesRegex(ValueError, "one Cargo"):
            self.read(self.inputs, after="other: file\n")
        for root in self.inputs:
            with self.assertRaisesRegex(ValueError, "incomplete"):
                self.read(self.inputs - {root})
        for wrong in ["crates/iams-core/src/missing.rs", "crates/iams-core/src/untracked.rs"]:
            with self.assertRaises(ValueError):
                self.read(self.inputs | {wrong})
        (self.root / self.extra).unlink()
        (self.root / self.extra).symlink_to("lib.rs")
        with self.assertRaisesRegex(ValueError, "redirected"):
            self.read(self.files)
