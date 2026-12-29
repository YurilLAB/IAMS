import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import measure


def target(name, **options):
    return {"name": name, "kind": ["test"], "test": True, **options}


def workspace():
    return {
        "workspace_members": ["a", "b"],
        "packages": [
            {"id": "a", "name": "iams-server", "targets": [
                target("isolation"), target("own_root"), target("memory"), target("common"),
                target("iams", kind=["bin"]), target("example", kind=["example"]),
            ]},
            {"id": "b", "name": "iams-core", "targets": [target("common"), target("new_suite")]},
            {"id": "dep", "name": "dependency", "targets": [target("foreign")]},
        ],
    }


class MeasureTests(unittest.TestCase):
    def test_new_targets_are_included_and_shared_names_count_per_package(self):
        project = workspace()
        self.assertEqual(measure.inventory(project), (["common", "new_suite"], 3))
        project["packages"][0]["targets"].append(target("future"))
        self.assertEqual(measure.inventory(project), (["common", "future", "new_suite"], 4))

    def test_never_silently_skip_a_suite_or_pick_up_an_excluded_target(self):
        for bad in [target("isolation"), target("--help"), target("disabled", test=False),
                    target("extra", **{"required-features": ["more"]})]:
            project = workspace()
            project["packages"][1]["targets"].append(bad)
            with self.assertRaises(ValueError):
                measure.inventory(project)

    def test_stale_exclusions_and_incomplete_metadata_fail(self):
        project = workspace()
        project["packages"][0]["targets"].pop(0)
        with self.assertRaises(ValueError):
            measure.inventory(project)
        project = workspace()
        project["workspace_members"].append("missing")
        with self.assertRaises(ValueError):
            measure.inventory(project)

    def test_cannot_reuse_an_old_report_when_selection_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = workspace()
            project["target_directory"] = tmp
            binary = Path(tmp) / "debug" / "iams"
            binary.parent.mkdir()
            binary.touch(mode=0o700)
            previous = Path(tmp) / "previous.lcov"
            previous.write_text("old report")
            with (
                patch.object(measure, "checkout"),
                patch.object(measure, "summary"),
                patch.dict(measure.os.environ, {}, clear=True),
                patch.object(measure.subprocess, "check_output", return_value=json.dumps(project)),
                patch.object(measure.subprocess, "run"),
                patch.object(measure, "run", return_value=1) as run,
                patch.object(measure.coverage_report, "publish") as publish,
            ):
                self.assertEqual(measure.measure("", previous), 1)
            publish.assert_not_called()
            args = run.call_args.args[1]
            self.assertIn("new_suite", args)
            self.assertEqual(args.count("common"), 1)
            self.assertNotEqual(args[-1], str(previous))
            self.assertEqual(previous.read_text(), "old report")
