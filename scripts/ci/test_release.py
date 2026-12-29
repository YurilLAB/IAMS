"""Fresh and cached Cargo artifacts must satisfy the same release checks."""

import copy
from pathlib import Path
import tempfile
import unittest

from release import verify


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        binary = self.root / "iams"
        binary.touch(0o700)

        def artifact(crate, kind="lib"):
            manifest = self.root / "crates" / crate / "Cargo.toml"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.touch()
            return {
                "reason": "compiler-artifact", "manifest_path": str(manifest),
                "features": [], "fresh": True,
                "target": {"name": "iams" if kind == "bin" else crate, "kind": [kind]},
                "profile": {"test": False, "debug_assertions": False, "opt_level": "3"},
                "executable": str(binary) if kind == "bin" else None,
            }

        self.events = [artifact("iams-core"), artifact("iams-server"),
                       artifact("iams-server", "bin"), {"reason": "build-finished", "success": True}]

    def test_test_util_on_any_iam_artifact_fails_even_when_cached(self):
        self.assertEqual(verify(self.events, self.root), 2)
        for pos in range(3):
            for fresh in [True, False]:
                events = copy.deepcopy(self.events)
                events[pos].update(fresh=fresh, features=["test-util"])
                with self.assertRaises(ValueError):
                    verify(events, self.root)

    def test_release_requires_all_libraries_a_real_binary_and_a_finished_build(self):
        for pos in range(4):
            with self.assertRaises(ValueError):
                verify(self.events[:pos] + self.events[pos + 1:], self.root)
        (self.root / "iams").unlink()
        with self.assertRaises(ValueError):
            verify(self.events, self.root)

    def test_test_and_development_builds_are_not_release_evidence(self):
        for profile in [{"test": True}, {"debug_assertions": True}, {"opt_level": "0"}]:
            events = copy.deepcopy(self.events)
            events[0]["profile"].update(profile)
            with self.assertRaises(ValueError):
                verify(events, self.root)
