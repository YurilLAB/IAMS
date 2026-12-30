"""Fresh and cached Cargo artifacts must satisfy the same release checks."""

import copy
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest

from release import exercise, fingerprint, verify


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
        self.assertEqual(verify(self.events, self.root), (2, (self.root / "iams").resolve()))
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

    def test_worker_selection_matches_cargo_and_a_failed_test_stays_failed(self):
        _, binary = verify(self.events, self.root)
        digest = fingerprint(binary)
        self.assertEqual(digest, "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU")
        for profile in ["native", "postgres"]:
            with patch("release.run", return_value=1) as run:
                self.assertEqual(exercise(profile, binary, digest), 1)
                self.assertEqual(run.call_args.args[0], f"release-{profile}")
                self.assertEqual(run.call_args.kwargs["worker"], (str(binary), digest))
                self.assertIn("scanner", run.call_args.args[1])
                self.assertIn("quorum", run.call_args.args[1])

    def test_replaced_worker_invalidates_process_evidence(self):
        _, binary = verify(self.events, self.root)
        digest = fingerprint(binary)
        binary.write_bytes(b"replacement")
        with patch("release.run", return_value=0), self.assertRaisesRegex(ValueError, "changed"):
            exercise("native", binary, digest)

    def test_test_and_development_builds_are_not_release_evidence(self):
        for profile in [{"test": True}, {"debug_assertions": True}, {"opt_level": "0"}]:
            events = copy.deepcopy(self.events)
            events[0]["profile"].update(profile)
            with self.assertRaises(ValueError):
                verify(events, self.root)

    def test_coverage_worker_supports_debug_builds_but_rejects_test_artifacts(self):
        events = copy.deepcopy(self.events)
        for artifact in events[:-1]:
            artifact["profile"].update(debug_assertions=True, opt_level="0")
        self.assertEqual(verify(events, self.root, optimized=False)[0], 2)
        for pos in range(3):
            for field in ["test", "test-util"]:
                settings = copy.deepcopy(events)
                if field == "test":
                    settings[pos]["profile"]["test"] = True
                else:
                    settings[pos]["features"] = ["test-util"]
                with self.assertRaises(ValueError):
                    verify(settings, self.root, optimized=False)
