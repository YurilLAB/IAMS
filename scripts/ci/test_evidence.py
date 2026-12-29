"""Regression checks for skipped prerequisites and stale success markers."""

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import evidence


class EvidenceTests(unittest.TestCase):
    def exercise(self, profile, conditions, status=0, **settings):
        script = """
import os, sys
from pathlib import Path
for name in sys.argv[2:]:
    (Path(os.environ['IAMS_TEST_EVIDENCE']) / name).touch()
sys.exit(int(sys.argv[1]))
"""
        with patch.dict(os.environ, settings, clear=True), contextlib.redirect_stdout(io.StringIO()):
            return evidence.run(profile, [sys.executable, "-c", script, str(status), *conditions])

    def test_only_empty_regular_known_single_link_markers_count(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "observed"
            directory.mkdir()
            external = Path(root) / "outside"
            external.touch()
            first = directory / "root-memory"
            first.touch()
            self.assertEqual(evidence.markers(directory), ({"root-memory"}, False))
            second = directory / "root-mount-namespace"
            for build in [
                lambda: second.symlink_to(external),
                lambda: second.hardlink_to(external),
                lambda: second.write_text("payload"),
                lambda: second.mkdir(),
                lambda: (directory / "extra").touch(),
            ]:
                build()
                self.assertEqual(evidence.markers(directory), ({"root-memory"}, True))
                for entry in directory.iterdir():
                    if entry != first:
                        entry.rmdir() if entry.is_dir() else entry.unlink()

    def test_unknown_marker_fails_even_with_all_evidence_and_never_reaches_summary(self):
        unexpected = "unreviewed-private-data"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary"
            result = self.exercise("root", evidence.PROFILES["root"] | {unexpected}, GITHUB_STEP_SUMMARY=str(path))
            self.assertEqual(result, 1)
            self.assertIn("invalid marker", path.read_text())
            self.assertNotIn(unexpected, path.read_text())

    def test_minimum_rust_and_independent_database_require_their_real_suites(self):
        expected = {
            "password-js", "scim-lifecycle", "scanner-process", "scanner-service-stop", "five-voters",
            "http-methods", "issuer-authority", "issuer-http", "issuer-audit",
        }
        self.assertEqual(self.exercise("msrv", expected), 0)
        for marker in expected:
            self.assertEqual(self.exercise("msrv", expected - {marker}), 1)
        args = {"IAMS_TEST_DATABASE_URL": "unused", "IAMS_TEST_STORE": "postgres"}
        self.assertEqual(self.exercise("postgres-store", evidence.STORE, **args), 0)
        for marker in evidence.STORE:
            self.assertEqual(self.exercise("postgres-store", evidence.STORE - {marker}, **args), 1)

    def test_release_profiles_require_both_worker_checks_and_the_full_database_fixture(self):
        markers = {"release-scanner", "scanner-process", "scanner-service-stop", "release-voters", "five-voters"}
        for marker in markers:
            self.assertEqual(self.exercise("release-native", markers - {marker}), 1)
        self.assertEqual(self.exercise("release-native", markers), 0)
        args = {"IAMS_TEST_DATABASE_URL": "unused", "IAMS_TEST_STORE": "postgres"}
        for marker in markers | {"pg-issuer-split", "pg-ordering"}:
            self.assertEqual(self.exercise("release-postgres", (markers | evidence.QUORUM) - {marker}, **args), 1)
        self.assertEqual(self.exercise("release-postgres", markers | evidence.QUORUM, **args), 0)

    def test_stale_success_cannot_cover_a_skipped_root_check(self):
        with tempfile.TemporaryDirectory() as old:
            (Path(old) / "root-memory").touch()
            self.assertEqual(self.exercise("root", ["root-mount-namespace"], IAMS_TEST_EVIDENCE=old), 1)

    def test_a_failed_test_command_wins_over_complete_evidence(self):
        self.assertEqual(self.exercise("root", evidence.PROFILES["root"], 101), 1)
        self.assertEqual(self.exercise("root", evidence.PROFILES["root"]), 0)

    def test_wrong_or_absent_store_fails_before_running_anything(self):
        for settings in [{}, {"IAMS_TEST_DATABASE_URL": "unused"}, {"IAMS_TEST_STORE": "postgres"}]:
            with self.assertRaises(ValueError):
                self.exercise("postgres", [], **settings)
        with self.assertRaises(ValueError):
            self.exercise("workspace", [], IAMS_TEST_STORE="postgres")

    def test_pg_and_coverage_cannot_skip_the_store(self):
        args = {"IAMS_TEST_DATABASE_URL": "unused"}
        for profile in ["coverage", "postgres"]:
            if profile == "postgres":
                args["IAMS_TEST_STORE"] = "postgres"
            expected = evidence.PROFILES[profile]
            self.assertEqual(self.exercise(profile, expected - {"pg-version"}, **args), 1)
            self.assertEqual(self.exercise(profile, expected - {"pg-limited-role"}, **args), 1)
            self.assertEqual(self.exercise(profile, expected - {"pg-backup-peer"}, **args), 1)
            self.assertEqual(self.exercise(profile, expected, **args), 0)

    def test_release_markers_cannot_stand_in_for_a_missing_coverage_driver(self):
        settings = {"IAMS_TEST_DATABASE_URL": "unused"}
        expected = evidence.PROFILES["coverage"]
        for child in ["scanner", "voters"]:
            conditions = (expected - {f"coverage-{child}"}) | {f"release-{child}"}
            self.assertEqual(self.exercise("coverage", conditions, **settings), 1)
        self.assertEqual(self.exercise("coverage", expected, **settings), 0)

    def test_socket_profiles_require_the_mounted_server_and_live_application(self):
        settings = {"IAMS_TEST_DATABASE_URL": "unused", "IAMS_TEST_STORE": "postgres"}
        for profile, socket_checks in [
            ("postgres-socket", {"pg-unix-socket"}),
            ("postgres-login", {"pg-socket-psql", "pg-socket-sign-in"}),
            ("postgres-child", {"pg-socket-psql", "pg-socket-application-user", "pg-socket-sign-in"}),
        ]:
            expected = evidence.PROFILES[profile]
            for path in ["", "relative"]:
                with self.assertRaisesRegex(ValueError, "IAMS_TEST_PG_SOCKET"):
                    self.exercise(profile, expected, IAMS_TEST_PG_SOCKET=path, **settings)
            args = dict(settings, IAMS_TEST_PG_SOCKET="/socket")
            for marker in socket_checks:
                self.assertEqual(self.exercise(profile, expected - {marker}, **args), 1)
            self.assertEqual(self.exercise(profile, expected, **args), 0)
        self.assertNotIn("pg-socket-isolation", expected)
        self.assertEqual(self.exercise("postgres-child", expected | {"pg-socket-isolation"}, **args), 0)

    def test_shared_database_and_application_dependencies_cannot_silently_skip(self):
        database = {"IAMS_TEST_DATABASE_URL": "unused", "IAMS_TEST_STORE": "postgres"}
        for profile, settings in [
            ("workspace", {}),
            ("postgres", database),
            ("root-postgres", dict(database, IAMS_TEST_PG_SOCKET="/socket")),
        ]:
            required = {"openssh-agent", "admin-js"}
            if profile != "root-postgres":
                required.add("git-history")
            else:
                required.add("root-split-separation")
            if profile != "workspace":
                required.update(evidence.PG_CLUSTER)
            expected = evidence.PROFILES[profile]
            for marker in required:
                with self.subTest(profile=profile, marker=marker):
                    self.assertEqual(self.exercise(profile, expected - {marker}, **settings), 1)
            self.assertEqual(self.exercise(profile, expected, **settings), 0)

    def test_quorum_requires_each_database_session_and_replay_check(self):
        settings = {"IAMS_TEST_DATABASE_URL": "unused", "IAMS_TEST_STORE": "postgres"}
        for missing in [
            "pg-evidence-session", "pg-grant-publication", "pg-grant-routes", "pg-replay-code", "pg-replay-refresh",
            "pg-replay-client", "pg-replay-reconcile", "pg-issuer-readiness", "pg-issuer-local", "pg-issuer-split",
            "pg-grant-voter-status", "pg-issuer-voter-status", "pg-delayed-mfa",
        ]:
            self.assertEqual(self.exercise("quorum", evidence.QUORUM - {missing}, **settings), 1)
        self.assertEqual(self.exercise("quorum", evidence.QUORUM, **settings), 0)

    def test_a_different_checkout_cannot_claim_the_results(self):
        with patch.object(evidence, "revision", side_effect=["old", "new"]):
            self.assertEqual(self.exercise("root", evidence.PROFILES["root"]), 1)

    def test_dirty_worktrees_are_labelled_locally_and_rejected_on_ci(self):
        sha = "f" * 40
        for initial, final in [(False, True), (True, False), (True, True)]:
            with patch.object(evidence, "checkout", return_value=(sha, final)):
                with patch.dict(os.environ, {}, clear=True):
                    label, error = evidence.attribution((sha, initial))
                    self.assertIn("local changes", label)
                    self.assertIsNone(error)
                with patch.dict(os.environ, {"IAMS_CI_HEAD": sha}, clear=True):
                    self.assertIsNotNone(evidence.attribution((sha, initial))[1])

    def test_proposed_revision_does_not_replace_the_tested_revision(self):
        tested = ("0" * 40, False)
        with patch.object(evidence, "checkout", return_value=tested):
            with patch.dict(os.environ, {"IAMS_CI_HEAD": "a" * 40}, clear=True):
                label, error = evidence.attribution(tested)
                self.assertIn("a" * 40, label)
                self.assertIn(tested[0], label)
                self.assertIsNone(error)
            with patch.dict(os.environ, {"IAMS_CI_HEAD": "invalid"}, clear=True):
                self.assertIsNotNone(evidence.attribution(tested)[1])

    def test_workflow_revision_and_both_merge_parents_have_to_match(self):
        tested, base, head = ("0" * 40, False), "a" * 40, "b" * 40
        environment = {"IAMS_CI_CHECKOUT": tested[0], "IAMS_CI_HEAD": head, "IAMS_CI_BASE": base}
        with patch.object(evidence, "checkout", return_value=tested):
            with patch.dict(os.environ, environment, clear=True):
                with patch.object(evidence, "parents", return_value=[base, head]):
                    self.assertIsNone(evidence.attribution(tested)[1])
                for wrong in [[head, base], [head], [base, head, base], [base, "c" * 40]]:
                    with patch.object(evidence, "parents", return_value=wrong):
                        self.assertIsNotNone(evidence.attribution(tested)[1])
                os.environ["IAMS_CI_BASE"] = ""
                self.assertIsNotNone(evidence.attribution(tested)[1])
                os.environ["IAMS_CI_HEAD"] = tested[0]
                self.assertIsNone(evidence.attribution(tested)[1])
                os.environ["IAMS_CI_CHECKOUT"] = head
                self.assertIsNotNone(evidence.attribution(tested)[1])

    def test_shallow_parent_reader_ignores_signature_and_message(self):
        a, b, c = (n * 40 for n in "abc")
        commit = f"tree {c}\nparent {a}\nparent {b}\ngpgsig data\n parent {b}\n\nparent {c}\n"
        with patch.object(evidence.subprocess, "check_output", return_value=commit.encode()):
            self.assertEqual(evidence.parents(), [a, b])

    def test_command_summary_carries_only_known_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "summary"
            self.exercise("msrv", ["scanner-process", "private"], GITHUB_STEP_SUMMARY=str(report))
            text = report.read_text()
            self.assertIn("scanner-process", text)
            self.assertIn(evidence.revision(), text)
            self.assertNotIn("private", text)
