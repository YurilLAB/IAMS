"""Require completion of specific test paths, including optional local tests."""

import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

SCANNER = {"scanner-both-paths", "scanner-restart"}
BASIC = {
    "scanner-process", "scanner-service-stop", "password-js", "scim-lifecycle", "five-voters", "http-methods",
    "issuer-authority", "issuer-http", "issuer-audit",
}
LOCAL = SCANNER | BASIC | {"git-history", "openssh-agent", "admin-js"}
QUORUM = {
    "five-voters", "pg-ordering", "pg-live-grants", "pg-grant-routes", "pg-issuer",
    "pg-replay-code", "pg-replay-refresh", "pg-replay-client", "pg-replay-reconcile",
    "pg-evidence-session", "pg-grant-publication", "pg-issuer-readiness", "pg-issuer-local", "pg-issuer-split",
    "pg-grant-voter-status", "pg-issuer-voter-status", "pg-delayed-mfa",
}
STORE = {
    "pg-version", "pg-conformance", "pg-limited-role", "pg-refresh-race", "pg-migrations",
    "pg-portable", "pg-admission", "pg-unmatched-login", "pg-idle-scan", "pg-schema-name",
}
PG_CLUSTER = {
    "pg-list-local", "pg-list-split", "pg-shared-sign-in", "pg-shared-limits", "pg-account-rollback",
    "pg-store-rollback", "pg-shared-alarm", "pg-together", "pg-incident-recovery", "pg-stop-local", "pg-stop-split",
}
RELEASE = {"scanner-process", "scanner-service-stop", "five-voters", "release-scanner", "release-voters"}
LANDLOCK = {"landlock-files", "landlock-tcp"}
OPTIONAL = {
    "workspace": LANDLOCK | {"landlock-services"},
    "coverage": LANDLOCK | {"landlock-services"},
    "postgres": {"landlock-services"},
    "root": {"unprivileged-mount-namespace"},
    "postgres-login": {"pg-socket-isolation"},
    "postgres-child": {"pg-socket-isolation"},
}
PROFILES = {
    "workspace": LOCAL,
    "root": {"root-memory", "root-mount-namespace"},
    "quorum": QUORUM,
    "release-native": RELEASE,
    "release-postgres": RELEASE | QUORUM,
    "postgres-store": STORE,
    "postgres-socket": STORE | {"pg-unix-socket"},
    "postgres-login": {"pg-socket-psql", "pg-socket-sign-in"},
    "postgres-child": {"pg-socket-psql", "pg-socket-application-user", "pg-socket-sign-in"},
    "postgres": LOCAL | QUORUM | STORE | LANDLOCK | PG_CLUSTER | {
        "pg-oidc", "pg-http", "pg-backup", "pg-backup-peer", "pg-isolation",
    },
    "root-postgres": SCANNER | PG_CLUSTER | {
        "root-file-ownership", "root-descriptor-limit", "root-process-separation", "root-split-separation",
        "openssh-agent", "admin-js", "pg-isolation",
    },
    "coverage": STORE | QUORUM | BASIC | {
        "pg-backup", "pg-backup-peer", "git-history", "coverage-scanner", "coverage-voters",
    },
    "msrv": BASIC,
}


def summary(message):
    print(message, flush=True)
    path = os.getenv("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            print(message, file=f)


def revision():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


def checkout():
    # Check untracked Rust modules too. Never publish local path names.
    status = subprocess.check_output(["git", "status", "--porcelain=v1", "-z"])
    return revision(), bool(status)


def parents():
    # Read the actual commit headers. A shallow checkout can omit the two
    # parent objects even though their IDs are recorded in the commit.
    commit = subprocess.check_output(["git", "cat-file", "commit", "HEAD"])
    header = commit.partition(b"\n\n")[0]
    return [p.decode("ascii") for p in re.findall(rb"^parent ([0-9a-f]{40})$", header, re.M)]


def attribution(start):
    tested, dirty_before = start
    final, dirty_after = checkout()
    head = os.getenv("IAMS_CI_HEAD", "")
    label = f"Tested checkout `{tested}`"
    if head and not re.fullmatch("[0-9a-f]{40}", head):
        return label, "Invalid proposed revision."
    if head and head != tested:
        label += f" from proposed head `{head}`"
    if final != tested:
        return label, "The checkout changed during this command."
    expected = os.getenv("IAMS_CI_CHECKOUT", "")
    base = os.getenv("IAMS_CI_BASE", "")
    if expected:
        if not head or expected != tested:
            return label, "The checkout differs from the workflow revision."
        if base:
            if not re.fullmatch("[0-9a-f]{40}", base) or parents() != [base, head]:
                return label, "The merge parents differ from the event base and proposed head."
            label += f" against base `{base}`"
        elif head != tested:
            return label, "The push revision differs from the checkout."
    if dirty_before or dirty_after:
        if head:
            return label, "The CI checkout has uncommitted files."
        label += " with local changes"
    return label, None


def markers(directory):
    # Only a newly created empty file can represent a condition. Never
    # read marker contents or publish unreviewed names in a job summary.
    known = set().union(*PROFILES.values(), *OPTIONAL.values())
    seen = set()
    invalid = False
    for entry in directory.iterdir():
        info = entry.lstat()
        if (entry.name not in known or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_size != 0):
            invalid = True
        else:
            seen.add(entry.name)
    return seen, invalid


def run(profile, command, *, worker=None):
    required = PROFILES[profile]
    env = os.environ.copy()
    if worker is not None:
        prefix = "IAMS_COVERAGE" if profile == "coverage" else "IAMS_CI_RELEASE"
        env[f"{prefix}_WORKER"], env[f"{prefix}_DIGEST"] = worker
    needs_database = any(name.startswith("pg-") for name in required)
    if needs_database and not env.get("IAMS_TEST_DATABASE_URL"):
        raise ValueError("a disposable PostgreSQL database is required")
    if needs_database and profile != "coverage" and env.get("IAMS_TEST_STORE") != "postgres":
        raise ValueError("IAMS_TEST_STORE=postgres is required")
    if not needs_database and (env.get("IAMS_TEST_STORE") or env.get("IAMS_TEST_DATABASE_URL")):
        raise ValueError("run this profile without PostgreSQL settings")
    if profile == "coverage" and env.get("IAMS_TEST_STORE"):
        raise ValueError("coverage runs protocol tests in memory and store tests on PostgreSQL")
    if profile in {"postgres-socket", "postgres-login", "postgres-child"}:
        if not Path(env.get("IAMS_TEST_PG_SOCKET", "")).is_absolute():
            raise ValueError("IAMS_TEST_PG_SOCKET must name the absolute test socket directory")
    if "pg-version" in required:
        env["IAMS_TEST_POSTGRES_MAJOR"] = "16"

    start = checkout()
    # Never share markers between steps, job retries, cache restores or users.
    with tempfile.TemporaryDirectory(prefix="iams-checks-") as path:
        env["IAMS_TEST_EVIDENCE"] = path
        started = time.monotonic()
        result = subprocess.run(command, env=env, check=False)
        elapsed = time.monotonic() - started
        seen, invalid = markers(Path(path))

    missing = required - seen
    label, error = attribution(start)
    passed = not (missing or invalid or error) and result.returncode == 0
    message = [
        f"### {profile} {'passed' if passed else 'failed'}",
        "",
        label,
        "",
        f"Command duration {elapsed:.1f} seconds",
        "",
        f"Required conditions observed {len(required & seen)} / {len(required)}",
        "",
    ]
    for name in sorted(required):
        message.append(f"- [{'x' if name in seen else ' '}] {name}")
    for name in sorted(OPTIONAL.get(profile, set())):
        status = "exercised" if name in seen else "did not run"
        message.append(f"- Optional `{name}` {status}")
    if error:
        message.append(f"\n{error}")
    if invalid:
        message.append("\nEvidence directory contained an unrecognized name or invalid marker.")
    if result.returncode:
        message.append(f"\nTest command exited with status {result.returncode}.")
    if missing:
        message.append("\nMissing evidence for " + ", ".join(sorted(missing)) + ".")
    summary("\n".join(message) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in PROFILES:
        sys.exit(f"usage: {sys.argv[0]} {'|'.join(PROFILES)} COMMAND [ARG ...]")
    try:
        sys.exit(run(sys.argv[1], sys.argv[2:]))
    except ValueError as error:
        sys.exit(str(error))
