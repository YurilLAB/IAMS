"""Require completion of specific test paths, including optional local tests."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

SCANNER = {"scanner-both-paths", "scanner-restart"}
LOCAL = SCANNER | {"scanner-process", "password-js", "scim-lifecycle", "five-voters"}
QUORUM = {"five-voters", "pg-ordering", "pg-live-grants", "pg-issuer"}
STORE = {"pg-version", "pg-conformance", "pg-limited-role", "pg-refresh-race", "pg-migrations"}
PROFILES = {
    "workspace": LOCAL,
    "root": {"root-memory", "root-mount-namespace"},
    "quorum": QUORUM,
    "postgres": LOCAL | QUORUM | STORE | {"pg-oidc", "pg-http", "pg-backup", "pg-isolation"},
    "root-postgres": SCANNER | {
        "root-file-ownership", "root-descriptor-limit", "root-process-separation", "pg-isolation"
    },
    "coverage": STORE | {"pg-backup", "scim-lifecycle"},
    "msrv": {"scanner-process"},
}


def summary(message):
    print(message, flush=True)
    path = os.getenv("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            print(message, file=f)


def revision():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


def run(profile, command):
    required = PROFILES[profile]
    env = os.environ.copy()
    needs_database = any(name.startswith("pg-") for name in required)
    if needs_database and not env.get("IAMS_TEST_DATABASE_URL"):
        raise ValueError("a disposable PostgreSQL database is required")
    if needs_database and profile != "coverage" and env.get("IAMS_TEST_STORE") != "postgres":
        raise ValueError("IAMS_TEST_STORE=postgres is required")
    if not needs_database and (env.get("IAMS_TEST_STORE") or env.get("IAMS_TEST_DATABASE_URL")):
        raise ValueError("run this profile without PostgreSQL settings")
    if profile == "coverage" and env.get("IAMS_TEST_STORE"):
        raise ValueError("coverage runs protocol tests in memory and store tests on PostgreSQL")
    if "pg-version" in required:
        env["IAMS_TEST_POSTGRES_MAJOR"] = "16"

    # Never share markers between steps, job retries, cache restores or users.
    with tempfile.TemporaryDirectory(prefix="iams-checks-") as path:
        env["IAMS_TEST_EVIDENCE"] = path
        result = subprocess.run(command, env=env, check=False)
        seen = {p.name for p in Path(path).iterdir() if p.is_file() and not p.is_symlink()}

    missing = required - seen
    passed = not missing and result.returncode == 0
    message = [
        f"### {profile} {'passed' if passed else 'failed'}",
        "",
        f"Tested checkout `{revision()}`",
        "",
        f"Required conditions observed {len(required & seen)} / {len(required)}",
        "",
    ]
    for name in sorted(required):
        message.append(f"- [{'x' if name in seen else ' '}] {name}")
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
