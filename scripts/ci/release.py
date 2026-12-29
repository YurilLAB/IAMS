"""Check the features Cargo actually used to build the IAMS release."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from evidence import attribution, checkout, run, summary


def verify(messages, root, *, optimized=True):
    crates = {manifest.resolve(): manifest.parent.name
              for manifest in (root / "crates").glob("iams-*/Cargo.toml")}
    libraries = set()
    binary = None
    finished = False
    for message in messages:
        if finished:
            raise ValueError("unexpected output after the build finished")
        if message["reason"] == "build-finished":
            finished = message["success"] is True
            if not finished:
                raise ValueError("Cargo build failed")
        if message["reason"] != "compiler-artifact":
            continue
        crate = crates.get(Path(message["manifest_path"]).resolve())
        if not crate:
            continue
        if "test-util" in message["features"]:
            raise ValueError(f"{crate} was built with test-util")
        target = message["target"]
        if target["kind"] not in (["lib"], ["bin"]):
            continue
        profile = message["profile"]
        if profile["test"] or (optimized and (profile["debug_assertions"] or profile["opt_level"] == "0")):
            raise ValueError(f"unexpected build profile for {crate}")
        if target["kind"] == ["lib"]:
            libraries.add(crate)
        elif crate == "iams-server" and target["name"] == "iams":
            if binary is not None:
                raise ValueError("more than one iams binary")
            binary = Path(message["executable"])
    missing = set(crates.values()) - libraries
    if not finished or not libraries or missing:
        raise ValueError(f"incomplete Cargo artifact report, missing {sorted(missing)}")
    if binary is None or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("missing iams executable")
    return len(libraries), binary.resolve()


def fingerprint(binary):
    with binary.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def exercise(profile, binary, digest):
    result = run(f"release-{profile}", [
        "cargo", "test", "--locked", "-p", "iams-server", "--no-fail-fast",
        "--test", "scanner", "--test", "quorum",
    ], worker=(str(binary), digest))
    if fingerprint(binary) != digest:
        raise ValueError("release binary changed during the process tests")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exercise", choices=["native", "postgres"],
                        help="run the real scanner and keeper processes with this executable")
    args = parser.parse_args()
    start = checkout()
    result = subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "iams-server",
         "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE, text=True, check=False,
    )
    if result.returncode:
        sys.exit(result.returncode)
    try:
        count, binary = verify(map(json.loads, result.stdout.splitlines()), Path.cwd())
        digest = fingerprint(binary)
        if args.exercise and exercise(args.exercise, binary, digest):
            sys.exit(1)
    except (KeyError, TypeError, ValueError, OSError) as error:
        sys.exit(f"Invalid release build evidence: {error}")
    label, error = attribution(start)
    if error:
        sys.exit(error)
    summary(f"Verified the release binary and {count} IAMS libraries without "
            f"`test-util`. SHA-256 (base64url) `{digest}`. {label}.")
