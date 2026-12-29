"""Check the features Cargo actually used to build the IAMS release."""

import json
import os
from pathlib import Path
import subprocess
import sys

from evidence import attribution, checkout, summary


def verify(messages, root):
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
                raise ValueError("release build failed")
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
        if profile["test"] or profile["debug_assertions"] or profile["opt_level"] == "0":
            raise ValueError(f"unexpected release profile for {crate}")
        if target["kind"] == ["lib"]:
            libraries.add(crate)
        elif crate == "iams-server" and target["name"] == "iams":
            if binary is not None:
                raise ValueError("more than one iams binary")
            binary = Path(message["executable"])
    missing = set(crates.values()) - libraries
    if not finished or not libraries or missing:
        raise ValueError(f"incomplete Cargo release report, missing {sorted(missing)}")
    if binary is None or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("missing iams executable")
    return len(libraries)


if __name__ == "__main__":
    start = checkout()
    result = subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "iams-server",
         "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE, text=True, check=False,
    )
    if result.returncode:
        sys.exit(result.returncode)
    try:
        count = verify(map(json.loads, result.stdout.splitlines()), Path.cwd())
    except (KeyError, TypeError, ValueError) as error:
        sys.exit(f"Invalid release build evidence: {error}")
    label, error = attribution(start)
    if error:
        sys.exit(error)
    summary(f"Verified the release binary and {count} IAMS libraries without "
            f"`test-util`. {label}.")
