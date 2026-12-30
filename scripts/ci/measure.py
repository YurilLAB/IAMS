"""Measure the current workspace and report this run's verified counters."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import coverage_report
from release import fingerprint, verify
from evidence import checkout, run, summary

# These are mandatory outside instrumentation. Their tests depend on the
# unmodified executable, process memory or a dedicated mount namespace.
SEPARATE = {
    ("iams-server", "isolation"): "separate executable and descriptor checks",
    ("iams-server", "memory"): "process memory and privilege checks",
    ("iams-server", "own_root"): "private mount namespace checks",
}


def inventory(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    if not members or {p["id"] for p in packages} != members:
        raise ValueError("incomplete Cargo workspace metadata")
    suites = set()
    for package in packages:
        for target in package["targets"]:
            if target["kind"] != ["test"]:
                continue
            name = target["name"]
            if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_-]*", name):
                raise ValueError("invalid integration target name")
            if not target["test"] or target.get("required-features"):
                raise ValueError(f"{name} requires an explicit CI test configuration")
            suites.add((package["name"], name))
    if SEPARATE.keys() - suites:
        raise ValueError("obsolete coverage exclusion, update the measured target list")
    selected = suites - SEPARATE.keys()
    if not selected:
        raise ValueError("no integration suites selected")
    # Cargo --test selects that name across every workspace member.
    names = sorted({name for _, name in selected})
    if any(name in names for _, name in SEPARATE):
        raise ValueError("an excluded integration target shares a measured name")
    return names, len(selected)


def build_worker():
    build = subprocess.run([
        "cargo", "build", "--locked", "-p", "iams-server", "--bin", "iams",
        "--message-format=json-render-diagnostics",
    ], text=True, check=True, stdout=subprocess.PIPE)
    _, binary = verify(map(json.loads, build.stdout.splitlines()), Path.cwd(), optimized=False)
    return binary


def measure(base, output):
    start = checkout()
    workspace = json.loads(subprocess.check_output([
        "cargo", "metadata", "--format-version=1", "--no-deps", "--locked",
    ]))
    names, count = inventory(workspace)
    separate = "\n".join(f"- `{crate}/{name}` for {why}" for (crate, name), why in SEPARATE.items())
    summary(f"""### Coverage selection

Selected library and binary tests and {count} of {count + len(SEPARATE)} integration targets.
The uninstrumented jobs cover the following targets separately.

{separate}
""")
    # A confined child cannot write an LLVM profile at exit. Use a normal
    # worker from this checkout. Instrument its callers and the CLI tests.
    binary = build_worker()
    digest = fingerprint(binary)
    inputs = coverage_report.worker_sources(Path.cwd(), binary, coverage_report.sources())
    subprocess.run(["cargo", "llvm-cov", "clean", "--profraw-only", "--locked"], check=True)
    with tempfile.TemporaryDirectory(prefix="iams-coverage-") as tmp:
        report = Path(tmp) / "iams.lcov"
        native = report.with_suffix(".lcov.json")
        targets = [arg for name in names for arg in ("--test", name)]
        result = run("coverage", [
            "cargo", "llvm-cov", "--workspace", "--locked", "--no-fail-fast",
            "--lib", "--bins", *targets, "--lcov", "--output-path", str(report),
        ], worker=(str(binary), digest))
        if result:
            return result
        if fingerprint(binary) != digest:
            raise ValueError("the coverage worker changed during the tests")
        subprocess.run([
            "cargo", "llvm-cov", "report", "--json", "--summary-only",
            "--output-path", str(native),
        ], check=True)
        coverage_report.publish(start, report, native, base, inputs)
        summary(f"Verified both confined worker drivers. Worker SHA-256 (base64url) `{digest}`.")
        if output:
            shutil.copyfile(report, output)
            shutil.copyfile(native, str(output) + ".json")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="", help="full base commit ID to compare")
    parser.add_argument("--output", type=Path, help="optional destination for the verified LCOV file")
    args = parser.parse_args()
    raise SystemExit(measure(args.base, args.output))
