"""Report measured Rust source lines, including changed lines on a pull request."""

import json
from pathlib import Path
import re
import shlex
import subprocess

from evidence import attribution, summary


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def sources():
    names = git("ls-files", "-z", "--", ":(glob)crates/*/src/**/*.rs")
    return {name for name in names.split("\0") if name}


def worker_sources(root, binary, files):
    """Read Cargo's single-target make rule for this Linux worker."""
    rule = binary.with_suffix(".d").read_text(encoding="utf-8").splitlines()
    if len(rule) != 1:
        raise ValueError("expected one Cargo dependency rule")
    words = shlex.split(rule[0])
    if not words or words[0] != f"{binary}:":
        raise ValueError("dependency rule is for a different binary")
    result = set()
    for entry in words[1:]:
        path = Path(entry)
        if not path.is_absolute() or not path.is_file():
            raise ValueError("missing or relative worker input")
        if path.suffix != ".rs" or not path.is_relative_to(root / "crates"):
            continue
        relative = path.relative_to(root)
        if relative.parts[2:3] != ("src",):
            continue
        name = relative.as_posix()
        if name not in files or path.resolve() != path:
            raise ValueError("worker uses an untracked or redirected source")
        result.add(name)
    roots = {name for name in files if re.fullmatch(r"crates/[^/]+/src/lib\.rs", name)}
    if not roots or not (roots | {"crates/iams-server/src/main.rs"}) <= result:
        raise ValueError("incomplete workspace source dependencies")
    return result


def changed(base, files):
    if not re.fullmatch("[0-9a-f]{40}", base):
        raise ValueError("expected the full pull request base revision")
    patch = git("-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff",
                "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--unified=0",
                "--find-renames", base, "HEAD", "--", "crates")
    return additions(patch, files)


def additions(patch, files):
    result = {}
    current = None
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ b/") and current is None:
            name = line[6:].rstrip("\t")
            current = name if name in files else ""
        elif current and line.startswith("@@ "):
            header = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
            if not header:
                raise ValueError("invalid diff hunk")
            start, count = header.groups()
            result.setdefault(current, set()).update(range(int(start), int(start) + int(count or 1)))
    return result


def measured(records, root, files):
    """Use LLVM file totals. Only DA entries identify individual changed lines."""
    result = {}
    name = None
    for raw in records:
        line = raw.rstrip("\r\n")
        if line.startswith("SF:"):
            if name is not None:
                raise ValueError("unfinished LCOV file")
            path = (root / line[3:]).resolve()
            name = path.relative_to(root).as_posix() if path.is_relative_to(root) else ""
            lines = {}
            totals = {}
        elif line.startswith("DA:"):
            if name is None:
                raise ValueError("line count outside LCOV file")
            n, hits, *_ = line[3:].split(",")
            n, hits = int(n), int(hits)
            if n <= 0 or hits < 0:
                raise ValueError("invalid coverage counter")
            lines[n] = lines.get(n, False) or hits > 0
        elif line.startswith(("LF:", "LH:")):
            if name is None or line[:2] in totals:
                raise ValueError("misplaced LCOV total")
            totals[line[:2]] = int(line[3:])
        elif line == "end_of_record":
            if name is None:
                raise ValueError("missing LCOV filename")
            if name in files:
                count, covered = totals.get("LF", -1), totals.get("LH", -1)
                # DA counts hits by source position. LLVM's file statistics
                # are computed separately, including function expansions.
                # Either count of covered lines can be the larger one.
                if name in result or not 0 <= covered <= count:
                    raise ValueError("duplicate source or inconsistent LCOV totals")
                if bool(count) != bool(lines):
                    raise ValueError("missing or unexpected per-line coverage")
                if count:
                    result[name] = (covered, count, lines)
            name = None
    if name is not None:
        raise ValueError("truncated coverage report")
    return result


def cross_check(hits, document, root, files):
    """Check every LCOV file total against LLVM's native summary."""
    if document["type"] != "llvm.coverage.json.export" or len(document["data"]) != 1:
        raise ValueError("unexpected LLVM summary format")
    expected = {}
    for record in document["data"][0]["files"]:
        path = (root / record["filename"]).resolve()
        name = path.relative_to(root).as_posix() if path.is_relative_to(root) else ""
        if name not in files:
            continue
        lines = record["summary"]["lines"]
        if name in expected or not 0 <= lines["covered"] <= lines["count"]:
            raise ValueError("duplicate source or inconsistent LLVM totals")
        if lines["count"]:
            expected[name] = (lines["covered"], lines["count"])
    if not expected or expected != {f: value[:2] for f, value in hits.items()}:
        raise ValueError("LCOV and LLVM summaries disagree on measured files or line totals")


def fraction(covered, total):
    return f"{covered:,}/{total:,} ({covered / total:.1%})" if total else "—"


def table(files, hits, diff):
    rows = ["| Crate | Files measured | Lines covered | Changed lines covered | Changes without mappings |",
            "|---|---:|---:|---:|---:|"]
    crates = sorted({name.split("/")[1] for name in files})
    if not crates:
        raise ValueError("no tracked Rust sources")
    for crate in [*crates, "Total"]:
        scope = {f for f in files if crate == "Total" or f.split("/")[1] == crate}
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", crate):
            raise ValueError("invalid crate name")
        found = scope & hits.keys()
        if not found:
            raise ValueError(f"no measured lines in {crate}")
        covered = sum(hits[f][0] for f in found)
        count = sum(hits[f][1] for f in found)
        added = [hit for f in found for n, hit in hits[f][2].items() if n in diff.get(f, ())]
        unmapped = sum(len(diff.get(f, ())) for f in scope) - len(added)
        rows.append(f"| {crate} | {len(found)}/{len(scope)} | "
                    f"{fraction(covered, count)} | "
                    f"{fraction(sum(added), len(added))} | {unmapped:,} |")
    return "\n".join(rows)


def intervals(numbers, limit=8):
    """Summarize a sorted sequence without printing source content."""
    ranges = []
    for n in numbers:
        if ranges and n == ranges[-1][1] + 1:
            ranges[-1][1] = n
        else:
            ranges.append([n, n])
    labels = [str(lo) if lo == hi else f"{lo}–{hi}" for lo, hi in ranges[:limit]]
    if len(ranges) > limit:
        labels.append("…")
    return ", ".join(labels)


def gaps(hits, diff, limit=15):
    if not diff:
        return ""
    missed = []
    for name, added in diff.items():
        positions = hits.get(name, (0, 0, {}))[2]
        missing = sorted(n for n in added if positions.get(n) is False)
        if missing:
            missed.append((len(missing), name, intervals(missing)))
    if not missed:
        return "No mapped changed lines had zero hits."
    rows = [f"### Changed lines with zero hits in {len(missed)} files",
            "", f"Showing up to {limit} files, ordered by number of missed lines. "
            "Unmapped additions are excluded. A hit records execution, not a tested assertion.",
            "", "| File | Missed | First ranges |", "|---|---:|---|"]
    for count, name, ranges in sorted(missed, key=lambda row: (-row[0], row[1]))[:limit]:
        # Keep arbitrary filenames out of Markdown and workflow commands.
        label = name if re.fullmatch(r"crates/[a-zA-Z0-9_./-]{1,240}", name) else "other source"
        rows.append(f"| `{label}` | {count} | {ranges} |")
    return "\n".join(rows)


def publish(start, lcov, native_path, base, inputs):
    files = sources()
    diff = changed(base, files) if base else {}
    with lcov.open(encoding="utf-8") as report:
        hits = measured(report, Path.cwd(), files)
    with native_path.open(encoding="utf-8") as native:
        cross_check(hits, json.load(native), Path.cwd(), files)
    note = f"Changes relative to `{base}`." if base else "No pull request base for comparison."
    label, error = attribution(start)
    if error:
        raise ValueError(error)
    summary(f"""### Rust line coverage

{label}. {note}

#### All tracked Rust sources in crate src directories

{table(files, hits, diff)}

#### Files used by the normal server build

{table(inputs, hits, diff)}

Cargo lists {len(inputs)} of the {len(files)} tracked files as dependencies of
the uninstrumented worker. The second table excludes separate test modules
and other files absent from that build. Both tables measure test execution
and retain inline tests and conditional code within each file.

The overall numbers
use LLVM file totals (LF and LH), checked against the native JSON summary.
The changes column counts distinct added or modified lines with a DA mapping.
LLVM computes these measures separately. A dash means no mapped changes.
Unmapped lines include comments, blank lines and code with no line counter.
The measurements include unit tests and selected integration suites.
The scanner and quorum test drivers are measured. Their confined child
processes run without instrumentation. Root and systemd checks run in other jobs.

{gaps(hits, diff)}
""")
