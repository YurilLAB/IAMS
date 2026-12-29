"""Report measured Rust source lines, including changed lines on a pull request."""

from pathlib import Path
import re
import subprocess
import sys

from evidence import revision, summary


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def sources():
    names = git("ls-files", "-z", "--", ":(glob)crates/*/src/**/*.rs")
    return {name for name in names.split("\0") if name}


def changed(base, files):
    if not re.fullmatch("[0-9a-f]{40}", base):
        raise ValueError("expected the full pull request base revision")
    patch = git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0",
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
                if name in result or count < len(lines) or not sum(lines.values()) <= covered <= count:
                    raise ValueError("duplicate source or inconsistent LCOV totals")
                if count and not lines:
                    raise ValueError("missing per-line coverage")
                if count:
                    result[name] = (covered, count, lines)
            name = None
    if name is not None:
        raise ValueError("truncated coverage report")
    return result


def fraction(covered, total):
    return f"{covered:,}/{total:,} ({covered / total:.1%})" if total else "—"


def table(files, hits, diff):
    rows = ["| Crate | Files measured | Lines covered | Changed lines covered |",
            "|---|---:|---:|---:|"]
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
        rows.append(f"| {crate} | {len(found)}/{len(scope)} | "
                    f"{fraction(covered, count)} | "
                    f"{fraction(sum(added), len(added))} |")
    return "\n".join(rows)


if __name__ == "__main__":
    files = sources()
    base = sys.argv[2] if len(sys.argv) > 2 else ""
    diff = changed(base, files) if base else {}
    with open(sys.argv[1], encoding="utf-8") as report:
        hits = measured(report, Path.cwd(), files)
    note = f"Changes relative to `{base}`." if base else "No pull request base for comparison."
    summary(f"""### Rust line coverage

Tested checkout `{revision()}`. {note}

{table(files, hits, diff)}

Only tracked Rust files under each crate's src directory count. The overall numbers
use LLVM file totals (LF and LH). The changes column counts distinct added or
modified line numbers with a DA mapping. LLVM totals can include multiple
mappings for a source line. A dash means no mapped changes.
This includes unit tests in source files and selected integration suites.
The quorum test driver is measured. Its confined child processes are not
instrumented. Root and systemd checks run in other jobs.
""")
