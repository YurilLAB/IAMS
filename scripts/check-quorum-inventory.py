"""Fail CI when a dispatcher and the reviewed operation index diverge."""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
server = root / "crates/iams-server/src"
authority = (root / "crates/iams-oidc/src/authority/mod.rs").read_text()
errands = (server / "errands.rs").read_text()
porter = (server / "porter.rs").read_text()
cli = (server / "main.rs").read_text()
rows = (root / "docs/QUORUM.md").read_text().splitlines()


def block(source, start):
    return source.split(start, 1)[1].split("\n}", 1)[0]


def check(group, operations):
    listed = []
    for row in rows:
        if row.startswith(f"| {group} |"):
            listed.extend(row.split("|")[2].split())
    if not operations or sorted(operations) != sorted(listed):
        missing = set(operations) - set(listed)
        extra = set(listed) - set(operations)
        raise SystemExit(f"Review {group} inventory and duplicates. Missing {missing}, extra {extra}")


check("Authority", re.findall(r"^    (\w+) =", block(authority, "questions! {"), re.M))
check("Store", re.findall(r"^    (\w+)\(", block(errands, "store! {"), re.M))
dispatch = block(porter, "async fn errand(").split("async fn run(", 1)[0]
methods = re.findall(r'"(\w+)" =>|name == "(\w+)"', dispatch)
check("Porter", [a or b for a, b in methods if a != "update_user"])
for name in re.findall(r"^enum (\w*Command) \{", cli, re.M):
    check(name, re.findall(r"^    (\w+)[ ,(]", block(cli, f"enum {name} {{"), re.M))

# Include method changes even when two verbs share one handler. Accept the
# restricted Axum syntax used here and require a review for new syntax.
def handlers(source):
    source = source.split("#[cfg(test)]\nmod tests", 1)[0]
    for fallback in re.findall(r"\.fallback\(([^)]+)\)", source):
        yield f"FALLBACK/{fallback}"
    for part in source.split(".route(")[1:]:
        route = part.split(",", 1)[1].lstrip()
        route = route.replace('get(|| async { "ok" })', 'get(liveness)')
        while True:
            match = re.match(r"(get|put|post|patch|delete)\(([\w:]+)\)", route)
            if not match:
                raise SystemExit(f"Review HTTP registration {part[:85]}")
            verb, handler = match.groups()
            yield f"{verb.upper()}/{handler}"
            remaining = route[match.end():].lstrip()
            if remaining.startswith((")", ",")):
                break
            if not remaining.startswith("."):
                raise SystemExit(f"Review HTTP chain {part[:85]}")
            route = remaining[1:]


registrations = {}
for path in sorted(server.rglob("*.rs")):
    found = list(handlers(path.read_text()))
    if found:
        registrations[path.relative_to(server).with_suffix("").as_posix()] = found
http_rows = rows[rows.index("### HTTP handler index"):rows.index("## Runbook")]
reviewed = {
    row.split("|")[1].strip() for row in http_rows
    if row.startswith("| ") and not row.startswith("| Module ")
}
for area in reviewed | registrations.keys():
    check(area, registrations.get(area, []))
