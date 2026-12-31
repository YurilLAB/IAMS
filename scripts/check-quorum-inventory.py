"""Fail CI when a dispatcher and the reviewed operation index diverge."""
import re
import sys
from pathlib import Path

# Keep the inventory check read-only in a clean CI checkout.
sys.dont_write_bytecode = True
from ci.http_inventory import check as check_http, inventory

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
check("Store", re.findall(r"^ {12}(\w+)\(", block(errands, "$use! {"), re.M))
dispatch = block(porter, "async fn errand(").split("async fn run(", 1)[0]
methods = re.findall(r'"(\w+)" =>|name == "(\w+)"', dispatch)
check("Porter", [a or b for a, b in methods if a != "update_user"])
for name in re.findall(r"^enum (\w*Command) \{", cli, re.M):
    check(name, re.findall(r"^    (\w+)[ ,(]", block(cli, f"enum {name} {{"), re.M))

try:
    count = check_http(rows, inventory(server))
except ValueError as error:
    raise SystemExit(str(error)) from error
print(f"Verified {count} HTTP method, path and handler registrations.")
