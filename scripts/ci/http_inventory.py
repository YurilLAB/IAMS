"""Check the small set of Axum registrations used by IAMS.

This is a review aid for rustfmt-formatted source. Integration tests also
check the methods actually mounted on the ordinary and admin listeners.
"""

from collections import Counter
import json
import re


def constants(server):
    names = {}
    for path in [
        server.parent.parent / "iams-oidc/src/discovery.rs",
        server / "sending.rs",
        server / "collector/server.rs",
        server / "scim.rs",
    ]:
        for name, value in re.findall(r'const (\w+): &str = "(/[^"]*)";', path.read_text()):
            if name in names:
                raise ValueError(f"ambiguous path {name}")
            names[name] = value
    return names


def literal(expr, paths):
    if expr in paths:
        return paths[expr]
    if re.fullmatch(r'"/[A-Za-z0-9/_.{}-]*"', expr):
        return expr[1:-1]
    raise ValueError(f"review path expression {expr[:80]}")


def methods(route):
    route = route.replace('get(|| async { "ok" })', 'get(liveness)')
    while True:
        match = re.match(r"(get|put|post|patch|delete)\(([\w:]+)\)", route)
        if not match:
            raise ValueError(f"review HTTP registration {route[:80]}")
        verb, handler = match.groups()
        yield verb.upper(), handler
        route = route[match.end():].lstrip()
        if re.match(r",?\s*\)", route):
            return
        if not route.startswith("."):
            raise ValueError(f"review HTTP chain {route[:80]}")
        route = route[1:]


def registrations(source, paths, bait, prefix=""):
    # Remove just the inline test module. Production items may follow it.
    source = re.sub(r"^#\[cfg\(test\)\]\nmod tests \{.*?^}", "", source, flags=re.M | re.S)
    if re.search(r"\.\s*(?:nest_service|route_service|fallback_service|method_not_allowed_fallback)\s*\(", source):
        raise ValueError("review new routing service")
    for fallback in re.split(r"\.\s*fallback\s*\(", source)[1:]:
        match = re.match(r"([\w:]+)\)", fallback)
        if not match:
            raise ValueError("review fallback handler")
        yield "FALLBACK", "*", match[1]
    for part in re.split(r"\.\s*route\s*\(", source)[1:]:
        path, separator, rest = part.partition(",")
        if not separator:
            raise ValueError("missing method registration")
        for verb, handler in methods(rest.lstrip()):
            if path.strip() == "path" and (verb, handler) == ("GET", "decoys::bait") and bait:
                for value in bait:
                    yield verb, value, handler
            else:
                yield verb, prefix + literal(path.strip(), paths), handler


def mounts(sources, paths):
    # The admin API is mounted on the shared or separate listener. The
    # experimental listener mounts only its own narrowly scoped router.
    expected = {
        ("app", "account::router"): "routes/account",
        ("app", "admin::router"): "routes/admin",
        ("app", "admin"): "routes/admin",
        ("app", "scim"): "routes/scim",
        ("routes/admin/grant", "admin"): "routes/admin/grant",
    }
    prefixes = {}
    for area, source in sources.items():
        for part in re.split(r"\.\s*nest\s*\(", source)[1:]:
            match = re.match(r"\s*([^,]+),\s*([\w:]+)(?=[(,)])", part)
            module = match and expected.pop((area, match[2]), None)
            if not module:
                raise ValueError(f"review new HTTP mount in {area}")
            prefix = literal(match[1], {"crate::scim::PATH": paths["PATH"]})
            if prefixes.setdefault(module, prefix) != prefix:
                raise ValueError(f"inconsistent mount for {module}")
    if expected or ".merge(super::approvals::router())" not in sources["routes/admin"]:
        raise ValueError("review missing HTTP mount")
    prefixes["routes/approvals"] = prefixes["routes/admin"]
    return prefixes


def inventory(server):
    paths = constants(server)
    sources = {
        path.relative_to(server).with_suffix("").as_posix(): path.read_text()
        for path in sorted(server.rglob("*.rs"))
    }
    prefixes = mounts(sources, paths)
    match = re.search(r"const BAIT_PATHS: .*? = (\[.*?\]);", sources["routes/decoys"], re.S)
    bait = match and json.loads(match[1])
    if not bait or len(bait) != len(set(bait)) or "for path in decoys::BAIT_PATHS" not in sources["app"]:
        raise ValueError("review the decoy route list")
    for area, source in sources.items():
        for verb, path, handler in registrations(source, paths, bait, prefixes.get(area, "")):
            yield area, verb, path, handler


def check(rows, actual):
    expected = []
    for row in rows[rows.index("### HTTP handler index"):rows.index("## Runbook")]:
        if not row.startswith("| ") or row.startswith("| Module "):
            continue
        area, entries = (part.strip() for part in row.split("|")[1:3])
        for item in entries.split("<br>"):
            match = re.fullmatch(r"`([A-Z]+) ([^` ]+)` → `([\w:]+)`", item)
            if not match:
                raise ValueError(f"review HTTP index entry in {area}")
            expected.append((area, *match.groups()))
    routes = list(actual)
    if not routes or len({r[:3] for r in routes}) != len(routes):
        raise ValueError("empty or duplicate HTTP registrations")
    if Counter(routes) != Counter(expected):
        add = Counter(routes) - Counter(expected)
        remove = Counter(expected) - Counter(routes)
        raise ValueError(f"review the HTTP index. Missing {list(add)}, stale {list(remove)}")
    return len(routes)
