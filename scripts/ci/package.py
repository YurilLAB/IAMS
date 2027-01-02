"""Put a static build of IAMS, its examples and all licences into one archive."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tomllib

MACHINES = {"x86_64": 62, "aarch64": 183}
TEXTS = ("license", "licence", "copying", "copyright", "notice", "unlicense")
# What somebody needs who has only the archive. The guides are those of this version.
ALONG = ["LICENSE", "NOTICE", "*.md", "docs/*", "config/*.toml", "deploy/*.service",
         "deploy/prometheus-rules.yml"]


def machine(program):
    """For which one it is. Refuses a program that needs the libraries of a system."""
    if program[:6] != b"\x7fELF\x02\x01":
        raise ValueError("not a 64-bit Linux program")
    kind, = struct.unpack_from("<H", program, 18)
    at, = struct.unpack_from("<Q", program, 32)
    size, count = struct.unpack_from("<HH", program, 54)
    if any(struct.unpack_from("<I", program, at + n * size)[0] == 3 for n in range(count)):
        raise ValueError("this program needs the C library of the system that it was built on")
    return next(name for name, number in MACHINES.items() if number == kind)


def libraries(metadata):
    """Every package from elsewhere that is a part of the program."""
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    todo = [p["id"] for p in metadata["packages"] if p["name"] == "iams-server"]
    seen = set()
    while todo:
        package = todo.pop()
        if package not in seen:
            seen.add(package)
            todo += [d["pkg"] for d in nodes[package]["deps"]
                     if any(k["kind"] is None for k in d["dep_kinds"])]
    found = [packages[i] for i in seen if packages[i]["source"]]
    return sorted(found, key=lambda p: (p["name"], p["version"]))


def licences(found):
    """Who wrote them, and every text under which they may be passed on, each of them once."""
    parts = ["IAMS contains these libraries. The licence of each is behind its name, and the\n"
             "numbers are those of the texts below.\n"]
    texts = {}
    for package in found:
        folder = Path(package["manifest_path"]).parent
        named = [f for f in sorted(folder.iterdir()) if f.name.lower().startswith(TEXTS)]
        # Some have a folder LICENSES.
        files = [f for n in named for f in (sorted(n.iterdir()) if n.is_dir() else [n])]
        if not files or not package["license"]:
            raise ValueError(f"no licence comes with {package['name']} {package['version']}")
        numbers = [texts.setdefault(f.read_text(errors="replace").strip(), len(texts) + 1) for f in files]
        where = package["repository"] or f"https://crates.io/crates/{package['name']}"
        parts.append(f"{package['name']} {package['version']}: {package['license']}, {where}\n"
                     f"    texts {', '.join(map(str, sorted(set(numbers))))}")
    parts += [f"\n{'=' * 30} {number} {'=' * 30}\n\n{text}" for text, number in texts.items()]
    return "\n".join(parts) + "\n"


def archive(name, entries, when):
    """Without anything about the machine or the person that packs it."""
    plain = io.BytesIO()
    with tarfile.open(fileobj=plain, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, content in sorted(entries.items()):
            entry = tarfile.TarInfo(f"{name}/{path}")
            entry.size, entry.mtime = len(content), when
            entry.mode = 0o755 if path == "iams" else 0o644
            tar.addfile(entry, io.BytesIO(content))
    return gzip.compress(plain.getvalue(), compresslevel=9, mtime=when)


def version(root):
    return tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]


def pack(root, program, texts, rust, when):
    entries = {"iams": program, "licences/libraries.txt": texts.encode(), "licences/rust.html": rust}
    for pattern in ALONG:
        files = sorted(root.glob(pattern))
        if not files:
            raise ValueError(f"there is no {pattern}")
        entries.update({str(f.relative_to(root)): f.read_bytes() for f in files})
    # Whoever has built IAMS has it in another place.
    unit = entries["deploy/iams.service"]
    if b"target/release/iams" not in unit:
        raise ValueError("deploy/iams.service doesn't say how to install the program")
    for path in [p for p in entries if p.startswith("deploy/")]:
        entries[path] = entries[path].replace(b"target/release/iams", b"iams")
    name = f"iams-{version(root)}-{machine(program)}-linux"
    return name, archive(name, entries, when)


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("folder", type=Path, help="where to put the archive")
    args = parser.parse_args()
    here = Path.cwd()
    built = args.program.read_bytes()
    try:
        target = f"{machine(built)}-unknown-linux-musl"
        data = json.loads(output("cargo", "metadata", "--locked", "--format-version=1",
                                 "--filter-platform", target))
        library = Path(output("rustc", "--print", "sysroot"), "share/doc/rust/COPYRIGHT-library.html")
        name, content = pack(here, built, licences(libraries(data)), library.read_bytes(),
                             int(output("git", "log", "-1", "--format=%ct")))
        said = output(args.program.resolve(), "--version")
        if said != f"iams {version(here)}":
            raise ValueError(f"the program says that it is {said}")
    except (ValueError, KeyError, StopIteration, OSError) as error:
        sys.exit(f"Can't pack {args.program}: {error!r}")
    args.folder.mkdir(parents=True, exist_ok=True)
    (args.folder / f"{name}.tar.gz").write_bytes(content)
    print(hashlib.sha256(content).hexdigest(), f"{name}.tar.gz")
