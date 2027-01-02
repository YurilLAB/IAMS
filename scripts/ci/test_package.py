"""What people download has to be complete, and the same whoever packs it."""

import io
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

from package import libraries, licences, machine, pack


def program(kind=62, segments=(1, 2)):
    head = bytearray(64)
    head[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", head, 18, kind)
    struct.pack_into("<Q", head, 32, 64)
    struct.pack_into("<HH", head, 54, 56, len(segments))
    return bytes(head) + b"".join(struct.pack("<I", s).ljust(56, b"\0") for s in segments)


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, path, text=""):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def library(self, name, license="MIT", **files):
        for file, text in files.items():
            self.write(f"from/{name}/{file}", text)
        return {"id": name, "name": name, "version": "1.2.3", "license": license, "source": "registry",
                "repository": None, "manifest_path": str(self.write(f"from/{name}/Cargo.toml"))}

    def test_only_programs_that_run_everywhere_are_packed(self):
        self.assertEqual(machine(program()), "x86_64")
        self.assertEqual(machine(program(183)), "aarch64")
        with self.assertRaisesRegex(ValueError, "C library"):
            machine(program(segments=(1, 3)))
        with self.assertRaises(ValueError):
            machine(b"#!/bin/sh\n".ljust(200))

    def test_what_is_in_the_program_is_found_and_what_only_builds_or_tests_it_is_not(self):
        def needs(**kinds):
            return [{"pkg": name, "dep_kinds": [{"kind": kind}]} for name, kind in kinds.items()]
        ours = {"id": "ours", "name": "iams-server", "version": "1", "source": None}
        found = libraries({
            "packages": [ours, *map(self.library, ["b", "a", "builds", "tests", "other"])],
            "resolve": {"nodes": [
                {"id": "ours", "deps": needs(b=None, tests="dev", builds="build")},
                {"id": "b", "deps": needs(a=None, b=None)},
                *({"id": n, "deps": []} for n in ["a", "builds", "tests", "other"]),
            ]},
        })
        self.assertEqual([p["name"] for p in found], ["a", "b"])

    def test_each_licence_is_there_once_and_none_is_missing(self):
        text = licences([self.library("a", LICENSE="same words"),
                         self.library("b", **{"LICENSES/MIT.txt": "same words\n"}),
                         self.library("c", LICENSE="others", NOTICE="same words")])
        self.assertEqual(text.count("same words"), 1)
        self.assertIn("c 1.2.3: MIT, https://crates.io/crates/c\n    texts 1, 2\n", text)
        with self.assertRaisesRegex(ValueError, "no licence comes with d"):
            licences([self.library("d", README="words")])
        with self.assertRaisesRegex(ValueError, "no licence comes with e"):
            licences([self.library("e", license=None, LICENSE="words")])

    def test_the_same_files_make_the_same_archive(self):
        self.write("Cargo.toml", '[workspace.package]\nversion = "1.4.0"')
        for path in ["LICENSE", "NOTICE", "README.md", "docs/API.md",
                     "config/iams.example.toml", "deploy/prometheus-rules.yml"]:
            self.write(path, path)
        with self.assertRaisesRegex(ValueError, "service"):
            pack(self.root, program(), "", b"", 1)
        self.write("deploy/iams.service", "# install something")
        with self.assertRaisesRegex(ValueError, "how to install"):
            pack(self.root, program(), "", b"", 1)
        self.write("deploy/iams.service", "#   sudo install -m 755 target/release/iams /usr/local/bin/")
        name, packed = pack(self.root, program(), "words", b"more", 1_800_000_000)
        self.assertEqual(name, "iams-1.4.0-x86_64-linux")
        self.write("config/iams.example.toml", "config/iams.example.toml")
        self.assertEqual(pack(self.root, program(), "words", b"more", 1_800_000_000), (name, packed))
        with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
            entries = {e.name.removeprefix(f"{name}/"): e for e in tar}
            self.assertEqual(sorted(entries), sorted([
                "LICENSE", "NOTICE", "README.md", "docs/API.md", "config/iams.example.toml", "deploy/iams.service",
                "deploy/prometheus-rules.yml", "iams", "licences/libraries.txt", "licences/rust.html"]))
            self.assertEqual({p for p, e in entries.items() if e.mode & 0o111}, {"iams"})
            self.assertEqual({(e.uid, e.gid, e.mtime) for e in entries.values()}, {(0, 0, 1_800_000_000)})
            self.assertEqual(tar.extractfile(entries["iams"]).read(), program())
            self.assertEqual(tar.extractfile(entries["deploy/iams.service"]).read(),
                             b"#   sudo install -m 755 iams /usr/local/bin/")


if __name__ == "__main__":
    unittest.main()
