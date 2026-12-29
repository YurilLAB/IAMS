"""Socket sign-in runs the exact pair emitted by Cargo or fails."""

from pathlib import Path
import tempfile
import unittest

from pg_socket import binaries


class SocketBuild(unittest.TestCase):
    def test_both_fresh_and_cached_builds_require_the_real_pair(self):
        with tempfile.TemporaryDirectory() as root:
            paths = {name: Path(root) / name for name in ["iams", "isolation"]}
            for path in paths.values():
                path.touch(0o700)
            for cached in [False, True]:
                artifacts = [
                    {"reason": "compiler-artifact", "fresh": cached, "executable": str(path),
                     "target": {"name": name, "kind": ["bin" if name == "iams" else "test"]}}
                    for name, path in paths.items()
                ]
                end = {"reason": "build-finished", "success": True}
                self.assertEqual(binaries([*artifacts, end]), paths)
                for bad in [
                    [*artifacts, artifacts[0], end], [*artifacts, end, end],
                    [*artifacts, dict(end, success=False)], artifacts,
                    [artifacts[0], end], [artifacts[1], end],
                    [dict(artifacts[0], executable="relative"), artifacts[1], end],
                ]:
                    with self.assertRaises(ValueError):
                        binaries(bad)
            paths["iams"].unlink()
            with self.assertRaises(ValueError):
                binaries([*artifacts, end])
