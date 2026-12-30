"""Run the real isolation target in the disposable PostgreSQL service's network."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def binaries(events):
    required = {"iams": ["bin"], "isolation": ["test"]}
    selected = {}
    finished = False
    for event in events:
        if finished:
            raise ValueError("unexpected event after the build")
        if event["reason"] == "build-finished":
            finished = event["success"] is True
            if not finished:
                raise ValueError("failed socket test build")
        if event["reason"] != "compiler-artifact" or not event["executable"]:
            continue
        target = event["target"]
        name = target["name"]
        if name not in required or target["kind"] != required[name]:
            continue
        path = Path(event["executable"])
        if name in selected or not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError("missing or ambiguous socket test executable")
        selected[name] = path
    if not finished or selected.keys() != required.keys():
        raise ValueError("incomplete socket test build")
    return selected


def main():
    uid = {"ordinary": "1001", "privileged": "0"}[sys.argv[1]]
    service = os.environ["IAMS_TEST_PG_CONTAINER"]
    if not re.fullmatch("[0-9a-f]{12,64}", service):
        raise ValueError("expected a Docker service ID")
    image = subprocess.check_output(
        ["docker", "inspect", "--format", "{{.Image}}", service], text=True,
    ).strip()
    if not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise ValueError("invalid PostgreSQL service image")
    build = subprocess.run([
        "cargo", "test", "--locked", "-p", "iams-server", "--test", "isolation", "--no-run",
        "--message-format=json-render-diagnostics",
    ], check=True, stdout=subprocess.PIPE, text=True)
    paths = binaries(map(json.loads, build.stdout.splitlines()))
    socket = os.environ["IAMS_TEST_PG_SOCKET"]
    proof = os.environ["IAMS_TEST_EVIDENCE"]
    # Mount only the two executables and the socket directory read-only.
    # Do not share the database files, a checkout or the Docker socket.
    with tempfile.TemporaryDirectory() as staging:
        mounts = []
        for name, path in paths.items():
            copy = Path(staging) / name
            shutil.copyfile(path, copy)
            copy.chmod(0o755)
            mounts += ["--mount", f"type=bind,src={copy},dst={path},readonly"]
        subprocess.run([
            "docker", "run", "--rm", "--init", "--network", f"container:{service}",
            "--mount", f"type=bind,src={socket},dst={socket},readonly",
            "--mount", f"type=bind,src={proof},dst=/results", *mounts,
            "-e", "IAMS_TEST_DATABASE_URL", "-e", "IAMS_TEST_STORE", "-e", "IAMS_TEST_PG_SOCKET",
            "-e", "IAMS_TEST_EVIDENCE=/tmp/evidence", "--entrypoint", "/bin/bash", image,
            "-euc", """
            mkdir /tmp/evidence
            chown "$1" /tmp/evidence
            setpriv --reuid="$1" --regid="$1" --clear-groups "$2" --exact \
                a_database_on_this_machine_is_reached_through_its_socket --nocapture
            cp -R /tmp/evidence/. /results/
            """, "postgres-login", uid, str(paths["isolation"]),
        ], check=True)


if __name__ == "__main__":
    main()
