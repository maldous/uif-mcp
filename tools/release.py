"""Build the connector directly from reviewed Git objects, without network access."""

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=ROOT, timeout=30
    )


def build(revision, destination):
    if git("rev-parse", "HEAD").decode().strip() != revision or git(
        "status", "--porcelain"
    ):
        raise ValueError("Clean reviewed commit required")
    source = git("show", revision + ":connector.py")
    compile(source, "connector.py", "exec")
    tree = ast.parse(source)
    constants = {
        a.targets[0].id: ast.literal_eval(a.value)
        for a in tree.body
        if isinstance(a, ast.Assign)
        and isinstance(a.targets[0], ast.Name)
        and a.targets[0].id in {"API_VERSION", "VERSION"}
    }
    if constants["API_VERSION"] != 1:
        raise ValueError("Unknown host API")
    record = dict(
        api=1,
        version=constants["VERSION"],
        revision=revision,
        sha256=digest(source),
        lock=digest(git("show", revision + ":requirements.lock")),
    )
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "connector.py").write_bytes(source)
    (destination / "release.json").write_bytes(canonical(record) + b"\n")
    return record


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(build(sys.argv[1], Path(sys.argv[2]))))
