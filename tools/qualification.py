"""Compare reusable evidence inputs without signing a deployment verdict."""

import argparse
import json
import platform
import re
import zipfile
from pathlib import Path
from release import canonical, digest


def fingerprint(artifact, host, bundle, policy):
    release = json.loads((artifact / "release.json").read_bytes())
    if (
        release["api"] != 1
        or digest((artifact / "connector.py").read_bytes()) != release["sha256"]
    ):
        raise ValueError("Connector mismatch")
    manifest = json.loads(bundle.read_bytes())
    with zipfile.ZipFile(host) as z:
        files = {
            n: digest(z.read(n))
            for n in z.namelist()
            if n.endswith(".py") and n != "uif/revision.py"
        }
    if (
        not {
            "uif/ops_connector.py",
            "uif/ops_core.py",
            "uif/ops_requests.py",
            "uif/engine.py",
        }
        <= files.keys()
    ):
        raise ValueError("Missing host implementation")
    deps = {
        k: v for k, v in manifest["files"].items() if k.startswith("site-packages/")
    }
    if not deps:
        raise ValueError("Missing dependency inventory")
    runtime = [
        platform.python_implementation(),
        platform.python_version(),
        platform.machine(),
        platform.libc_ver(),
    ]
    return dict(
        connector=release["sha256"],
        lock=release["lock"],
        runtime=digest(canonical(runtime)),
        dependencies=digest(canonical(deps)),
        host=digest(canonical(files)),
        scope=digest(canonical(policy)),
        harness=digest(Path(__file__).read_bytes()),
    )


def plan(previous, current):
    fields = {
        "connector",
        "lock",
        "runtime",
        "dependencies",
        "host",
        "scope",
        "harness",
    }
    for item in (previous, current):
        if set(item) != fields or not all(
            re.fullmatch("[0-9a-f]{64}", v) for v in item.values()
        ):
            raise ValueError("Incomplete evidence identity")
    changed = sorted(k for k in fields if previous[k] != current[k])
    return dict(
        changed=changed,
        component_review="full" if changed else "reuse_candidate",
        live_checks_required=True,
        approval_granted=False,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("artifact", "host", "bundle", "policy"):
        p.add_argument(name, type=Path)
    p.add_argument("--previous", type=Path)
    args = p.parse_args()
    policy = json.loads(args.policy.read_bytes())
    if (
        not {"issuer", "origin", "audience", "email", "port", "release"}
        <= policy.keys()
    ):
        p.error("Owner remote policy required")
    if policy.pop("release") != json.loads(args.bundle.read_bytes())["revision"]:
        p.error("Deployment revision mismatch")
    current = fingerprint(args.artifact, args.host, args.bundle, policy)
    result = dict(inputs=current)
    if args.previous:
        result.update(plan(json.loads(args.previous.read_bytes())["inputs"], current))
    else:
        result.update(
            component_review="full", live_checks_required=True, approval_granted=False
        )
    print(json.dumps(result, sort_keys=True))
