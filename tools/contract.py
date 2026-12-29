"""Exercise the release against the selected, trusted UIF integration suite."""

from pathlib import Path
import sys
import unittest


def main(root):
    source = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(source), str(root / "src"), str(root / "tests")]
    import connector
    from uif import ops_remote, ops_connector

    if (
        root / "tools/operations/requirements-linux-x86_64-cp312.lock"
    ).read_bytes() != (source / "requirements.lock").read_bytes():
        raise SystemExit("Review changed dependencies first")
    if (
        connector._OPERATOR != ops_remote._OPERATOR
        or connector._PROJECTIONS != ops_remote._PROJECTIONS
    ):
        raise SystemExit("Projection contract changed")

    def factory(core, config):
        return connector.create_remote(ops_connector.backend(core, config), config)

    ops_remote._AccessKeys = connector._AccessKeys
    ops_remote.create_remote = factory
    suite = unittest.TestSuite(
        unittest.defaultTestLoader.discover(str(root / "tests"), p)
        for p in ("test_ops_remote.py", "test_ops_requests.py")
    )
    result = unittest.TextTestRunner().run(suite)
    if result.testsRun < 13 or not result.wasSuccessful() or result.skipped:
        raise SystemExit("Incomplete UIF qualification")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
