import ast
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from qualification import fingerprint, plan
from release import digest


class Contract(unittest.TestCase):
    def test_no_private_implementation_imports(self):
        tree = ast.parse((ROOT / "connector.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertFalse(node.level or node.module.split(".")[0] == "uif")
            elif isinstance(node, ast.Import):
                self.assertFalse(any(n.name.split(".")[0] == "uif" for n in node.names))

    def test_evidence_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "connector.py").write_bytes(b"example")
            (d / "release.json").write_text(
                json.dumps(dict(api=1, sha256=digest(b"example"), lock=digest(b"lock")))
            )
            m = d / "manifest.json"
            m.write_text(json.dumps(dict(files={"site-packages/sdk": "one"})))
            z = d / "host.pyz"

            def inputs(rev, code=b"core", scope="read"):
                with zipfile.ZipFile(z, "w") as f:
                    f.writestr("uif/revision.py", rev)
                    for name in ("ops_connector", "ops_core", "ops_requests", "engine"):
                        f.writestr("uif/" + name + ".py", code)
                return fingerprint(d, z, m, dict(scope=scope))

            original = inputs("first")
            for other in (inputs("first"), inputs("docs-only")):
                result = plan(original, other)
                self.assertEqual(result["component_review"], "reuse_candidate")
                self.assertTrue(result["live_checks_required"])
                self.assertFalse(result["approval_granted"])
            self.assertEqual(
                plan(original, inputs("next", scope="changed"))["changed"], ["scope"]
            )
            self.assertEqual(
                plan(original, inputs("next", b"changed"))["changed"], ["host"]
            )
            with self.assertRaises(ValueError):
                plan({}, original)
            (d / "connector.py").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                inputs("next")
