import json
from pathlib import Path
import tempfile
import unittest
from studio_common import export_report
from studio_core import manifest,verify,parse_manifest

class IntegrityStudioTests(unittest.TestCase):
    def test_manifest_and_four_statuses(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"data";root.mkdir();(root/"same").write_bytes(b"abc");(root/"modify").write_bytes(b"old");(root/"missing").write_bytes(b"x")
            report=manifest(dict(root=root,algorithm="sha256"));self.assertEqual(report.metrics['Files'],3)
            baseline=Path(d)/"baseline.json";export_report(baseline,report)
            (root/"modify").write_bytes(b"new");(root/"missing").unlink();(root/"add").write_bytes(b"new")
            r=verify(dict(root=root,manifest=baseline));self.assertEqual({x['status'] for x in r.rows},{'Added','Modified','Missing','Match'})
    def test_reject_manifest_traversal_and_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.json";doc={"schema":"clutch-report/v1","metadata":{"manifest":"clutch-directory/v1","algorithm":"sha256"},"rows":[{"path":"../escape","size":0,"digest":"0"*64}]};p.write_text(json.dumps(doc))
            with self.assertRaises(ValueError): parse_manifest(p)
            doc["rows"]=[{"path":"same","size":0,"digest":"0"*64}]*2;p.write_text(json.dumps(doc))
            with self.assertRaises(ValueError): parse_manifest(p)
    def test_symlink_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir();outside=Path(d)/"outside";outside.write_text("private")
            try:(root/"link").symlink_to(outside)
            except OSError:self.skipTest("symlink creation unavailable")
            report=manifest(dict(root=root,algorithm="sha256"));self.assertEqual(report.metrics['Files'],0);self.assertEqual(report.metrics['Skipped links / special'],1)
