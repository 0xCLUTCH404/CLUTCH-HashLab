import tempfile,unittest
from pathlib import Path
from studio_core import manifest,compare_manifests
from studio_common import export_report
class ManifestComparisonTests(unittest.TestCase):
    def test_relocations_ambiguity_and_changes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir();a,b=Path(d)/"a.json",Path(d)/"b.json"
            for name,data in {"old":b"x","dupe1":b"y","dupe2":b"y","mod":b"old","same":b"s"}.items():(root/name).write_bytes(data)
            export_report(a,manifest(dict(root=root,algorithm="sha256")))
            (root/"old").rename(root/"new");(root/"dupe1").unlink();(root/"dupe2").rename(root/"dupe3");(root/"mod").write_bytes(b"new")
            export_report(b,manifest(dict(root=root,algorithm="sha256")))
            rows={r["path"]:r for r in compare_manifests(dict(baseline=a,current=b)).rows}
            self.assertEqual((rows["old"]["candidate_path"],rows["new"]["candidate_path"]),("new","old"))
            self.assertEqual((rows["dupe3"]["candidate_count"],rows["dupe3"]["relocation"],rows["dupe3"]["candidate_path"]),(2,"Ambiguous",""))
            self.assertEqual((rows["mod"]["status"],rows["same"]["status"]),("Modified","Match"))
            b.unlink();export_report(b,manifest(dict(root=root,algorithm="sha512")))
            with self.assertRaises(ValueError):compare_manifests(dict(baseline=a,current=b))


class DuplicateManifestTests(unittest.TestCase):
    def test_duplicates_from_manifest_only(self):
        import json
        from unittest.mock import patch
        from studio_core import duplicate_manifest
        with tempfile.TemporaryDirectory() as d:
            baseline=Path(d)/"manifest.json"
            entries=[("gone/b",4,"a"*64),("gone/a",4,"a"*64),("gone/c",4,"a"*64),
                     ("empty2",0,"b"*64),("empty1",0,"b"*64),("unique",4,"c"*64),("different-size",5,"a"*64)]
            doc={"schema":"clutch-report/v1","metadata":{"manifest":"clutch-directory/v1","algorithm":"sha256"},
                 "rows":[{"path":path,"size":size,"digest":digest} for path,size,digest in entries]}
            baseline.write_text(json.dumps(doc),encoding="utf-8")
            with patch("studio_core.scan",side_effect=AssertionError("must not scan")), patch("studio_core.file_hash",side_effect=AssertionError("must not hash")):
                report=duplicate_manifest({"manifest":baseline})
            self.assertEqual(report.metrics,{"Manifest paths":7,"Duplicate groups":2,"Paths in duplicate groups":5,"Logical repeated bytes":8})
            self.assertEqual([r["path"] for r in report.rows],["gone/a","gone/b","gone/c","empty1","empty2"])
            self.assertEqual([r["group"] for r in report.rows],[1,1,1,2,2])
            self.assertEqual([r["group_size"] for r in report.rows],[3,3,3,2,2])
            self.assertEqual(report.metadata["algorithm"],"sha256")
            doc["rows"].reverse();baseline.write_text(json.dumps(doc),encoding="utf-8")
            self.assertEqual(duplicate_manifest({"manifest":baseline}).rows,report.rows)
    def test_empty_manifest_and_rejected_path(self):
        import json
        from studio_core import duplicate_manifest
        with tempfile.TemporaryDirectory() as d:
            baseline=Path(d)/"manifest.json"
            doc={"schema":"clutch-report/v1","metadata":{"manifest":"clutch-directory/v1","algorithm":"sha256"},"rows":[]}
            baseline.write_text(json.dumps(doc),encoding="utf-8")
            result=duplicate_manifest({"manifest":baseline})
            self.assertEqual(result.rows,[])
            self.assertEqual(result.metrics["Duplicate groups"],0)
            doc["rows"]=[{"path":"../escape","size":0,"digest":"a"*64}]
            baseline.write_text(json.dumps(doc),encoding="utf-8")
            with self.assertRaises(ValueError):duplicate_manifest({"manifest":baseline})
    def test_sha3_384_studio_roundtrip(self):
        import hashlib
        from studio_core import verify
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir();(root/"sample").write_bytes(b"abc")
            baseline=Path(d)/"manifest.json"
            report=manifest(dict(root=root,algorithm="sha3_384"))
            self.assertEqual(report.rows[0]["digest"],hashlib.sha3_384(b"abc").hexdigest())
            export_report(baseline,report)
            self.assertEqual(verify(dict(root=root,manifest=baseline)).rows[0]["status"],"Match")
