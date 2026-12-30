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
