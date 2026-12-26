"""Synthetic fixtures only; no external tools or active tests."""
import importlib.util
import pathlib
import tempfile
import unittest
import zipfile
import json
root=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("runner",root/"scripts"/"audit-tool-runner.py")
runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
lab_spec=importlib.util.spec_from_file_location("lab",root/"scripts"/"audit-lab-intake.py")
lab=importlib.util.module_from_spec(lab_spec);lab_spec.loader.exec_module(lab)
class TestWorker(unittest.TestCase):
    def test_valid_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=pathlib.Path(tmp); archive=base/"x.zip";dest=base/"source";dest.mkdir()
            with zipfile.ZipFile(archive,"w") as z:z.writestr("src/main.js","fixture")
            sha,count,size=runner.extract_archive(archive,dest)
            self.assertEqual((count,size),(1,7));self.assertEqual(len(sha),64)
    def test_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=pathlib.Path(tmp);archive=base/"x.zip";dest=base/"source";dest.mkdir()
            with zipfile.ZipFile(archive,"w") as z:z.writestr("../bad","BAD")
            with self.assertRaises(ValueError):runner.extract_archive(archive,dest)
            self.assertFalse((base/"bad").exists())
    def test_sarif_normalization_no_raw_secret(self):
        data={"version":"2.1.0","runs":[{"tool":{"driver":{"name":"synthetic"}},"results":[{"ruleId":"RULE","level":"error","message":{"text":"secret sample string"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///src/main.js"},"region":{"startLine":1}}}]}]}]}
        out=runner.parse_result("opengrep",json.dumps(data),"a"*64,"sarif")
        self.assertEqual(out[0]["path"],"main.js");self.assertNotIn("secret sample string",json.dumps(out))
        data["runs"][0]["invocations"]=[{"executionSuccessful":False}]
        with self.assertRaises(ValueError):runner.parse_result("opengrep",json.dumps(data),"a"*64,"sarif")
    def test_lab_counts_are_not_proof(self):
        self.assertEqual(lab.parse("echidna",{"tests":[{"status":"failed"}],"success":False})["propertyCount"],1)
        self.assertEqual(lab.parse("zap",{"site":[{"alerts":[{}]}]})["alertCount"],1)
        self.assertEqual(lab.parse("threat-dragon",{"detail":{"diagrams":[{}]}})["diagramCount"],1)
        with self.assertRaises(ValueError):lab.parse("slither",{})
    def test_sandbox_fixed_command(self):
        q=pathlib.Path("/test")
        cmd=runner.sandbox_command("/usr/bin/bwrap",q,q,q,q,q,"opengrep")
        self.assertIn("--unshare-all",cmd);self.assertIn("--clearenv",cmd);self.assertIn("--ro-bind",cmd)
        self.assertIn("/tools/opengrep",cmd);self.assertNotIn("sh -c",cmd)
if __name__=="__main__":unittest.main()
