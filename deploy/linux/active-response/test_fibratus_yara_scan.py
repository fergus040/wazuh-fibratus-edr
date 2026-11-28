#!/usr/bin/env python3
"""Unit tests for event-triggered Linux YARA scanner (fibratus-yara-scan.py)."""

import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent / "fibratus-yara-scan.py"
SPEC = importlib.util.spec_from_file_location("fibratus_yara_scan", SCRIPT_PATH)
ys = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(ys)


class TestFibratusYaraScan(unittest.TestCase):
    def test_target_selection_for_load_image(self):
        payload = {
            "version": 1,
            "command": "add",
            "parameters": {
                "alert": {
                    "rule": {"id": "100553", "level": 10},
                    "data": {
                        "event": {"pid": 4321},
                        "process": {"exe": "/usr/bin/python3"},
                        "params": {"path": "/tmp/libevil.so"},
                    },
                }
            },
        }
        res = ys.handle_payload(payload, dry_run=True)
        self.assertEqual(res["integration"], "fibratus-yara")
        self.assertEqual(res["pid"], 4321)
        self.assertEqual(
            res["targets_checked"],
            ["/tmp/libevil.so", "/usr/bin/python3", "/proc/4321/exe"],
        )

    def test_yara_scan_if_binary_available(self):
        if not shutil.which("yara"):
            self.skipTest("yara binary not installed on build host")
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "eicar.txt"
            sample.write_text("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            rules_dir = Path(__file__).resolve().parents[1] / "yara" / "rules"
            hits = ys.run_yara(rules_dir, str(sample), dry_run=False)
            self.assertIn("EICAR_Test_File", hits)


if __name__ == "__main__":
    unittest.main()
