#!/usr/bin/env python3
"""Unit tests for Wazuh Active Response containment script (fibratus-contain.py)."""

import importlib.util
from pathlib import Path
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent / "fibratus-contain.py"
SPEC = importlib.util.spec_from_file_location("fibratus_contain", SCRIPT_PATH)
ar = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(ar)


class TestFibratusActiveResponse(unittest.TestCase):
    def test_level12_webshell_kill_and_quarantine(self):
        payload = {
            "version": 1,
            "command": "add",
            "parameters": {
                "extra_args": [],
                "alert": {
                    "rule": {"id": "100511", "level": 12},
                    "data": {
                        "event": {"pid": 99999},
                        "process": {"name": "bash", "exe": "/tmp/evil_bash"},
                    },
                },
            },
        }
        res = ar.handle_payload(payload, dry_run=True)
        self.assertEqual(res["rule_id"], "100511")
        self.assertEqual(res["results"][0], "dry_run:kill:99999:bash")
        self.assertEqual(res["results"][1], "dry_run:quarantine:/tmp/evil_bash")

    def test_protected_pid_and_system_binary_never_touched(self):
        payload = {
            "version": 1,
            "command": "add",
            "parameters": {
                "extra_args": [],
                "alert": {
                    "rule": {"id": "100552", "level": 12},
                    "data": {
                        "event": {"pid": 1},
                        "process": {"name": "systemd", "exe": "/usr/lib/systemd/systemd"},
                    },
                },
            },
        }
        res = ar.handle_payload(payload, dry_run=True)
        self.assertEqual(res["results"][0], "skipped:invalid_pid")
        self.assertEqual(res["results"][1], "skipped:path_not_in_untrusted_prefix")

    def test_host_isolation_nft_and_iptables_commands(self):
        nft_add = ar.build_isolation_commands("add", "192.168.10.4", "nft")
        self.assertEqual(nft_add[0], ["nft", "add", "table", "inet", "fibratus_quarantine"])
        self.assertTrue(any("1514," in " ".join(c) for c in nft_add))

        nft_del = ar.build_isolation_commands("delete", "192.168.10.4", "nft")
        self.assertEqual(nft_del, [["nft", "delete", "table", "inet", "fibratus_quarantine"]])

        ipt_add = ar.build_isolation_commands("add", None, "iptables")
        self.assertTrue(any("1514" in c for c in ipt_add))
        self.assertTrue(any("1515" in c for c in ipt_add))


if __name__ == "__main__":
    unittest.main()
