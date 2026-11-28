#!/usr/bin/env python3
"""
Wazuh Active Response script for Fibratus EDR Level 12 rules (100511, 100550, 100552).

Installed to: /var/ossec/active-response/bin/fibratus-contain

Reads Wazuh's standard Active Response JSON message from stdin and performs:
  1. kill:       Sends SIGKILL to the offending PID (with PID > 1 and /proc/<pid>/comm
                 verification to prevent PID-reuse race conditions).
  2. quarantine: Moves dropped binaries from untrusted/temp paths (/tmp, /dev/shm,
                 /var/tmp, /home) into /var/ossec/quarantine/fibratus/ (chmod 0000).
  3. isolate:    Optional host network isolation via nftables (or iptables fallback),
                 preserving only loopback and Wazuh Manager ports 1514/1515.
                 Automatically rolled back on Wazuh `command: "delete"`.

Supports `--dry-run` (or `FIBRATUS_AR_DRY_RUN=1`) for deterministic regression testing.
"""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
from typing import Any, Dict, List, Optional

LOG_PATH = Path("/var/ossec/logs/active-responses.log")
QUARANTINE_DIR = Path("/var/ossec/quarantine/fibratus")
PROTECTED_COMMS = {
    "systemd",
    "init",
    "sshd",
    "wazuh-agentd",
    "wazuh-execd",
    "wazuh-logcollec",
    "fibratus-rs",
}
QUARANTINE_ALLOWED_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")


def log_action(record: Dict[str, Any], dry_run: bool = False) -> None:
    line = json.dumps(record)
    if dry_run:
        print(line)
        return
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def verify_pid_matches(pid: int, expected_comm: Optional[str]) -> bool:
    """Prevents killing an unrelated process if the original PID exited and was reused."""
    if pid <= 1:
        return False
    comm_file = Path(f"/proc/{pid}/comm")
    if not comm_file.exists():
        return False
    try:
        actual = comm_file.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    if actual in PROTECTED_COMMS:
        return False
    if expected_comm and actual != expected_comm[:15]:
        return False
    return True


def action_kill(pid: int, expected_comm: Optional[str], dry_run: bool) -> str:
    if pid <= 1:
        return "skipped:invalid_pid"
    if expected_comm and expected_comm in PROTECTED_COMMS:
        return "skipped:protected_comm"
    if dry_run:
        return f"dry_run:kill:{pid}:{expected_comm or ''}"
    if not verify_pid_matches(pid, expected_comm):
        return "skipped:pid_mismatch_or_exited"
    try:
        os.kill(pid, signal.SIGKILL)
        return f"killed:{pid}"
    except ProcessLookupError:
        return "skipped:already_exited"
    except PermissionError:
        return "error:permission_denied"


def is_quarantinable_path(path_str: Optional[str]) -> bool:
    if not path_str:
        return False
    return any(path_str.startswith(prefix) for prefix in QUARANTINE_ALLOWED_PREFIXES)


def action_quarantine(path_str: Optional[str], dry_run: bool) -> str:
    if not is_quarantinable_path(path_str):
        return "skipped:path_not_in_untrusted_prefix"
    assert path_str is not None
    src = Path(path_str)
    if dry_run:
        return f"dry_run:quarantine:{path_str}"
    if not src.is_file():
        return "skipped:file_not_found"
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    dst = QUARANTINE_DIR / f"{src.name}.{os.getpid()}"
    shutil.move(str(src), str(dst))
    os.chmod(dst, 0o000)
    return f"quarantined:{dst}"


def build_isolation_commands(command: str, manager_ip: Optional[str], backend: str) -> List[List[str]]:
    """Builds nftables or iptables commands for host isolation (`add`) or rollback (`delete`)."""
    if backend == "nft":
        if command == "add":
            mgr_rule = (
                f"ip daddr {manager_ip} tcp dport {{ 1514, 1515 }} accept"
                if manager_ip
                else "tcp dport { 1514, 1515 } accept"
            )
            return [
                ["nft", "add", "table", "inet", "fibratus_quarantine"],
                [
                    "nft", "add", "chain", "inet", "fibratus_quarantine", "output",
                    "{ type filter hook output priority 0 ; policy drop ; }",
                ],
                ["nft", "add", "rule", "inet", "fibratus_quarantine", "output", "oifname", "lo", "accept"],
                ["nft", "add", "rule", "inet", "fibratus_quarantine", "output", "ct", "state", "established,related", "accept"],
                ["nft", "add", "rule", "inet", "fibratus_quarantine", "output", *mgr_rule.split()],
            ]
        return [["nft", "delete", "table", "inet", "fibratus_quarantine"]]

    # iptables fallback
    if command == "add":
        cmds = [
            ["iptables", "-N", "FIBRATUS_ISOLATE"],
            ["iptables", "-A", "FIBRATUS_ISOLATE", "-o", "lo", "-j", "ACCEPT"],
            ["iptables", "-A", "FIBRATUS_ISOLATE", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ["iptables", "-A", "FIBRATUS_ISOLATE", "-p", "tcp", "--dport", "1514", "-j", "ACCEPT"],
            ["iptables", "-A", "FIBRATUS_ISOLATE", "-p", "tcp", "--dport", "1515", "-j", "ACCEPT"],
            ["iptables", "-A", "FIBRATUS_ISOLATE", "-j", "DROP"],
            ["iptables", "-I", "OUTPUT", "1", "-j", "FIBRATUS_ISOLATE"],
        ]
        return cmds
    return [
        ["iptables", "-D", "OUTPUT", "-j", "FIBRATUS_ISOLATE"],
        ["iptables", "-F", "FIBRATUS_ISOLATE"],
        ["iptables", "-X", "FIBRATUS_ISOLATE"],
    ]


def action_isolate(command: str, manager_ip: Optional[str], dry_run: bool) -> str:
    backend = "nft" if shutil.which("nft") else "iptables"
    cmds = build_isolation_commands(command, manager_ip, backend)
    if dry_run:
        return f"dry_run:isolate:{backend}:{command}:{len(cmds)}_cmds"
    for cmd in cmds:
        subprocess.run(cmd, capture_output=True, text=True, check=False)
    return f"isolated:{backend}:{command}"


def handle_payload(payload: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
    cmd = payload.get("command", "add")
    params = payload.get("parameters", {})
    alert = params.get("alert", {})
    extra_args = params.get("extra_args", [])
    rule_id = str(alert.get("rule", {}).get("id", ""))
    data = alert.get("data", {})
    event = data.get("event", {})
    proc = data.get("process", {})
    alert_params = data.get("params", {})

    try:
        pid = int(event.get("pid", 0))
    except (TypeError, ValueError):
        pid = 0
    proc_name = proc.get("name") or alert_params.get("comm")
    exe_path = proc.get("exe") or alert_params.get("path")
    manager_ip = alert.get("manager", {}).get("ip")

    results: List[str] = []
    if cmd == "add":
        results.append(action_kill(pid, proc_name, dry_run))
        results.append(action_quarantine(exe_path, dry_run))
        if "isolate" in extra_args:
            results.append(action_isolate("add", manager_ip, dry_run))
    elif cmd == "delete":
        if "isolate" in extra_args:
            results.append(action_isolate("delete", manager_ip, dry_run))
        else:
            results.append("noop:delete")

    record = {
        "integration": "fibratus-active-response",
        "command": cmd,
        "rule_id": rule_id,
        "pid": pid,
        "process": proc_name,
        "results": results,
    }
    log_action(record, dry_run=dry_run)
    return record


def main() -> int:
    dry_run = ("--dry-run" in sys.argv) or (os.environ.get("FIBRATUS_AR_DRY_RUN") == "1")
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    payload = json.loads(raw)
    handle_payload(payload, dry_run=dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
