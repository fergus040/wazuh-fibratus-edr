#!/usr/bin/env python3
"""
Event-triggered YARA scanner for Wazuh Active Response on Linux.

Installed to: /var/ossec/active-response/bin/fibratus-yara-scan
Triggered by rules: 100553 (LoadImage from /tmp or /dev/shm), 100555 (MemfdCreate), 100556 (ProcessVmWrite).

Scans the dropped executable/library (`data.process.exe` or `data.params.path`)
and/or live process (`/proc/<pid>/exe`) using `yara`, logging structured JSON
matches to /var/ossec/logs/active-responses.log for Wazuh Rule 100580.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional

LOG_PATH = Path("/var/ossec/logs/active-responses.log")
DEFAULT_RULES_DIR = Path("/etc/fibratus-wazuh/yara")


def log_result(record: Dict[str, Any], dry_run: bool = False) -> None:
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


def select_scan_targets(data: Dict[str, Any]) -> List[str]:
    targets: List[str] = []
    proc = data.get("process", {})
    params = data.get("params", {})
    event = data.get("event", {})

    for candidate in (params.get("path"), proc.get("exe")):
        if isinstance(candidate, str) and candidate.startswith("/") and candidate not in targets:
            targets.append(candidate)

    try:
        pid = int(event.get("pid", 0))
    except (TypeError, ValueError):
        pid = 0
    if pid > 1:
        proc_exe = f"/proc/{pid}/exe"
        if proc_exe not in targets:
            targets.append(proc_exe)
    return targets


def run_yara(rules_dir: Path, target: str, dry_run: bool = False) -> List[str]:
    if dry_run:
        return []
    yara_bin = shutil.which("yara")
    if not yara_bin or not rules_dir.is_dir() or not Path(target).exists():
        return []
    yar_files = sorted(rules_dir.glob("*.yar")) + sorted(rules_dir.glob("*.yara"))
    matches: List[str] = []
    for rf in yar_files:
        try:
            res = subprocess.run(
                [yara_bin, "-w", str(rf), target],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in res.stdout.splitlines():
                parts = line.strip().split(" ", 1)
                if parts and parts[0]:
                    matches.append(parts[0])
        except Exception:
            continue
    return matches


def handle_payload(
    payload: Dict[str, Any],
    rules_dir: Optional[Path] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    rdir = rules_dir or DEFAULT_RULES_DIR
    params = payload.get("parameters", {})
    alert = params.get("alert", {})
    data = alert.get("data", {})
    try:
        pid = int(data.get("event", {}).get("pid", 0))
    except (TypeError, ValueError):
        pid = 0

    targets = select_scan_targets(data)
    all_matches: List[str] = []
    matched_target = ""

    for t in targets:
        hits = run_yara(rdir, t, dry_run=dry_run)
        if hits:
            all_matches.extend(hits)
            matched_target = t
            break

    record = {
        "integration": "fibratus-yara",
        "matched": "true" if all_matches else "false",
        "yara_rule": ",".join(all_matches) if all_matches else "none",
        "target": matched_target or (targets[0] if targets else ""),
        "pid": pid,
        "targets_checked": targets,
    }
    log_result(record, dry_run=dry_run)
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
