#!/usr/bin/env python3
"""
Unified Wazuh + Fibratus + ClamAV system tray status indicator for Pop!_OS / Linux.

Displays a single taskbar/tray icon summarizing the 3 EDR systemd services:
  - Green check (ok):       All 3 services active
  - Yellow caution (warn):  1 or 2 services active (< 3)
  - Red exclamation (error): 0 services active (all down)
  - Gray disabled (disabled): All 3 services disabled

Clicking the icon opens a drawer showing:
  1. Agent Status: Enabled | Disabled
  2. Individual status for Wazuh Agent, Fibratus EDR, and ClamAV Scanner
     (each with Start / Stop / Restart submenu controls)
  3. Start All Services / Stop All Services
"""

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from typing import List, Tuple


def detect_clamav_unit() -> str:
    """Returns the distro-appropriate ClamAV daemon unit (`clamav-daemon` or `clamd@scan`)."""
    for candidate in ("clamav-daemon", "clamd@scan"):
        try:
            res = subprocess.run(
                ["systemctl", "list-unit-files", f"{candidate}.service"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if candidate in res.stdout:
                return candidate
        except Exception:
            pass
    return "clamav-daemon"


def get_services() -> List[Tuple[str, str]]:
    return [
        ("wazuh-agent", "Wazuh Agent"),
        ("fibratus-rs", "Fibratus EDR"),
        (detect_clamav_unit(), "ClamAV Scanner"),
    ]


SERVICES: List[Tuple[str, str]] = [
    ("wazuh-agent", "Wazuh Agent"),
    ("fibratus-rs", "Fibratus EDR"),
    ("clamav-daemon", "ClamAV Scanner"),
]

VALID_ACTIONS = ("start", "stop", "restart")


@dataclass(frozen=True)
class ServiceState:
    unit: str
    label: str
    active: str   # e.g. "active", "inactive", "failed", "unknown"
    enabled: str  # e.g. "enabled", "disabled", "masked", "unknown"

    @property
    def is_running(self) -> bool:
        return self.active == "active"

    @property
    def is_disabled(self) -> bool:
        return self.enabled in ("disabled", "masked", "static", "unknown")


def query_systemd(unit: str) -> Tuple[str, str]:
    """Queries `systemctl is-active` and `systemctl is-enabled` for a unit."""
    def _run(args: List[str]) -> str:
        try:
            res = subprocess.run(
                args, capture_output=True, text=True, timeout=2, check=False
            )
            out = res.stdout.strip()
            return out if out else "unknown"
        except Exception:
            return "unknown"

    active = _run(["systemctl", "is-active", unit])
    enabled = _run(["systemctl", "is-enabled", unit])
    return active, enabled


def build_systemctl_command(action: str, units: List[str], use_pkexec: bool = True) -> List[str]:
    """Builds a safe `systemctl <action> <units...>` command (prefixed with `pkexec` if non-root)."""
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported systemctl action: {action}")
    if not units:
        raise ValueError("At least one unit must be specified")
    cmd = ["systemctl", action, *units]
    if use_pkexec and shutil.which("pkexec"):
        return ["pkexec", *cmd]
    return cmd


def evaluate_overall(states: List[ServiceState]) -> Tuple[str, str]:
    """
    Returns `(icon_key, agent_status_text)` where `icon_key` is one of:
      'ok', 'warn', 'error', 'disabled'
    and `agent_status_text` is 'Enabled' or 'Disabled'.
    """
    all_disabled = all(s.is_disabled for s in states)
    if all_disabled:
        return "disabled", "Disabled"

    running_count = sum(1 for s in states if s.is_running)
    if running_count == len(states):
        return "ok", "Enabled"
    if running_count >= 1:
        return "warn", "Enabled"
    return "error", "Enabled"


def format_service_line(state: ServiceState) -> str:
    glyph = "●" if state.is_running else "○"
    return f"{glyph} {state.label}: {state.active} ({state.enabled})"


def run_tray() -> int:
    import gi
    import os

    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3, GLib, Gtk

    icons_dir = Path(__file__).resolve().parent / "icons"
    if not icons_dir.is_dir():
        icons_dir = Path("/usr/local/share/fibratus-tray/icons")

    indicator = AyatanaAppIndicator3.Indicator.new(
        "wazuh-fibratus-edr",
        str(icons_dir / "edr-status-disabled.svg"),
        AyatanaAppIndicator3.IndicatorCategory.APPLICATION_STATUS,
    )
    indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
    indicator.set_icon_theme_path(str(icons_dir))

    menu = Gtk.Menu()
    agent_item = Gtk.MenuItem(label="Agent Status: Checking...")
    agent_item.set_sensitive(False)
    menu.append(agent_item)
    menu.append(Gtk.SeparatorMenuItem())

    services = get_services()
    service_items = {}
    service_controls = {}

    def run_service_action(action: str, units: List[str]) -> None:
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        cmd = build_systemctl_command(action, units, use_pkexec=not is_root)

        def _worker() -> None:
            subprocess.run(cmd, capture_output=True, text=True, check=False)
            GLib.idle_add(update_status)

        threading.Thread(target=_worker, daemon=True).start()

    for unit, label in services:
        item = Gtk.MenuItem(label=f"○ {label}: checking...")
        sub = Gtk.Menu()
        start_mi = Gtk.MenuItem(label=f"Start {label}")
        stop_mi = Gtk.MenuItem(label=f"Stop {label}")
        restart_mi = Gtk.MenuItem(label=f"Restart {label}")
        start_mi.connect("activate", lambda _w, u=unit: run_service_action("start", [u]))
        stop_mi.connect("activate", lambda _w, u=unit: run_service_action("stop", [u]))
        restart_mi.connect("activate", lambda _w, u=unit: run_service_action("restart", [u]))
        sub.append(start_mi)
        sub.append(stop_mi)
        sub.append(restart_mi)
        item.set_submenu(sub)
        menu.append(item)
        service_items[unit] = item
        service_controls[unit] = (start_mi, stop_mi)

    menu.append(Gtk.SeparatorMenuItem())

    all_units = [u for u, _ in services]
    start_all_item = Gtk.MenuItem(label="Start All Services")
    stop_all_item = Gtk.MenuItem(label="Stop All Services")
    refresh_item = Gtk.MenuItem(label="Refresh Status")
    quit_item = Gtk.MenuItem(label="Quit Tray")

    start_all_item.connect("activate", lambda *_: run_service_action("start", all_units))
    stop_all_item.connect("activate", lambda *_: run_service_action("stop", all_units))

    menu.append(start_all_item)
    menu.append(stop_all_item)
    menu.append(Gtk.SeparatorMenuItem())
    menu.append(refresh_item)
    menu.append(quit_item)
    menu.show_all()
    indicator.set_menu(menu)

    def update_status(*_args) -> bool:
        states: List[ServiceState] = []
        for unit, label in services:
            active, enabled = query_systemd(unit)
            st = ServiceState(unit=unit, label=label, active=active, enabled=enabled)
            states.append(st)
            service_items[unit].set_label(format_service_line(st))
            start_mi, stop_mi = service_controls[unit]
            start_mi.set_sensitive(not st.is_running)
            stop_mi.set_sensitive(st.is_running)

        icon_key, agent_status = evaluate_overall(states)
        agent_item.set_label(f"Agent Status: {agent_status}")
        indicator.set_icon_full(f"edr-status-{icon_key}", f"EDR Status: {icon_key}")
        return True

    refresh_item.connect("activate", update_status)
    quit_item.connect("activate", lambda *_: Gtk.main_quit())

    update_status()
    GLib.timeout_add_seconds(5, update_status)
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(run_tray())
