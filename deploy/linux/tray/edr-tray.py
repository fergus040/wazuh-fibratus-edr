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
"""

from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys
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
    for unit, label in services:
        item = Gtk.MenuItem(label=f"○ {label}: checking...")
        item.set_sensitive(False)
        menu.append(item)
        service_items[unit] = item

    menu.append(Gtk.SeparatorMenuItem())

    refresh_item = Gtk.MenuItem(label="Refresh Status")
    quit_item = Gtk.MenuItem(label="Quit Tray")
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
