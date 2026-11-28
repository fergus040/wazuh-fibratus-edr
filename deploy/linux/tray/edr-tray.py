#!/usr/bin/env python3
"""
Unified Wazuh + Fibratus + ClamAV system tray & pop-out status panel for Linux.

Tray Icon States:
  - Green check (ok):        All 3 services running
  - Yellow caution (warn):   1 or 2 services running (< 3)
  - Red exclamation (error): 0 services running (all down while enabled)
  - Gray disabled (disabled): All 3 services disabled

Service Logo States (in the pop-out Status Panel):
  - Colored logo:                  Running
  - Greyed-out logo:               Stopped
  - Greyed-out + strikethrough:    Disabled (icon only; label remains plain 'Disabled')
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


def get_services() -> List[Tuple[str, str, str, str]]:
    """Returns `(unit, display_name, subtitle, brand_hex)` for the 3 monitored services."""
    return [
        ("wazuh-agent", "Wazuh Agent", "SIEM & Log Collector", "#00a9e0"),
        ("fibratus-rs", "Fibratus EDR", "eBPF Kernel Telemetry", "#8b5cf6"),
        (detect_clamav_unit(), "ClamAV Scanner", "Antivirus Engine", "#ef4444"),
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
    active: str   # "active", "inactive", "failed", "unknown"
    enabled: str  # "enabled", "disabled", "masked", "unknown"

    @property
    def is_running(self) -> bool:
        return self.active == "active"

    @property
    def is_disabled(self) -> bool:
        return self.enabled in ("disabled", "masked", "static", "unknown")


def human_status_label(state: ServiceState) -> str:
    """Maps raw systemd active/enabled states to clear human-readable labels."""
    if state.active == "failed":
        return "Error"
    if state.is_running:
        return "Running"
    if state.is_disabled:
        return "Disabled"
    return "Stopped"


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

    return _run(["systemctl", "is-active", unit]), _run(["systemctl", "is-enabled", unit])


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
    if all(s.is_disabled for s in states):
        return "disabled", "Disabled"

    running_count = sum(1 for s in states if s.is_running)
    if running_count == len(states):
        return "ok", "Enabled"
    if running_count >= 1:
        return "warn", "Enabled"
    return "error", "Enabled"


def format_service_line(state: ServiceState) -> str:
    glyph = "●" if state.is_running else "○"
    return f"{glyph} {state.label} — {human_status_label(state)}"


def build_service_logo_svg(unit: str, brand_hex: str, status_label: str) -> str:
    """Returns an SVG string: colored if Running, greyed if Stopped, greyed+strikethrough if Disabled."""
    is_running = status_label == "Running"
    is_disabled = status_label == "Disabled"
    fill = brand_hex if is_running else "#6b7280"
    opacity = "1" if is_running else "0.55"

    if unit == "wazuh-agent":
        body = (
            f'<path d="M12 2L4 5.5v6.2c0 5.1 3.4 9.7 8 11.3 4.6-1.6 8-6.2 8-11.3V5.5L12 2z" '
            f'fill="{fill}" opacity="{opacity}"/>'
            f'<path d="M7.5 9l1.8 6.5h1.5l1.2-4.2 1.2 4.2h1.5L16.5 9h-1.6l-1 4.2L12.7 9h-1.4l-1.2 4.2-1-4.2H7.5z" fill="#fff"/>'
        )
    elif unit == "fibratus-rs":
        body = (
            f'<rect x="2" y="2" width="20" height="20" rx="6" fill="{fill}" opacity="{opacity}"/>'
            f'<path d="M12.5 5.5c2.2 2.4 3.5 4.6 3.5 7a4 4 0 11-8 0c0-1.6.7-3.1 1.8-4.5.2 1.1.8 1.9 1.6 2.2-.3-1.6.1-3.2 1.1-4.7z" fill="#fff"/>'
        )
    else:
        body = (
            f'<circle cx="12" cy="12" r="10" fill="{fill}" opacity="{opacity}"/>'
            f'<path d="M12 6.5a5.5 5.5 0 104.8 8.1l-1.9-1a3.3 3.3 0 110-3.2l1.9-1A5.5 5.5 0 0012 6.5z" fill="#fff"/>'
        )

    strike = (
        '<line x1="3" y1="21" x2="21" y2="3" stroke="#ef4444" stroke-width="2.4" stroke-linecap="round"/>'
        if is_disabled
        else ""
    )
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="32" height="32">{body}{strike}</svg>'


def run_tray() -> int:
    import os
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3, Gdk, GdkPixbuf, GLib, Gtk

    icons_dir = Path(__file__).resolve().parent / "icons"
    if not icons_dir.is_dir():
        icons_dir = Path("/usr/local/share/fibratus-tray/icons")

    css = b"""
    window.edr-panel { background-color: #18181b; color: #f4f4f5; }
    .edr-card { background-color: #27272a; border-radius: 10px; padding: 10px 14px; border: 1px solid #3f3f46; }
    .edr-title { font-weight: 700; font-size: 14px; color: #fafafa; }
    .edr-sub { font-size: 12px; color: #a1a1aa; }
    .edr-status-running { color: #22c55e; font-weight: 600; font-size: 12px; }
    .edr-status-stopped { color: #eab308; font-weight: 600; font-size: 12px; }
    .edr-status-error { color: #ef4444; font-weight: 600; font-size: 12px; }
    .edr-status-disabled { color: #a1a1aa; font-weight: 600; font-size: 12px; }
    button.edr-btn { background: #3f3f46; color: #fafafa; border: 1px solid #52525b; border-radius: 6px; padding: 4px 10px; font-size: 12px; }
    button.edr-btn:hover { background: #52525b; }
    """
    provider = Gtk.CssProvider()
    provider.load_from_data(css)
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )

    def svg_to_pixbuf(svg_text: str) -> GdkPixbuf.Pixbuf:
        loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
        loader.write(svg_text.encode("utf-8"))
        loader.close()
        return loader.get_pixbuf()

    indicator = AyatanaAppIndicator3.Indicator.new(
        "wazuh-fibratus-edr",
        str(icons_dir / "edr-status-disabled.svg"),
        AyatanaAppIndicator3.IndicatorCategory.APPLICATION_STATUS,
    )
    indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
    indicator.set_icon_theme_path(str(icons_dir))

    services = get_services()
    all_units = [u for u, _, _, _ in services]

    def run_service_action(action: str, units: List[str]) -> None:
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        cmd = build_systemctl_command(action, units, use_pkexec=not is_root)

        def _worker() -> None:
            subprocess.run(cmd, capture_output=True, text=True, check=False)
            GLib.idle_add(update_status)

        threading.Thread(target=_worker, daemon=True).start()

    # Modern Pop-Out Status Panel Window
    panel = Gtk.Window(title="Wazuh + Fibratus EDR")
    panel.get_style_context().add_class("edr-panel")
    panel.set_default_size(430, -1)
    panel.set_resizable(False)
    panel.set_position(Gtk.WindowPosition.CENTER)
    panel.connect("delete-event", lambda w, _e: (w.hide(), True)[1])

    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    outer.set_margin_top(14)
    outer.set_margin_bottom(14)
    outer.set_margin_start(14)
    outer.set_margin_end(14)
    panel.add(outer)

    header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    header_labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
    panel_agent_lbl = Gtk.Label(label="Agent Status: Checking...")
    panel_agent_lbl.set_xalign(0)
    panel_agent_lbl.get_style_context().add_class("edr-title")
    panel_sub_lbl = Gtk.Label(label="Checking services...")
    panel_sub_lbl.set_xalign(0)
    panel_sub_lbl.get_style_context().add_class("edr-sub")
    header_labels.pack_start(panel_agent_lbl, False, False, 0)
    header_labels.pack_start(panel_sub_lbl, False, False, 0)
    header_box.pack_start(header_labels, True, True, 0)

    btn_start_all = Gtk.Button(label="Start All")
    btn_stop_all = Gtk.Button(label="Stop All")
    btn_start_all.get_style_context().add_class("edr-btn")
    btn_stop_all.get_style_context().add_class("edr-btn")
    btn_start_all.connect("clicked", lambda *_: run_service_action("start", all_units))
    btn_stop_all.connect("clicked", lambda *_: run_service_action("stop", all_units))
    header_box.pack_end(btn_stop_all, False, False, 0)
    header_box.pack_end(btn_start_all, False, False, 0)
    outer.pack_start(header_box, False, False, 0)

    panel_rows = {}
    for unit, label, subtitle, brand_hex in services:
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        card.get_style_context().add_class("edr-card")

        img = Gtk.Image.new_from_pixbuf(svg_to_pixbuf(build_service_logo_svg(unit, brand_hex, "Stopped")))
        card.pack_start(img, False, False, 0)

        info_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        top_line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        name_lbl = Gtk.Label(label=label)
        name_lbl.get_style_context().add_class("edr-title")
        status_lbl = Gtk.Label(label="Stopped")
        status_lbl.get_style_context().add_class("edr-status-stopped")
        top_line.pack_start(name_lbl, False, False, 0)
        top_line.pack_start(status_lbl, False, False, 0)

        sub_lbl = Gtk.Label(label=subtitle)
        sub_lbl.set_xalign(0)
        sub_lbl.get_style_context().add_class("edr-sub")
        info_box.pack_start(top_line, False, False, 0)
        info_box.pack_start(sub_lbl, False, False, 0)
        card.pack_start(info_box, True, True, 0)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        b_start = Gtk.Button(label="Start")
        b_stop = Gtk.Button(label="Stop")
        b_restart = Gtk.Button(label="Restart")
        for b in (b_start, b_stop, b_restart):
            b.get_style_context().add_class("edr-btn")
        b_start.connect("clicked", lambda _w, u=unit: run_service_action("start", [u]))
        b_stop.connect("clicked", lambda _w, u=unit: run_service_action("stop", [u]))
        b_restart.connect("clicked", lambda _w, u=unit: run_service_action("restart", [u]))
        btn_box.pack_start(b_start, False, False, 0)
        btn_box.pack_start(b_stop, False, False, 0)
        btn_box.pack_start(b_restart, False, False, 0)
        card.pack_end(btn_box, False, False, 0)

        outer.pack_start(card, False, False, 0)
        panel_rows[unit] = (img, status_lbl, b_start, b_stop, brand_hex)

    # Compact Tray Menu
    menu = Gtk.Menu()
    agent_item = Gtk.MenuItem(label="Agent Status: Checking...")
    agent_item.set_sensitive(False)
    open_panel_item = Gtk.MenuItem(label="Open Status Panel...")
    open_panel_item.connect("activate", lambda *_: (panel.show_all(), panel.present()))

    menu.append(agent_item)
    menu.append(open_panel_item)
    menu.append(Gtk.SeparatorMenuItem())

    service_items = {}
    service_controls = {}
    for unit, label, _sub, _hex in services:
        item = Gtk.MenuItem(label=f"○ {label} — Checking")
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
        for unit, label, _sub, _hex in services:
            active, enabled = query_systemd(unit)
            st = ServiceState(unit=unit, label=label, active=active, enabled=enabled)
            states.append(st)
            h_label = human_status_label(st)

            # Update tray menu
            service_items[unit].set_label(format_service_line(st))
            start_mi, stop_mi = service_controls[unit]
            start_mi.set_sensitive(not st.is_running)
            stop_mi.set_sensitive(st.is_running)

            # Update pop-out panel card & service SVG logo
            img, status_lbl, b_start, b_stop, brand_hex = panel_rows[unit]
            img.set_from_pixbuf(svg_to_pixbuf(build_service_logo_svg(unit, brand_hex, h_label)))
            status_lbl.set_text(h_label)
            ctx = status_lbl.get_style_context()
            for cls in ("edr-status-running", "edr-status-stopped", "edr-status-error", "edr-status-disabled"):
                ctx.remove_class(cls)
            ctx.add_class(f"edr-status-{h_label.lower()}")
            b_start.set_sensitive(not st.is_running)
            b_stop.set_sensitive(st.is_running)

        icon_key, agent_status = evaluate_overall(states)
        running_count = sum(1 for s in states if s.is_running)
        agent_item.set_label(f"Agent Status: {agent_status} ({running_count}/{len(states)} Running)")
        panel_agent_lbl.set_text(f"Agent Status: {agent_status}")
        panel_sub_lbl.set_text(
            "All services disabled"
            if agent_status == "Disabled"
            else f"{running_count} of {len(states)} services running"
        )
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
