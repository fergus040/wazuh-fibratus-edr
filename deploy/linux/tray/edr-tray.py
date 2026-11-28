#!/usr/bin/env python3
"""
Unified Wazuh + Fibratus + ClamAV system tray & borderless pop-out status panel for Linux.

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
    """
    Queries systemd unit `ActiveState` and `UnitFileState` over D-Bus (zero process spawn),
    falling back to `systemctl` only if D-Bus is unavailable.
    """
    try:
        from gi.repository import Gio, GLib

        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        unit_name = f"{unit}.service" if not unit.endswith(".service") else unit
        mgr = Gio.DBusProxy.new_sync(
            bus,
            Gio.DBusProxyFlags.NONE,
            None,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            None,
        )
        enabled = mgr.call_sync(
            "GetUnitFileState",
            GLib.Variant("(s)", (unit_name,)),
            Gio.DBusCallFlags.NONE,
            1000,
            None,
        ).unpack()[0]
        try:
            unit_path = mgr.call_sync(
                "GetUnit",
                GLib.Variant("(s)", (unit_name,)),
                Gio.DBusCallFlags.NONE,
                1000,
                None,
            ).unpack()[0]
            unit_proxy = Gio.DBusProxy.new_sync(
                bus,
                Gio.DBusProxyFlags.NONE,
                None,
                "org.freedesktop.systemd1",
                unit_path,
                "org.freedesktop.systemd1.Unit",
                None,
            )
            active_var = unit_proxy.get_cached_property("ActiveState")
            active = active_var.unpack() if active_var else "inactive"
        except Exception:
            active = "inactive"
        return active, enabled
    except Exception:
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


def is_dark_theme_enabled() -> bool:
    """Detects desktop dark mode preference via gsettings or GTK settings."""
    try:
        res = subprocess.run(
            ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
            capture_output=True,
            text=True,
            timeout=1,
            check=False,
        )
        if "prefer-dark" in res.stdout:
            return True
        if "prefer-light" in res.stdout or "default" in res.stdout:
            return False
    except Exception:
        pass
    return True


def run_tray() -> int:
    import os
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3, Gdk, GdkPixbuf, GLib, Gtk

    icons_dir = Path(__file__).resolve().parent / "icons"
    if not icons_dir.is_dir():
        icons_dir = Path("/usr/local/share/fibratus-tray/icons")

    dark = is_dark_theme_enabled()
    if dark:
        bg, fg, muted, border, btn_bg, btn_hover, btn_border = (
            "#18181b", "#f4f4f5", "#a1a1aa", "#2e2e32", "#27272a", "#3f3f46", "#3f3f46"
        )
    else:
        bg, fg, muted, border, btn_bg, btn_hover, btn_border = (
            "#ffffff", "#18181b", "#71717a", "#e4e4e7", "#f4f4f5", "#e4e4e7", "#d4d4d8"
        )

    css = f"""
    window.edr-panel {{
        background-color: {bg};
        color: {fg};
        border: 1px solid {btn_border};
    }}
    .edr-divider {{ background-color: {border}; min-height: 1px; }}
    .edr-title {{ font-weight: 700; font-size: 13px; color: {fg}; }}
    .edr-sub {{ font-size: 11px; color: {muted}; }}
    .edr-status-running {{ color: #16a34a; font-weight: 600; font-size: 12px; }}
    .edr-status-stopped {{ color: #ca8a04; font-weight: 600; font-size: 12px; }}
    .edr-status-error {{ color: #ef4444; font-weight: 600; font-size: 12px; }}
    .edr-status-disabled {{ color: {muted}; font-weight: 600; font-size: 12px; }}
    button.edr-btn {{
        background: {btn_bg};
        color: {fg};
        border: 1px solid {btn_border};
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 12px;
        box-shadow: none;
    }}
    button.edr-btn:hover {{ background: {btn_hover}; }}
    button.edr-btn:disabled {{ opacity: 0.4; }}
    """.encode("utf-8")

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

    # Borderless Pop-Out Status Panel (no mismatched titlebar, clean 1px dividers)
    panel = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
    panel.set_decorated(False)
    panel.set_skip_taskbar_hint(True)
    panel.set_keep_above(True)
    panel.set_resizable(False)
    panel.get_style_context().add_class("edr-panel")
    panel.set_default_size(430, -1)
    panel.connect("delete-event", lambda w, _e: (w.hide(), True)[1])
    panel.connect("focus-out-event", lambda w, _e: (w.hide(), False)[1])

    def show_panel_near_tray(*_args) -> None:
        if panel.get_visible():
            panel.hide()
            return
        display = Gdk.Display.get_default()
        mon = display.get_primary_monitor() or display.get_monitor(0)
        if mon:
            wa = mon.get_workarea()
            panel.move(wa.x + wa.width - 446, wa.y + 8)
        panel.show_all()
        panel.present()

    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
    panel.add(outer)

    def add_divider() -> None:
        sep = Gtk.Box()
        sep.get_style_context().add_class("edr-divider")
        outer.pack_start(sep, False, False, 0)

    # Header
    header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    header_box.set_margin_top(12)
    header_box.set_margin_bottom(12)
    header_box.set_margin_start(14)
    header_box.set_margin_end(14)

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
        add_divider()
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        row.set_margin_top(10)
        row.set_margin_bottom(10)
        row.set_margin_start(14)
        row.set_margin_end(14)

        img = Gtk.Image.new_from_pixbuf(svg_to_pixbuf(build_service_logo_svg(unit, brand_hex, "Stopped")))
        row.pack_start(img, False, False, 0)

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
        row.pack_start(info_box, True, True, 0)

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
        row.pack_end(btn_box, False, False, 0)

        outer.pack_start(row, False, False, 0)
        panel_rows[unit] = (img, status_lbl, b_start, b_stop, brand_hex)

    add_divider()
    footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    footer.set_margin_top(8)
    footer.set_margin_bottom(10)
    footer.set_margin_start(14)
    footer.set_margin_end(14)
    foot_lbl = Gtk.Label(label="Auto-refreshes every 5s")
    foot_lbl.get_style_context().add_class("edr-sub")
    btn_close = Gtk.Button(label="Close")
    btn_quit = Gtk.Button(label="Quit Tray")
    btn_close.get_style_context().add_class("edr-btn")
    btn_quit.get_style_context().add_class("edr-btn")
    btn_close.connect("clicked", lambda *_: panel.hide())
    btn_quit.connect("clicked", lambda *_: Gtk.main_quit())
    footer.pack_start(foot_lbl, True, True, 0)
    footer.pack_end(btn_quit, False, False, 0)
    footer.pack_end(btn_close, False, False, 0)
    foot_lbl.set_xalign(0)
    outer.pack_start(footer, False, False, 0)

    # Minimal Tray Menu (pops out Status Panel directly)
    menu = Gtk.Menu()
    open_panel_item = Gtk.MenuItem(label="Open Status Panel")
    open_panel_item.connect("activate", show_panel_near_tray)
    agent_item = Gtk.MenuItem(label="Agent Status: Checking...")
    agent_item.set_sensitive(False)
    quit_item = Gtk.MenuItem(label="Quit Tray")
    quit_item.connect("activate", lambda *_: Gtk.main_quit())

    menu.append(open_panel_item)
    menu.append(agent_item)
    menu.append(Gtk.SeparatorMenuItem())
    menu.append(quit_item)
    menu.show_all()
    indicator.set_menu(menu)
    indicator.set_secondary_activate_target(open_panel_item)

    def update_status(*_args) -> bool:
        states: List[ServiceState] = []
        for unit, label, _sub, _hex in services:
            active, enabled = query_systemd(unit)
            st = ServiceState(unit=unit, label=label, active=active, enabled=enabled)
            states.append(st)
            h_label = human_status_label(st)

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

    update_status()
    GLib.timeout_add_seconds(5, update_status)
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(run_tray())
