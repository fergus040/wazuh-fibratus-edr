#!/usr/bin/env python3
"""Unit tests for edr-tray status evaluation and drawer formatting."""

import importlib.util
from pathlib import Path
import unittest

TRAY_PATH = Path(__file__).resolve().parent / "edr-tray.py"
SPEC = importlib.util.spec_from_file_location("edr_tray", TRAY_PATH)
edr_tray = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(edr_tray)
ServiceState = edr_tray.ServiceState


class TestEdrTrayStatus(unittest.TestCase):
    def test_all_three_running_returns_green_ok(self):
        states = [
            ServiceState("wazuh-agent", "Wazuh Agent", "active", "enabled"),
            ServiceState("fibratus-rs", "Fibratus EDR", "active", "enabled"),
            ServiceState("clamav-daemon", "ClamAV Scanner", "active", "enabled"),
        ]
        self.assertEqual(edr_tray.evaluate_overall(states), ("ok", "Enabled"))

    def test_partial_running_returns_yellow_warn(self):
        states = [
            ServiceState("wazuh-agent", "Wazuh Agent", "active", "enabled"),
            ServiceState("fibratus-rs", "Fibratus EDR", "active", "enabled"),
            ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "enabled"),
        ]
        self.assertEqual(edr_tray.evaluate_overall(states), ("warn", "Enabled"))

        states_one = [
            ServiceState("wazuh-agent", "Wazuh Agent", "active", "enabled"),
            ServiceState("fibratus-rs", "Fibratus EDR", "failed", "enabled"),
            ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "enabled"),
        ]
        self.assertEqual(edr_tray.evaluate_overall(states_one), ("warn", "Enabled"))

    def test_all_down_while_enabled_returns_red_error(self):
        states = [
            ServiceState("wazuh-agent", "Wazuh Agent", "inactive", "enabled"),
            ServiceState("fibratus-rs", "Fibratus EDR", "failed", "enabled"),
            ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "enabled"),
        ]
        self.assertEqual(edr_tray.evaluate_overall(states), ("error", "Enabled"))

    def test_all_disabled_returns_disabled_icon_and_status(self):
        states = [
            ServiceState("wazuh-agent", "Wazuh Agent", "inactive", "disabled"),
            ServiceState("fibratus-rs", "Fibratus EDR", "inactive", "disabled"),
            ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "disabled"),
        ]
        self.assertEqual(edr_tray.evaluate_overall(states), ("disabled", "Disabled"))

    def test_service_line_formatting(self):
        st = ServiceState("fibratus-rs", "Fibratus EDR", "active", "enabled")
        self.assertEqual(
            edr_tray.format_service_line(st), "● Fibratus EDR — Running"
        )
        st_stopped = ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "enabled")
        self.assertEqual(
            edr_tray.format_service_line(st_stopped), "○ ClamAV Scanner — Stopped"
        )
        st_disabled = ServiceState("clamav-daemon", "ClamAV Scanner", "inactive", "disabled")
        self.assertEqual(
            edr_tray.format_service_line(st_disabled), "○ ClamAV Scanner — Disabled"
        )
        st_err = ServiceState("fibratus-rs", "Fibratus EDR", "failed", "enabled")
        self.assertEqual(edr_tray.human_status_label(st_err), "Error")

    def test_service_logo_svg_states(self):
        svg_run = edr_tray.build_service_logo_svg("wazuh-agent", "#00a9e0", "Running")
        self.assertIn("#00a9e0", svg_run)
        self.assertNotIn("<line ", svg_run)

        svg_stop = edr_tray.build_service_logo_svg("wazuh-agent", "#00a9e0", "Stopped")
        self.assertIn("#6b7280", svg_stop)
        self.assertNotIn("<line ", svg_stop)

        svg_dis = edr_tray.build_service_logo_svg("wazuh-agent", "#00a9e0", "Disabled")
        self.assertIn("#6b7280", svg_dis)
        self.assertIn("<line ", svg_dis)

    def test_get_services_returns_three_units(self):
        services = edr_tray.get_services()
        self.assertEqual(len(services), 3)
        self.assertEqual(services[0][0], "wazuh-agent")
        self.assertEqual(services[1][0], "fibratus-rs")
        self.assertIn(services[2][0], ("clamav-daemon", "clamd@scan"))

    def test_build_systemctl_command(self):
        cmd_no_pk = edr_tray.build_systemctl_command(
            "start", ["wazuh-agent", "fibratus-rs"], use_pkexec=False
        )
        self.assertEqual(cmd_no_pk, ["systemctl", "start", "wazuh-agent", "fibratus-rs"])

        cmd_stop = edr_tray.build_systemctl_command("stop", ["fibratus-rs"], use_pkexec=False)
        self.assertEqual(cmd_stop, ["systemctl", "stop", "fibratus-rs"])

        with self.assertRaises(ValueError):
            edr_tray.build_systemctl_command("enable", ["fibratus-rs"], use_pkexec=False)

        with self.assertRaises(ValueError):
            edr_tray.build_systemctl_command("start", [], use_pkexec=False)


if __name__ == "__main__":
    unittest.main()
