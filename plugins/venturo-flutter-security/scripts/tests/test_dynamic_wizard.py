"""Regression tests for the handoff and coverage gates, without a device or network."""

from contextlib import redirect_stdout
from io import StringIO
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
from scanner import dynamic_wizard as wizard


ANCHOR = Path(wizard.__file__).resolve().parents[1] / "dynamic_scan.py"
SCOPE = "staging.example.test"
RECORD = {"url": f"https://{SCOPE}/sample", "status_code": 200, "has_auth": False}


class DynamicWizardTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        patcher = patch.object(wizard, "default_output_root", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.report = self.root / "adapter-run" / "report.json"
        self.report.parent.mkdir()
        self.report.write_text(json.dumps({
            "platform": "ios",
            "package_name": "test.example.demo",
            "app_name": "Demo",
            "discovered_urls": [RECORD["url"]],
        }), encoding="utf-8")

    def run_wizard(self, answers, recorder=None, prior=None):
        remaining = iter(answers)
        output = StringIO()

        def prompt(message):
            self.assertNotRegex(message, r"(?i)(token|cookie)")
            return next(remaining)

        def tools(name):
            return "/mock/mitmdump" if name == "mitmdump" and recorder else None

        with (
            patch.object(wizard, "find_executable", side_effect=tools),
            patch.object(wizard, "_get_lan_ip", return_value="127.0.0.1"),
            patch.object(wizard, "is_port_in_use", return_value=False),
            patch.object(wizard, "latest_traffic", return_value=prior),
            patch.object(wizard, "_capture_live_session", side_effect=recorder) as capture,
            patch.object(wizard, "run_dynamic_scan", side_effect=StopBeforeScan) as scan,
            redirect_stdout(output),
        ):
            try:
                exit_code = wizard.run_dynamic_wizard(ANCHOR, prompt_fn=prompt)
            except StopBeforeScan:
                exit_code = None
        return exit_code, output.getvalue(), capture, scan

    def test_static_adapter_report_is_selectable(self):
        self.assertEqual(wizard.discover_static_reports(ANCHOR)[0]["json_path"], self.report)

    def test_unavailable_recorder_stops_before_scan(self):
        code, output, capture, scan = self.run_wizard(["1", "", SCOPE])
        self.assertEqual(code, 1)
        self.assertIn("belum siap", output)
        capture.assert_not_called()
        scan.assert_not_called()

    def test_device_ipa_is_not_installed_on_simulator(self):
        ipa = self.root / "device.ipa"
        ipa.touch()
        data = json.loads(self.report.read_text(encoding="utf-8"))
        data["target_path"] = str(ipa)
        self.report.write_text(json.dumps(data), encoding="utf-8")
        answers = iter(["1", "", SCOPE, ""])
        output = StringIO()
        with (
            patch.object(wizard, "find_executable", return_value="/mock/xcrun"),
            patch.object(wizard, "run_cmd", return_value=(0, "Booted", "")) as run_cmd,
            patch.object(wizard, "_wait_for_ios_simulator_boot", return_value=True),
            patch.object(wizard, "_get_ios_app_container", return_value=(1, "", "missing")),
            patch.object(wizard, "run_dynamic_scan") as scan,
            redirect_stdout(output),
        ):
            code = wizard.run_dynamic_wizard(ANCHOR, prompt_fn=lambda _: next(answers))
        self.assertEqual(code, 1)
        self.assertIn("belum siap di Simulator", output.getvalue())
        self.assertTrue(all("install" not in call.args[0] for call in run_cmd.call_args_list))
        scan.assert_not_called()

    def test_invalid_and_out_of_scope_records_do_not_count(self):
        def capture(**kwargs):
            kwargs["out_jsonl"].write_text(
                '[]\ninvalid\n{"url":"https://[invalid"}\n{"url":"https://other.example.test/"}\n',
                encoding="utf-8",
            )
            return 0, None, None

        code, output, _, scan = self.run_wizard(["1", "", SCOPE], capture)
        self.assertEqual(code, 1)
        self.assertIn("Belum ada request baru", output)
        scan.assert_not_called()

    def test_appending_without_new_traffic_stops_before_scan(self):
        prior = self.root / "previous.jsonl"
        prior.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
        code, output, _, scan = self.run_wizard(
            ["1", "", SCOPE, "2"], lambda **_: (0, None, None), prior
        )
        self.assertEqual(code, 1)
        self.assertIn("Belum ada request baru", output)
        scan.assert_not_called()

    def test_capture_without_login_is_reported_as_limited(self):
        def capture(**kwargs):
            kwargs["out_jsonl"].write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
            return 0, None, None

        code, output, _, scan = self.run_wizard(["1", "", SCOPE], capture)
        self.assertIsNone(code)
        self.assertIn("Cakupan terbatas", output)
        self.assertEqual(scan.call_args.kwargs["static_report_json"], self.report)


class StopBeforeScan(Exception):
    """Stop the test at the boundary to the scan engine."""
