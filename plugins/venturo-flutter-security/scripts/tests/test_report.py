"""Check that the adapter only links report files from the selected session."""

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


SPEC = importlib.util.spec_from_file_location(
    "flutter_security_report", Path(__file__).resolve().parents[1] / "report.py"
)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)


class ReportArtifactsTests(unittest.TestCase):
    def test_standalone_report_links_existing_formats(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "Report Name.json"
            path.write_text(json.dumps({
                "severity_counts": dict.fromkeys(report.LEVELS, 0),
                "findings": [],
            }), encoding="utf-8")
            path.with_suffix(".html").touch()

            result = report.summarize(path, analyze=True)

            self.assertEqual(result["artifacts"], {
                "findings_json": str(path.resolve()),
                "findings_html": str(path.with_suffix(".html").resolve()),
            })

    def test_manifest_does_not_link_evidence_or_paths_outside_session(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            session = root / "session"
            session.mkdir()
            result_path = session / "Report.json"
            result_path.write_text(json.dumps({
                "severity_counts": dict.fromkeys(report.LEVELS, 0),
                "findings": [],
                "platform": "dynamic-ios",
                "metadata": {"dynamic_stats": {"captured_requests": 2}},
            }), encoding="utf-8")
            (session / "Summary.pdf").touch()
            (session / "evidence.jsonl").touch()
            (root / "Outside.html").touch()
            manifest = session / "manifest.json"
            manifest.write_text(json.dumps({"files": {
                "findings_json": "Report.json",
                "summary_pdf": "Summary.pdf",
                "findings_html": "../Outside.html",
                "runtime_log": "evidence.jsonl",
            }}), encoding="utf-8")

            result = report.summarize(manifest, analyze=True)

            self.assertEqual(result["captured_requests"], 2)
            self.assertEqual(result["artifacts"], {
                "findings_json": str(result_path.resolve()),
                "summary_pdf": str((session / "Summary.pdf").resolve()),
                "manifest": str(manifest.resolve()),
            })


class LiveAndroidAuditTests(unittest.TestCase):
    def test_waits_for_user_before_auditing_captured_logs(self):
        from subprocess import CompletedProcess
        from unittest.mock import Mock, patch

        recorder = Mock()
        recorder.poll.return_value = None

        def start_recorder(command, *, stdout, **kwargs):
            self.assertEqual(command, ["/mock/adb", "-s", "test-device", "logcat", "--pid=42", "-T", "1"])
            stdout.write(b"synthetic runtime log\n")
            return recorder

        def user_finishes(_message):
            audit.assert_not_called()
            recorder.terminate.assert_not_called()

        def audit_file(path, platform, **kwargs):
            recorder.wait.assert_called_once_with(timeout=5)
            self.assertEqual(path.read_text(), "synthetic runtime log\n")
            self.assertEqual(platform, "android")
            return {"mode": "runtime-log"}

        with (
            patch.object(report.sys.stdin, "isatty", return_value=True),
            patch("shutil.which", return_value="/mock/adb"),
            patch.object(report.subprocess, "run", side_effect=[
                CompletedProcess([], 0, "device\n"),
                CompletedProcess([], 0, "42\n"),
                CompletedProcess([], 0, "42\n"),
            ]),
            patch.object(report.subprocess, "Popen", side_effect=start_recorder),
            patch("builtins.input", side_effect=user_finishes),
            patch.object(report, "audit_log", side_effect=audit_file) as audit,
        ):
            result = report.audit_live_android("com.example.test", "test-device")
        self.assertEqual(result, {"mode": "runtime-log", "captured_log_lines": 1})

    def test_noninteractive_session_does_not_start_adb(self):
        from unittest.mock import patch

        with (
            patch.object(report.sys.stdin, "isatty", return_value=False),
            patch.object(report.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(SystemExit, "terminal interaktif"):
                report.audit_live_android("com.example.test")
        run.assert_not_called()


class AndroidDeviceDiagnosticsTests(unittest.TestCase):
    def test_selects_ready_emulator_and_checks_proxy_without_writing_settings(self):
        from subprocess import CompletedProcess
        from unittest.mock import call, patch

        devices = (
            "List of devices attached\n"
            "emulator-5554 device model:Pixel_6\n"
            "example-phone offline\n"
        )
        with (
            patch.object(report, "android_adb", return_value="/mock/adb"),
            patch.object(report.subprocess, "run", side_effect=[
                CompletedProcess([], 0, devices), CompletedProcess([], 0, "null\n"),
            ]) as run,
            patch.object(report.socket, "create_connection", side_effect=ConnectionRefusedError),
        ):
            result = report.android_devices()

        self.assertEqual(result["selected_device"], "emulator-5554")
        self.assertEqual(result["devices"][0]["kind"], "emulator")
        self.assertEqual(result["devices"][1]["state"], "offline")
        self.assertFalse(result["host_port_8080_accepting_connections"])
        self.assertFalse(result["android_global_proxy_configured"])
        self.assertEqual(run.call_args_list, [
            call(["/mock/adb", "devices", "-l"], capture_output=True, text=True, timeout=8),
            call(
                ["/mock/adb", "-s", "emulator-5554", "shell", "settings", "get", "global", "http_proxy"],
                capture_output=True, text=True, timeout=8,
            ),
        ])
