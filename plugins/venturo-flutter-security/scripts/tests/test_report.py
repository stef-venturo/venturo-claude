"""Check that the adapter only links report files from the selected session."""

import importlib.util
import json
import sys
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
            patch.object(report.socket, "create_connection", side_effect=ConnectionRefusedError) as connect,
        ):
            result = report.android_devices(port=18080)

        self.assertEqual(result["selected_device"], "emulator-5554")
        self.assertEqual(result["devices"][0]["kind"], "emulator")
        self.assertEqual(result["devices"][1]["state"], "offline")
        self.assertFalse(result["proxy_listener"])
        self.assertEqual(result["proxy_port"], 18080)
        connect.assert_called_once_with(("127.0.0.1", 18080), timeout=1)
        self.assertFalse(result["android_global_proxy_configured"])
        self.assertEqual(run.call_args_list, [
            call(["/mock/adb", "devices", "-l"], capture_output=True, text=True, timeout=8),
            call(
                ["/mock/adb", "-s", "emulator-5554", "shell", "settings", "get", "global", "http_proxy"],
                capture_output=True, text=True, timeout=8,
            ),
        ])


class AndroidFlutterCaptureTests(unittest.TestCase):
    def test_flutter_requires_startup_proxy_before_capture(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        with (
            patch.object(sys, "path", [str(report.ENGINE.parent), str(report.ENGINE), *sys.path]),
            patch.object(report, "android_adb", return_value="/mock/adb"),
            patch("scanner.axml_decoder.extract_apk_app_label", return_value="Test App"),
            patch.object(report, "apk_has_flutter", return_value=True),
            patch.object(report.subprocess, "run", side_effect=[
                CompletedProcess([], 0, "package:/test/base.apk\n"),
                CompletedProcess([], 0),
                CompletedProcess([], 0, "versionName=1.0\nversionCode=1\n"),
            ]),
            patch("http_live.session.capture") as capture,
        ):
            with self.assertRaisesRegex(SystemExit, "--startup-proxy"):
                report.capture_android_http("com.example.test", "fixture.test", "emulator-5554")

        capture.assert_not_called()

    def test_proxy_exit_preserves_counts_when_cleanup_fails(self):
        from io import StringIO
        from subprocess import CalledProcessError, CompletedProcess
        from unittest.mock import Mock, patch

        with (
            TemporaryDirectory() as directory,
            patch.object(sys, "path", [str(report.ENGINE.parent), *sys.path]),
        ):
            from http_live import session

            output = StringIO("READY\nCONNECT\nTLS_CLIENT_FAILED\nREQUEST\n")
            proxy = Mock(stdout=output)
            proxy.poll.side_effect = [None, 1]
            responses = [
                CompletedProcess([], 0, "null"), CompletedProcess([], 0, "18888"),
                CompletedProcess([], 0, ""), CompletedProcess([], 0, "127.0.0.1:18888"),
                CompletedProcess([], 0, b"probe"), CalledProcessError(1, "settings"),
                CalledProcessError(1, "reverse"),
            ]
            with (
                patch.object(session.shutil, "which", return_value="/mock/mitmdump"),
                patch.object(session.secrets, "token_hex", return_value="probe"),
                patch.object(session.subprocess, "Popen", return_value=proxy),
                patch.object(session.subprocess, "run", side_effect=responses),
                patch("builtins.print"),
            ):
                stats = session.capture("/mock/adb", "emulator-5554", "fixture.test", Path(directory))

            self.assertEqual(stats["session_status"], "interrupted")
            self.assertEqual(stats["captured_requests"], 1)
            self.assertEqual(stats["tls_client_failures"], 1)
            self.assertEqual(len(stats["cleanup_warnings"]), 2)
            self.assertEqual(json.loads((Path(directory) / "capture-status.json").read_text()), stats)

    def test_startup_proxy_must_match_selected_avd_and_port(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        with patch.object(sys, "path", [str(report.ENGINE.parent), *sys.path]):
            from http_live import session

            with patch.object(session.subprocess, "run", side_effect=[
                CompletedProcess([], 0, "Pixel\nOK\n"),
                CompletedProcess([], 0, "/sdk/qemu-system-aarch64 -avd Pixel -http-proxy http://127.0.0.1:8081\n"
                                      "/sdk/qemu-system-aarch64 -avd Other -http-proxy http://127.0.0.1:8080\n"),
            ]):
                with self.assertRaisesRegex(SystemExit, "belum terverifikasi"):
                    session.verify_startup_proxy("/mock/adb", "emulator-5554", 8080)
