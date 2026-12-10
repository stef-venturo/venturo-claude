"""Verify that static onboarding only suggests tools for the selected platform."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "flutter_security_preflight", Path(__file__).resolve().parents[1] / "preflight.py"
)
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


class PreflightTests(unittest.TestCase):
    def test_android_uses_engine_overrides_without_checking_device_tools(self):
        with patch.object(preflight, "find_tool", return_value=None) as find_tool:
            result = preflight.check("android")
        self.assertIn({"tool": "jadx", "install": preflight._hint("jadx")}, result["missing_optional"])
        find_tool.assert_any_call("jadx", "JADX_PATH")
        find_tool.assert_any_call("blutter", "BLUTTER_PATH")
        self.assertTrue({"adb", "maestro"}.isdisjoint(call.args[0] for call in find_tool.call_args_list))

    def test_ios_only_checks_ipa_tools(self):
        with (
            patch.object(preflight, "find_tool", return_value=None),
            patch.object(preflight.importlib.util, "find_spec", return_value=None),
        ):
            result = preflight.check("ios")
        self.assertEqual([item["tool"] for item in result["missing_optional"]], ["gitleaks", "lief"])
