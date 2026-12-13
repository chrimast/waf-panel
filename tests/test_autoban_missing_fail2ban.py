import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

import autoban


def missing(*args, **kwargs):
    raise FileNotFoundError(2, "No such file or directory", args[0][0])


class MissingFail2banTests(unittest.TestCase):
    def test_status_reports_not_installed_instead_of_crashing(self):
        with patch.object(autoban.subprocess, "run", side_effect=missing):
            result = autoban.fail2ban_status("waf-panel-autoban")
        self.assertFalse(result["ok"])
        self.assertFalse(result["installed"])
        self.assertIn("fail2ban", result["output"])

    def test_jail_status_is_not_running_when_not_installed(self):
        with patch.object(autoban.subprocess, "run", side_effect=missing):
            result = autoban.fail2ban_jail_status("waf-panel-autoban")
        self.assertFalse(result["running"])
        self.assertEqual(result["currently_banned"], 0)
        self.assertEqual(result["banned_ips"], [])

    def test_restart_and_filter_test_report_failure(self):
        with patch.object(autoban.subprocess, "run", side_effect=missing):
            restart = autoban.restart_fail2ban()
            tested = autoban.test_filter_definition({"name": "x", "failregex": "a <HOST>", "ignoreregex": ""}, "a 1.2.3.4")
        self.assertFalse(restart["ok"])
        self.assertIn("fail2ban", restart["output"])
        self.assertFalse(tested["ok"])
        self.assertIn("fail2ban", tested["output"])

    def test_installed_status_is_marked_installed(self):
        class Done:
            returncode = 0
            stdout = "Status\n|- Number of jail: 1"
            stderr = ""
        with patch.object(autoban.subprocess, "run", return_value=Done()):
            result = autoban.fail2ban_status()
        self.assertTrue(result["ok"])
        self.assertTrue(result["installed"])


if __name__ == "__main__":
    unittest.main()
