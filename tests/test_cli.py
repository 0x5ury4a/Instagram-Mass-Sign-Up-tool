import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import instasignup
from src.signup import SignupResult


class CliValidationTests(unittest.TestCase):
    def run_cli(self, *argv):
        with patch.object(sys, "argv", ["instasignup.py", *argv]):
            with patch("instasignup.print_banner"):
                with patch(
                    "instasignup.load_config", return_value={"use_proxy": False}
                ):
                    return instasignup.asyncio.run(instasignup.main())

    def test_no_mode_is_a_usage_error(self):
        self.assertEqual(self.run_cli(), 2)

    def test_signup_flag_validation(self):
        self.assertEqual(
            self.run_cli("--batch-signup", "--refresh-proxies"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--proxy", "http://1.2.3.4:8080"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--proxy-file", "proxies.txt"), 2
        )
        self.assertEqual(
            self.run_cli(
                "--batch-signup", "--direct", "--signup-proxy-file", "exits.txt"
            ),
            2,
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-delay", "inf"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-delay", "nan"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-timeout", "inf"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-timeout", "nan"), 2
        )
        self.assertEqual(self.run_cli("--batch-signup", "--signup-count", "0"), 2)
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-count", "26"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-delay", "-1"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-timeout", "0"), 2
        )
        self.assertEqual(
            self.run_cli("--batch-signup", "--signup-timeout", "29"), 2
        )
        self.assertEqual(self.run_cli("--signup-count", "2"), 2)
        self.assertEqual(
            self.run_cli("--signup-email-domain", "example.com"), 2
        )
        self.assertEqual(self.run_cli("--signup-visible"), 2)
        self.assertEqual(self.run_cli("--output-json", "out.json"), 2)
        self.assertEqual(self.run_cli("--proxy-file", "proxies.txt"), 2)

    def test_batch_signup_runs_off_the_event_loop(self):
        # Playwright's sync API raises if started inside a running asyncio
        # loop, so main() must hand the batch to a worker thread.
        seen = {}

        def fake_to_thread(func, *args, **kwargs):
            seen["func"] = func
            return 0

        with patch.object(sys, "argv", ["instasignup.py", "--batch-signup"]):
            with patch("instasignup.print_banner"):
                with patch(
                    "instasignup.load_config", return_value={"use_proxy": False}
                ), patch(
                    "instasignup.asyncio.to_thread", side_effect=fake_to_thread
                ), patch("instasignup.AccountStore", return_value=MagicMock()):
                    code = instasignup.asyncio.run(instasignup.main())
        self.assertEqual(code, 0)
        self.assertIs(seen.get("func"), instasignup.signup_accounts)

    def test_residential_refresh_requires_refresh_flag(self):
        self.assertEqual(self.run_cli("--residential"), 2)
        self.assertEqual(self.run_cli("--residential", "--batch-signup"), 2)


class SignupModeTests(unittest.TestCase):
    def setUp(self):
        for key in list(os.environ):
            if key.startswith("IG_SIGNUP_IMAP_"):
                os.environ.pop(key, None)

    def args(self, **overrides):
        values = dict(
            signup_email_domain="",
            signup_visible=False,
            signup_timeout=None,
            signup_delay=None,
            signup_proxy_file="",
            signup_count=2,
            sessionid_file="",
            credentials_file="",
            output_json="",
            direct=False,
        )
        values.update(overrides)
        return SimpleNamespace(**values)

    def config(self, tmp):
        return {
            "signup_email_domain": "example.com",
            "signup_email_template": "ig{tag}@{domain}",
            "signup_imap_host": "imap.example.com",
            "signup_imap_user": "signup@example.com",
            "signup_imap_port": 993,
            "signup_proxy_file": "",
        }

    def test_requires_a_signup_exit_unless_direct(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                self.assertEqual(
                    instasignup.signup_accounts(
                        MagicMock(), self.args(), self.config(tmp)
                    ),
                    2,
                )

    def test_missing_playwright_is_a_configuration_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                with patch("instasignup.signup_available", return_value=False):
                    self.assertEqual(
                        instasignup.signup_accounts(
                            MagicMock(), self.args(), self.config(tmp)
                        ),
                        2,
                    )

    def test_empty_signup_proxy_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "residential.txt"
            empty.write_text("# none yet\n", encoding="utf-8")
            args = self.args(signup_proxy_file=str(empty))
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                self.assertEqual(
                    instasignup.signup_accounts(
                        MagicMock(), args, self.config(tmp)
                    ),
                    2,
                )

    def test_all_created_returns_zero(self):
        results = [
            SignupResult("a", "a@example.com", True),
            SignupResult("b", "b@example.com", True),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            args = self.args(direct=True, signup_count=2)
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                with patch("instasignup.run_batch_signup", return_value=results):
                    code = instasignup.signup_accounts(
                        MagicMock(), args, self.config(tmp)
                    )
        self.assertEqual(code, 0)

    def test_short_batch_returns_one(self):
        results = [
            SignupResult("a", "a@example.com", True),
            SignupResult("b", "b@example.com", True),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            args = self.args(direct=True, signup_count=5)
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                with patch("instasignup.run_batch_signup", return_value=results):
                    code = instasignup.signup_accounts(
                        MagicMock(), args, self.config(tmp)
                    )
        self.assertEqual(code, 1)

    def test_created_accounts_return_zero_and_failures_return_one(self):
        results = [
            SignupResult("a", "a@example.com", True),
            SignupResult("b", "b@example.com", False, "no code"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            credentials = Path(tmp) / "credentials.txt"
            args = self.args(
                direct=True,
                signup_count=2,
                credentials_file=str(credentials),
                output_json=str(Path(tmp) / "signup.json"),
            )
            with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "secret"}):
                with patch(
                    "instasignup.run_batch_signup", return_value=results
                ) as runner:
                    code = instasignup.signup_accounts(
                        MagicMock(), args, self.config(tmp)
                    )
            self.assertTrue((Path(tmp) / "signup.json").exists())

        self.assertEqual(code, 1)
        self.assertTrue(runner.call_args.kwargs["direct"])


if __name__ == "__main__":
    unittest.main()
