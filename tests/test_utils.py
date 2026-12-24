import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.utils import _load_dotenv, load_config, read_sessionids


class ReadSessionIdsTests(unittest.TestCase):
    def test_file_reads_one_value_per_line_and_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sessions"
            path.write_text(
                "# main\n"
                "123%3Aabc\n"
                "\n"
                "  456%3Adef  \n"
                "# backup\n"
                "789%3Aghi\n",
                encoding="utf-8",
            )
            self.assertEqual(
                read_sessionids(str(path)),
                ["123%3Aabc", "456%3Adef", "789%3Aghi"],
            )

    def test_file_that_does_not_exist_returns_empty(self):
        self.assertEqual(read_sessionids("/nonexistent/sessionid"), [])

    def test_environment_value_is_read_as_lines(self):
        with patch.dict(
            os.environ,
            {"IG_SESSIONID": "123%3Aabc\n456%3Adef\n"},
            clear=False,
        ):
            self.assertEqual(
                read_sessionids(), ["123%3Aabc", "456%3Adef"]
            )

    def test_hidden_prompt_is_used_without_file_or_environment(self):
        with patch.dict(os.environ, {}, clear=True), patch(
            "src.utils.getpass.getpass", return_value=" 123%3Aabc \n"
        ):
            self.assertEqual(read_sessionids(), ["123%3Aabc"])

    def test_cancelled_prompt_returns_empty(self):
        with patch.dict(os.environ, {}, clear=True), patch(
            "src.utils.getpass.getpass", side_effect=KeyboardInterrupt
        ):
            self.assertEqual(read_sessionids(), [])

    def test_file_with_a_utf8_bom_is_read_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sessions"
            path.write_bytes(b"\xef\xbb\xbf123%3Aabc\n")
            self.assertEqual(read_sessionids(str(path)), ["123%3Aabc"])

    def test_environment_value_skips_comments_and_blanks(self):
        with patch.dict(
            os.environ,
            {"IG_SESSIONID": "# label\n\n123%3Aabc\n"},
            clear=False,
        ):
            self.assertEqual(read_sessionids(), ["123%3Aabc"])


class LoadConfigTests(unittest.TestCase):
    def test_dotenv_sets_missing_variables_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text(
                "# secrets\nexport IG_SIGNUP_IMAP_PASSWORD='app pass'\n"
                'IG_OTHER="quoted"\n\nno-equals-line\n',
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"IG_OTHER": "already"}, clear=False):
                os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)
                _load_dotenv(env)
                self.assertEqual(os.environ["IG_SIGNUP_IMAP_PASSWORD"], "app pass")
                # A real environment variable must win over the file.
                self.assertEqual(os.environ["IG_OTHER"], "already")
                os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)

    def test_repeated_list_key_accumulates_entries(self):
        # Several signup mailboxes are written as repeated lines; dropping all
        # but the first silently left the tool with one mailbox.
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text(
                "IG_SIGNUP_IMAP_ACCOUNTS=one@gmail.com:pw one\n"
                "IG_SIGNUP_IMAP_ACCOUNTS=two@gmail.com:pw two\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("IG_SIGNUP_IMAP_ACCOUNTS", None)
                _load_dotenv(env)
                value = os.environ["IG_SIGNUP_IMAP_ACCOUNTS"]
                os.environ.pop("IG_SIGNUP_IMAP_ACCOUNTS", None)
        self.assertIn("one@gmail.com:pw one", value)
        self.assertIn("two@gmail.com:pw two", value)

    def test_repeated_single_value_key_warns_and_keeps_the_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text(
                "IG_SIGNUP_IMAP_PASSWORD=first\n"
                "IG_SIGNUP_IMAP_PASSWORD=second\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)
                with patch("src.utils.print_error") as reported:
                    _load_dotenv(env)
                value = os.environ["IG_SIGNUP_IMAP_PASSWORD"]
                os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)
        self.assertEqual(value, "first")
        reported.assert_called_once()

    def test_missing_dotenv_is_ignored(self):
        _load_dotenv(Path("/nonexistent/.env"))

    def test_missing_config_returns_an_empty_mapping(self):
        with patch("src.utils.os.path.exists", return_value=False):
            self.assertEqual(load_config(), {})

    def test_non_mapping_yaml_returns_an_empty_mapping(self):
        with patch("builtins.open") as opener, patch(
            "src.utils.os.path.exists", return_value=True
        ), patch("src.utils.yaml.safe_load", return_value=["not", "a", "dict"]):
            opener.return_value.__enter__.return_value.read.return_value = "x"
            self.assertEqual(load_config(), {})

    def test_broken_yaml_returns_an_empty_mapping(self):
        with patch("builtins.open") as opener, patch(
            "src.utils.os.path.exists", return_value=True
        ), patch("src.utils.yaml.safe_load", side_effect=Exception("boom")), patch(
            "src.utils.yaml.YAMLError", Exception
        ):
            opener.return_value.__enter__.return_value.read.return_value = "x"
            self.assertEqual(load_config(), {})


if __name__ == "__main__":
    unittest.main()
