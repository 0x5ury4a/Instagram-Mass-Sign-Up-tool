import os
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from src.signup import (
    ImapMailbox,
    SignupMailbox,
    SignupAttempt,
    SignupResult,
    SignupSettings,
    SIGNUP_URL,
    build_email,
    build_identity,
    load_signup_proxies,
    make_password,
    message_code,
    run_batch_signup,
    write_signup_json,
)

SID = "47742538480%3AAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def settings(**overrides):
    values = dict(
        email_domain="example.com",
        imap_host="imap.example.com",
        imap_user="signup@example.com",
        imap_password="secret",
        email_template="ig{tag}@{domain}",
        headless=True,
        code_timeout=1.0,
        delay=0.0,
    )
    values.update(overrides)
    return SignupSettings(**values)


class IdentityTests(unittest.TestCase):
    def test_password_has_every_character_class(self):
        password = make_password()
        self.assertEqual(len(password), 14)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*" for c in password))

    def test_usernames_carry_no_digits(self):
        from src.signup import _username_from_name

        for _ in range(80):
            handle = _username_from_name("carla", "singh")
            self.assertRegex(handle, r"^[a-z._]{1,30}$")
            self.assertFalse(handle.endswith((".", "_")))

    def test_identity_is_unique_and_adult(self):
        first = build_identity(settings())
        second = build_identity(settings())
        self.assertNotEqual(first.username, second.username)
        self.assertNotEqual(first.email, second.email)
        # A person-shaped handle, not the numbered "reporter1234" shape a
        # farm produces.
        self.assertRegex(first.username, r"^[a-z0-9._]{1,30}$")
        self.assertFalse(first.username.endswith((".", "_")))
        self.assertNotRegex(first.username, r"^reporter[0-9a-f]{8}$")
        self.assertEqual(first.email, f"ig{first.email[2:12]}@example.com")
        self.assertRegex(first.full_name, r"^[A-Z][a-z]+ [A-Z][a-z]+$")
        # An adult: the newest birth year is 21 years before 2026.
        self.assertGreaterEqual(first.year, 1975)
        self.assertLessEqual(first.year, 2005)
        self.assertTrue(1 <= first.month <= 12)
        self.assertTrue(1 <= first.day <= 27)

    def test_explicit_prefix_still_wins(self):
        identity = build_identity(settings(username_prefix="reporter"))
        self.assertRegex(identity.username, r"^reporter[0-9a-f]{8}$")

    def test_plus_addressing_template(self):
        conf = settings(email_template="signup+{tag}@{domain}")
        address = build_email(conf, "abc123")
        self.assertEqual(address, "signup+abc123@example.com")


class SettingsTests(unittest.TestCase):
    def setUp(self):
        # The operator's shell or .env may export signup mailbox settings; a
        # test must decide its own environment.
        for key in list(os.environ):
            if key.startswith("IG_SIGNUP_IMAP_"):
                os.environ.pop(key, None)

    def test_requires_a_domain(self):
        with self.assertRaises(ValueError):
            SignupSettings.from_config({})

    def test_domain_must_not_contain_a_local_part(self):
        with self.assertRaises(ValueError):
            SignupSettings.from_config({"signup_email_domain": "a@example.com"})

    def test_template_needs_tag_and_domain(self):
        with self.assertRaises(ValueError):
            SignupSettings.from_config(
                {
                    "signup_email_domain": "example.com",
                    "signup_email_template": "ig@{domain}",
                }
            )

    def test_requires_imap_host_and_user(self):
        with self.assertRaises(ValueError):
            SignupSettings.from_config(
                {"signup_email_domain": "example.com", "signup_imap_user": "x"}
            )

    def test_requires_imap_password(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)
            os.environ.pop("IG_SIGNUP_IMAP_ACCOUNTS", None)
            with self.assertRaises(ValueError):
                SignupSettings.from_config(
                    {
                        "signup_email_domain": "example.com",
                        "signup_imap_host": "imap.example.com",
                        "signup_imap_user": "signup@example.com",
                    }
                )

    def test_numbered_accounts_keys_are_refused(self):
        # IG_SIGNUP_IMAP_ACCOUNTS_1 is ignored by the parser; without this
        # guard the run silently fell back to signup_imap_user.
        with patch.dict(
            os.environ,
            {"IG_SIGNUP_IMAP_ACCOUNTS_1": "one@gmail.com:secret"},
            clear=False,
        ):
            os.environ.pop("IG_SIGNUP_IMAP_ACCOUNTS", None)
            with self.assertRaises(ValueError):
                SignupSettings.from_config(
                    {
                        "signup_email_domain": "example.com",
                        "signup_imap_host": "imap.example.com",
                        "signup_imap_user": "signup@example.com",
                        "IG_SIGNUP_IMAP_PASSWORD": "env-pass",
                    }
                )

    def test_reads_password_from_environment(self):
        with patch.dict(os.environ, {"IG_SIGNUP_IMAP_PASSWORD": "env-pass"}):
            conf = SignupSettings.from_config(
                {
                    "signup_email_domain": "example.com",
                    "signup_imap_host": "imap.example.com",
                    "signup_imap_user": "signup@example.com",
                }
            )
        self.assertEqual(conf.imap_password, "env-pass")
        self.assertEqual(conf.imap_port, 993)
        self.assertTrue(conf.headless)

    def test_config_password_is_not_used(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("IG_SIGNUP_IMAP_PASSWORD", None)
            os.environ.pop("IG_SIGNUP_IMAP_ACCOUNTS", None)
            with self.assertRaises(ValueError):
                SignupSettings.from_config(
                    {
                        "signup_email_domain": "example.com",
                        "signup_imap_host": "imap.example.com",
                        "signup_imap_user": "signup@example.com",
                        "signup_imap_password": "committed-secret",
                    }
                )


class MessageCodeTests(unittest.TestCase):
    def make(self, subject, body, sender="Instagram <no-reply@mail.instagram.com>"):
        message = EmailMessage()
        message["From"] = sender
        message["To"] = "igabc@example.com"
        message["Subject"] = subject
        message.set_content(body)
        return message

    def test_code_from_subject(self):
        message = self.make("619789 is your Instagram code", "ignored")
        self.assertEqual(message_code(message), "619789")

    def test_code_from_body_context(self):
        message = self.make(
            "Confirm your account",
            "Your Instagram confirmation code is 482913. It expires soon.",
        )
        self.assertEqual(message_code(message), "482913")

    def test_non_instagram_mail_is_ignored(self):
        message = self.make(
            "Your code", "The code is 123456",
            sender="Bank <alerts@bank.example>",
        )
        self.assertEqual(message_code(message), "")

    def test_html_part_is_searched(self):
        message = EmailMessage()
        message["From"] = "Instagram <no-reply@mail.instagram.com>"
        message["To"] = "igabc@example.com"
        message["Subject"] = "Confirm your account"
        message.set_content("open the mail client")
        message.add_alternative(
            "<html><body><p>Your code: <b>778899</b></p></body></html>",
            subtype="html",
        )
        self.assertEqual(message_code(message), "778899")

    def test_recipient_headers_are_checked(self):
        from src.signup import _recipient_matches

        message = self.make("x", "y")
        message.replace_header("To", "Other <igzzz@example.com>")
        self.assertFalse(_recipient_matches(message, "igabc@example.com"))
        message.replace_header("To", "Near <xigabc@example.com>")
        self.assertFalse(_recipient_matches(message, "igabc@example.com"))
        message["Delivered-To"] = "igabc@example.com"
        self.assertTrue(_recipient_matches(message, "igabc@example.com"))


class FakeImap:
    """Minimal IMAP stand-in for the search/fetch protocol."""

    def __init__(self, messages, fail_once=False):
        self.messages = list(messages)
        self.fail_once = fail_once
        self.fetched = []
        self.specs = []
        self.closed = False
        self.logged_out = False

    def login(self, user, password):
        return "OK", [b""]

    def select(self, folder, readonly=False):
        return "OK", [b""]

    def uid(self, command, *args):
        if self.fail_once:
            self.fail_once = False
            raise OSError("connection reset")
        if command == "SEARCH":
            return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.messages)))]
        if command == "FETCH":
            index = int(args[0]) - 1
            spec = args[1] if len(args) > 1 else ""
            self.fetched.append(index)
            self.specs.append(spec)
            raw = self.messages[index].as_bytes()
            if "HEADER.FIELDS" in spec:
                # Real IMAP returns headers only for this fetch.
                sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
                raw = raw.split(sep, 1)[0] + sep
            return "OK", [(b"1 (BODY[] {})", raw), b")"]
        raise AssertionError(f"unexpected command {command}")

    def close(self):
        self.closed = True

    def logout(self):
        self.logged_out = True


def mail(code, to="igabc@example.com"):
    message = EmailMessage()
    message["From"] = "Instagram <no-reply@mail.instagram.com>"
    message["To"] = to
    message["Subject"] = f"{code} is your Instagram code"
    message.set_content("body")
    return message


class MailboxTests(unittest.TestCase):
    def mailbox(self, connection):
        return ImapMailbox(
            "imap.example.com",
            993,
            "signup@example.com",
            "secret",
            connect=lambda host, port: connection,
            poll=0.1,
        )

    def test_latest_code_filters_by_recipient_and_returns_newest(self):
        connection = FakeImap(
            [
                mail("111111", to="someone@example.com"),
                mail("222222", to="igabc@example.com"),
                mail("333333", to="igabc@example.com"),
            ]
        )
        mailbox = self.mailbox(connection)
        self.assertEqual(mailbox.latest_code("igabc@example.com"), "333333")
        self.assertNotIn(0, connection.fetched)

    def test_wait_for_code_reconnects_after_a_transport_error(self):
        connection = FakeImap([mail("444444")], fail_once=True)
        mailbox = self.mailbox(connection)
        self.assertEqual(mailbox.wait_for_code("igabc@example.com", 2.0), "444444")
        self.assertIsNotNone(mailbox._connection)

    def test_wait_for_code_times_out(self):
        connection = FakeImap([mail("555555", to="other@example.com")])
        mailbox = self.mailbox(connection)
        self.assertEqual(mailbox.wait_for_code("igabc@example.com", 0.2), "")

    def test_proxy_loads_signup_rejects_error_and_short_pages(self):
        from src.signup import _proxy_loads_signup

        class FakeResponse:
            def __init__(self, status=200, chunks=(), url=SIGNUP_URL):
                self.status_code = status
                self.url = url
                self._chunks = chunks

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def iter_content(self, chunk_size=1):
                yield from self._chunks

        with patch(
            "src.signup.requests.get",
            return_value=FakeResponse(status=429),
        ):
            self.assertFalse(_proxy_loads_signup("http://1.2.3.4:8080"))
        with patch(
            "src.signup.requests.get",
            return_value=FakeResponse(chunks=[b"x" * 100]),
        ):
            self.assertFalse(_proxy_loads_signup("http://1.2.3.4:8080"))
        with patch(
            "src.signup.requests.get",
            return_value=FakeResponse(chunks=[b"x" * 100_000]),
        ):
            self.assertTrue(_proxy_loads_signup("http://1.2.3.4:8080"))


    def test_latest_code_fetches_body_only_when_subject_has_no_code(self):
        message = EmailMessage()
        message["From"] = "Instagram <no-reply@mail.instagram.com>"
        message["To"] = "igabc@example.com"
        message["Subject"] = "Your Instagram confirmation"
        message.set_content("Your confirmation code is 777777")
        connection = FakeImap([message])
        mailbox = self.mailbox(connection)
        self.assertEqual(mailbox.latest_code("igabc@example.com"), "777777")
        self.assertIn("HEADER.FIELDS", connection.specs[0])
        self.assertEqual(connection.specs[1], "(BODY.PEEK[])")

    def test_latest_code_remembers_checked_uids_between_polls(self):
        connection = FakeImap([mail("111111", to="other@example.com")])
        mailbox = self.mailbox(connection)
        self.assertEqual(mailbox.latest_code("igabc@example.com"), "")
        self.assertEqual(len(connection.fetched), 1)
        self.assertEqual(mailbox.latest_code("igabc@example.com"), "")
        self.assertEqual(len(connection.fetched), 1)
        connection.messages.append(mail("222222", to="igabc@example.com"))
        self.assertEqual(mailbox.latest_code("igabc@example.com"), "222222")
        self.assertEqual(len(connection.fetched), 2)


class RegistrationErrorTests(unittest.TestCase):
    def test_generic_registration_toast_is_recognized(self):
        from src.signup import _registration_error_text

        self.assertTrue(
            _registration_error_text(
                "Registration Error: An error occurred during your "
                "registration. Please try again."
            )
        )
        # A bare transient "try again" is not this verdict; it can appear while
        # the account is being created and must keep waiting.
        self.assertFalse(_registration_error_text("Please try again"))
        self.assertFalse(_registration_error_text("Enter the confirmation code"))
        self.assertFalse(_registration_error_text(""))


class UsernameCollisionTests(unittest.TestCase):
    def test_inline_availability_error_is_detected(self):
        from src.signup import _username_taken_text

        self.assertTrue(
            _username_taken_text(
                "Username The username eroberts83 is not available. People who "
                "use our service may have uploaded your contact information."
            )
        )
        self.assertTrue(_username_taken_text("this username is already taken"))
        # The plain field label must not look like a collision.
        self.assertFalse(_username_taken_text("Name Full name Username Username"))
        self.assertFalse(_username_taken_text("Enter the confirmation code"))

    def test_taken_name_is_replaced_by_another_person_not_a_number(self):
        from src.signup import _alternate_person

        current = "carlasingh"
        for _ in range(20):
            first, last, candidate = _alternate_person(current)
            self.assertTrue(first and last)
            self.assertNotEqual(candidate, current)
            self.assertRegex(candidate, r"^[a-z0-9._]{1,30}$")
            self.assertFalse(candidate.endswith((".", "_")))
            # Never the taken name with digits appended: that is the shape a
            # registration farm produces and Instagram suspends it.
            self.assertNotIn(current, candidate.replace(".", "").replace("_", ""))



class FingerprintTests(unittest.TestCase):
    def test_viewport_and_screen_are_coherent(self):
        from src.signup import browser_fingerprint

        for _ in range(40):
            fp = browser_fingerprint()
            viewport = fp["viewport"]
            script = fp["script"]
            self.assertIn("'webdriver'", script)
            # The shim must repeat the same width the viewport uses, or the
            # browser reports a screen smaller than its own window.
            self.assertIn(f"_def(screen, 'width', {viewport['width']});", script)
            # innerHeight has to stay under outerHeight; a window is taller
            # than the page area it contains.
            self.assertGreater(viewport["height"], 0)
            self.assertLess(viewport["height"], 1080)


class ProxyFileTests(unittest.TestCase):
    def test_reads_normalized_lines_and_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxies.txt"
            path.write_text(
                "# residential\n1.2.3.4:8080\n\nhttp://5.6.7.8:3128\n1.2.3.4:8080\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_signup_proxies(path),
                ["http://1.2.3.4:8080", "http://5.6.7.8:3128"],
            )

    def test_proxy_credentials_are_scrubbed_from_errors(self):
        from src.signup import _scrub

        proxy = "http://user:pass@1.2.3.4:8080"
        text = _scrub(f"Firefox failed to start with {proxy}", proxy)
        self.assertNotIn("pass", text)
        self.assertIn("***:***@1.2.3.4:8080", text)

    def test_timezone_only_when_the_profile_has_one(self):
        from src.signup import _timezone_id

        self.assertEqual(_timezone_id({"timezone": "Asia/Jakarta"}), "Asia/Jakarta")
        self.assertIsNone(_timezone_id({}))
        self.assertIsNone(_timezone_id(None))

    def test_junk_line_is_skipped_not_used_as_an_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxies.txt"
            path.write_text("hello\n1.2.3.4\n5.6.7.8:8080\n", encoding="utf-8")
            self.assertEqual(load_signup_proxies(path), ["http://5.6.7.8:8080"])

    def test_missing_file_reports_and_returns_empty(self):
        self.assertEqual(load_signup_proxies("/nonexistent/proxies.txt"), [])


class FakeStore:
    def __init__(self, root: Path):
        self.config = {"proxy_exclude": []}
        self.accounts_dir = root
        self.imported = []
        self.last_import_error = ""

    def used_proxies(self, exclude=None):
        return set()

    def import_session(
        self, sessionid, username=None, proxy=None, direct=False, cookies=None
    ):
        self.imported.append((sessionid, username, proxy, direct))
        return True


class CodeRejectedTextTests(unittest.TestCase):
    def test_detects_the_mailbox_rejection_wording(self):
        from src.signup import _code_rejected_text

        self.assertTrue(
            _code_rejected_text(
                "Confirmation code The confirmation code you entered is "
                "invalid or has expired. Please make sure you entered your "
                "confirmation code correctly. Continue"
            )
        )
        self.assertFalse(_code_rejected_text("Enter the confirmation code"))
        self.assertFalse(_code_rejected_text(""))


class SubmitGatingTests(unittest.TestCase):
    class Submit:
        def __init__(self, aria_disabled=None, tabindex=None, disabled=False):
            self.attrs = {
                "aria-disabled": aria_disabled,
                "tabindex": tabindex,
            }
            self.disabled = disabled

        def is_disabled(self):
            return self.disabled

        def get_attribute(self, name):
            return self.attrs.get(name)

    class Page:
        def __init__(self, text=""):
            self.text = text

        def inner_text(self, _):
            return self.text

        def wait_for_timeout(self, _):
            return None

    def test_disabled_submit_is_not_clickable(self):
        from src.signup import _submit_is_enabled

        self.assertFalse(_submit_is_enabled(self.Submit(aria_disabled="true")))
        self.assertFalse(_submit_is_enabled(self.Submit(tabindex="-1")))
        self.assertFalse(_submit_is_enabled(self.Submit(disabled=True)))
        self.assertTrue(_submit_is_enabled(self.Submit(tabindex="0")))

    def test_wait_reports_inline_refusal_while_submit_is_disabled(self):
        from src.signup import _wait_submit_ready

        submit = self.Submit(aria_disabled="true")
        page = self.Page("Input Mobile number or email is invalid.")
        self.assertEqual(
            _wait_submit_ready(page, submit, "alice", timeout=0), "invalid"
        )

        page = self.Page("Username The username alice is not available.")
        self.assertEqual(
            _wait_submit_ready(page, submit, "alice", timeout=0), "taken"
        )

        page = self.Page("Input Username is invalid.")
        self.assertEqual(
            _wait_submit_ready(page, submit, "alice", timeout=0),
            "username_invalid",
        )

    def test_wait_returns_disabled_at_the_deadline(self):
        from src.signup import _wait_submit_ready

        submit = self.Submit(aria_disabled="true")
        page = self.Page("Get started on Instagram with a Meta Account")
        self.assertEqual(
            _wait_submit_ready(page, submit, "alice", timeout=0), "disabled"
        )

    def test_wait_does_not_click_before_the_username_check_finishes(self):
        from src.signup import _wait_submit_ready

        submit = self.Submit(tabindex="0")
        for text in (
            "Input Username is being validated.",
            "Get started on Instagram with a Meta Account",
        ):
            page = self.Page(text)
            self.assertEqual(
                _wait_submit_ready(page, submit, "alice", timeout=0),
                "disabled",
            )

    def test_wait_returns_enabled_once_the_check_finishes(self):
        from src.signup import _wait_submit_ready

        submit = self.Submit(tabindex="0")
        page = self.Page("Input Username is valid.")
        self.assertEqual(
            _wait_submit_ready(page, submit, "alice", timeout=0), "enabled"
        )


class FormResultTests(unittest.TestCase):
    def test_error_text_alone_does_not_end_the_wait(self):
        # Instagram shows "Please try again" while it is creating the account,
        # so only the code step or the deadline may end the wait.
        from src.signup import _wait_for_form_result

        class FakePage:
            def __init__(self):
                self.texts = [
                    "An error occurred during your registration. Please try again.",
                    "An error occurred during your registration. Please try again.",
                    "Enter the confirmation code",
                ]
                self.reads = 0

            def inner_text(self, _):
                self.reads += 1
                index = min(self.reads - 1, len(self.texts) - 1)
                return self.texts[index]

            def wait_for_timeout(self, _):
                return None

            def locator(self, *_args, **_kwargs):
                return self

            def count(self):
                return 0

        text = _wait_for_form_result(FakePage(), timeout=1.0)
        self.assertIn("confirmation code", text)
        self.assertLessEqual(len(text), 10_000)

    def test_terms_confirmation_is_accepted_and_wait_continues(self):
        from src.signup import _wait_for_form_result

        class Button:
            def __init__(self):
                self.clicked = False

            def is_visible(self):
                return True

            def click(self, timeout=0):
                self.clicked = True

        class Locator:
            def __init__(self, item=None):
                self.item = item

            def count(self):
                return 1 if self.item is not None else 0

            def nth(self, _index):
                return self.item

        class Page:
            def __init__(self):
                self.button = Button()
                self.texts = [
                    "To sign up, read and agree to our terms. Key points you should know.",
                    "To sign up, read and agree to our terms. Key points you should know.",
                    "We sent a code. Enter the confirmation code.",
                ]
                self.reads = 0

            def inner_text(self, _):
                self.reads += 1
                return self.texts[min(self.reads - 1, len(self.texts) - 1)]

            def wait_for_timeout(self, _):
                return None

            def locator(self, *_args, **_kwargs):
                return Locator()

            def get_by_role(self, *args, **kwargs):
                if self.button.clicked:
                    return Locator()
                return Locator(self.button)

            def get_by_text(self, *_args, **_kwargs):
                return Locator()

        page = Page()
        text = _wait_for_form_result(page, timeout=1.0)
        self.assertTrue(page.button.clicked)
        self.assertIn("confirmation code", text)

    def test_cookie_banner_accept_is_not_mistaken_for_the_terms_button(self):
        from src.signup import _accept_terms

        class Button:
            def __init__(self, label):
                self.label = label
                self.clicked = False

            def inner_text(self):
                return self.label

            def get_attribute(self, _name):
                return None

            def is_visible(self):
                return True

            def click(self, timeout=0):
                self.clicked = True

        class Locator:
            def __init__(self, item=None):
                self.item = item

            def count(self):
                return 1 if self.item is not None else 0

            def nth(self, _index):
                return self.item

        class Page:
            def __init__(self, label):
                self.button = Button(label)

            def get_by_role(self, *_args, **_kwargs):
                return Locator(self.button)

            def get_by_text(self, *_args, **_kwargs):
                return Locator()

        cookie = Page("Accept all cookies")
        self.assertFalse(_accept_terms(cookie))
        self.assertFalse(cookie.button.clicked)

        terms = Page("I agree")
        self.assertTrue(_accept_terms(terms))
        self.assertTrue(terms.button.clicked)

    def test_captcha_challenge_ends_the_wait_without_clicking(self):
        from src.signup import _wait_for_form_result

        class Page:
            def inner_text(self, _):
                return (
                    "Help us confirm it's you. For your security, complete "
                    "the confirmation step below in order to continue. Next"
                )

            def wait_for_timeout(self, _):
                return None

            def locator(self, *_args, **_kwargs):
                return self

            def count(self):
                return 0

        text = _wait_for_form_result(Page(), timeout=5.0)
        self.assertIn("confirm it's you", text)


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = FakeStore(self.root)
        self.credentials = self.root / "credentials.txt"
        self.sessionids = self.root / "ig-sessionid"
        # The driver refuses to start without Playwright; the browser call is
        # faked below, so keep this test independent of the optional install.
        self.browser_import = patch("src.signup.sync_playwright", object())
        self.browser_import.start()
        self.addCleanup(self.browser_import.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def run_batch(self, attempts, count=2):
        proxies = ["http://1.1.1.1:8080", "http://2.2.2.2:8080"]
        with patch("src.signup.signup_in_browser", side_effect=attempts):
            return run_batch_signup(
                self.store,
                count,
                settings(),
                proxies,
                sessionid_path=self.sessionids,
                credentials_path=self.credentials,
            )

    def test_successful_accounts_are_saved_and_entered_once_per_exit(self):
        attempts = [
            SignupAttempt("first", True, SID, "47742538480"),
            SignupAttempt("second", True, SID, "47742538480"),
        ]
        results = self.run_batch(attempts)

        self.assertTrue(all(item.ok for item in results))
        self.assertEqual(
            [item.proxy for item in results],
            ["http://1.1.1.1:8080", "http://2.2.2.2:8080"],
        )
        self.assertEqual(len(self.store.imported), 2)
        self.assertEqual(self.store.imported[0][0], SID)
        self.assertRegex(self.store.imported[0][1], r"^[a-z0-9._]{1,30}$")
        self.assertNotRegex(self.store.imported[0][1], r"^reporter[0-9a-f]{8}$")
        self.assertEqual(self.store.imported[0][2], "http://1.1.1.1:8080")
        credentials = self.credentials.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(credentials), 2)
        self.assertEqual(
            credentials[0].split(":", 1)[0], self.store.imported[0][1]
        )
        self.assertEqual(
            self.credentials.stat().st_mode & 0o777,
            0o600,
        )
        self.assertIn(SID, self.sessionids.read_text(encoding="utf-8"))

    def test_failed_attempt_writes_nothing(self):
        attempts = [
            SignupAttempt("first", True, "", "", "confirmation code rejected"),
            SignupAttempt("second", False, "", "", "proxy refused"),
        ]
        results = self.run_batch(attempts)

        self.assertFalse(any(item.ok for item in results))
        self.assertEqual(results[0].message, "confirmation code rejected")
        self.assertEqual(self.store.imported, [])
        self.assertFalse(self.credentials.exists())
        self.assertFalse(self.sessionids.exists())

    def test_account_with_email_code_but_no_session_keeps_credentials(self):
        # Instagram creates the account and mails the code while the page
        # still shows the form; the session cookie is then lost. The password
        # must still be kept, because a retry would duplicate the account.
        attempt = SignupAttempt(
            "first",
            True,
            "",
            "",
            "account created, but the code screen did not appear",
            account_exists=True,
        )
        results = self.run_batch([attempt], 1)

        self.assertFalse(results[0].ok)
        self.assertIn("credentials appended", results[0].message)
        self.assertTrue(self.credentials.exists())
        self.assertFalse(self.sessionids.exists())
        self.assertEqual(self.store.imported, [])

    def test_rejected_mailbox_falls_back_to_the_next_one(self):
        # Instagram blocked the first mailbox after it rejected a code it had
        # just mailed. Nothing was created, so the account must be retried on
        # the next live mailbox instead of being lost.
        attempts = [
            SignupAttempt(
                "first",
                True,
                "",
                "",
                "Confirmation code invalid or has expired",
                code_rejected=True,
            ),
            SignupAttempt("second", True, SID, "47742538480"),
        ]
        pool = (
            SignupMailbox("one@example.com", "pw-one"),
            SignupMailbox("two@example.com", "pw-two"),
        )
        proxies = ["http://1.1.1.1:8080", "http://2.2.2.2:8080"]
        with patch("src.signup.signup_in_browser", side_effect=attempts):
            results = run_batch_signup(
                self.store,
                1,
                settings(mailboxes=pool),
                proxies,
                sessionid_path=self.sessionids,
                credentials_path=self.credentials,
            )

        self.assertEqual(len(results), 2)
        self.assertFalse(results[0].ok)
        self.assertTrue(results[1].ok)
        # The retry used the second mailbox, so the alias changed with it.
        self.assertTrue(results[0].email.startswith("ig"))
        self.assertNotEqual(results[0].email, results[1].email)
        self.assertEqual(self.store.imported[0][0], SID)

    def test_only_mailbox_blocked_stops_the_batch(self):
        # One mailbox and it is rate-limited, so no further attempt can
        # succeed; the batch must say so instead of burning exits.
        attempts = [
            SignupAttempt(
                "first",
                True,
                "",
                "",
                "Confirmation code invalid or has expired",
                code_rejected=True,
            ),
            SignupAttempt("second", True, SID, "47742538480"),
        ]
        results = self.run_batch(attempts, 2)

        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].ok)
        self.assertEqual(self.store.imported, [])
        self.assertFalse(self.credentials.exists())

    def test_created_account_with_unusable_session_keeps_credentials(self):
        self.store.last_import_error = "rejected"
        self.store.import_session = lambda *args, **kwargs: False
        results = self.run_batch([SignupAttempt("first", True, SID, "47742538480")], 1)

        self.assertFalse(results[0].ok)
        self.assertIn("credentials appended", results[0].message)
        self.assertTrue(self.credentials.exists())
        self.assertFalse(self.sessionids.exists())

    def test_suspended_import_is_not_retried(self):
        calls = []

        def suspended(*args, **kwargs):
            calls.append(1)
            self.store.last_import_error = "suspended"
            return False

        self.store.import_session = suspended
        results = self.run_batch([SignupAttempt("first", True, SID, "47742538480")], 1)

        self.assertEqual(len(calls), 1)
        self.assertIn("credentials appended", results[0].message)
        self.assertIn("Instagram suspended", results[0].message)

    def test_unreachable_import_gets_one_retry(self):
        calls = []

        def unreachable(*args, **kwargs):
            calls.append(1)
            self.store.last_import_error = "unreachable"
            return False

        self.store.import_session = unreachable
        with patch("src.signup.time.sleep"):
            results = self.run_batch(
                [SignupAttempt("first", True, SID, "47742538480")], 1
            )

        self.assertEqual(len(calls), 2)
        self.assertIn("unreachable", results[0].message)

    def test_preflight_failures_do_not_consume_the_browser_retry_budget(self):
        from src.signup import _signup_with_fresh_exits

        proxies = [f"http://1.1.1.{i}:8080" for i in range(1, 7)]
        outcomes = [
            SignupAttempt("first", preflight_failed=True),
            SignupAttempt("first", preflight_failed=True),
            SignupAttempt("first", preflight_failed=True),
            SignupAttempt("first", preflight_failed=True),
            SignupAttempt("first", True, SID, "47742538480"),
        ]
        used = {"1.1.1.1"}
        with patch("src.signup.signup_in_browser", side_effect=outcomes) as run:
            attempt, proxy = _signup_with_fresh_exits(
                settings(),
                build_identity(settings()),
                proxies[0],
                None,
                proxies,
                set(),
                used,
                None,
            )
        self.assertTrue(attempt.sessionid)
        self.assertEqual(run.call_count, 5)
        self.assertEqual(proxy, proxies[4])
        self.assertEqual(len(used), 5)

    def test_never_reuses_one_host_for_two_accounts(self):
        proxies = ["http://1.1.1.1:8080", "http://1.1.1.1:3128"]
        with patch(
            "src.signup.signup_in_browser",
            return_value=SignupAttempt("first", True, SID, "47742538480"),
        ):
            results = run_batch_signup(
                self.store,
                2,
                settings(),
                proxies,
                sessionid_path=self.sessionids,
                credentials_path=self.credentials,
            )
        self.assertEqual(len(results), 1)

    def test_direct_signup_validates_over_the_same_connection(self):
        with patch(
            "src.signup.signup_in_browser",
            return_value=SignupAttempt("first", True, SID, "47742538480"),
        ) as browser:
            results = run_batch_signup(
                self.store,
                1,
                settings(),
                [],
                direct=True,
                sessionid_path=self.sessionids,
                credentials_path=self.credentials,
            )

        self.assertTrue(results[0].ok)
        self.assertIsNone(browser.call_args.args[2])
        self.assertEqual(self.store.imported[0][2:], (None, True))


class CredentialTests(unittest.TestCase):
    def test_append_creates_a_private_file_and_keeps_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "credentials.txt"
            path.write_text("# reporters\n", encoding="utf-8")
            from src.session_refresh import append_credential

            self.assertTrue(append_credential(path, "@first", "pw-1"))
            self.assertTrue(append_credential(path, "second", "pw:2"))
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines, ["# reporters", "first:pw-1", "second:pw:2"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_duplicate_account_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "credentials.txt"
            path.write_text("first:old-password\n", encoding="utf-8")
            from src.session_refresh import append_credential

            self.assertFalse(append_credential(path, "First", "new-password"))
            self.assertEqual(
                path.read_text(encoding="utf-8"), "first:old-password\n"
            )

    def test_unsafe_values_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "credentials.txt"
            from src.session_refresh import append_credential

            self.assertFalse(append_credential(path, "bad:name", "pw"))
            self.assertFalse(append_credential(path, "name", "pw\nadded:line"))
            self.assertFalse(path.exists())


class JsonTests(unittest.TestCase):
    def test_summary_has_no_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signup.json"
            self.assertTrue(
                write_signup_json(
                    path,
                    [
                        SignupResult("first", "ig1@example.com", True, "", "http://1:1"),
                        SignupResult("second", "ig2@example.com", False, "no code"),
                    ],
                )
            )
            text = path.read_text(encoding="utf-8")
            self.assertIn('"created": 1', text)
            self.assertIn('"failed": 1', text)
            self.assertNotIn("secret", text)
            self.assertNotIn(SID, text)


if __name__ == "__main__":
    unittest.main()
