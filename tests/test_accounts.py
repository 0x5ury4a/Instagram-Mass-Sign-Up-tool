import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.account_store import AccountStore


class FakeAPI:
    """Stands in for InstagramAPI so the store can be tested without network."""

    def __init__(self, proxy_manager=None, config=None):
        self.config = dict(config or {})
        self.username = str(self.config.get("username") or "")
        self.session_path = Path(self.config["session_file"])
        self.proxy = None
        self.logged_in = False
        self.login_args = None
        self.logged_out = False
        self.restored = False

    @property
    def is_logged_in(self):
        return self.logged_in or getattr(self, "_logged_in", False)

    def adopt_sessionid(self, sessionid, expected_username=""):
        self.adopted = (sessionid, expected_username)
        client = SimpleNamespace(
            username=expected_username or "imported",
            get_settings=lambda: {"cookies": {"sessionid": "test"}},
        )
        return client, client.username, "http://imported:1"

    def _save_session(self):
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        self.session_path.write_text('{"cookies": {}}', encoding="utf-8")
        self._meta_path().write_text(
            json.dumps(
                {
                    "username": self.username,
                    "proxy": getattr(self, "_proxy", None),
                    "saved_at": int(time.time()),
                    "imported": bool(getattr(self, "_imported", False)),
                }
            ),
            encoding="utf-8",
        )

    def _save_device_profile(self, client, username):
        path = self.session_path.with_name(
            f"{self.session_path.stem}.device{self.session_path.suffix}"
        )
        path.write_text(json.dumps({"account": username}), encoding="utf-8")

    def restore_session(self):
        self.restored = True
        self.logged_in = self.session_path.exists()
        return self.logged_in

    def _meta_path(self):
        return self.session_path.with_suffix(self.session_path.suffix + ".meta")

    def login(
        self,
        username=None,
        password=None,
        force=False,
        verification_code="",
        two_factor_method="",
    ):
        self.login_args = (username, password, force)
        self.two_factor_args = (verification_code, two_factor_method)
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        self.session_path.write_text("{}", encoding="utf-8")
        self._meta_path().write_text(
            json.dumps(
                {
                    "username": username or self.username,
                    "proxy": "http://assigned:1",
                    "saved_at": int(time.time()),
                }
            ),
            encoding="utf-8",
        )
        self.username = username or self.username
        self.logged_in = True
        return True

    def logout(self):
        self.logged_out = True
        for path in (
            self.session_path,
            self._meta_path(),
            self.session_path.with_name(
                f"{self.session_path.stem}.device{self.session_path.suffix}"
            ),
        ):
            try:
                path.unlink()
            except FileNotFoundError:
                pass


class AccountStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.legacy = self.root / "session.json"
        self.accounts_dir = self.root / "sessions"
        self.config = {
            "use_proxy": False,
            "session_file": str(self.legacy),
            "accounts_dir": str(self.accounts_dir),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def write_account(self, username, proxy):
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        path = self.accounts_dir / f"{username.lower()}.json"
        path.write_text("{}", encoding="utf-8")
        path.with_suffix(".json.meta").write_text(
            json.dumps(
                {
                    "username": username,
                    "proxy": proxy,
                    "saved_at": int(time.time()),
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_migrates_legacy_session_with_metadata_and_device(self):
        self.legacy.write_text("{}", encoding="utf-8")
        self.legacy.with_suffix(".json.meta").write_text(
            json.dumps(
                {
                    "username": "alice",
                    "proxy": "http://one:1",
                    "saved_at": int(time.time()),
                }
            ),
            encoding="utf-8",
        )
        device = self.root / "session.device.json"
        device.write_text('{"account": "alice"}', encoding="utf-8")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)

        self.assertFalse(self.legacy.exists())
        self.assertTrue((self.accounts_dir / "alice.json").exists())
        self.assertTrue((self.accounts_dir / "alice.json.meta").exists())
        self.assertTrue((self.accounts_dir / "alice.device.json").exists())
        self.assertEqual(store.active, "alice")
        self.assertEqual(
            [record.username for record in store.accounts()], ["alice"]
        )

    def test_lists_multiple_accounts_and_persists_active(self):
        self.write_account("alice", "http://one:1")
        self.write_account("bob", "http://two:2")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            self.assertEqual(
                [record.username for record in store.accounts()], ["alice", "bob"]
            )
            self.assertTrue(store.set_active("bob"))

            second = AccountStore(self.config)

        self.assertEqual(second.active, "bob")
        self.assertIn("http://one:1", second.used_proxies(exclude="bob"))
        self.assertNotIn("http://two:2", second.used_proxies(exclude="bob"))

    def test_api_for_uses_per_account_file_and_excludes_other_proxies(self):
        self.write_account("alice", "http://one:1")
        self.write_account("bob", "http://two:2")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            api = store.api_for("alice")

        self.assertEqual(Path(api.config["session_file"]).name, "alice.json")
        self.assertEqual(api.config["username"], "alice")
        self.assertIn("http://two:2", api.config["proxy_exclude"])
        self.assertNotIn("http://one:1", api.config["proxy_exclude"])

    def test_configured_proxy_exclude_survives_account_pinning(self):
        self.config["proxy_exclude"] = ["http://banned:9"]
        self.write_account("alice", "http://one:1")
        self.write_account("bob", "http://two:2")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            api = store.api_for("alice")

        self.assertIn("http://banned:9", api.config["proxy_exclude"])
        self.assertIn("http://two:2", api.config["proxy_exclude"])
        self.assertNotIn("http://one:1", api.config["proxy_exclude"])

    def test_login_adds_an_account_without_touching_the_first(self):
        self.write_account("alice", "http://one:1")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            self.assertTrue(store.login_account("bob", "secret"))

        self.assertTrue((self.accounts_dir / "alice.json").exists())
        self.assertTrue((self.accounts_dir / "bob.json").exists())
        self.assertEqual(store.active, "bob")
        self.assertEqual(
            sorted(record.username for record in store.accounts()),
            ["alice", "bob"],
        )

    def test_login_passes_two_factor_and_non_interactive_options(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            self.assertTrue(
                store.login_account(
                    "alice",
                    "secret",
                    verification_code="123456",
                    two_factor_method="totp",
                    non_interactive=True,
                )
            )
            api = store.api_for("alice")
        self.assertEqual(api.two_factor_args, ("123456", "totp"))
        self.assertTrue(api.non_interactive)

    def test_sessionid_for_reads_cookie_and_authorization_fallback(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
        path = store.path_for("alice")
        path.write_text(
            json.dumps({"cookies": {"sessionid": "111%3A" + "a" * 60}}),
            encoding="utf-8",
        )
        self.assertEqual(store.sessionid_for("alice"), "111%3A" + "a" * 60)

        path.write_text(
            json.dumps(
                {
                    "cookies": {},
                    "authorization_data": {"sessionid": "222%3A" + "b" * 60},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(store.sessionid_for("alice"), "222%3A" + "b" * 60)
        self.assertEqual(store.sessionid_for("missing"), "")

    def test_two_accounts_stay_logged_in_and_switch_between_them(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            self.assertTrue(store.login_account("alice", "secret"))
            alice_api = store.api_for("alice")
            self.assertTrue(store.login_account("bob", "secret"))
            bob_api = store.api_for("bob")

            self.assertTrue(alice_api.is_logged_in)
            self.assertTrue(bob_api.is_logged_in)
            self.assertEqual(store.active, "bob")

            switched = store.switch("alice")

        self.assertIs(switched, alice_api)
        self.assertEqual(store.active, "alice")
        self.assertTrue(alice_api.is_logged_in)
        self.assertTrue(bob_api.is_logged_in)

    def test_switch_restores_a_saved_account_on_first_use(self):
        self.write_account("alice", "http://one:1")
        self.write_account("bob", "http://two:2")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            api = store.switch("bob")

        self.assertEqual(store.active, "bob")
        self.assertTrue(api.restored)
        self.assertTrue(api.is_logged_in)

    def test_remove_account_falls_back_to_the_remaining_one(self):
        self.write_account("alice", "http://one:1")
        self.write_account("bob", "http://two:2")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            store.set_active("alice")
            self.assertTrue(store.remove_account("alice"))

        self.assertFalse(store.find("alice"))
        self.assertTrue((self.accounts_dir / "bob.json").exists())
        self.assertEqual(store.active, "bob")

    def test_slug_is_filesystem_safe(self):
        self.assertEqual(AccountStore._slug("Test.User_1"), "test.user_1")
        self.assertEqual(AccountStore._slug("  weird/name  "), "weird_name")

    def test_import_session_saves_the_resolved_account(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            self.assertTrue(store.import_session("123%3Aabcdef", "imported"))

        self.assertTrue((self.accounts_dir / "imported.json").exists())
        meta = json.loads(
            (self.accounts_dir / "imported.json.meta").read_text()
        )
        self.assertEqual(meta["username"], "imported")
        self.assertEqual(meta["proxy"], "http://imported:1")
        self.assertTrue(meta["imported"])
        self.assertTrue((self.accounts_dir / "imported.device.json").exists())
        self.assertEqual(store.active, "imported")

    def test_import_session_pins_the_signup_exit_on_the_probe(self):
        seen = []

        class RecordingAPI(FakeAPI):
            def __init__(self, proxy_manager=None, config=None):
                super().__init__(proxy_manager=proxy_manager, config=config)
                seen.append(dict(config or {}))

        with patch("src.account_store.InstagramAPI", RecordingAPI):
            store = AccountStore(self.config)
            self.assertTrue(
                store.import_session(
                    "123%3Aabcdef", "imported", proxy="http://signup.example:8080"
                )
            )

        self.assertEqual(seen[0]["proxy"], "http://signup.example:8080")
        self.assertTrue(seen[0]["use_proxy"])

    def test_import_session_direct_validates_without_a_proxy(self):
        seen = []

        class RecordingAPI(FakeAPI):
            def __init__(self, proxy_manager=None, config=None):
                super().__init__(proxy_manager=proxy_manager, config=config)
                seen.append(dict(config or {}))

        config = dict(self.config, use_proxy=True)
        with patch("src.account_store.InstagramAPI", RecordingAPI):
            store = AccountStore(config)
            self.assertTrue(store.import_session("123%3Aabcdef", "imported", direct=True))

        self.assertFalse(seen[0]["use_proxy"])
        self.assertTrue(seen[0]["allow_direct_fallback"])

    def test_import_records_the_probe_failure_reason(self):
        class SuspendedAPI(FakeAPI):
            def adopt_sessionid(self, sessionid, expected_username=""):
                self.last_adopt_error = "suspended"
                return None, None, None

        with patch("src.account_store.InstagramAPI", SuspendedAPI):
            store = AccountStore(self.config)
            self.assertFalse(store.import_session("123%3Aabcdef", "imported"))

        self.assertEqual(store.last_import_error, "suspended")

    def test_import_clears_the_failure_reason_on_success(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            store.last_import_error = "unreachable"
            self.assertTrue(store.import_session("123%3Aabcdef", "imported"))

        self.assertEqual(store.last_import_error, "")

    def test_import_sessions_continues_after_a_failure(self):
        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            with patch.object(
                store,
                "import_session",
                side_effect=[True, False, True],
            ):
                imported, failed = store.import_sessions(["one", "two", "three"])

        self.assertEqual(imported, 2)
        self.assertEqual(failed, [2])

    def test_find_by_sessionid_matches_the_saved_user_id(self):
        path = self.write_account("alice", "http://one:1")
        path.write_text(
            json.dumps(
                {"authorization_data": {"ds_user_id": "47742538480"}}
            ),
            encoding="utf-8",
        )

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)

        record = store.find_by_sessionid("47742538480%3Aabcdef")
        self.assertIsNotNone(record)
        self.assertEqual(record.username, "alice")
        self.assertIsNone(store.find_by_sessionid("999999%3Aabcdef"))

    def test_account_record_reports_imported_sessions(self):
        self.write_account("alice", "http://one:1")
        meta_path = self.accounts_dir / "alice.json.meta"
        meta = json.loads(meta_path.read_text())
        meta["imported"] = True
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)
            record = store.find("alice")

        self.assertIsNotNone(record)
        self.assertTrue(record.imported)


class ImportSessionDefectTests(unittest.TestCase):
    """Regression tests for the import probe and duplicate-record handling."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.accounts_dir = self.root / "sessions"
        self.config = {
            "use_proxy": False,
            "session_file": str(self.root / "session.json"),
            "accounts_dir": str(self.accounts_dir),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def make_api(self, resolved, ds_user_id="123", proxy="http://adopted:1"):
        """A fake InstagramAPI that resolves a fixed account."""

        class ProbeAPI(FakeAPI):
            def __init__(self, proxy_manager=None, config=None):
                super().__init__(proxy_manager=proxy_manager, config=config)
                self.config_seen = dict(config or {})
                self.authorization_data = {"ds_user_id": ds_user_id}
                self._meta = {}

            def adopt_sessionid(self, sessionid, expected_username=""):
                self.adopted = (sessionid, expected_username)
                client = SimpleNamespace(
                    username=resolved,
                    authorization_data={"ds_user_id": ds_user_id},
                    get_settings=lambda: {"cookies": {"sessionid": "test"}},
                )
                return client, resolved, proxy

            def _save_session(self):
                # Mirror InstagramAPI._save_meta, which carries an active login
                # pause from self._meta into the saved metadata.
                super()._save_session()
                meta_path = self._meta_path()
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                for key in ("login_block_until", "login_block_reason"):
                    if key in self._meta:
                        meta[key] = self._meta[key]
                meta_path.write_text(json.dumps(meta), encoding="utf-8")

        return ProbeAPI

    def test_probe_files_are_removed_after_a_successful_import(self):
        api = self.make_api("imported")
        with patch("src.account_store.InstagramAPI", api):
            store = AccountStore(self.config)
            self.assertTrue(store.import_session("123%3Aabcdef", "imported"))

        leftovers = [
            path.name
            for path in self.accounts_dir.iterdir()
            if path.name.startswith(".import-probe")
        ]
        self.assertEqual(leftovers, [])

    def test_probe_files_are_removed_when_the_probe_raises(self):
        class ExplodingAPI(FakeAPI):
            def adopt_sessionid(self, sessionid, expected_username=""):
                # Mimic a probe that wrote its session before failing.
                self.session_path.parent.mkdir(parents=True, exist_ok=True)
                self.session_path.write_text("{}", encoding="utf-8")
                raise RuntimeError("network died")

        with patch("src.account_store.InstagramAPI", ExplodingAPI):
            store = AccountStore(self.config)
            with self.assertRaises(RuntimeError):
                store.import_session("123%3Aabcdef", "imported")

        self.assertFalse((self.accounts_dir / ".import-probe.json").exists())
        self.assertFalse((self.accounts_dir / ".import-probe.json.meta").exists())

    def test_probe_never_uses_a_loose_relative_session_path(self):
        seen = []

        class RecordingAPI(FakeAPI):
            def __init__(self, proxy_manager=None, config=None):
                super().__init__(proxy_manager=proxy_manager, config=config)
                seen.append(dict(config or {}))

        with patch("src.account_store.InstagramAPI", RecordingAPI):
            store = AccountStore(self.config)
            store.import_session("123%3Aabcdef", "imported")

        probe_path = Path(seen[0]["session_file"])
        self.assertTrue(probe_path.is_absolute())
        self.assertEqual(probe_path.parent, self.accounts_dir)
        self.assertTrue(probe_path.name.startswith("."))

    def test_pinned_probe_disables_direct_fallback(self):
        seen = []

        class RecordingAPI(FakeAPI):
            def __init__(self, proxy_manager=None, config=None):
                super().__init__(proxy_manager=proxy_manager, config=config)
                seen.append(dict(config or {}))

        config = dict(self.config, use_proxy=False)
        with patch("src.account_store.InstagramAPI", RecordingAPI):
            store = AccountStore(config)
            store.import_session(
                "123%3Aabcdef", "imported", proxy="http://signup.example:8080"
            )

        self.assertTrue(seen[0]["use_proxy"])
        self.assertEqual(seen[0]["proxy"], "http://signup.example:8080")
        self.assertFalse(seen[0]["allow_direct_fallback"])

    def test_import_under_a_new_name_drops_the_stale_record(self):
        """A rename must not leave two files for one user id."""
        old = self.accounts_dir / "oldname.json"
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        old.write_text(
            json.dumps({"authorization_data": {"ds_user_id": "123"}}),
            encoding="utf-8",
        )
        (self.accounts_dir / "oldname.json.meta").write_text(
            json.dumps({"username": "oldname", "proxy": "http://stale:1"}),
            encoding="utf-8",
        )
        (self.accounts_dir / "oldname.device.json").write_text("{}", encoding="utf-8")

        with patch("src.account_store.InstagramAPI", self.make_api("newname")):
            store = AccountStore(self.config)
            self.assertTrue(store.import_session("123%3Aabcdef", "newname"))

        self.assertFalse(old.exists())
        self.assertFalse((self.accounts_dir / "oldname.json.meta").exists())
        self.assertFalse((self.accounts_dir / "oldname.device.json").exists())
        self.assertEqual([r.username for r in store.accounts()], ["newname"])

    def test_import_keeps_an_unrelated_account(self):
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        other = self.accounts_dir / "other.json"
        other.write_text(
            json.dumps({"authorization_data": {"ds_user_id": "999"}}),
            encoding="utf-8",
        )
        (self.accounts_dir / "other.json.meta").write_text(
            json.dumps({"username": "other", "proxy": "http://other:1"}),
            encoding="utf-8",
        )

        with patch("src.account_store.InstagramAPI", self.make_api("imported")):
            store = AccountStore(self.config)
            self.assertTrue(store.import_session("123%3Aabcdef", "imported"))

        self.assertTrue(other.exists())
        self.assertEqual(
            [r.username for r in store.accounts()], ["imported", "other"]
        )

    def test_import_carries_the_login_cooldown_of_the_stale_record(self):
        until = int(time.time()) + 900
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        (self.accounts_dir / "oldname.json").write_text(
            json.dumps({"authorization_data": {"ds_user_id": "123"}}),
            encoding="utf-8",
        )
        (self.accounts_dir / "oldname.json.meta").write_text(
            json.dumps(
                {
                    "username": "oldname",
                    "proxy": "http://stale:1",
                    "login_block_until": until,
                    "login_block_reason": "challenge",
                }
            ),
            encoding="utf-8",
        )

        with patch("src.account_store.InstagramAPI", self.make_api("newname")):
            store = AccountStore(self.config)
            self.assertTrue(store.import_session("123%3Aabcdef", "newname"))

        meta = json.loads(
            (self.accounts_dir / "newname.json.meta").read_text(encoding="utf-8")
        )
        self.assertEqual(meta["login_block_until"], until)
        self.assertEqual(meta["login_block_reason"], "challenge")

    def test_probe_files_are_not_listed_as_accounts(self):
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        (self.accounts_dir / ".import-probe.json").write_text("{}", encoding="utf-8")
        (self.accounts_dir / ".import-probe.json.meta").write_text(
            json.dumps({"username": "ghost"}), encoding="utf-8"
        )

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)

        self.assertEqual(store.accounts(), [])
        self.assertIsNone(store.active)
        self.assertFalse((self.accounts_dir / ".import-probe.json").exists())

    def test_a_stale_probe_meta_does_not_exclude_its_exit(self):
        """The probe file must not be mistaken for a pinned sibling account."""
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        (self.accounts_dir / ".import-probe.json.meta").write_text(
            json.dumps({"username": "ghost", "proxy": "http://only:1"}),
            encoding="utf-8",
        )

        with patch("src.account_store.InstagramAPI", FakeAPI):
            store = AccountStore(self.config)

        self.assertEqual(store.used_proxies(), set())


if __name__ == "__main__":
    unittest.main()
