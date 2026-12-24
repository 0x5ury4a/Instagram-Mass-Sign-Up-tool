import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from src.proxy_manager import ProxyManager, normalize_proxy


class ProxyParsingTests(unittest.TestCase):
    def test_normalize_proxy_accepts_common_list_formats(self):
        self.assertEqual(normalize_proxy("1.2.3.4:8080"), "1.2.3.4:8080")
        self.assertEqual(normalize_proxy("http://1.2.3.4:8080"), "1.2.3.4:8080")
        self.assertEqual(normalize_proxy("1.2.3.4:8080:Egypt"), "1.2.3.4:8080")
        self.assertIsNone(normalize_proxy("1.2.3.4"))
        self.assertIsNone(normalize_proxy("999.2.3.4:8080"))
        self.assertIsNone(normalize_proxy("1.2.3.4:70000"))


class ProxyRemovalTests(unittest.TestCase):
    def make_manager(self, path: Path) -> ProxyManager:
        manager = ProxyManager(config={"proxy_output": str(path)})
        manager.working_proxies = ["1.1.1.1:80", "2.2.2.2:80"]
        return manager

    def test_removal_is_persisted_to_the_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "working_proxies.txt"
            manager = self.make_manager(path)

            manager.remove_proxy("http://1.1.1.1:80")

            self.assertEqual(manager.working_proxies, ["2.2.2.2:80"])
            self.assertEqual(path.read_text(encoding="utf-8"), "2.2.2.2:80\n")

    def test_unknown_proxy_does_not_rewrite_the_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "working_proxies.txt"
            path.write_text("9.9.9.9:80\n", encoding="utf-8")
            manager = self.make_manager(path)

            manager.remove_proxy("3.3.3.3:80")

            self.assertEqual(path.read_text(encoding="utf-8"), "9.9.9.9:80\n")

    def test_concurrent_removals_are_thread_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "working_proxies.txt"
            manager = ProxyManager(config={"proxy_output": str(path)})
            proxies = [f"10.0.0.{i}:8080" for i in range(1, 21)]
            manager.working_proxies = list(proxies)
            errors = []

            def drop(items):
                try:
                    for item in items:
                        manager.remove_proxy(item)
                except Exception as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=drop, args=(proxies[:10],))
            t2 = threading.Thread(target=drop, args=(proxies[10:],))
            t1.start()
            t2.start()
            t1.join()
            t2.join()

            self.assertEqual(errors, [])
            self.assertEqual(manager.working_proxies, [])
            self.assertEqual(path.read_text(encoding="utf-8"), "")


class ProxyCacheTests(unittest.TestCase):
    def test_empty_cache_does_not_wipe_an_in_memory_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "working_proxies.txt"
            path.write_text("# nothing validated yet\n\n", encoding="utf-8")
            manager = ProxyManager(config={"proxy_output": str(path)})
            manager.working_proxies = ["1.1.1.1:80"]

            loaded = asyncio.run(manager.load_cached())

            self.assertEqual(loaded, 1)
            self.assertEqual(manager.working_proxies, ["1.1.1.1:80"])

    def test_failed_save_does_not_destroy_the_existing_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "working_proxies.txt"
            path.write_text("9.9.9.9:80\n", encoding="utf-8")
            manager = ProxyManager(config={"proxy_output": str(path)})
            manager.working_proxies = ["1.1.1.1:80"]
            # Point the output at a path whose parent cannot be created.
            manager.output_file = "/proc/definitely/not/writable/working_proxies.txt"

            asyncio.run(manager.save_working())

            self.assertEqual(path.read_text(encoding="utf-8"), "9.9.9.9:80\n")

    def test_parse_lines_deduplicates(self):
        manager = ProxyManager(config={})
        parsed = manager._parse_lines(
            ["1.1.1.1:80", "http://1.1.1.1:80", "2.2.2.2:80", "junk"]
        )
        self.assertEqual(parsed, ["1.1.1.1:80", "2.2.2.2:80"])


class ResidentialPoolTests(unittest.TestCase):
    def make_manager(self, tmp: str) -> ProxyManager:
        config = {
            "proxy_output": str(Path(tmp) / "working_proxies.txt"),
            "signup_proxy_file": str(Path(tmp) / "residential.txt"),
        }
        return ProxyManager(config=config)

    def test_output_path_follows_the_residential_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = self.make_manager(tmp)
            self.assertEqual(manager.output_path.name, "working_proxies.txt")
            manager.residential = True
            self.assertEqual(manager.output_path.name, "residential.txt")

    def test_keep_residential_drops_hosting_and_duplicate_hosts(self):
        profiles = {
            "1.1.1.1": {"hosting": True, "proxy": True},
            "2.2.2.2": {"hosting": False, "proxy": False},
            "3.3.3.3": {"hosting": False, "proxy": True},
            "4.4.4.4": {"hosting": False, "proxy": False},
        }

        manager = ProxyManager(config={})
        proxies = ["1.1.1.1:80", "2.2.2.2:80", "2.2.2.2:81", "3.3.3.3:80", "4.4.4.4:80"]
        classify = AsyncMock(return_value=profiles)
        with patch.object(manager, "_classify_hosts", new=classify):
            kept = asyncio.run(manager._keep_residential(proxies))
        # 1.1.1.1 is hosting; 2.2.2.2:81 shares a host with 2.2.2.2:80.
        # Unflagged exits come before ip-api's proxy-flagged fallback.
        self.assertEqual(kept, ["2.2.2.2:80", "4.4.4.4:80", "3.3.3.3:80"])
        # One batch classification call for the unique hosts, not one per proxy.
        self.assertEqual(classify.await_count, 1)
        self.assertEqual(
            classify.await_args.args[0], ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]
        )

    def test_keep_residential_fails_open_when_lookup_is_unavailable(self):
        manager = ProxyManager(config={})
        with patch.object(
            manager, "_classify_hosts", new=AsyncMock(return_value={})
        ):
            kept = asyncio.run(manager._keep_residential(["1.1.1.1:80", "2.2.2.2:80"]))
        self.assertEqual(kept, ["1.1.1.1:80", "2.2.2.2:80"])

    def test_unclassified_exits_follow_confirmed_clean_ones(self):
        manager = ProxyManager(config={})
        profiles = {
            "1.1.1.1": None,
            "2.2.2.2": {"hosting": False, "proxy": False},
        }
        with patch.object(
            manager, "_classify_hosts", new=AsyncMock(return_value=profiles)
        ):
            kept = asyncio.run(
                manager._keep_residential(["1.1.1.1:80", "2.2.2.2:80"])
            )
        self.assertEqual(kept, ["2.2.2.2:80", "1.1.1.1:80"])

    def test_unique_hosts_keeps_first_port_in_order(self):
        self.assertEqual(
            ProxyManager._unique_hosts(
                ["1.1.1.1:80", "2.2.2.2:80", "1.1.1.1:81", "3.3.3.3:3128"]
            ),
            ["1.1.1.1:80", "2.2.2.2:80", "3.3.3.3:3128"],
        )

    def test_batch_profiles_maps_successes_by_position(self):
        payload = [
            {"status": "success", "hosting": True, "query": "1.1.1.1"},
            {"status": "fail", "message": "private range", "query": "10.0.0.1"},
            {"status": "success", "hosting": False, "query": "2.2.2.2"},
        ]
        profiles = ProxyManager._batch_profiles(
            ["1.1.1.1", "10.0.0.1", "2.2.2.2"], payload
        )
        self.assertEqual(sorted(profiles), ["1.1.1.1", "2.2.2.2"])
        self.assertTrue(profiles["1.1.1.1"]["hosting"])
        self.assertFalse(profiles["2.2.2.2"]["hosting"])

    def test_residential_defaults(self):
        manager = ProxyManager(config={})
        self.assertFalse(manager.residential)
        from src.proxy_manager import (
            RESIDENTIAL_MIN_BYTES,
            SIGNUP_TEST_URL,
            ProxyManager as ModuleProxyManager,
        )

        self.assertIn("emailsignup", SIGNUP_TEST_URL)
        self.assertEqual(manager.residential_url, SIGNUP_TEST_URL)
        self.assertGreater(RESIDENTIAL_MIN_BYTES, 0)
        self.assertIs(ModuleProxyManager, ProxyManager)


if __name__ == "__main__":
    unittest.main()
