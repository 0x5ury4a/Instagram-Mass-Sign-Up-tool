"""Public proxy scraping, validation and rotation.

The pool is built from a set of public proxy-list sources, validated
concurrently against Instagram, and the survivors are cached on disk so
later runs start fast.
"""

from __future__ import annotations

import asyncio
import os
import random
import re
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import aiofiles
import aiohttp

from .instagram_api import proxy_host
from .utils import print_error, print_status, print_success

BASE_DIR = Path(__file__).resolve().parent.parent

# Public lists that expose plain "ip:port" (or "scheme://ip:port") lines.
DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
    "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    # Large aggregators. The signup pool is starved of candidates (the
    # residential screen keeps roughly one exit in ten), so the wider these
    # lists are the better the odds of finding a non-hosting exit that still
    # renders Instagram's web form.
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt",
]

DEFAULT_TEST_URL = (
    "https://i.instagram.com/api/v1/accounts/current_user/?edit=true"
)

# Instagram's own clients call this endpoint on startup. It answers with a
# small JSON body even when unauthenticated, so it proves that a proxy can
# reach the API host (not just the web CDN that serves consent walls).
DEFAULT_VALIDATION_MARKER = '"status"'
DEFAULT_VALIDATION_CONTENT_TYPE = "application/json"

# Signup proxies must be non-hosting and must load the real sign-up form, not
# just answer the API host; the form inputs only appear once the web client has
# rendered. Keep the two checks here so the signup pool is built by the same
# validated scrape as the general proxy pool.
SIGNUP_TEST_URL = "https://www.instagram.com/accounts/emailsignup/"
RESIDENTIAL_MIN_BYTES = 100_000

# ip-api's free tier allows 15 requests/minute. Its batch endpoint classifies
# up to 100 hosts per request, so residential screening batches the exits
# instead of looking each one up separately (a sequential lookup with a pause
# took minutes per thousand candidates).
IPAPI_BATCH_URL = "http://ip-api.com/batch"
IPAPI_BATCH_FIELDS = (
    "status,hosting,proxy,mobile,country,countryCode,timezone,query"
)
IPAPI_BATCH_SIZE = 100
IPAPI_BATCH_INTERVAL = 4.1
WEB_SCREEN_CONCURRENCY = 120

PROXY_RE = re.compile(
    r"^(?:https?://)?"
    r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})"
    r"(?::\S+)?$"  # some lists append a country, e.g. "1.2.3.4:8080:Egypt"
)

# instagrapi uses the mobile API, so validate with a mobile client identity.
INSTAGRAM_USER_AGENT = (
    "Instagram 275.0.0.27.98 Android (33/13; 420dpi; 1080x2400; "
    "samsung; SM-G991B; o1s; exynos2100; en_US; 458229237)"
)
INSTAGRAM_APP_ID = "567067343352427"


def normalize_proxy(value: str) -> Optional[str]:
    """Return a clean ``ip:port`` string, or ``None`` if it is not a proxy."""
    if not value:
        return None

    value = value.strip()
    match = PROXY_RE.match(value)
    if not match:
        return None

    ip, port = match.group(1), int(match.group(2))
    if not 0 < port < 65536:
        return None
    if any(int(octet) > 255 for octet in ip.split(".")):
        return None

    return f"{ip}:{port}"


class ProxyManager:
    """Scrapes, validates and rotates a pool of public HTTP proxies."""

    def __init__(self, proxy_file: Optional[str] = None, config: Optional[dict] = None):
        cfg: Dict = dict(config or {})

        self.proxy_file = proxy_file or cfg.get("proxy_file")
        self.output_file = cfg.get("proxy_output") or "working_proxies.txt"
        # Signup exits come from the same scrape but need a different filter:
        # the public lists are mostly hosting IPs, which Instagram's sign-up
        # form refuses. This mode keeps only non-hosting exits that really
        # render the web form, and writes them to a separate file because a
        # residential list is far too scarce to share with the general proxy pool.
        self.residential = False
        self.residential_file = cfg.get("signup_proxy_file") or "residential.txt"
        self.residential_url = SIGNUP_TEST_URL
        self.sources = list(cfg.get("proxy_sources") or DEFAULT_SOURCES)
        self.test_url = cfg.get("proxy_test_url") or DEFAULT_TEST_URL
        self.timeout = float(cfg.get("proxy_timeout") or 8)
        self.concurrency = max(1, int(cfg.get("proxy_concurrency") or 500))
        self.validate_retries = max(1, int(cfg.get("proxy_validate_retries") or 1))
        self.recheck_rounds = max(0, int(cfg.get("proxy_recheck_rounds", 1)))
        self.max_candidates = int(cfg.get("proxy_max_candidates") or 0)
        self.validation_marker = cfg.get(
            "proxy_validation_marker", DEFAULT_VALIDATION_MARKER
        )
        self.validation_content_type = cfg.get(
            "proxy_validation_content_type", DEFAULT_VALIDATION_CONTENT_TYPE
        )

        self.proxies: List[str] = []
        self.working_proxies: List[str] = []
        self._index = 0
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ paths
    @staticmethod
    def _resolve(path: str | Path) -> Path:
        path = Path(path).expanduser()
        return path if path.is_absolute() else BASE_DIR / path

    @property
    def output_path(self) -> Path:
        name = self.residential_file if self.residential else self.output_file
        return self._resolve(name)

    # ----------------------------------------------------------------- loading
    async def load_cached(self) -> int:
        """Load the previously validated pool without re-checking it.

        A cache that parses to nothing (empty file, or only comments) must not
        wipe a pool that is already validated in memory: ``refresh_proxies``
        keeps its survivors there when the re-check finds nothing, and the CLI
        calls this as the fallback for a failed refresh.
        """
        path = self.output_path
        if not path.exists():
            return 0

        try:
            async with aiofiles.open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = await fh.read()
            age = time.time() - path.stat().st_mtime
        except OSError as exc:
            print_error(f"Could not read cached proxy list: {exc}")
            return 0

        proxies = self._parse_lines(content.splitlines())
        if not proxies and self.working_proxies:
            print_status(
                f"Cached proxy list {path.name} is empty; keeping the "
                f"{len(self.working_proxies)} proxies already loaded."
            )
            return len(self.working_proxies)

        with self._lock:
            self.working_proxies = proxies
            self.proxies = list(proxies)
            self._index = 0

        if proxies:
            print_status(
                f"Loaded {len(proxies)} cached proxies from {path.name} "
                f"({self._format_age(age)} old)"
            )
            if age > 6 * 3600:
                print_status("Cached proxies are stale - refresh them from the menu (option 3).")
        return len(proxies)

    async def ensure_proxies(self) -> bool:
        """Make sure a pool exists, scraping one on first use if necessary."""
        if self.working_proxies:
            return True
        return await self.refresh_proxies() > 0

    async def load_proxies(self) -> int:
        """Load a proxy file if configured, otherwise refresh from the internet."""
        return await self.refresh_proxies()

    async def refresh_proxies(self) -> int:
        """Scrape, validate and cache a fresh pool. Returns the working count."""
        self.proxies = []

        if self.proxy_file:
            path = self._resolve(self.proxy_file)
            if not path.exists():
                print_error(f"Proxy file not found: {path}")
                return 0
            await self._load_from_file()
        else:
            await self._load_from_sources()

        if not self.proxies:
            print_error("No proxy candidates found. Check your network connection.")
            # Leave any pool that is already in memory alone; the cached list
            # on disk is still valid for this session.
            return 0

        if self.residential:
            # Two ports on one host share an exit IP, and the validation and
            # web screen below are per-exit work. Collapse duplicates before
            # spending requests on them.
            before = len(self.proxies)
            self.proxies = self._unique_hosts(self.proxies)
            if len(self.proxies) != before:
                print_status(
                    f"Residential mode: {len(self.proxies)} unique exit hosts "
                    f"from {before} candidates (one per host)."
                )

        if self.max_candidates and len(self.proxies) > self.max_candidates:
            self.proxies = random.sample(self.proxies, self.max_candidates)

        print_status(
            f"Validating {len(self.proxies)} proxies against {self.test_url} "
            f"(concurrency: {self.concurrency})..."
        )
        working = await self._validate_all(self.proxies)

        # Public proxies are flaky: re-check the survivors so the cached pool
        # contains proxies that keep working, not just ones that answered once.
        for round_no in range(1, self.recheck_rounds + 1):
            if not working:
                break
            print_status(
                f"Re-checking {len(working)} survivors "
                f"(round {round_no}/{self.recheck_rounds})..."
            )
            await asyncio.sleep(2)
            working = await self._validate_all(working)

        if working and self.residential:
            # Two gates: the API check above proves the proxy reaches
            # Instagram, then the web check proves the sign-up page itself is
            # served (the API host and the web host do not block alike).
            working = await self._keep_residential(working)
            working = await self._screen_web(working)

        if working:
            with self._lock:
                self.working_proxies = working
                self._index = 0
            await self.save_working()
            print_success(
                f"{len(working)} working proxies saved to {self.output_path}"
            )
            return len(working)

        # Keep the pool that is already in memory: the saved cache is still on
        # disk, and dropping it here would leave this session with no proxies.
        print_error(
            "None of the candidates passed validation. Public proxies are "
            "volatile - try refreshing again in a minute. Existing cache kept."
        )
        return 0

    async def _screen_web(self, proxies: List[str]) -> List[str]:
        """Keep the exits that actually load the sign-up page on the web host.

        A browser User-Agent is used because Instagram's mobile client identity
        is redirected from ``www``. The page shell is a few hundred kilobytes;
        small bodies are consent walls or refusal stubs, not the form.
        """
        semaphore = asyncio.Semaphore(
            min(WEB_SCREEN_CONCURRENCY, max(1, len(proxies)))
        )
        timeout = aiohttp.ClientTimeout(total=20)
        connector = aiohttp.TCPConnector(limit=0, force_close=True, ttl_dns_cache=300)
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) "
                "Gecko/20100101 Firefox/129.0"
            ),
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.9",
        }
        kept: List[str] = []

        async def check(session: aiohttp.ClientSession, proxy: str) -> bool:
            async with semaphore:
                try:
                    async with session.get(
                        self.residential_url,
                        proxy=proxy if "://" in proxy else f"http://{proxy}",
                        allow_redirects=True,
                    ) as response:
                        final = str(response.url).lower()
                        if response.status != 200 or "/challenge" in final:
                            return False
                        # The sign-up shell is large; only the threshold matters,
                        # so stop reading as soon as the page is proven to be the
                        # full form rather than draining the whole response.
                        size = 0
                        async for chunk in response.content.iter_chunked(64 * 1024):
                            size += len(chunk)
                            if size >= RESIDENTIAL_MIN_BYTES:
                                return True
                        return False
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    return False
                except Exception:
                    return False

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers=headers,
            trust_env=False,
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as session:
            results = await asyncio.gather(
                *(check(session, proxy) for proxy in proxies)
            )
        kept = [proxy for proxy, ok in zip(proxies, results) if ok]
        print_status(
            f"Web screen: {len(kept)} of {len(proxies)} exits load the sign-up page."
        )
        return kept

    @staticmethod
    def _unique_hosts(proxies: Iterable[str]) -> List[str]:
        """Keep the first proxy per exit host, preserving order."""
        kept: List[str] = []
        seen: set = set()
        for proxy in proxies:
            host = proxy_host(proxy)
            if not host or host in seen:
                continue
            seen.add(host)
            kept.append(proxy)
        return kept

    @staticmethod
    def _batch_profiles(
        batch: List[str], payload: object
    ) -> Dict[str, Dict[str, object]]:
        """Map a successful ip-api batch response back to its exit hosts."""
        profiles: Dict[str, Dict[str, object]] = {}
        if not isinstance(payload, list):
            return profiles
        for host, item in zip(batch, payload):
            if isinstance(item, dict) and item.get("status") == "success":
                profiles[host] = item
        return profiles

    async def _classify_hosts(
        self, hosts: List[str]
    ) -> Dict[str, Optional[Dict[str, object]]]:
        """Classify exit hosts in ip-api batches; failures yield ``None``.

        A failed, throttled or malformed batch is treated as unclassified so
        the caller fails open rather than dropping good exits.
        """
        result: Dict[str, Optional[Dict[str, object]]] = {
            host: None for host in hosts
        }
        if not hosts:
            return result
        batches = [
            hosts[index : index + IPAPI_BATCH_SIZE]
            for index in range(0, len(hosts), IPAPI_BATCH_SIZE)
        ]
        timeout = aiohttp.ClientTimeout(total=15)
        connector = aiohttp.TCPConnector(limit=1, force_close=True)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            trust_env=False,
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as session:
            for position, batch in enumerate(batches):
                if position:
                    await asyncio.sleep(IPAPI_BATCH_INTERVAL)
                try:
                    async with session.post(
                        IPAPI_BATCH_URL,
                        params={"fields": IPAPI_BATCH_FIELDS},
                        json=batch,
                    ) as response:
                        if response.status != 200:
                            continue
                        payload = await response.json(content_type=None)
                except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                    continue
                result.update(self._batch_profiles(batch, payload))
        return result

    async def _keep_residential(self, proxies: List[str]) -> List[str]:
        """Drop hosting exits and keep one proxy per exit host.

        Instagram's sign-up form is refused from datacenter ranges, and two
        entry points on one host share an exit IP, so only the first proxy per
        host is kept. Lookups are batched through ip-api's batch endpoint: the
        free classifier is capped per minute, and one lookup per proxy made a
        residential refresh take many minutes. A failed lookup keeps the proxy
        (fail open) because an outage must not throw away the whole pool.
        """
        unique_hosts: List[str] = []
        seen_hosts: set = set()
        for proxy in proxies:
            host = proxy_host(proxy)
            if host and host not in seen_hosts:
                seen_hosts.add(host)
                unique_hosts.append(host)
        classified = await self._classify_hosts(unique_hosts)
        throttled = sum(1 for host in unique_hosts if classified.get(host) is None)
        clean: List[str] = []
        flagged: List[str] = []
        unknown: List[str] = []
        seen: set = set()
        for proxy in proxies:
            host = proxy_host(proxy)
            if not host or host in seen:
                continue
            seen.add(host)
            profile = classified.get(host)
            if profile is None:
                unknown.append(proxy)
                continue
            if profile.get("hosting"):
                continue
            # ip-api's ``proxy`` flag marks public/open proxies. Keep them as
            # a fallback because public lists are mostly flagged and clean
            # exits run out quickly, but put unflagged exits first so signup
            # spends the clean ones before exits Instagram is more likely to
            # risk-score.
            if profile.get("proxy"):
                flagged.append(proxy)
            else:
                clean.append(proxy)
        kept = clean + flagged + unknown
        print_status(
            f"Residential screen: {len(kept)} of {len(proxies)} exits are "
            f"non-hosting ({len(clean)} unflagged, {throttled} unclassified "
            "kept last)."
        )
        if throttled:
            print_status(
                "Some exits could not be classified (ip-api throttle). "
                "Re-run the refresh later to tighten the list."
            )
        return kept

    async def _load_from_file(self) -> None:
        path = self._resolve(self.proxy_file)
        try:
            async with aiofiles.open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = await fh.read()
        except OSError as exc:
            print_error(f"Error loading proxy file {path}: {exc}")
            return

        self.proxies = self._parse_lines(content.splitlines())
        print_status(f"Loaded {len(self.proxies)} proxies from {path.name}")

    async def _load_from_sources(self) -> None:
        timeout = aiohttp.ClientTimeout(total=25)
        connector = aiohttp.TCPConnector(limit=20, force_close=True, ttl_dns_cache=300)

        print_status(f"Fetching proxy lists from {len(self.sources)} sources...")
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            trust_env=False,
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as session:
            results = await asyncio.gather(
                *(self._fetch_source(session, url) for url in self.sources),
                return_exceptions=True,
            )

        seen = set()
        for url, result in zip(self.sources, results):
            name = url.split("?")[0].rstrip("/").split("/")[-1] or url
            if isinstance(result, BaseException):
                print_error(f"{name}: {result}")
                continue

            added = 0
            for line in result:
                proxy = normalize_proxy(line)
                if proxy and proxy not in seen:
                    seen.add(proxy)
                    added += 1
            print_status(f"{name}: +{added}")

        self.proxies = list(seen)
        print_status(f"Collected {len(self.proxies)} unique proxy candidates")

    async def _fetch_source(self, session: aiohttp.ClientSession, url: str) -> List[str]:
        async with session.get(url) as response:
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status}")
            text = await response.text(errors="ignore")
        return text.splitlines()

    def _parse_lines(self, lines: Iterable[str]) -> List[str]:
        parsed: List[str] = []
        seen = set()
        for line in lines:
            proxy = normalize_proxy(line)
            if proxy and proxy not in seen:
                seen.add(proxy)
                parsed.append(proxy)
        return parsed

    # ------------------------------------------------------------- validation
    async def _validate_all(self, candidates: List[str]) -> List[str]:
        semaphore = asyncio.Semaphore(self.concurrency)
        connector = aiohttp.TCPConnector(limit=0, force_close=True, ttl_dns_cache=300)
        timeout = aiohttp.ClientTimeout(total=self.timeout, connect=min(6, self.timeout))
        headers = {
            "User-Agent": INSTAGRAM_USER_AGENT,
            "X-IG-App-ID": INSTAGRAM_APP_ID,
            "Accept": "*/*",
            "Accept-Language": "en-US",
            "Accept-Encoding": "gzip, deflate",
        }

        total = len(candidates)
        done = 0
        survivors: List[Tuple[float, str]] = []
        step = max(1, total // 10)
        started = time.monotonic()

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers=headers,
            trust_env=False,
            # Do not share cookies between proxy checks. Instagram sets a
            # cookie on the first response, and replaying it through the other
            # proxies makes Instagram reject them (the cookie is bound to the
            # client that received it).
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as session:

            async def run(proxy: str) -> bool:
                nonlocal done
                async with semaphore:
                    t0 = time.monotonic()
                    ok = await self._validate_one(session, proxy)
                    elapsed_ms = (time.monotonic() - t0) * 1000.0
                done += 1
                if ok:
                    survivors.append((elapsed_ms, proxy))
                if done % step == 0 or done == total:
                    elapsed = time.monotonic() - started
                    print_status(
                        f"Validated {done}/{total} - {len(survivors)} working "
                        f"({elapsed:.0f}s)"
                    )
                return ok

            await asyncio.gather(*(run(proxy) for proxy in candidates))

        # Order into speed tiers and shuffle within each tier so fast proxies
        # are tried first while still spreading accounts across exits.
        fast = [proxy for ms, proxy in survivors if ms < 1500.0]
        medium = [proxy for ms, proxy in survivors if 1500.0 <= ms < 3500.0]
        slow = [proxy for ms, proxy in survivors if ms >= 3500.0]
        random.shuffle(fast)
        random.shuffle(medium)
        random.shuffle(slow)
        return fast + medium + slow

    async def _validate_one(self, session: aiohttp.ClientSession, proxy: str) -> bool:
        marker = (self.validation_marker or "").encode()
        expected_type = (self.validation_content_type or "").lower()
        for _ in range(self.validate_retries):
            try:
                async with session.get(
                    self.test_url,
                    proxy=f"http://{proxy}",
                    allow_redirects=False,
                ) as response:
                    body = await response.read()
                    if not 200 <= response.status < 400:
                        continue
                    if expected_type:
                        content_type = (
                            response.headers.get("content-type") or ""
                        ).lower()
                        if expected_type not in content_type:
                            continue
                    if marker and marker not in body:
                        continue
                    return True
            except (aiohttp.ClientError, asyncio.TimeoutError):
                pass
            except Exception:
                pass
        return False

    # ----------------------------------------------------------------- rotation
    def get_proxy(self) -> Optional[str]:
        """Round-robin through the working pool. ``None`` means direct."""
        with self._lock:
            if not self.working_proxies:
                return None
            if self._index >= len(self.working_proxies):
                self._index = 0

            proxy = self.working_proxies[self._index]
            self._index += 1
            proxy = proxy.strip()
            return proxy if "://" in proxy else f"http://{proxy}"

    def remove_proxy(self, proxy: Optional[str]) -> None:
        """Drop a proxy that failed or got rate-limited."""
        normalized = normalize_proxy(proxy or "")
        if not normalized:
            return
        with self._lock:
            try:
                self.working_proxies.remove(normalized)
            except ValueError:
                return
            if self._index >= len(self.working_proxies):
                self._index = 0
            # Persist the removal so the next run does not start from a proxy that
            # has already failed and been dropped from the in-memory pool.
            self.save_working_sync()

    def save_working_sync(self) -> None:
        with self._lock:
            path = self.output_path
            content = "\n".join(self.working_proxies)
            if content:
                content += "\n"

            # Write to a unique temporary file first so concurrent workers or an
            # interrupted write never race or leave a truncated cache behind.
            tmp_path = path.with_name(
                f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path.write_text(content, encoding="utf-8")
                tmp_path.replace(path)
            except OSError as exc:
                print_error(f"Could not update {path.name}: {exc}")
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    async def save_working(self) -> None:
        with self._lock:
            path = self.output_path
            content = "\n".join(self.working_proxies)
            if content:
                content += "\n"

        # Write to a unique temporary file first so an interrupted refresh
        # never leaves a truncated proxy cache behind. A failed write must not
        # abort the run: the validated pool is still in memory and a refresh
        # that already found working exits should not look like a failure.
        tmp_path = path.with_name(
            f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            async with aiofiles.open(tmp_path, "w", encoding="utf-8") as fh:
                await fh.write(content)
            tmp_path.replace(path)
        except OSError as exc:
            print_error(f"Could not update {path.name}: {exc}")
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    # ------------------------------------------------------------------- misc
    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "candidates": len(self.proxies),
                "working": len(self.working_proxies),
                "index": self._index,
            }

    @staticmethod
    def _format_age(seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.0f}s"
        if seconds < 3600:
            return f"{seconds / 60:.0f}m"
        return f"{seconds / 3600:.1f}h"

    def __len__(self) -> int:
        return len(self.working_proxies)
