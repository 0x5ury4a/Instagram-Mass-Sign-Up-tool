"""Instagram session handling built on :mod:`instagrapi`.

Used by InstaSignup V2 to validate and persist newly created accounts. A
session is pinned to one proxy: Instagram treats an IP change inside a live
session as suspicious, so the proxy is chosen when the session is created and
stored alongside it.
"""

from __future__ import annotations

import ast
import getpass
import json
import logging
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse, urlsplit

from .utils import print_error, print_status, print_success

try:
    from instagrapi import Client
    from instagrapi.exceptions import (
        AccountSuspended,
        BadPassword,
        ChallengeRequired,
        ClientConnectionError,
        ClientError,
        ClientIncompleteReadError,
        ClientJSONDecodeError,
        ClientLoginRequired,
        ClientNeedsUpgradeError,
        ClientRequestTimeout,
        ClientThrottledError,
        ClientUnauthorizedError,
        LoginRequired,
        PleaseWaitFewMinutes,
        PrivateError,
        ProxyAddressIsBlocked,
        RateLimitError,
        TwoFactorRequired,
        ValidationError,
    )
except ImportError as exc:  # pragma: no cover - surfaced at runtime
    Client = None  # type: ignore[assignment]
    INSTAGRAPI_IMPORT_ERROR: Optional[Exception] = exc
else:
    INSTAGRAPI_IMPORT_ERROR = None

# instagrapi logs a full traceback for expected authentication failures (an
# expired sessionid, for example). The CLI already reports those outcomes in
# its own words, so the raw traceback only obscures the actual message. Set
# IG_DEBUG=1 to keep the library's logging.
if not os.getenv("IG_DEBUG"):
    logging.getLogger("instagrapi").setLevel(logging.CRITICAL)

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import (
    ConnectionError as RequestsConnectionError,
    ProxyError,
    Timeout as RequestsTimeout,
)

_network_errors = [
    exc
    for exc in (ProxyError, RequestsConnectionError, RequestsTimeout)
    if isinstance(exc, type)
]
if Client is not None:
    _network_errors.extend(
        (
            ClientConnectionError,
            ClientRequestTimeout,
            ClientIncompleteReadError,
            ClientJSONDecodeError,
        )
    )
NETWORK_EXCEPTIONS = tuple(_network_errors)

# 429/blocked-IP responses are tied to the connection, not to the credentials,
# so a different proxy is worth trying before giving up.
if Client is not None:
    PROXY_EXCEPTIONS = NETWORK_EXCEPTIONS + (
        ClientThrottledError,
        ProxyAddressIsBlocked,
    )
else:  # pragma: no cover - InstagramAPI raises before these are used
    PROXY_EXCEPTIONS = NETWORK_EXCEPTIONS


BASE_DIR = Path(__file__).resolve().parent.parent

# Known Android app profiles for login. instagrapi ships 449.0.0.52.84;
# Instagram's current app is newer. A matching Bloks hash is not known for
# these versions, so the loaded device profile keeps its existing hash unless
# login_bloks_versioning_id is set explicitly.
KNOWN_APP_VERSION_CODES = {
    "457.0.0.55.73": "386314340",
}

# Instagram's automated-behavior warning is a server-side risk score, not a
# client flag. Repeated password logins are one of the strongest signals that
# feed it, so a failed login pauses that account instead of letting a batch or
# a retry loop hammer Instagram. ``--force-login`` is the explicit override.
LOGIN_COOLDOWN_SECONDS = 30 * 60

# ip-api's free tier allows a few dozen lookups per minute per source IP. A
# successful classification of an exit host cannot change within a run, so it
# is reused for hours; a failed lookup is retried soon but not on every filter
# pass, because the pool draws many hosts and each pass would otherwise stall
# for the lookup timeout.
EXIT_PROFILE_TTL_SECONDS = 6 * 3600
EXIT_PROFILE_FAILURE_TTL_SECONDS = 60
LOGIN_BLOCK_COOLDOWN_SECONDS = 15 * 60


class _TimeoutAdapter(HTTPAdapter):
    """Delegate to instagrapi's transport and enforce a socket timeout.

    instagrapi sends every private API request without a ``timeout`` argument,
    so a dead or stalling proxy can leave a login or a session check blocked
    indefinitely. Replacing the adapter would discard instagrapi's HTTP/2 curl
    transport, so this wrapper delegates to the adapter instagrapi installed
    and only fills in a timeout when the caller did not supply one.
    """

    def __init__(self, inner, timeout):
        super().__init__(max_retries=0)
        self._inner = inner
        self._timeout = timeout
        self._closed = False

    def send(
        self,
        request,
        stream=False,
        timeout=None,
        verify=True,
        cert=None,
        proxies=None,
    ):
        if timeout is None:
            timeout = self._timeout
        return self._inner.send(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
        )

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._inner.close()
        finally:
            super().close()


def classify_login_error(error: str) -> str:
    """Bucket a login failure message into an actionable category."""
    text = (error or "").strip().lower()
    if not text:
        return ""
    if any(needle in text for needle in ("checkpoint", "challenge")):
        return "checkpoint"
    if any(
        needle in text
        for needle in (
            "429",
            "throttl",
            "please wait",
            "rate limit",
            "try again later",
        )
    ):
        return "rate_limited"
    if any(
        needle in text
        for needle in (
            "not logged in",
            "login_required",
            "login required",
            "expired",
            "unauthorized",
            "logged out",
            "saved browser cookies",
            "could not be restored",
        )
    ):
        return "session_expired"
    if any(
        needle in text
        for needle in (
            "connection error",
            "proxy",
            "timeout",
            "timed out",
            "connectionerror",
        )
    ):
        return "proxy_error"
    if any(
        needle in text
        for needle in (
            "something went wrong",
            "please try again",
            "did not offer",
            "generic 400",
            "refused",
        )
    ):
        return "category_refused"
    if any(
        needle in text
        for needle in (
            "not found",
            "usernotfound",
            "medianotfound",
            "does not exist",
            "http 404",
        )
    ):
        return "not_found"
    return "other"


def normalize_proxy_url(proxy: Optional[str]) -> Optional[str]:
    """Return a proxy URL that requests/instagrapi can consume."""
    if not proxy:
        return None
    proxy = proxy.strip()
    if not proxy:
        return None
    if "://" not in proxy:
        proxy = f"http://{proxy}"
    return proxy


def proxy_host(proxy: Optional[str]) -> str:
    """Return the exit host of a proxy URL (scheme, credentials, port stripped).

    ``http://user:pass@host:port`` and the bare ``user:pass@host:port`` form
    both work, and an IPv6 literal is returned without its brackets so it can
    be put into a lookup URL. A malformed URL yields ``""`` instead of
    raising: callers treat an unknown host as "no usable proxy", never as a
    direct connection.
    """
    if not proxy:
        return ""
    try:
        parsed = urlsplit(normalize_proxy_url(proxy) or "")
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        return ""
    return host.strip("[]")


def _lookup_exit_profile(host: str) -> Optional[Dict[str, object]]:
    """Ask ip-api once about ``host``; ``None`` on any failure or throttle."""
    url = f"http://ip-api.com/json/{quote(host, safe=':')}"
    try:
        response = requests.get(
            url,
            params={
                "fields": (
                    "status,hosting,proxy,mobile,country,countryCode,timezone"
                )
            },
            timeout=5,
        )
        if getattr(response, "status_code", 200) == 429:
            # The per-minute cap is reached. That is an outage for our
            # purposes, not a verdict about the exit, so it must not be
            # reported as a datacenter/wrong-country host.
            return None
        payload = response.json()
    except Exception:
        return None
    if isinstance(payload, dict) and payload.get("status") == "success":
        return payload
    return None


def exit_profile(proxy: Optional[str]) -> Optional[Dict[str, object]]:
    """Return ip-api's classification for a proxy host, or ``None``.

    Shared by the login exit filters and by signup, which matches the browser's
    timezone to the exit. ``None`` means the classifier was unreachable or
    throttled, and the caller must fail open rather than drop every proxy.

    The lookup is keyed by the exit host only: credentials and port never reach
    the classifier, the bare ``user:pass@host:port`` form is accepted, and an
    IPv6 literal is sent without brackets.
    """
    host = proxy_host(proxy)
    if not host or not host.strip(".:[]"):
        return None
    return _lookup_exit_profile(host)


def close_session_quietly(session) -> None:
    """Close one HTTP session without letting a close error escape."""
    closer = getattr(session, "close", None)
    if not callable(closer):
        return
    try:
        closer()
    except Exception:
        pass


def close_client_quietly(client) -> None:
    """Close the HTTP sessions of a client this module created for one call.

    instagrapi's curl/uTLS transports own a connection pool each; a throwaway
    probe client that is never closed keeps its sockets (and the proxy tunnel)
    open for the life of the process, which a batch of logins multiplies.
    """
    if client is None:
        return
    for name in ("private", "public", "graphql"):
        close_session_quietly(getattr(client, name, None))


def mask_proxy(proxy: Optional[str]) -> str:
    """Hide credentials before printing a proxy.

    The bare ``user:pass@host:port`` form is parsed after normalising the
    scheme, and a malformed URL (for example an unbracketed IPv6 literal) is
    reported as ``<malformed proxy>`` instead of echoing whatever credentials
    it may contain or raising from ``urlparse``.
    """
    if not proxy:
        return "direct connection"
    try:
        parsed = urlparse(normalize_proxy_url(proxy) or "")
        host = parsed.hostname or ""
        try:
            port = f":{parsed.port}" if parsed.port else ""
        except ValueError:
            port = ""
    except ValueError:
        return "<malformed proxy>"
    if parsed.username or parsed.password:
        return f"{parsed.scheme}://***:***@{host}{port}"
    return proxy


class InstagramAPI:
    """A thin, persistent instagrapi wrapper for account sessions."""

    def __init__(self, proxy_manager=None, config: Optional[dict] = None):
        if Client is None:
            raise RuntimeError(
                "instagrapi is not installed. Run: pip install -r requirements.txt"
            ) from INSTAGRAPI_IMPORT_ERROR

        cfg = dict(config or {})
        self.config = cfg
        self.proxy_manager = proxy_manager

        self.timeout = float(cfg.get("timeout") or 10)
        # Login is a multi-request Bloks/CAA exchange and public proxies can
        # pause for several seconds between steps. The normal request timeout
        # is too tight for that, so login gets its own, larger budget.
        self.login_timeout = max(
            self.timeout, float(cfg.get("login_timeout") or 60)
        )
        self.session_path = self._resolve(cfg.get("session_file") or "session.json")
        self.meta_path = self.session_path.with_suffix(
            self.session_path.suffix + ".meta"
        )

        configured_user = str(
            cfg.get("username") or os.getenv("IG_USERNAME") or ""
        ).strip()
        self.username = configured_user
        self.password = str(cfg.get("password") or os.getenv("IG_PASSWORD") or "")
        # A configured password belongs to the configured username. With
        # several saved accounts, reusing it for a different account would
        # fail with a misleading "wrong password" error. The store passes the
        # original configured username separately because it overrides
        # ``username`` with each saved account's name.
        if "password_username" in cfg:
            self._password_username = (
                str(cfg.get("password_username") or "").strip()
                or str(os.getenv("IG_USERNAME") or "").strip()
            )
        else:
            self._password_username = configured_user
        self.use_proxy = bool(cfg.get("use_proxy", True))
        # Direct connections are opt-in. A flagged home IP is worse than no
        # session at all, so an empty pool must fail loudly unless --direct was
        # passed (which sets use_proxy=false) or the operator opts in here.
        self.allow_direct_fallback = bool(cfg.get("allow_direct_fallback", False))
        self.exclude_proxies = {
            normalized
            for normalized in (
                normalize_proxy_url(item) for item in (cfg.get("proxy_exclude") or [])
            )
            if normalized
        }
        self.fixed_proxy = str(
            cfg.get("proxy") or os.getenv("IG_PROXY") or ""
        ).strip()
        # Prefer exits that are not datacenter/hosting ASNs for login. Instagram
        # answers datacenter IPs with its sign-up funnel instead of a credential
        # check, which is indistinguishable from a missing account.
        self.residential_only = bool(cfg.get("proxy_residential_only", False))
        # Two-letter country the login should appear from. Instagram treats a
        # login from another continent as a suspicious new device.
        self.login_country = str(cfg.get("login_country") or "").strip().upper()
        # Match the reported timezone/country to the exit IP. Instagram compares
        # the device's timezone with the network location, so a phone that says
        # New York while logging in from Jakarta is a classic automation signal.
        # The ip-api lookup fails open, and direct connections use the host's
        # own timezone. Shipped ``config.yml`` enables it; tests and callers
        # that build a bare config keep it off to stay offline.
        self.align_device_to_exit = bool(cfg.get("align_device_to_exit", False))
        # host -> (expiry on the monotonic clock, profile or None)
        self._asn_cache: Dict[str, Tuple[float, Optional[Dict[str, object]]]] = {}
        # Set by the login preflight when no candidate exit could return
        # Instagram's password-encryption key. Login then refuses to send a
        # credential through exits that already failed the only check that
        # predicts a usable login.
        self._login_preflight_failed = False
        # How many extra pool proxies to try when an established session's
        # proxy is unreachable.
        self.proxy_retries = max(0, int(cfg.get("session_proxy_retries", 2)))
        # Login is the step most likely to hit a dead public proxy, so it gets
        # a few attempts. Each real attempt counts against Instagram's login
        # throttle, so keep this small.
        self.login_proxy_attempts = max(
            1, int(cfg.get("login_proxy_attempts", 3))
        )
        # Optional login-only app profile. This does not change the library
        # default or saved sessions; it only overrides the client used for a
        # fresh login.
        self.login_app_version = str(cfg.get("login_app_version") or "").strip()
        self.login_version_code = str(
            cfg.get("login_version_code") or ""
        ).strip()
        self.login_bloks_versioning_id = str(
            cfg.get("login_bloks_versioning_id") or ""
        ).strip()
        # Preferred Bloks two-factor method: totp, sms, whatsapp, backup_codes.
        # Empty means "ask the operator, defaulting to what Instagram offers".
        self.two_factor_method = str(
            cfg.get("two_factor_method") or ""
        ).strip().lower()
        self.two_factor_code = str(cfg.get("two_factor_code") or "").strip()
        # Batch login drives several accounts from one process. It must never
        # block on input()/getpass() for an account that needs a password or a
        # second factor the caller did not supply; it fails that account and
        # continues with the rest.
        self.non_interactive = bool(cfg.get("non_interactive", False))

        delay = cfg.get("request_delay") or [1, 3]
        if isinstance(delay, (int, float)):
            delay = [delay, delay]
        self.delay_range = [
            max(0.0, float(delay[0])),
            max(0.0, float(delay[-1])),
        ]

        self.client: Optional[Client] = None
        self._logged_in = False
        self._proxy: Optional[str] = None
        self._meta: Dict = self._load_meta()
        # Imported accounts have no password the tool can use. Remember that
        # so an expired session asks for a fresh sessionid instead of
        # prompting for a password that may not exist.
        self._imported = bool(self._meta.get("imported"))
        # Why the most recent adopt_sessionid() call failed. Import callers
        # treat "rejected"/"checkpoint" as a final session verdict and
        # "unreachable"/"no_exit" as an inconclusive transport problem.
        self.last_adopt_error: str = ""

        if not self.username:
            self.username = str(self._meta.get("username") or "").strip()

    # ------------------------------------------------------------------ paths
    @staticmethod
    def _resolve(path: str | Path) -> Path:
        path = Path(path).expanduser()
        return path if path.is_absolute() else BASE_DIR / path

    def _load_meta(self) -> Dict:
        if not self.meta_path.exists():
            return {}
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return meta if isinstance(meta, dict) else {}

    def _write_meta_file(self, meta: Dict) -> None:
        self.meta_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.meta_path.with_name(
            f"{self.meta_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        tmp.replace(self.meta_path)
        try:
            os.chmod(self.meta_path, 0o600)
        except OSError:
            pass
        self._meta = meta

    def _save_meta(self) -> None:
        meta = {
            "username": self.username,
            "proxy": self._proxy,
            "saved_at": int(time.time()),
        }
        if self._imported:
            meta["imported"] = True
        # A login cooldown is written by a failed attempt and must survive the
        # next metadata save (restore, proxy change) until the account logs in.
        # ``login_block_username`` keeps the pause attributed to the account it
        # was recorded for; without it a pause could apply to whichever account
        # happens to be named in the file next.
        #
        # The pause is re-read from disk: a second process (a batch run, the
        # menu, another login) may have recorded one after this instance loaded
        # its metadata, and a plain overwrite would silently clear it.
        until, reason, account = self._login_pause()
        if until > 0:
            meta["login_block_until"] = until
            if reason:
                meta["login_block_reason"] = reason
            if account:
                meta["login_block_username"] = account
        self._write_meta_file(meta)

    def _login_pause(self) -> Tuple[int, str, str]:
        """Return ``(until_epoch, reason, account)`` for the login pause.

        The metadata on disk is read as well as the in-memory copy: another
        process (or a second instance for the same account) may have recorded
        the pause after this one loaded its metadata, and a pause that only
        exists in memory would be bypassed by this instance. An empty account
        means the pause predates ``login_block_username``; it then applies to
        whatever account the file is for.
        """
        best_until = 0
        best_reason = ""
        best_account = ""
        sources = [self._meta]
        if self.meta_path.exists():
            sources.insert(0, self._load_meta())
        for meta in sources:
            if not isinstance(meta, dict):
                continue
            try:
                until = int(meta.get("login_block_until") or 0)
            except (TypeError, ValueError):
                continue
            if until <= best_until:
                continue
            best_until = until
            best_reason = str(meta.get("login_block_reason") or "")
            best_account = str(
                meta.get("login_block_username") or meta.get("username") or ""
            ).strip()
        return best_until, best_reason, best_account

    def _login_cooldown_remaining(self) -> int:
        """Seconds left on the account's login pause, or zero."""
        until, _reason, _account = self._login_pause()
        return max(0, until - int(time.time()))

    def _clear_login_pause(self) -> None:
        """Drop the login pause from memory and from the metadata on disk.

        ``_save_meta`` adopts a pause it finds on disk, so clearing only the
        in-memory copy would let the next save resurrect the pause that a
        successful login just proved unnecessary.
        """
        keys = ("login_block_until", "login_block_reason", "login_block_username")
        for key in keys:
            self._meta.pop(key, None)
        if not self.meta_path.exists():
            return
        on_disk = self._load_meta()
        if not any(key in on_disk for key in keys):
            return
        for key in keys:
            on_disk.pop(key, None)
        self._write_meta_file(on_disk)

    def _set_login_cooldown(
        self, seconds: int, reason: str, username: str = ""
    ) -> None:
        """Pause password logins for ``username`` after a risky rejection.

        The pause is stored with the account it was recorded for, so a reused
        session file cannot hand account A's pause to account B, and A cannot
        dodge its own pause because the file still names B. Existing metadata
        on disk is merged in rather than overwritten, so a pause written from
        one instance does not drop the account name or proxy another wrote.
        """
        if seconds <= 0:
            return
        meta = self._load_meta()
        meta.update(self._meta)
        meta["login_block_until"] = int(time.time()) + int(seconds)
        meta["login_block_reason"] = reason
        account = str(
            username
            or self.username
            or meta.get("login_block_username")
            or meta.get("username")
            or ""
        ).strip()
        if account:
            meta["login_block_username"] = account
        self._write_meta_file(meta)

    # ----------------------------------------------------------------- estado
    @property
    def is_logged_in(self) -> bool:
        return self._logged_in and self.client is not None

    @property
    def proxy(self) -> Optional[str]:
        return self._proxy

    def describe(self) -> Dict[str, str]:
        if self.is_logged_in:
            user = self.username or "unknown"
            state = f"logged in as @{user} (id {self.client.user_id})"
        elif self.session_path.exists():
            state = "session file found, not validated yet"
        else:
            state = "not logged in"
        return {
            "state": state,
            "session": str(self.session_path),
            "proxy": mask_proxy(self._proxy),
        }

    # ---------------------------------------------------------------- session
    def _make_client(self, proxy: Optional[str]) -> Client:
        client = Client(proxy=proxy, delay_range=self.delay_range)
        # instagrapi treats ``request_timeout`` as a sleep before every
        # non-login request, not as a socket timeout. Setting it to our network
        # timeout would add a 10-second pause to every call, so pacing is left
        # to ``delay_range``. ``read_timeout`` is a real timeout for the
        # public/media requests instagrapi makes.
        client.request_timeout = 0
        client.read_timeout = self.timeout
        return client

    @staticmethod
    def _load_settings(client: Client, path: Path) -> None:
        client.load_settings(path, override_app_version=True)
        # Old saved sessions may contain a large request_timeout; reset it so
        # restoring a session does not inherit the pre-request sleep.
        client.request_timeout = 0

    def _device_path(self) -> Path:
        """Path of the device profile used before a successful login.

        instagrapi generates a fresh phone identity for every ``Client``. A
        failed login would therefore look like a brand-new device on each run,
        which is exactly what triggers additional checkpoints. Keeping the
        identity on disk makes retries look like the same phone.
        """
        return self.session_path.with_name(
            f"{self.session_path.stem}.device{self.session_path.suffix}"
        )

    def _load_device_profile(self, client: Client, username: str) -> None:
        path = self._device_path()
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        saved_account = str(data.get("account") or "").strip().lower()
        # A device identity is account-specific: reusing one across two
        # accounts links them in Instagram's eyes.
        if saved_account and saved_account != username.strip().lower():
            return
        try:
            client.load_settings(path, override_app_version=True)
            client.request_timeout = 0
        except Exception:
            # A corrupt/old profile must never block a login.
            pass

    def _save_device_profile(self, client: Client, username: str) -> None:
        """Persist device identity without cookies or authorization data."""
        try:
            settings = dict(client.get_settings())
        except Exception:
            return
        for key in (
            "authorization_data",
            "cookies",
            "last_login",
            "ig_u_rur",
            "ig_www_claim",
        ):
            settings.pop(key, None)
        settings["account"] = username
        path = self._device_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(
                f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            tmp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
            tmp.replace(path)
            os.chmod(path, 0o600)
        except OSError as exc:
            print_status(f"Could not save the device profile: {exc}")

    def _apply_login_app_profile(self, client: Client) -> None:
        """Override the app profile for a fresh login when configured."""
        version = self.login_app_version
        if not version:
            return
        code = self.login_version_code or KNOWN_APP_VERSION_CODES.get(version, "")
        if not code:
            print_status(
                f"No version code is known for Instagram {version}; "
                "keeping the current app profile."
            )
            return
        profile = {"app_version": version, "version_code": code}
        if self.login_bloks_versioning_id:
            profile["bloks_versioning_id"] = self.login_bloks_versioning_id
        try:
            client.set_app(profile)
            client.set_user_agent()
        except Exception as exc:
            print_status(f"Could not apply Instagram {version}: {exc}")
            return
        print_status(
            f"Using Instagram app profile {version} (version code {code}) for "
            "this attempt."
        )

    def _apply_exit_identity(
        self, client: Client, proxy: Optional[str]
    ) -> None:
        """Match the device's timezone/country to the network Instagram sees.

        Instagram correlates ``X-IG-Timezone-Offset`` and the startup country
        with the request's geolocation. Leaving the library default (New York,
        US) while logging in through an Indonesian exit is a strong automation
        signal. The ip-api lookup fails open, and a direct connection uses the
        host's own timezone instead of guessing.
        """
        if not self.align_device_to_exit:
            return
        country = ""
        timezone_name = ""
        offset: Optional[int] = None
        if proxy:
            try:
                profile = self._proxy_profile(proxy)
            except Exception:
                # Fail open: a classifier outage must not block a login.
                profile = None
            if not isinstance(profile, dict):
                return
            country = str(profile.get("countryCode") or "").upper()
            timezone_name = str(profile.get("timezone") or "")
            if timezone_name:
                try:
                    from zoneinfo import ZoneInfo

                    zone = ZoneInfo(timezone_name)
                    moment = datetime.now(zone)
                    if moment.utcoffset() is not None:
                        offset = int(moment.utcoffset().total_seconds())
                except Exception:
                    offset = None
        else:
            moment = datetime.now().astimezone()
            if moment.utcoffset() is not None:
                offset = int(moment.utcoffset().total_seconds())
            timezone_name = (
                getattr(getattr(moment, "tzinfo", None), "key", "")
                or moment.tzname()
                or ""
            )
            country = self.login_country

        changed = False
        if country:
            try:
                client.set_country(country)
                changed = True
            except Exception:
                pass
        if offset is not None:
            try:
                client.set_timezone_offset(
                    offset, timezone_name=timezone_name or None
                )
                changed = True
            except Exception:
                pass
        if changed:
            where = country or "local network"
            if timezone_name:
                where += f", {timezone_name}"
            print_status(f"Device profile aligned with the exit ({where}).")

    @staticmethod
    def _caa_action_text(response) -> str:
        """Return the Bloks Lispy action from a CAA response, if present."""
        text = getattr(response, "text", "") or ""
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            return text
        if not isinstance(payload, dict):
            return text
        action = (
            payload.get("layout", {})
            .get("bloks_payload", {})
            .get("action", "")
        )
        return action if isinstance(action, str) and action else text

    @staticmethod
    def _unescape_bloks_text(text: str) -> str:
        """Decode ``\\uXXXX`` sequences that Bloks leaves in its Lispy strings.

        Instagram's payload escapes ``@`` as ``\\u0040``, so an e-mail in a
        dialog would be printed as ``name\\u0040example.com`` and look mangled
        even though the address Instagram received was correct.
        """
        return re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda match: chr(int(match.group(1), 16)),
            text,
        )

    @staticmethod
    def _extract_caa_dialog(action: str) -> str:
        """Return Instagram's visible dialog title/detail, never the raw payload.

        The Bloks layout encodes a dialog as ``(fom <id> <len> "Title"
        <len> "Detail" ...)``. Only known dialog titles are extracted, and
        e-mail addresses and phone numbers are masked.
        """
        titles = (
            "Incorrect password",
            "Can't find account",
            "Recover your account",
            "Please wait a few minutes",
            "Account suspended",
        )
        for title in titles:
            pattern = (
                r'"' + re.escape(title) + r'"\s+\d+\s+'
                r'"((?:[^"\\]|\\.){1,500})"'
            )
            match = re.search(pattern, action)
            if not match:
                continue
            detail = match.group(1).replace('\\"', '"').replace("\\n", " ")
            detail = InstagramAPI._unescape_bloks_text(detail)
            detail = re.sub(r"[\w.+-]+@[\w.-]+\.\w+", "<email>", detail)
            detail = re.sub(r"\+?\d[\d\s-]{6,}\d", "<number>", detail)
            return f"{title}: {detail[:280]}"
        return ""

    @staticmethod
    def _extract_caa_ui_titles(action: str) -> List[str]:
        """Return dialog titles from the Bloks layout when no known error matched."""
        titles: List[str] = []
        pattern = r'\(fom\s+\d+\s+\d+\s+"([^"]{1,80})"\s+\d+\s+"'
        for match in re.finditer(pattern, action):
            title = match.group(1).strip()
            if not title or title.startswith("#") or title in titles:
                continue
            titles.append(title)
            if len(titles) >= 5:
                break
        return titles

    TWO_FACTOR_METHODS = ("totp", "sms", "whatsapp", "backup_codes")

    TWO_FACTOR_HINTS = {
        "totp": (
            "authentication app",
            "authenticator",
            "third-party app",
            "third party app",
            "totp",
        ),
        "sms": ("text message", "via sms", "sms code"),
        "whatsapp": ("whatsapp",),
        "backup_codes": ("backup code",),
    }

    TWO_FACTOR_TITLES = (
        "Incorrect code",
        "Wrong code",
        "Code expired",
        "Try another way",
        "Enter the code",
        "Enter your code",
        "We couldn't verify",
        "Too many attempts",
        "Something went wrong",
        "Check your WhatsApp",
        "Check your text messages",
    )

    @staticmethod
    def _bloks_strings(value: object, limit: int = 20000) -> List[str]:
        """Flatten a Bloks response into its printable strings."""
        out: List[str] = []
        stack: List[object] = [value]
        size = 0
        while stack and size < limit:
            item = stack.pop()
            if isinstance(item, str):
                out.append(item)
                size += len(item)
            elif isinstance(item, dict):
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
        return out

    @classmethod
    def _two_factor_methods(cls, value: object) -> List[str]:
        """Return the two-factor methods a Bloks response advertises."""
        text = " \n ".join(cls._bloks_strings(value)).lower()
        if not text:
            return []
        found = [
            method
            for method in cls.TWO_FACTOR_METHODS
            if any(hint in text for hint in cls.TWO_FACTOR_HINTS[method])
        ]
        return found

    @staticmethod
    def _bloks_action_text(result: object) -> str:
        """Return the Bloks Lispy action from an already-parsed response."""
        if not isinstance(result, dict):
            return ""
        action = (
            result.get("layout", {}).get("bloks_payload", {}).get("action", "")
        )
        return action if isinstance(action, str) else ""

    @classmethod
    def _two_factor_dialog(cls, result: object) -> str:
        """Return the visible two-factor dialog, with identifiers masked."""
        action = cls._bloks_action_text(result)
        if not action:
            return ""
        for title in cls.TWO_FACTOR_TITLES:
            pattern = (
                r'"' + re.escape(title) + r'"\s+\d+\s+'
                r'"((?:[^"\\]|\\.){1,400})"'
            )
            match = re.search(pattern, action)
            if not match:
                continue
            detail = match.group(1).replace('\\"', '"').replace("\\n", " ")
            detail = InstagramAPI._unescape_bloks_text(detail)
            detail = re.sub(r"[\w.+-]+@[\w.-]+\.\w+", "<email>", detail)
            detail = re.sub(r"\+?\d[\d\s-]{6,}\d", "<number>", detail)
            return f"{title}: {detail[:240]}"
        titles = cls._extract_caa_ui_titles(action)
        return ", ".join(titles[:3])

    @staticmethod
    def _caa_actions(outcome: Dict) -> List[str]:
        """Return the sorted ``CAA_*`` action markers from the initial outcome."""
        result = outcome.get("result")
        if not isinstance(result, dict):
            return []
        strings: List[str] = []
        stack: List[object] = [result]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                strings.append(value)
            elif isinstance(value, dict):
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)
        actions = set()
        for value in strings:
            actions.update(
                re.findall(r"CAA_[A-Z0-9_]+:[A-Za-z0-9_.\-]+", value)
            )
        return sorted(actions)[:12]

    def _print_caa_diagnostic(self, exc: BaseException) -> None:
        """Print a sanitized summary of the CAA response behind a login error.

        Instagram's legacy fallback returns ``needs_upgrade`` for several
        unrelated causes. The initial CAA outcome is the only part that can
        distinguish a rejected password, a challenge, or a generic fallback.
        """
        outcome = getattr(exc, "caa_initial_outcome", None)
        response = getattr(exc, "caa_initial_response", None)
        parts = []
        if isinstance(outcome, dict):
            parts.append(
                "caa_session=" + ("yes" if outcome.get("logged_in") else "no")
            )
            parts.append(
                "caa_two_step="
                + (
                    "yes"
                    if outcome.get("two_step_verification_context")
                    else "no"
                )
            )
            reason = str(outcome.get("reason") or "").strip()
            if reason:
                parts.append(
                    "caa_reason=" + json.dumps(reason[:200], ensure_ascii=False)
                )
            actions = self._caa_actions(outcome)
            if actions:
                parts.append("caa_actions=" + ", ".join(actions))
                if any(item.startswith("CAA_REG_") for item in actions):
                    parts.append("caa_reg_flow=yes")
        if response is not None:
            status_code = getattr(response, "status_code", None)
            if status_code is not None:
                parts.append(f"caa_http={status_code}")
            action = self._caa_action_text(response)
            text = action or (getattr(response, "text", "") or "")
            lowered = text.lower()
            markers = (
                "Incorrect password",
                "Can't find account",
                "Recover your account",
                "challenge_required",
                "checkpoint_required",
                "account_recovery",
                "login_response",
                "two_step_verification",
                "Please wait a few minutes",
                "suspended",
            )
            found = [marker for marker in markers if marker.lower() in lowered]
            parts.append("caa_markers=" + (", ".join(found) if found else "none"))
            dialog = self._extract_caa_dialog(action)
            if dialog:
                parts.append("caa_dialog=" + json.dumps(dialog, ensure_ascii=False))
            else:
                titles = self._extract_caa_ui_titles(action)
                if titles:
                    parts.append(
                        "caa_ui=" + json.dumps(", ".join(titles), ensure_ascii=False)
                    )
        if parts:
            print_status(
                "CAA diagnostic: "
                + "; ".join(parts)
                + ". The raw response is not printed."
            )

    def _has_signup_fallback(self, exc: BaseException) -> bool:
        """Whether the CAA response fell back to Instagram's sign-up flow."""
        outcome = getattr(exc, "caa_initial_outcome", None)
        if not isinstance(outcome, dict):
            return False
        return any(
            action.startswith("CAA_REG_")
            for action in self._caa_actions(outcome)
        )

    def _caa_dialog_text(self, exc: BaseException) -> str:
        """Return the CAA dialog payload as lowercase text, when present."""
        response = getattr(exc, "caa_initial_response", None)
        if response is None:
            return ""
        action = self._caa_action_text(response)
        return (action or (getattr(response, "text", "") or "")).lower()

    def _caa_verdict(self, exc: BaseException) -> Optional[str]:
        """Return a one-line cause when the CAA dialog names one."""
        text = self._caa_dialog_text(exc)
        if not text:
            return None
        if "recover your account" in text or "account_recovery" in text:
            return (
                "Instagram routed this login to account recovery, not to a "
                "password check. Its detail ('login info is no longer connected "
                "to an account') means the handle or e-mail did not resolve in "
                "this device flow, so it is not a password verdict either. "
                "Confirm the account in the official app, then retry once "
                "through a residential exit."
            )
        if "incorrect password" in text:
            if self._has_signup_fallback(exc):
                return (
                    "Instagram served its sign-up flow and then claimed the "
                    "password was wrong. Treat this as a network gate, not a "
                    "credential verdict: retry once through a clean "
                    "residential/mobile exit."
                )
            return (
                "Instagram reached its password check on this connection and "
                "rejected the password. No sign-up funnel and no missing key "
                "were involved. Verify the password in the official app; if it "
                "works there, reset it there and retry once from the same "
                "network. Do not loop retries."
            )
        if "can't find account" in text:
            if self._has_signup_fallback(exc):
                return (
                    "Instagram served its sign-up flow instead of a login "
                    "check. The handle may still be valid; this proxy/IP was "
                    "not accepted for login. Verify the account in the "
                    "official app, then retry once through a clean "
                    "residential proxy."
                )
            return (
                "Instagram's CAA dialog cannot find that account. Check the "
                "username, e-mail, or phone number, and verify the account in "
                "the official app."
            )
        if "please wait a few minutes" in text:
            return (
                "Instagram is throttling this account. Wait at least 30-60 "
                "minutes before the next attempt."
            )
        if "suspended" in text:
            return "Instagram says this account is suspended or disabled."
        return None

    def _apply_network_timeout(
        self,
        client: Client,
        timeout: Optional[float] = None,
        connect_timeout: Optional[float] = None,
    ) -> None:
        """Wrap instagrapi's adapters so requests cannot hang forever.

        Must run after ``load_settings``: loading settings calls ``init()``,
        which re-mounts the public adapter. ``timeout`` overrides the normal
        request budget; login uses a larger one because its CAA exchange can
        wait several seconds on each public proxy. ``connect_timeout`` can be
        raised independently for a slow tunnel without extending every read.
        """
        budget = self.timeout if timeout is None else float(timeout)
        if connect_timeout is None:
            connect_timeout = min(6.0, budget)
            if budget > self.timeout:
                # A slow proxy may need more than six seconds to finish its TLS
                # handshake. Free exits routinely take 10-20 s to answer the
                # tunnel CONNECT and complete the handshake, and a 15-second cap
                # aborts a login that would otherwise succeed. Give login
                # attempts a connect budget proportional to the login timeout.
                connect_timeout = min(45.0, budget)
        else:
            connect_timeout = max(1.0, min(45.0, float(connect_timeout)))
        timeout_pair = (connect_timeout, budget)
        for name in ("private", "public", "graphql"):
            session = getattr(client, name, None)
            if session is None or not hasattr(session, "adapters"):
                continue
            for prefix in ("https://", "http://"):
                adapter = session.adapters.get(prefix)
                if adapter is not None and not isinstance(adapter, _TimeoutAdapter):
                    session.mount(prefix, _TimeoutAdapter(adapter, timeout_pair))

    @staticmethod
    def _is_proxy_error(exc: BaseException) -> bool:
        return bool(PROXY_EXCEPTIONS) and isinstance(exc, PROXY_EXCEPTIONS)

    @staticmethod
    def _format_login_error(exc: BaseException) -> str:
        """Turn Meta's nested Bloks error payload into one readable line."""
        text = str(exc).strip()
        if text[:1] not in "[{":
            return text
        try:
            payload = json.loads(text)
        except ValueError:
            try:
                payload = ast.literal_eval(text)
            except (ValueError, SyntaxError):
                return text

        items = payload if isinstance(payload, list) else [payload]
        for item in items:
            if not isinstance(item, dict):
                continue
            title = item.get("error_title") or item.get("summary")
            if not title:
                continue
            detail = item.get("debug_info") or item.get("error_description")
            if detail and detail != title:
                return f"{title} ({detail})"
            return str(title)
        return text

    @staticmethod
    def _challenge_path(client) -> str:
        payload = getattr(client, "last_json", None) or {}
        if not isinstance(payload, dict):
            return ""
        challenge = payload.get("challenge")
        cdict = challenge if isinstance(challenge, dict) else {}
        url = str(cdict.get("url") or "")
        try:
            return urlsplit(url).path.lower()
        except Exception:
            return ""

    @classmethod
    def _is_suspended_path(cls, path: str) -> bool:
        return any(
            token in (path or "")
            for token in ("/accounts/suspended", "/accounts/disabled")
        )

    @classmethod
    def _is_registration_rejection(cls, exc: BaseException) -> bool:
        text = cls._format_login_error(exc).lower()
        return "registration failed" in text or "usid" in text

    @classmethod
    def _is_generic_block(cls, exc: BaseException) -> bool:
        """Instagram's catch-all anti-abuse reply, usually IP/device based."""
        text = cls._format_login_error(exc).lower()
        return "something went wrong" in text or "please try again" in text

    def _drop_current_proxy(self) -> None:
        """Remove the session proxy from the pool after it stopped responding."""
        if self._proxy and self.proxy_manager is not None and not self.fixed_proxy:
            self.proxy_manager.remove_proxy(self._proxy)

    # ------------------------------------------------------------------ proxy
    def _sibling_proxies(self) -> set[str]:
        """Proxies pinned to the other accounts saved next to this session.

        Accounts live one per ``*.json`` file in the same directory. Excluding
        their proxies when drawing a new one keeps two logged-in accounts from
        sharing an exit IP, while leaving this account's own saved proxy alone.
        """
        proxies: set[str] = set()
        try:
            meta_files = list(self.session_path.parent.glob("*.meta"))
        except OSError:
            return proxies
        for meta_path in meta_files:
            if meta_path == self.meta_path:
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(meta, dict):
                continue
            proxy = normalize_proxy_url(meta.get("proxy"))
            if proxy:
                proxies.add(proxy)
        return proxies

    @staticmethod
    def _proxy_host(proxy: Optional[str]) -> str:
        """Return the exit host of a proxy URL (credentials and port stripped)."""
        return proxy_host(proxy)

    def _proxy_candidates(
        self,
        include_saved: bool = True,
        pool_count: Optional[int] = None,
        distinct_hosts: bool = True,
    ) -> List[Optional[str]]:
        """Return proxies to try for this session, in order.

        The saved proxy comes first because an IP change is the fastest way to
        turn a valid session into a challenge. When it is dead, ``pool_count``
        other proxies from the pool are tried before giving up.

        ``distinct_hosts`` skips another port on an IP that is already in the
        list. A public pool often lists dozens of ports on one host; rotating
        between them does not change the exit IP Instagram sees and just burns
        login attempts.
        """
        if not self.use_proxy:
            return [None]

        pool_count = self.proxy_retries if pool_count is None else pool_count

        # An explicit fixed proxy wins over whatever the saved session used;
        # otherwise a stale pool proxy from the last login would silently
        # override the user's configuration.
        if self.fixed_proxy:
            return [normalize_proxy_url(self.fixed_proxy)]

        candidates: List[Optional[str]] = []
        seen_hosts: set[str] = set()
        if include_saved and "proxy" in self._meta:
            # An explicit null means the session was deliberately created
            # without a proxy.
            saved = normalize_proxy_url(self._meta.get("proxy"))
            candidates.append(saved)
            saved_host = self._proxy_host(saved)
            if saved_host:
                seen_hosts.add(saved_host)

        if self.proxy_manager is not None:
            # Only newly drawn proxies are filtered. Keeping the saved proxy
            # first is deliberate: changing this account's IP is worse than
            # two accounts briefly sharing one exit.
            siblings = self._sibling_proxies()
            unavailable = self.exclude_proxies | siblings
            # A pool often lists many ports on one host. Excluding only the
            # sibling's exact URL would still let two accounts log in from the
            # same exit IP, which is how Instagram links test accounts. Block
            # the whole host for fresh draws; the saved proxy stays exempt.
            sibling_hosts = {
                host for host in (self._proxy_host(item) for item in siblings) if host
            }
            added = 0
            attempts = 0
            pool_size = len(
                getattr(self.proxy_manager, "working_proxies", []) or []
            )
            # The extra attempts cover duplicates, excluded entries and
            # additional ports on a host that is already in the list. Scan the
            # whole pool once at most, even when it is full of aliases.
            max_attempts = max(
                pool_count * 3,
                pool_size,
                pool_count + len(unavailable) + 2,
            )
            while added < pool_count and attempts < max_attempts:
                attempts += 1
                proxy = normalize_proxy_url(self.proxy_manager.get_proxy())
                if (
                    not proxy
                    or proxy in candidates
                    or proxy in unavailable
                ):
                    continue
                host = self._proxy_host(proxy)
                if distinct_hosts and host and (
                    host in seen_hosts or host in sibling_hosts
                ):
                    continue
                candidates.append(proxy)
                if host:
                    seen_hosts.add(host)
                added += 1

        if not candidates:
            if self.allow_direct_fallback:
                print_status(
                    "No working proxy available - using a direct connection "
                    "(allow_direct_fallback is enabled)."
                )
                candidates.append(None)
            else:
                print_error(
                    "No usable proxy is available. Direct fallback is disabled "
                    "because this IP is flagged; refresh the proxy pool, add a "
                    "working proxy, or pass --direct to override."
                )
        return candidates

    def _connect_session(
        self, proxy: Optional[str], connect_timeout: Optional[float] = None
    ) -> Tuple[Client, object]:
        client = self._make_client(proxy)
        try:
            self._load_settings(client, self.session_path)
            client.set_proxy(proxy)
            self._apply_network_timeout(client, connect_timeout=connect_timeout)
            account = client.account_info()
        except Exception:
            # A session that cannot be validated must not keep its tunnel open
            # while the next candidate proxy is tried.
            close_client_quietly(client)
            raise
        return client, account

    def restore_session(self) -> bool:
        """Load the saved instagrapi session and make one cheap API call."""
        if self.is_logged_in:
            return True
        if not self.session_path.exists():
            return False

        candidates = self._proxy_candidates()
        if not candidates:
            print_error(
                "Saved session not used: no usable proxy and direct fallback "
                "is disabled."
            )
            return False
        last_error: Optional[BaseException] = None
        suspended = False

        for index, proxy in enumerate(candidates):
            try:
                # An imported session has no password fallback, and its exit is
                # often a free proxy that needs longer than the normal six
                # seconds to finish the tunnel. Give only that first connect a
                # larger budget; the read budget stays at the normal timeout.
                client, account = self._connect_session(
                    proxy,
                    connect_timeout=45.0 if self._imported else None,
                )
            except AccountSuspended:
                suspended = True
                break
            except Exception as exc:
                last_error = exc
                if not self._is_proxy_error(exc):
                    # Expired cookies or an unexpected response; a different
                    # proxy cannot fix that.
                    break
                if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                    self.proxy_manager.remove_proxy(proxy)
                if index + 1 < len(candidates):
                    print_status(
                        f"Session proxy {mask_proxy(proxy)} is unreachable; "
                        "trying another one."
                    )
                    continue
                break

            previous_proxy = normalize_proxy_url(self._meta.get("proxy"))
            self.client = client
            self._logged_in = True
            self._proxy = proxy
            self.username = str(
                getattr(account, "username", "")
                or self._meta.get("username")
                or self.username
            )
            if previous_proxy and self.use_proxy and proxy != previous_proxy:
                print_status(
                    f"Exit for @{self.username or 'this account'} changed: "
                    f"{mask_proxy(previous_proxy)} -> {mask_proxy(proxy)}. "
                    "Instagram may challenge the session; re-import the "
                    "sessionid if it does."
                )
            if self._meta.get("username") != self.username or (
                self.use_proxy and proxy != previous_proxy
            ):
                # Record the account (and the proxy that actually worked) so
                # the next run starts from the same identity and IP.
                self._save_meta()
            print_success(
                f"Session restored for @{self.username or 'unknown'} "
                f"via {mask_proxy(proxy)}"
            )
            return True

        if suspended:
            print_error(
                "Instagram reports this account is suspended; its saved "
                "session cannot be restored."
            )
        else:
            print_error(f"Saved session is not usable: {last_error}")
            if (
                self._imported
                and last_error
                and not self._is_proxy_error(last_error)
            ):
                print_status(
                    "This account was imported from a browser sessionid. When "
                    "that session expires, re-import a fresh sessionid with "
                    "--import-session; a password login is not required."
                )
        self.client = None
        self._logged_in = False
        self._proxy = None
        return False

    def _recover_connection(self) -> bool:
        """Reconnect the saved session after its proxy stopped responding."""
        if not self.use_proxy or self.fixed_proxy or self.proxy_manager is None:
            return False
        if not self.session_path.exists():
            return False

        self._drop_current_proxy()
        self.client = None
        self._logged_in = False
        # Do not hand the dead proxy back out of the metadata.
        self._meta.pop("proxy", None)
        return self.restore_session()

    def _warn_if_pool_is_stale(self, hours: float = 6.0) -> None:
        """Warn when the cached pool is old enough that login will likely fail."""
        if not self.use_proxy:
            # Direct mode does not read the pool at all.
            return
        manager = self.proxy_manager
        path = getattr(manager, "output_path", None)
        if path is None:
            return
        try:
            age = time.time() - Path(path).stat().st_mtime
        except OSError:
            return
        if age < hours * 3600:
            return
        print_status(
            f"The proxy pool is {age / 3600:.1f}h old. Free proxies die quickly, "
            "and a dead exit fails before the password is even sent. If this "
            "login fails, run --refresh-proxies first."
        )

    @staticmethod
    def _is_password_key_gate(exc: BaseException) -> bool:
        """Whether a proxy stopped Instagram from returning its encryption key.

        ``password_publickeys()`` reads two headers from ``launcher/sync/``.
        A dead, captive, throttled, or blocked exit returns no such headers, so
        this is a transport failure. It happens before the password is sent and
        says nothing about the credentials.
        """
        message = str(getattr(exc, "message", "") or exc).lower()
        return "password encryption key" in message

    def _proxy_profile(self, proxy: str) -> Optional[Dict[str, object]]:
        """Return ip-api's classification for a proxy host, or ``None``.

        Cached per host on this instance. ``None`` means the classifier was
        unreachable or throttled, and the caller must fail open rather than
        drop every proxy.

        A failure is cached too, but only briefly. The login filters ask about
        the same host up to three times (residential, country, timezone) for
        every candidate the pool draws, so without a negative entry a single
        classifier outage turns one login into dozens of five-second timeouts.
        The short TTL keeps that cheap without letting one outage hide the exit
        for the rest of the process.
        """
        host = proxy_host(proxy)
        if not host:
            return None
        now = time.monotonic()
        cached = self._asn_cache.get(host)
        if cached is not None and cached[0] > now:
            data = cached[1]
            return dict(data) if isinstance(data, dict) else None
        data = exit_profile(proxy)
        ttl = (
            EXIT_PROFILE_TTL_SECONDS
            if data is not None
            else EXIT_PROFILE_FAILURE_TTL_SECONDS
        )
        self._asn_cache[host] = (now + ttl, data)
        return dict(data) if data is not None else None

    def _proxy_is_residential(self, proxy: str) -> bool:
        """Whether a proxy's exit is neither a datacenter nor an open proxy.

        Instagram answers hosting ASNs with its sign-up flow instead of a
        credential check, so a datacenter exit cannot validate a password. An
        exit flagged as an open proxy is equally useless even when the ASN is
        mobile, which is why ``mobile`` never overrides the ``proxy`` flag.
        """
        data = self._proxy_profile(proxy)
        if data is None:
            return True
        if data.get("proxy"):
            return False
        if data.get("hosting") and not data.get("mobile"):
            return False
        return True

    def _proxy_matches_country(self, proxy: str) -> bool:
        """Whether the exit is in the configured login country, if any.

        Fails closed when a country is configured but the lookup is
        unavailable: accepting an unknown exit would defeat the filter, and the
        caller explains the fallback.
        """
        if not self.login_country:
            return True
        data = self._proxy_profile(proxy)
        if data is None:
            return False
        return str(data.get("countryCode") or "").upper() == self.login_country

    def _residential_login_candidates(self, count: int) -> List[Optional[str]]:
        """Draw login candidates from the pool, skipping unusable exits."""
        if self.fixed_proxy:
            return self._proxy_candidates(include_saved=False, pool_count=count)
        drawn = self._proxy_candidates(
            include_saved=False, pool_count=max(count * 4, 12)
        )
        keep = [
            proxy
            for proxy in drawn
            if proxy
            and self._proxy_is_residential(proxy)
            and self._proxy_matches_country(proxy)
        ]
        if not keep:
            scope = (
                f" in {self.login_country}" if self.login_country else ""
            )
            print_status(
                f"No residential exit{scope} in the pool; falling back to the "
                "normal candidates. Datacenter and open-proxy exits usually "
                "return the sign-up flow."
            )
            return drawn[:count]
        if len(keep) < len(drawn):
            print_status(
                f"Using {len(keep)} usable exit(s); skipped "
                f"{len(drawn) - len(keep)} datacenter, open-proxy, or "
                "wrong-country exit(s)."
            )
        # Keep spare exits: a free proxy can die between the preflight and the
        # actual login, and the login loop only reaches a spare if the previous
        # attempt failed before submitting the credential.
        return keep[: max(count, 8)]

    # A free exit that cannot return Instagram's launcher/sync key in this
    # budget will not finish a login either; probing it first is cheaper than
    # letting the full CAA flow stall until the login timeout.
    LOGIN_PROBE_TIMEOUT = 20.0

    def _probe_login_exit(
        self, proxy: Optional[str], username: str, budget: float
    ) -> Optional[float]:
        """Measure how long an exit takes to return the password key.

        Returns the elapsed seconds on success and ``None`` when the exit
        failed. Only the public ``launcher/sync`` request is made, so no
        credential is involved.
        """
        client = self._make_client(proxy)
        # Probe with a throwaway identity. Loading the account's saved device
        # profile here would make the same phone_id appear from every candidate
        # exit at once, before the real login even starts. The preflight only
        # checks transport and the password key, so the identity does not
        # matter.
        client.set_proxy(proxy)
        self._apply_network_timeout(client, budget)
        start = time.monotonic()
        try:
            client.password_publickeys()
        except Exception:
            return None
        finally:
            # A probe client owns its own tunnel and connection pool; leaving it
            # open multiplies sockets across a batch of candidate exits.
            close_client_quietly(client)
        return time.monotonic() - start

    def _order_login_exits(
        self, proxies: List[Optional[str]], username: str
    ) -> List[Optional[str]]:
        """Put responsive exits first, ordered by measured latency.

        Free pools list many dead or throttled hosts. Probing each candidate
        once filters out the ones that cannot return Instagram's
        ``launcher/sync`` key and ranks the rest, so the login starts with the
        exit most likely to finish instead of the first random entry.
        """
        self._login_preflight_failed = False
        if not proxies or not any(proxies):
            return proxies
        if self.fixed_proxy:
            # An explicitly pinned exit is used as-is; probing is only for
            # choosing among pool candidates.
            return proxies
        budget = min(float(self.login_timeout), self.LOGIN_PROBE_TIMEOUT)
        probeable = [proxy for proxy in proxies if proxy]
        if not probeable:
            return proxies
        from concurrent.futures import ThreadPoolExecutor

        timings: Dict[Optional[str], Optional[float]] = {}
        workers = min(4, len(probeable))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    self._probe_login_exit, proxy, username, budget
                ): proxy
                for proxy in probeable
            }
            for future, proxy in futures.items():
                try:
                    timings[proxy] = future.result()
                except Exception:
                    timings[proxy] = None

        usable = sorted(
            (proxy for proxy, secs in timings.items() if secs is not None),
            key=lambda proxy: timings[proxy],
        )
        slow = [
            proxy
            for proxy in proxies
            if proxy and timings.get(proxy) is None
        ]
        if not usable:
            print_status(
                "None of the candidate exits returned Instagram's login key "
                f"within {budget:g}s; not sending credentials through exits "
                "that already failed the preflight. Refresh the pool or use a "
                "dedicated exit."
            )
            self._login_preflight_failed = True
            return proxies
        if slow:
            print_status(
                f"{len(usable)} exit(s) passed the login preflight; "
                f"{len(slow)} did not answer in time and were moved to the "
                "end. Fastest: "
                + ", ".join(
                    f"{mask_proxy(p)} {timings[p]:.1f}s" for p in usable[:3]
                )
            )
        return usable + slow

    def _finish_two_factor(
        self,
        client: "Client",
        exc: BaseException,
        code: str,
        method: str = "",
    ) -> bool:
        """Complete Instagram's Bloks two-step verification ourselves.

        instagrapi guesses the challenge method from flags that are usually
        absent on a CAA response, so it defaults to ``totp``. When the account
        actually uses SMS, WhatsApp, or an app-approval prompt, the submitted
        code lands on the wrong screen and the response has no login payload.
        Here the method picker is read first and the operator can override it.
        """
        caa_result = getattr(exc, "result", None)
        if not isinstance(caa_result, dict):
            caa_result = {}
        context = str(getattr(exc, "two_step_verification_context", "") or "")
        if not context and hasattr(client, "bloks_extract_two_step_verification_context"):
            try:
                context = client.bloks_extract_two_step_verification_context(
                    caa_result
                )
            except Exception:
                context = ""
        if not context:
            print_error(
                "Instagram asked for two-factor verification but did not return "
                "a usable two-step context."
            )
            print_status(
                "Approve the login in the official Instagram app and retry "
                "once. If it keeps asking for a code, the account's second "
                "factor is not reachable from this client."
            )
            return False

        try:
            client.bloks_two_step_verification_entrypoint(context)
            picker = client.bloks_two_step_verification_method_picker(context)
        except Exception as exc2:
            print_error(
                "Could not open Instagram's two-factor screen: "
                + self._format_login_error(exc2)
            )
            return False

        available = self._two_factor_methods(picker)
        if not available:
            available = self._two_factor_methods(caa_result)
        if available:
            print_status(
                "Instagram offers these second factors: " + ", ".join(available)
            )

        chosen = (method or self.two_factor_method or "").strip().lower()
        if chosen and available and chosen not in available:
            # An explicit choice wins: the picker's labels are not exhaustive
            # (backup codes are often not advertised), so warn instead of
            # silently overriding the operator.
            print_status(
                f"Note: this screen advertises {', '.join(available)}, not "
                f"{chosen}. Trying {chosen} as requested."
            )
        if not chosen:
            if self.non_interactive:
                # Batch login cannot pause for a menu. Pick the code-based
                # method deterministically: TOTP when Instagram offers it,
                # otherwise the first advertised method.
                chosen = (
                    "totp"
                    if not available or "totp" in available
                    else available[0]
                )
            elif len(available) == 1:
                chosen = available[0]
            elif available:
                prompt = (
                    "Choose a two-factor method ["
                    + "/".join(available)
                    + f"] ({available[0]}): "
                )
                try:
                    answer = input(prompt).strip().lower()
                except EOFError:
                    answer = ""
                chosen = answer if answer in available else available[0]
            else:
                chosen = "totp"

        if not code and not self.non_interactive:
            try:
                code = input(
                    f"Two-factor code ({chosen}) for @{self.username}: "
                ).strip()
            except EOFError:
                code = ""
        if not code:
            print_error(
                "Instagram asked for a two-factor code; none was provided."
            )
            if self.non_interactive:
                print_status(
                    "Batch login has no code for this account. Add its TOTP "
                    "secret as the third field in the credentials file, or "
                    "log in once with --login."
                )
            return False
        if chosen == "backup_codes":
            code = re.sub(r"[\s-]+", "", code)

        try:
            client.bloks_two_step_verification_select_method(
                context, selected_method=chosen
            )
            if chosen == "backup_codes":
                client.bloks_two_step_verification_enter_backup_code(context)
            result = client.bloks_two_step_verification_verify_code(
                context, code, challenge=chosen
            )
        except Exception as exc2:
            print_error(
                "Instagram rejected the two-factor step: "
                + self._format_login_error(exc2)
            )
            return False

        if client.bloks_apply_login_response(result):
            try:
                info = client.account_info()
                if getattr(info, "pk", None):
                    client.user_id = str(info.pk)
            except Exception:
                # The session is already applied; this call only warms it.
                pass
            return True

        dialog = self._two_factor_dialog(result)
        print_error(
            "Instagram did not accept that two-factor code"
            + (f" — {dialog}" if dialog else ".")
        )
        if available:
            print_status(
                "This account's second factors are: " + ", ".join(available) + "."
            )
        if chosen == "totp":
            print_status(
                "A TOTP code comes from the authenticator app, not e-mail or "
                "WhatsApp. If that app is not set up, use --2fa-method sms, "
                "--2fa-method whatsapp, or --2fa-method backup_codes."
            )
        print_status(
            "Do not retry in a loop: each attempt invalidates the previous "
            "code and extends the throttle."
        )
        return False

    @staticmethod
    def normalize_sessionid(raw: str) -> str:
        """Clean a pasted ``sessionid`` cookie value.

        Accepts the bare value, a ``sessionid=...`` pair, a full cookie header
        (in any cookie order), and values wrapped in quotes or split across
        lines. The session id itself is never logged.
        """
        value = (raw or "").strip().strip('"').strip("'")
        match = re.search(
            r"(?:^|[;\s])sessionid\s*=\s*([^;\s]+)", value, re.IGNORECASE
        )
        if match:
            value = match.group(1)
        else:
            value = value.split(";", 1)[0].strip()
        # A cookie copied from a line-wrapped terminal can contain newlines.
        return re.sub(r"\s+", "", value)

    def adopt_sessionid(
        self,
        sessionid: str,
        expected_username: str = "",
        cookies: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[Client], Optional[str], Optional[str]]:
        """Validate a browser ``sessionid`` and return a usable client.

        Returns ``(client, username, proxy)`` on success. The client is live:
        it has passed one ``account_info`` call against Instagram's private API.
        Nothing is saved here; the account store decides the final file name
        from the resolved username.

        A session id is a bearer credential. It is never printed, and every
        failure message describes the outcome rather than echoing the value.
        """
        value = self.normalize_sessionid(sessionid)
        self.last_adopt_error = ""
        if len(value) <= 30:
            self.last_adopt_error = "malformed"
            print_error(
                "That does not look like an Instagram sessionid (too short). "
                "Copy the value of the sessionid cookie, not the whole header."
            )
            return None, None, None
        if not re.match(r"^\d+", value):
            self.last_adopt_error = "malformed"
            print_error(
                "That sessionid does not start with a numeric user id, which "
                "Instagram sessionids always do. Copy the sessionid cookie "
                "value exactly as the browser shows it."
            )
            return None, None, None

        expected = (expected_username or "").strip().lstrip("@")
        if self.residential_only:
            proxies = self._residential_login_candidates(
                self.login_proxy_attempts
            )
        else:
            proxies = self._proxy_candidates(
                include_saved=False, pool_count=self.login_proxy_attempts
            )
        self._login_preflight_failed = False
        if proxies and not self.fixed_proxy:
            # The same preflight used for a password login applies here: an
            # exit that cannot return the launcher/sync key will not carry a
            # private session check either. A sessionid is a bearer
            # credential, so it must not be sent through exits that already
            # failed the only cheap health check available.
            proxies = self._order_login_exits(proxies, expected)
        if self._login_preflight_failed:
            self.last_adopt_error = "no_exit"
            print_error(
                "Cannot import: no candidate exit returned Instagram's login "
                "key, so none is likely to carry the session check. Refresh "
                "the pool or pass a dedicated --proxy."
            )
            return None, None, None
        if not proxies:
            self.last_adopt_error = "no_exit"
            print_error(
                "Cannot import: no usable proxy and direct fallback is "
                "disabled. Refresh the pool or pass --direct."
            )
            return None, None, None

        for index, proxy in enumerate(proxies):
            client = self._make_client(proxy)
            client.set_proxy(proxy)
            self._apply_network_timeout(client, self.login_timeout)
            # Do not use instagrapi's ``login_by_sessionid`` here. Its public
            # fallback fetches www.instagram.com, which many otherwise usable
            # exits block even when i.instagram.com works. The private API is
            # the only host the tool needs, so validate the cookie against it
            # directly and skip the public detour.
            user_id = re.match(r"^(\d+)", value).group(1)
            cookie_jar = {
                str(name): str(cookie)
                for name, cookie in (cookies or {}).items()
                if name and cookie
            }
            cookie_jar["sessionid"] = value
            cookie_jar["ds_user_id"] = user_id
            try:
                client.settings["cookies"] = dict(cookie_jar)
                client.init()
                client.private.cookies.update(cookie_jar)
                # init() restores the saved user agent; apply the optional
                # login app profile afterwards so it is not overwritten.
                self._apply_login_app_profile(client)
                self._apply_exit_identity(client, proxy)
                client.authorization_data = {
                    "ds_user_id": user_id,
                    "sessionid": value,
                    "should_use_header_over_cookies": True,
                }
                client.private.cookies.set("ds_user_id", user_id)
                client.private.headers.update(client.base_headers)
                client.private.headers.update(
                    {"Authorization": client.authorization}
                )
                account = client.account_info()
                client.username = str(
                    getattr(account, "username", "") or ""
                )
                resolved_id = str(getattr(account, "pk", user_id))
                client.authorization_data["ds_user_id"] = resolved_id
                client.private.cookies.set("ds_user_id", resolved_id)
                client.settings["cookies"]["ds_user_id"] = resolved_id
            except (
                ClientLoginRequired,
                ClientUnauthorizedError,
                LoginRequired,
            ):
                self.last_adopt_error = "rejected"
                print_error(
                    "Instagram rejected the sessionid: it is expired, was "
                    "logged out, or the exit did not forward the cookie. Log "
                    "in to the account again in the browser and copy a fresh "
                    "sessionid."
                )
                close_client_quietly(client)
                return None, None, None
            except ChallengeRequired:
                path = self._challenge_path(client)
                if self._is_suspended_path(path):
                    self.last_adopt_error = "suspended"
                    print_error(
                        "Instagram reports this account is suspended; the "
                        "session cannot be imported."
                    )
                else:
                    self.last_adopt_error = "checkpoint"
                    print_error(
                        "Instagram requires a checkpoint for this session. "
                        "Open the account in the browser, complete the "
                        "checkpoint, then copy a fresh sessionid."
                    )
                close_client_quietly(client)
                return None, None, None
            except ClientThrottledError:
                self.last_adopt_error = "throttled"
                print_error(
                    "Instagram throttled this import (HTTP 429). Wait several "
                    "minutes; retrying through more exits extends the throttle."
                )
                close_client_quietly(client)
                return None, None, None
            except PROXY_EXCEPTIONS as exc:
                if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                    self.proxy_manager.remove_proxy(proxy)
                if index + 1 < len(proxies):
                    print_status(
                        f"Import through {mask_proxy(proxy)} failed "
                        f"({type(exc).__name__}); trying another exit."
                    )
                    close_client_quietly(client)
                    continue
                self.last_adopt_error = "unreachable"
                print_error(
                    f"Import failed through {mask_proxy(proxy)}: {exc}"
                )
                close_client_quietly(client)
                return None, None, None
            except (PrivateError, ValidationError) as exc:
                self.last_adopt_error = "rejected"
                print_error(
                    "Instagram accepted the connection but could not resolve "
                    f"an account from that sessionid ({type(exc).__name__}). "
                    "Copy a fresh sessionid from a logged-in browser session."
                )
                close_client_quietly(client)
                return None, None, None
            except ClientError as exc:
                # instagrapi surfaces some challenge replies as a plain
                # ClientError instead of ChallengeRequired, so classify the
                # challenge URL here too. A suspended account is final: no
                # retry through the same or another exit can make it usable.
                if "challenge_required" in self._format_login_error(exc):
                    path = self._challenge_path(client)
                    if self._is_suspended_path(path):
                        self.last_adopt_error = "suspended"
                        print_error(
                            "Instagram reports this account is suspended; the "
                            "session cannot be imported."
                        )
                    else:
                        self.last_adopt_error = "checkpoint"
                        print_error(
                            "Instagram requires a checkpoint for this session. "
                            "Open the account in the browser, complete the "
                            "checkpoint, then copy a fresh sessionid."
                        )
                else:
                    self.last_adopt_error = "error"
                    print_error(
                        "Import failed: " + self._format_login_error(exc)
                    )
                close_client_quietly(client)
                return None, None, None

            canonical = str(
                getattr(account, "username", "")
                or getattr(client, "username", "")
            ).strip()
            if not canonical:
                self.last_adopt_error = "rejected"
                print_error(
                    "Instagram did not return a username for that sessionid; "
                    "the session is not usable."
                )
                close_client_quietly(client)
                return None, None, None
            if expected and canonical.lower() != expected.lower():
                self.last_adopt_error = "mismatch"
                print_error(
                    f"That sessionid belongs to @{canonical}, not @{expected}. "
                    "Import it under its own name instead."
                )
                close_client_quietly(client)
                return None, None, None
            return client, canonical, proxy

        return None, None, None

    def login(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verification_code: str = "",
        force: bool = False,
        two_factor_method: str = "",
    ) -> bool:
        """Authenticate, saving the session and the proxy it was made with."""
        verification_code = (verification_code or self.two_factor_code).strip()
        username = (username or self.username or "").strip().lstrip("@")
        if not username and not self.non_interactive:
            try:
                username = input("Instagram username: ").strip().lstrip("@")
            except EOFError:
                return False
        if not username:
            print_error("A username is required.")
            return False

        if self.is_logged_in and not force:
            if self.username and self.username.lower() == username.lower():
                print_status(f"Already logged in as @{self.username}.")
                return True
            print_status(
                f"Switching the local session from @{self.username} to @{username}."
            )
            self.client = None
            self._logged_in = False

        old_username = str(self._meta.get("username") or "").strip()
        # Only reuse a saved session/settings when it is known to belong to the
        # same account. An unlabeled session is not safe to attach to a
        # different login: instagrapi validates existing cookies before
        # authenticating, which could otherwise keep the old account active.
        same_identity = bool(old_username) and old_username.lower() == username.lower()

        if not force and same_identity and self.session_path.exists():
            if self.restore_session():
                if self.username and self.username.lower() == username.lower():
                    return True
                print_status(
                    f"Saved session belongs to @{self.username}; "
                    f"signing in as @{username} instead."
                )
                self.client = None
                self._logged_in = False

        if not force:
            # The pause is per account. A legacy single-session file can be
            # reused for another username, and that account must not inherit a
            # cooldown recorded for the previous one.
            until, pause_reason, paused_for = self._login_pause()
            same_account = (
                not paused_for or paused_for.lower() == username.lower()
            )
            remaining = max(0, until - int(time.time())) if same_account else 0
            if remaining > 0:
                minutes = max(1, (remaining + 59) // 60)
                reason = pause_reason or "a recent rejection"
                print_error(
                    f"Login for @{username} is paused for about {minutes} more "
                    f"minute(s) after {reason}."
                )
                print_status(
                    "Repeated password logins are the strongest signal behind "
                    "Instagram's automated-behavior warning. Wait for the "
                    "pause, fix the cause, or pass --force-login to override."
                )
                return False

        # Pick proxies before prompting for a password so an empty/useless pool
        # does not collect a password first.
        self._warn_if_pool_is_stale()
        if self.residential_only:
            proxies = self._residential_login_candidates(
                self.login_proxy_attempts
            )
        else:
            proxies = self._proxy_candidates(
                include_saved=False, pool_count=self.login_proxy_attempts
            )
        if not proxies:
            print_error(
                "Login failed: no usable proxy and direct fallback is disabled. "
                "Refresh the proxy pool or pass --direct to override."
            )
            return False

        proxies = self._order_login_exits(proxies, username)

        if self._login_preflight_failed and not self.fixed_proxy:
            print_error(
                "Every candidate exit failed the login preflight, so the "
                "password was not sent."
            )
            print_status(
                "A free exit that cannot return Instagram's password key in "
                "20s cannot carry the 60-90s login either. Refresh the pool "
                "and retry later, log in while tethered to mobile data with "
                "--direct, or use a dedicated residential/mobile exit. Pin one "
                "with --proxy to skip this guard."
            )
            return False

        if proxies == [None]:
            # Direct mode: verify the key before asking for a password. An IP
            # in cooldown withholds it, and the password would never be sent.
            elapsed = self._probe_login_exit(
                None, username, min(float(self.login_timeout), self.LOGIN_PROBE_TIMEOUT)
            )
            if elapsed is None:
                print_error(
                    "Your direct connection did not return Instagram's "
                    "password encryption key, so the password was not "
                    "requested."
                )
                print_status(
                    "Instagram withholds that key from an IP or account in a "
                    "short cooldown, usually after repeated login attempts. "
                    "Wait 10-30 minutes, stop switching accounts, then retry. "
                    "If it still fails, switch networks (another mobile data "
                    "session or a residential proxy)."
                )
                return False
            print_status(
                f"Direct connection returned Instagram's login key in "
                f"{elapsed:.1f}s."
            )

        if not password and self.password:
            owner = self._password_username
            if owner and owner.lower() != username.lower():
                print_status(
                    f"The configured password belongs to @{owner}; "
                    f"prompting for @{username}'s own password."
                )
            else:
                password = self.password
        if not password:
            if self.non_interactive:
                print_error(
                    f"No password was supplied for @{username}; batch login "
                    "does not prompt."
                )
                return False
            try:
                password = getpass.getpass(f"Password for @{username}: ")
            except (EOFError, KeyboardInterrupt):
                print()
                return False
        if not password:
            print_error("A password is required.")
            return False

        for index, proxy in enumerate(proxies):
            client = self._make_client(proxy)

            # Reuse the device identity from an old session when possible. That
            # keeps a relogin looking like the same phone instead of a new
            # device. Never load a session that belongs to a different account.
            if self.session_path.exists() and same_identity:
                try:
                    self._load_settings(client, self.session_path)
                except Exception:
                    pass
            else:
                self._load_device_profile(client, username)
            self._apply_login_app_profile(client)
            client.set_proxy(proxy)
            self._apply_exit_identity(client, proxy)
            self._apply_network_timeout(client, self.login_timeout)
            # Persist the generated identity before the first request, so a
            # failed attempt does not come back as a brand-new device.
            self._save_device_profile(client, username)

            keep_client = False
            try:
                try:
                    logged_in = client.login(username, password)
                except TwoFactorRequired as two_factor:
                    print_status(
                        "Instagram accepted the password and requested a second "
                        "factor. The methods this account uses are listed below."
                    )
                    logged_in = self._finish_two_factor(
                        client, two_factor, verification_code, two_factor_method
                    )
                if not logged_in:
                    print_error("Instagram did not confirm the login.")
                    self._set_login_cooldown(
                        LOGIN_BLOCK_COOLDOWN_SECONDS,
                        "an unconfirmed login response",
                        username,
                    )
                    return False
                # Every failure path above and below returns; reaching here
                # means the attempt succeeded and the client is handed over.
                keep_client = True
            except BadPassword:
                print_error("Instagram rejected the username or password.")
                return False
            except ChallengeRequired:
                print_error(
                    "Instagram requires a challenge (checkpoint) for this login. "
                    "Approve the login in the Instagram app or on instagram.com, "
                    "then try again."
                )
                self._set_login_cooldown(
                    LOGIN_COOLDOWN_SECONDS, "a checkpoint request", username
                )
                return False
            except (RateLimitError, PleaseWaitFewMinutes) as exc:
                print_error(f"Instagram is rate limiting this login: {exc}")
                self._set_login_cooldown(
                    LOGIN_COOLDOWN_SECONDS, "a login rate limit", username
                )
                return False
            except ClientNeedsUpgradeError as exc:
                verdict = self._caa_verdict(exc)
                final_error = self._format_login_error(exc)
                if verdict:
                    print_error(
                        f"Login failed via {mask_proxy(proxy)}: {verdict}"
                    )
                else:
                    print_error(
                        f"Login failed via {mask_proxy(proxy)}: {final_error}"
                    )
                self._print_caa_diagnostic(exc)
                if verdict and final_error:
                    # The CAA dialog and the later legacy stage can disagree.
                    # Keep both visible instead of letting the first mask the
                    # final error (for example "out of date" vs "incorrect
                    # password").
                    caa_only = verdict.lower()
                    if final_error.lower() not in caa_only:
                        print_status(
                            "The later login stage returned: "
                            f"{final_error}"
                        )
                if verdict:
                    if self._has_signup_fallback(exc):
                        print_status(
                            "Instagram did not resolve the account on this "
                            "exit; it served the sign-up flow. Verify the "
                            "handle, then retry once through a clean "
                            "residential proxy. Do not loop retries."
                        )
                    elif "incorrect password" in self._caa_dialog_text(exc):
                        print_status(
                            "Instagram completed a password check on this "
                            "connection: no sign-up funnel, no missing key, no "
                            "throttle. Treat this as a real password rejection, "
                            "not a network decoy. Verify the password in the "
                            "official app; if it works there, reset it there "
                            "and retry once from this same network. Do not "
                            "loop retries."
                        )
                    else:
                        print_status(
                            "That verdict comes from Instagram's CAA dialog, "
                            "not the app-version text. Confirm the account in "
                            "the official app; if it is fine, complete any "
                            "checkpoint there and retry once from this same "
                            "clean network. Do not loop retries."
                        )
                else:
                    print_status(
                        "Instagram returned a CAA fallback without a recognized "
                        "credential, recovery, challenge, or rate-limit "
                        "verdict. If caa_ui names a dialog, follow that prompt "
                        "in the official app. Otherwise this points to a "
                        "proxy/device gate or a throttle. Wait at least 30-60 "
                        "minutes, then retry once through a clean residential "
                        "proxy."
                    )
                if not verdict:
                    self._set_login_cooldown(
                        LOGIN_BLOCK_COOLDOWN_SECONDS,
                        "an unrecognized anti-abuse response",
                        username,
                    )
                elif classify_login_error(verdict) in (
                    "checkpoint",
                    "rate_limited",
                ):
                    self._set_login_cooldown(
                        LOGIN_COOLDOWN_SECONDS,
                        "a checkpoint or rate-limit verdict",
                        username,
                    )
                return False
            except ClientThrottledError as exc:
                if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                    self.proxy_manager.remove_proxy(proxy)
                print_error(
                    f"Instagram throttled this login (HTTP 429: {exc}). Wait "
                    "several minutes; retrying through more proxies will extend "
                    "the throttle."
                )
                self._set_login_cooldown(
                    LOGIN_COOLDOWN_SECONDS, "a login throttle", username
                )
                return False
            except ProxyAddressIsBlocked as exc:
                if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                    self.proxy_manager.remove_proxy(proxy)
                if index + 1 < len(proxies):
                    print_status(
                        f"Instagram blocked {mask_proxy(proxy)} ({exc}); "
                        "trying another proxy."
                    )
                    continue
                print_error(
                    "Instagram blocked every proxy tried for this login. Wait a "
                    "few minutes, refresh the pool, or use a known-good proxy."
                )
                return False
            except NETWORK_EXCEPTIONS as exc:
                if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                    self.proxy_manager.remove_proxy(proxy)
                timed_out = isinstance(exc, (RequestsTimeout, ClientRequestTimeout))
                if index + 1 < len(proxies):
                    reason = "timed out" if timed_out else f"failed ({exc})"
                    print_status(
                        f"Login through {mask_proxy(proxy)} {reason}; "
                        "trying another proxy."
                    )
                    continue
                if timed_out:
                    print_error(
                        f"Login timed out through {mask_proxy(proxy)} "
                        f"({self.login_timeout:g}s per request)."
                    )
                    print_status(
                        "That is a transport timeout, not a rejected password. "
                        "The proxy did not finish Instagram's multi-step login "
                        "within the timeout. Free exits often die mid-login; "
                        "drop --proxy and let --login-country pick and rotate "
                        "several, or raise --login-timeout."
                    )
                    return False
                print_error(
                    f"Login failed through {mask_proxy(proxy)}: {exc}"
                )
                return False
            except ClientError as exc:
                if self._is_password_key_gate(exc):
                    if proxy and self.proxy_manager is not None and not self.fixed_proxy:
                        self.proxy_manager.remove_proxy(proxy)
                    if index + 1 < len(proxies):
                        print_status(
                            f"{mask_proxy(proxy)} did not return Instagram's "
                            "password encryption key; trying another proxy."
                        )
                        continue
                    if proxy:
                        print_error(
                            "Login failed: the proxy never returned Instagram's "
                            "password encryption key."
                        )
                        print_status(
                            "That is a transport failure, not a rejected "
                            "password: the password was never sent. The exit is "
                            "dead, throttled, or serving its own page. Refresh "
                            "the pool with --refresh-proxies, then retry once."
                        )
                    else:
                        print_error(
                            "Login failed: your direct connection did not return "
                            "Instagram's password encryption key."
                        )
                        print_status(
                            "Instagram did not serve its login key to this "
                            "connection, so the password was never sent. It "
                            "withholds the key from an IP or account in a short "
                            "cooldown, usually after repeated login attempts. "
                            "Wait 10-30 minutes, stop switching accounts, then "
                            "retry. If it still fails, switch networks."
                        )
                    return False
                print_error(f"Login failed: {self._format_login_error(exc)}")
                return False
            except Exception as exc:
                print_error(f"Login failed: {self._format_login_error(exc)}")
                if self._is_registration_rejection(exc):
                    print_status(
                        "Instagram rejected the device registration for this "
                        "connection. Wait a few minutes, then try again with "
                        "--direct."
                    )
                    self._set_login_cooldown(
                        LOGIN_BLOCK_COOLDOWN_SECONDS,
                        "a device-registration rejection",
                        username,
                    )
                elif self._is_generic_block(exc):
                    print_status(
                        "Instagram returned its generic anti-abuse error. The "
                        "connection (IP or device) is being rejected, not the "
                        "password. Wait and retry, or switch networks."
                    )
                    self._set_login_cooldown(
                        LOGIN_BLOCK_COOLDOWN_SECONDS,
                        "a generic anti-abuse rejection",
                        username,
                    )
                # Account-level errors say nothing about the proxy, so it stays
                # in the pool.
                return False
            finally:
                # A failed attempt closes its tunnel before the next exit is
                # tried; a successful one hands its client to the session.
                if not keep_client:
                    close_client_quietly(client)

            self.client = client
            self.username = username
            self._logged_in = True
            self._proxy = proxy
            # A password login replaces the imported-session provenance: this
            # account now has a session the tool can renew on its own.
            self._imported = False
            self._clear_login_pause()
            self._save_session()
            print_success(f"Logged in as @{username} via {mask_proxy(proxy)}")
            print_status(f"Session saved to {self.session_path}")
            return True

        print_error("Login failed: no usable proxy was available.")
        return False

    def _save_session(self) -> None:
        if not self.client:
            return
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.session_path.with_name(
            f"{self.session_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        self.client.dump_settings(tmp)
        tmp.replace(self.session_path)
        self._save_meta()
        try:
            os.chmod(self.session_path, 0o600)
            os.chmod(self.meta_path, 0o600)
        except OSError:
            pass

    def ensure_login(self) -> bool:
        if self.is_logged_in:
            return True
        expected = str(
            self.config.get("username") or os.getenv("IG_USERNAME") or ""
        ).strip()
        if self.restore_session():
            # A saved session may belong to a different account than the one
            # configured for this run. Using the wrong identity is both
            # surprising and detectable, so re-authenticate instead.
            if expected and self.username and expected.lower() != self.username.lower():
                print_status(
                    f"Saved session belongs to @{self.username}; "
                    f"signing in as @{expected} instead."
                )
                self.client = None
                self._logged_in = False
                self._proxy = None
                return self.login(username=expected)
            return True
        if self._imported:
            print_error(
                "The imported session for this account is no longer usable. "
                "Re-import a fresh sessionid with --import-session; this "
                "account has no password stored in the tool."
            )
            return False
        print_status("No active Instagram session - logging in first.")
        return self.login()

    def logout(self) -> None:
        """Forget the local session. The server-side session is left alone."""
        for path in (self.session_path, self.meta_path, self._device_path()):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print_error(f"Could not remove {path.name}: {exc}")
        self.client = None
        self._logged_in = False
        self._proxy = None
        self._meta = {}
        # Keep an explicitly configured username, but forget the one that was
        # read from the removed session so the next login prompts.
        self.username = str(
            self.config.get("username") or os.getenv("IG_USERNAME") or ""
        ).strip()
        print_success("Local Instagram session removed.")
