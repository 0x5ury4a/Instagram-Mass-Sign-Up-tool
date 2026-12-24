"""Multi-account session storage.

Each Instagram account lives in its own session file inside ``accounts_dir``
(default ``sessions/``). A session keeps the cookies, the proxy it was created
with, and the device identity, so switching accounts does not require a new
login and does not reuse another account's phone identity.

The legacy single-account ``session.json`` is migrated into the accounts
directory on first start. The migration moves the session, its metadata and its
device profile together, so an existing login keeps working.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .instagram_api import InstagramAPI, mask_proxy, normalize_proxy_url
from .utils import print_error, print_status, print_success


@dataclass
class AccountRecord:
    username: str
    session_path: Path
    proxy: Optional[str]
    saved_at: int
    imported: bool = False

    @property
    def saved_age(self) -> str:
        if not self.saved_at:
            return "unknown"
        seconds = max(0, int(time.time()) - int(self.saved_at))
        if seconds < 60:
            return f"{seconds}s"
        if seconds < 3600:
            return f"{seconds // 60}m"
        if seconds < 86400:
            return f"{seconds // 3600}h"
        return f"{seconds // 86400}d"


class AccountStore:
    """Owns one :class:`InstagramAPI` instance per saved account."""

    def __init__(self, config: Dict, proxy_manager=None):
        self.config = dict(config or {})
        self.proxy_manager = proxy_manager
        self.accounts_dir = self._resolve(
            self.config.get("accounts_dir") or "sessions"
        )
        self.legacy_session = self._resolve(
            self.config.get("session_file") or "session.json"
        )
        self.state_path = self.accounts_dir / "active.txt"
        self._apis: Dict[str, InstagramAPI] = {}
        self._active: Optional[str] = None
        # Why the latest import_session() returned False, mirroring the
        # probe's last_adopt_error ("suspended", "checkpoint", "rejected",
        # "unreachable", ...). Empty after a successful import.
        self.last_import_error: str = ""
        self._lock = threading.RLock()

        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        # A probe killed mid-import can leave a session file holding a
        # sessionid. It is never listed as an account, but it must not linger.
        self._clear_probe_files()
        self._migrate_legacy()
        self._active = self._read_active()
        if self._active is None:
            records = self.accounts()
            if records:
                self._active = records[0].username
                self._write_active()

    # ------------------------------------------------------------------ paths
    @staticmethod
    def _resolve(path: str | Path) -> Path:
        path = Path(path).expanduser()
        if path.is_absolute():
            return path
        return Path(__file__).resolve().parent.parent / path

    @staticmethod
    def _slug(username: str) -> str:
        slug = re.sub(r"[^a-z0-9._-]+", "_", username.strip().lower())
        return slug.strip("._-") or "account"

    def path_for(self, username: str) -> Path:
        slug = self._slug(username)
        path = self.accounts_dir / f"{slug}.json"
        # Different usernames can sanitise to the same slug only in unusual
        # cases; disambiguate before touching the file.
        if path.exists():
            owner = self._meta_username(path)
            if owner and owner.lower() != username.strip().lower():
                digest = hashlib.sha1(
                    username.strip().lower().encode("utf-8")
                ).hexdigest()[:8]
                path = self.accounts_dir / f"{slug}-{digest}.json"
        return path

    @staticmethod
    def _meta_path(session_path: Path) -> Path:
        return session_path.with_suffix(session_path.suffix + ".meta")

    @staticmethod
    def _device_path(session_path: Path) -> Path:
        return session_path.with_name(
            f"{session_path.stem}.device{session_path.suffix}"
        )

    def _read_meta(self, session_path: Path) -> Dict:
        meta_path = self._meta_path(session_path)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return meta if isinstance(meta, dict) else {}

    def _meta_username(self, session_path: Path) -> str:
        return str(self._read_meta(session_path).get("username") or "").strip()

    # -------------------------------------------------------------- migration
    def _migrate_legacy(self) -> None:
        """Move the old single ``session.json`` into the accounts directory."""
        legacy = self.legacy_session
        if not legacy.exists():
            return
        meta_path = self._meta_path(legacy)
        username = ""
        try:
            username = str(
                json.loads(meta_path.read_text(encoding="utf-8")).get("username")
                or ""
            ).strip()
        except (OSError, ValueError):
            username = ""
        if not username:
            return

        target = self.path_for(username)
        if target.exists():
            return

        try:
            shutil.move(str(legacy), str(target))
            if meta_path.exists():
                shutil.move(str(meta_path), str(self._meta_path(target)))
            legacy_device = self._device_path(legacy)
            if legacy_device.exists():
                shutil.move(str(legacy_device), str(self._device_path(target)))
        except OSError as exc:
            print_error(f"Could not migrate the existing session: {exc}")
            return

        print_status(
            f"Imported the existing session for @{username} into "
            f"{self.accounts_dir.name}/"
        )

    # ----------------------------------------------------------------- state
    def _read_active(self) -> Optional[str]:
        try:
            value = self.state_path.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not value:
            return None
        if not any(
            record.username.lower() == value.lower() for record in self.accounts()
        ):
            return None
        return value

    def _write_active(self) -> None:
        try:
            self.accounts_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_name(
                f"{self.state_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            tmp.write_text(self._active or "", encoding="utf-8")
            tmp.replace(self.state_path)
        except OSError:
            pass

    @property
    def active(self) -> Optional[str]:
        return self._active

    def accounts(self) -> List[AccountRecord]:
        records: List[AccountRecord] = []
        for path in sorted(self.accounts_dir.glob("*.json")):
            # ``Path.glob`` matches dotfiles, and the import probe writes a
            # throwaway session file into this directory. Such a file is not an
            # account and must never be listed (or picked as the active one).
            if path.name.startswith(".") or path.name.endswith(".device.json"):
                continue
            meta = self._read_meta(path)
            username = str(meta.get("username") or path.stem).strip()
            if not username:
                continue
            records.append(
                AccountRecord(
                    username=username,
                    session_path=path,
                    proxy=normalize_proxy_url(meta.get("proxy")),
                    saved_at=int(meta.get("saved_at") or 0),
                    imported=bool(meta.get("imported")),
                )
            )
        records.sort(key=lambda record: record.username.lower())
        return records

    def find(self, username: str) -> Optional[AccountRecord]:
        wanted = (username or "").strip().lstrip("@").lower()
        for record in self.accounts():
            if record.username.lower() == wanted:
                return record
        return None

    def find_by_sessionid(self, sessionid: str) -> Optional[AccountRecord]:
        """Return the saved account whose user id matches this sessionid.

        A sessionid starts with the account's numeric user id. The saved
        instagrapi state stores the same id in ``authorization_data``. Matching
        on it lets the batch runner reuse an existing session instead of
        re-importing and re-pinning it through a possibly dead proxy.
        """
        normalized = InstagramAPI.normalize_sessionid(sessionid)
        match = re.match(r"^(\d+)", normalized)
        if not match:
            return None
        wanted = match.group(1)
        for record in self.accounts():
            try:
                data = json.loads(
                    record.session_path.read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                continue
            authorization = data.get("authorization_data")
            if not isinstance(authorization, dict):
                continue
            if str(authorization.get("ds_user_id") or "") == wanted:
                return record
        return None

    def set_active(self, username: str) -> bool:
        record = self.find(username)
        if not record:
            print_error(f"No saved account named @{username}.")
            return False
        self._active = record.username
        self._write_active()
        return True

    def used_proxies(self, exclude: Optional[str] = None) -> Set[str]:
        """Return proxies already pinned to other accounts."""
        wanted = (exclude or "").strip().lstrip("@").lower()
        used: Set[str] = set()
        for record in self.accounts():
            if wanted and record.username.lower() == wanted:
                continue
            if record.proxy:
                used.add(record.proxy)
        return used

    # -------------------------------------------------------------- API cache
    def api_for(self, username: str, force_new: bool = False) -> InstagramAPI:
        with self._lock:
            record = self.find(username)
            canonical = record.username if record else username.strip().lstrip("@")
            key = canonical.lower()
            if not force_new and key in self._apis:
                return self._apis[key]

            session_path = record.session_path if record else self.path_for(canonical)
            cfg = dict(self.config)
            # Keep the original account name so a configured password is not
            # applied to a different saved account.
            cfg["password_username"] = str(cfg.get("username") or "").strip()
            cfg["session_file"] = str(session_path)
            cfg["username"] = canonical
            # Merge the operator's blacklist with the proxies other accounts are
            # already pinned to; do not let one source overwrite the other.
            excluded = {str(item) for item in (cfg.get("proxy_exclude") or []) if item}
            excluded.update(self.used_proxies(exclude=canonical))
            cfg["proxy_exclude"] = sorted(excluded)
            api = InstagramAPI(proxy_manager=self.proxy_manager, config=cfg)
            self._apis[key] = api
            return api

    def active_api(self) -> Optional[InstagramAPI]:
        if not self._active:
            return None
        return self.api_for(self._active)

    def ensure_active_api(self, login_if_missing: bool = True) -> Optional[InstagramAPI]:
        api = self.active_api()
        if api is not None:
            return api
        if not login_if_missing:
            return None
        print_status("No account is active yet.")
        if self.login_account():
            return self.active_api()
        return None

    # --------------------------------------------------------------- actions
    def login_account(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
        force: bool = False,
        verification_code: str = "",
        two_factor_method: str = "",
        non_interactive: bool = False,
    ) -> bool:
        username = (username or "").strip().lstrip("@")
        if not username:
            try:
                username = input("Instagram username: ").strip().lstrip("@")
            except EOFError:
                return False
        if not username:
            print_error("A username is required.")
            return False

        existing = self.find(username)
        if existing:
            username = existing.username
            print_status(f"Account @{username} already exists; refreshing its session.")
        else:
            print_status(f"Adding account @{username} in {self.accounts_dir.name}/")

        api = self.api_for(username)
        api.non_interactive = bool(non_interactive)
        if not api.login(
            username=username,
            password=password,
            force=force,
            verification_code=verification_code,
            two_factor_method=two_factor_method,
        ):
            return False
        self._active = username
        self._write_active()
        print_success(f"Active account: @{username}")
        return True

    def _probe_session_path(self) -> Path:
        """Throwaway session path used while validating an imported sessionid.

        It lives inside ``accounts_dir`` so the probe's sibling-proxy exclusion
        sees the real pinned exits, and it is hidden so :meth:`accounts` never
        mistakes it for a saved account.
        """
        return self.accounts_dir / ".import-probe.json"

    def _clear_probe_files(self) -> None:
        probe = self._probe_session_path()
        for path in (probe, self._meta_path(probe), self._device_path(probe)):
            try:
                path.unlink()
            except OSError:
                pass

    def _same_account_records(
        self, keep: Path, client
    ) -> List[AccountRecord]:
        """Saved records other than ``keep`` that hold the same ``ds_user_id``.

        Importing under the name Instagram currently reports (an account rename,
        or a sessionid pasted without ``--username``) would otherwise leave the
        previous file behind: two records for one user id, one of them pinned to
        a stale exit and picked again by ``--all-accounts``.
        """
        authorization = getattr(client, "authorization_data", None)
        if not isinstance(authorization, dict):
            return []
        ds_user_id = str(authorization.get("ds_user_id") or "").strip()
        if not ds_user_id:
            return []
        duplicates: List[AccountRecord] = []
        for record in self.accounts():
            if record.session_path == keep:
                continue
            try:
                data = json.loads(
                    record.session_path.read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                continue
            saved = data.get("authorization_data") if isinstance(data, dict) else None
            if not isinstance(saved, dict):
                continue
            if str(saved.get("ds_user_id") or "") == ds_user_id:
                duplicates.append(record)
        return duplicates

    def _adopt_cooldown(self, api: InstagramAPI, records: List[AccountRecord]) -> None:
        """Carry a login pause from a record about to be deleted into ``api``.

        A rename moves the account to a new file. Dropping the old file must not
        clear the anti-detection pause it was holding, so the pause is copied
        into ``api._meta`` before :meth:`_save_session` persists it.
        """
        meta = getattr(api, "_meta", None)
        if not isinstance(meta, dict):
            return
        try:
            until = int(meta.get("login_block_until") or 0)
        except (TypeError, ValueError):
            until = 0
        for record in records:
            other = self._read_meta(record.session_path)
            try:
                other_until = int(other.get("login_block_until") or 0)
            except (TypeError, ValueError):
                continue
            if other_until <= until:
                continue
            until = other_until
            meta["login_block_until"] = other_until
            reason = str(other.get("login_block_reason") or "")
            if reason:
                meta["login_block_reason"] = reason

    def _remove_records(self, records: List[AccountRecord]) -> None:
        for record in records:
            for path in (
                record.session_path,
                self._meta_path(record.session_path),
                self._device_path(record.session_path),
            ):
                try:
                    path.unlink()
                except OSError:
                    pass
            self._apis.pop(record.username.lower(), None)
            print_status(
                f"Removed the stale saved session for @{record.username} "
                "(same Instagram account as the imported session)."
            )

    def sessionid_for(self, username: str) -> str:
        """Return the saved ``sessionid`` cookie for an account, or ``""``.

        The value is a bearer credential; callers must not print or log it.
        """
        record = self.find(username)
        path = record.session_path if record else self.path_for(username)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ""
        if not isinstance(data, dict):
            return ""
        cookies = data.get("cookies")
        value = ""
        if isinstance(cookies, dict):
            value = cookies.get("sessionid") or ""
        authorization = data.get("authorization_data")
        if not value and isinstance(authorization, dict):
            value = authorization.get("sessionid") or ""
        return InstagramAPI.normalize_sessionid(str(value))

    def import_session(
        self,
        sessionid: str,
        username: Optional[str] = None,
        proxy: Optional[str] = None,
        direct: bool = False,
        cookies: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Validate a browser sessionid and save it as a reusable account.

        The sessionid is a bearer credential, so it is validated on a probe
        client and never written to logs. The resolved username from Instagram
        determines the session file, not the name supplied on the command line.

        ``proxy`` pins the probe to the exit that produced the cookie. Signup
        passes the exit it just used so the new account is saved and verified
        from the same IP; without it the probe draws from the pool. ``direct``
        validates over this host's own connection, for a signup created with
        ``--direct``.
        """
        expected = (username or "").strip().lstrip("@")
        pinned = normalize_proxy_url(proxy)
        probe_cfg = dict(self.config)
        probe_cfg["session_file"] = str(self._probe_session_path())
        probe_cfg["username"] = expected
        if pinned:
            probe_cfg["proxy"] = pinned
            # Signup may run while the store is configured for direct mode.
            probe_cfg["use_proxy"] = True
            # A pinned exit must carry the check or the import fails. Falling
            # back to this host's IP would save the account on a different
            # address than the one that created it.
            probe_cfg["allow_direct_fallback"] = False
        elif direct:
            probe_cfg["proxy"] = ""
            probe_cfg["use_proxy"] = False
            probe_cfg["allow_direct_fallback"] = True
        # Do not import through an exit another account is already pinned to.
        excluded = {
            str(item) for item in (probe_cfg.get("proxy_exclude") or []) if item
        }
        excluded.update(self.used_proxies(exclude=expected))
        probe_cfg["proxy_exclude"] = sorted(excluded)
        # A probe killed mid-run leaves a session/meta file in this directory.
        # ``_sibling_proxies`` globs every ``*.meta`` here, so a stale probe meta
        # would look like a pinned account and exclude that exit forever.
        self._clear_probe_files()
        self.last_import_error = ""
        probe_error = ""
        try:
            probe = InstagramAPI(proxy_manager=self.proxy_manager, config=probe_cfg)
            if cookies:
                client, canonical, adopted_proxy = probe.adopt_sessionid(
                    sessionid, expected, cookies=cookies
                )
            else:
                client, canonical, adopted_proxy = probe.adopt_sessionid(
                    sessionid, expected
                )
            if client is None or not canonical:
                probe_error = str(getattr(probe, "last_adopt_error", "") or "")
        finally:
            self._clear_probe_files()
        if client is None or not canonical:
            self.last_import_error = probe_error
            return False
        self.last_import_error = ""

        if self.find(canonical):
            print_status(f"Replacing the saved session for @{canonical}.")
        else:
            print_status(f"Adding account @{canonical} in {self.accounts_dir.name}/")

        api = self.api_for(canonical, force_new=True)
        api.client = client
        api.username = canonical
        api._logged_in = True
        api._proxy = adopted_proxy
        api._imported = True
        # One user id must own one file. A rename (or an import that resolves a
        # different name than the saved record) would otherwise leave the old
        # file behind, and ``--all-accounts`` would use the same account twice.
        # The pause from a file about to be deleted is adopted first so saving
        # this session cannot clear an active login cooldown.
        stale = self._same_account_records(api.session_path, client)
        if stale:
            self._adopt_cooldown(api, stale)
        api._save_session()
        api._save_device_profile(client, canonical)
        if stale:
            self._remove_records(stale)

        self._active = canonical
        self._write_active()
        print_success(
            f"Imported session for @{canonical} via {mask_proxy(adopted_proxy)}"
        )
        print_status(f"Session saved to {api.session_path}")
        print_status(
            "The account is pinned to that exit; restores and validation reuse "
            "it. Keep the same exit or Instagram may ask for a checkpoint."
        )
        print_success(f"Active account: @{canonical}")
        return True

    def import_sessions(
        self, sessionids: List[str], username: Optional[str] = None
    ) -> Tuple[int, List[int]]:
        """Import several sessionids, continuing after a failure.

        Returns ``(imported_count, failed_indexes)`` with one-based indexes.
        The last successful import becomes the active account. ``username`` is
        only meaningful for a single sessionid; the caller should reject it
        for a batch because each sessionid resolves its own account.
        """
        imported = 0
        failed: List[int] = []
        for index, sessionid in enumerate(sessionids, 1):
            if self.import_session(sessionid, username):
                imported += 1
            else:
                failed.append(index)
        return imported, failed

    def remove_account(self, username: Optional[str] = None) -> bool:
        if not username:
            records = self.accounts()
            if not records:
                print_error("There are no saved accounts.")
                return False
            username = self._active or records[0].username
        record = self.find(username)
        if not record:
            print_error(f"No saved account named @{username}.")
            return False

        key = record.username.lower()
        api = self._apis.pop(key, None)
        if api is None:
            api = self.api_for(record.username)
        api.logout()

        remaining = self.accounts()
        if remaining:
            if (self._active or "").lower() == key:
                self._active = remaining[0].username
            self._write_active()
        else:
            self._active = None
            try:
                self.state_path.unlink()
            except OSError:
                pass
        print_success(f"Removed the saved session for @{record.username}.")
        return True

    def switch(self, username: str) -> Optional[InstagramAPI]:
        record = self.find(username)
        if not self.set_active(username):
            return None
        api = self.api_for(record.username) if record else self.api_for(username)

        if api.is_logged_in:
            print_success(f"Active account: @{api.username or username}")
        elif api.session_path.exists() and api.restore_session():
            print_success(f"Active account: @{api.username or username}")
        elif api.session_path.exists():
            print_error(
                f"Active account set to @{username}, but its saved session did "
                "not validate. Log in again from Accounts → Add account."
            )
        else:
            print_status(
                f"Active account set to @{username}; it has no saved session "
                "yet. Use Accounts → Add account to log in."
            )

        current = self.find(record.username) if record else None
        if current and current.proxy:
            print_status(f"Pinned proxy: {mask_proxy(current.proxy)}")
        return api

    # --------------------------------------------------------------- display
    def describe(self) -> Dict[str, object]:
        records = self.accounts()
        active = self.find(self._active or "")
        return {
            "accounts_dir": str(self.accounts_dir),
            "active": active.username if active else "",
            "count": len(records),
            "accounts": records,
        }
