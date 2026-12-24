"""Sessionid and credential file helpers for created accounts.

New accounts are appended to the sessionid file (``.ig-sessionid`` in the repo
by default) and the credentials file. Writes are atomic, keep the operator's
comments, drop stale duplicates for the same user id, and force mode 0600.
Sessionid values and passwords are never printed.
"""

from __future__ import annotations

import contextlib
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from .instagram_api import InstagramAPI
from .utils import print_error, print_status, print_success

# The sessionid file lives next to config.yml, not in the home directory: it is
# a project artifact, it is gitignored, and a repo-local default keeps a
# checkout self-contained. An explicit --sessionid-file still wins.
BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SESSIONID_PATH = BASE_DIR / ".ig-sessionid"


class _LockDepth(threading.local):
    """Per-thread lock nesting, so a re-entrant lock is a no-op."""

    def __init__(self):
        self.depth: Dict[str, int] = {}


_LOCK_DEPTH = _LockDepth()


@dataclass
class SessionidUpdate:
    ds_user_id: str
    sessionid: str
    username: str = ""
    # Newly created accounts have already been validated before saving.
    verified: bool = False


def sessionid_ds(sessionid: str) -> str:
    """Return the numeric user id encoded at the front of a sessionid."""
    match = re.match(r"^(\d+)", (sessionid or "").strip())
    return match.group(1) if match else ""


@contextlib.contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """Serialize writers to ``path`` across processes and threads.

    ``fcntl`` is advisory but every writer in this project goes through here, so
    two concurrent signups cannot lose a line. A filesystem without locking (or Windows) degrades to no lock rather
    than failing the write. Re-entering from the same thread is a no-op, so a
    helper that appends and then merges cannot deadlock on itself.
    """
    key = str(path)
    depth = _LOCK_DEPTH.depth.get(key, 0)
    if depth:
        _LOCK_DEPTH.depth[key] = depth + 1
        try:
            yield
        finally:
            _LOCK_DEPTH.depth[key] -= 1
        return
    if fcntl is None:
        yield
        return
    lock_path = path.with_name(path.name + ".lock")
    handle = None
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = lock_path.open("a+")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except OSError:
        if handle is not None:
            handle.close()
        handle = None
    _LOCK_DEPTH.depth[key] = 1
    try:
        yield
    finally:
        _LOCK_DEPTH.depth.pop(key, None)
        if handle is not None:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()


def _credential_names(text: str) -> set[str]:
    """Return the lowercased usernames already listed in a credentials file."""
    names: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        name = stripped.split(":", 1)[0].strip().lstrip("@").lower()
        if name:
            names.add(name)
    return names


def append_credential(
    path: str | Path, username: str, password: str
) -> bool:
    """Append one ``username:password`` line to a credentials file.

    Comments and existing lines are preserved, an account that is already
    listed is left alone, and the file is forced to mode 0600. Returns ``True``
    when a line was written. The password is never printed.
    """
    name = (username or "").strip().lstrip("@")
    if (
        not name
        or not password
        or ":" in name
        or any(char in name + password for char in "\r\n")
    ):
        return False
    target = Path(path).expanduser()
    with _file_lock(target):
        try:
            existing = target.read_text(encoding="utf-8") if target.exists() else ""
        except OSError as exc:
            print_error(f"Could not read {target}: {exc}")
            return False
        if name.lower() in _credential_names(existing):
            print_status(f"@{name} is already in {target}; left unchanged.")
            # A loose file stays loose until someone tightens it; the account
            # being present is not a reason to leave its password world-readable.
            _tighten_mode(target)
            return False
        # A file that does not end in a newline must still get a separator, or
        # the new line would be glued to the previous password.
        separator = "" if not existing or existing.endswith(("\n", "\r")) else "\n"
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(f"{separator}{name}:{password}\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            print_error(f"Could not update {target}: {exc}")
            return False
        _tighten_mode(target)
    print_success(f"Added @{name} to {target}")
    return True


def _tighten_mode(path: Path) -> None:
    """Force ``0600`` on a secret file, warning when that is impossible."""
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        print_error(f"Could not restrict permissions on {path}: {exc}")


def _open_private(path: Path) -> int:
    """Open ``path`` for truncating writes with ``0600`` already applied.

    ``os.open``'s mode argument only applies when the file is created, so an
    existing loose file is ``fchmod``-ed before a single secret byte is written.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
    except OSError:
        os.close(descriptor)
        raise
    return descriptor


def _write_private(path: Path, text: str) -> None:
    """Write ``text`` so the file is never briefly readable by other users."""
    descriptor = _open_private(path)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def merge_sessionids(
    path: str | Path,
    updates: Dict[str, SessionidUpdate] | Dict[str, str],
    labels: Optional[Dict[str, str]] = None,
) -> int:
    """Merge refreshed sessionids into ``path`` without losing comments.

    Existing lines for the same ``ds_user_id`` are replaced in place; new user
    ids are appended with ``# accountN`` labels. Duplicate stale lines are
    dropped. Returns the number of refreshed entries written.
    """
    normalized, usernames = _normalize_updates(updates)
    if not normalized:
        return 0
    target = Path(path).expanduser()
    with _file_lock(target):
        return _merge_sessionids(target, normalized, usernames, labels)


def _normalize_updates(
    updates: Dict[str, SessionidUpdate] | Dict[str, str]
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Return ``({ds_user_id: sessionid}, {ds_user_id: username})``."""
    normalized: Dict[str, str] = {}
    usernames: Dict[str, str] = {}
    for item in updates.values():
        sessionid = item.sessionid if isinstance(item, SessionidUpdate) else item
        sessionid = InstagramAPI.normalize_sessionid(sessionid)
        ds_user_id = sessionid_ds(sessionid)
        if not sessionid or not ds_user_id:
            continue
        normalized[ds_user_id] = sessionid
        if isinstance(item, SessionidUpdate):
            usernames[ds_user_id] = str(item.username or "").strip()
    return normalized, usernames


def _merge_sessionids(
    target: Path,
    normalized: Dict[str, str],
    usernames: Dict[str, str],
    labels: Optional[Dict[str, str]] = None,
) -> int:
    # Read before touching anything: an unreadable or non-UTF-8 file must not be
    # replaced by a file containing only the new entries.
    existed = target.exists()
    old_text = ""
    if existed:
        try:
            old_text = target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print_error(
                f"Could not read {target}: {exc}. Leaving it unchanged; fix or "
                "move the file and refresh again."
            )
            return 0
    old_lines = old_text.splitlines()

    written: set[str] = set()
    seen_ids: set[str] = set()
    output: List[str] = []
    changed = False
    highest_label = 0
    for line in old_lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            match = re.match(r"^#\s*account(\d+)", stripped)
            if match:
                highest_label = max(highest_label, int(match.group(1)))
            output.append(line)
            continue
        if not stripped:
            output.append(line)
            continue
        sessionid = InstagramAPI.normalize_sessionid(stripped)
        ds_user_id = sessionid_ds(sessionid)
        if not ds_user_id:
            output.append(line)
            continue
        if ds_user_id in seen_ids:
            # The account is already listed once. If the line being dropped has
            # its own "# accountN" label above it, that label would otherwise
            # become a heading for the next account.
            if output and re.match(r"^#\s*account\d+", output[-1].strip()):
                output.pop()
            changed = True
            continue
        seen_ids.add(ds_user_id)
        if ds_user_id in normalized:
            replacement = normalized[ds_user_id]
            output.append(replacement)
            written.add(ds_user_id)
            changed = changed or replacement != stripped
        else:
            output.append(line)

    # Numbering continues after the highest label already present, not after the
    # count: a gap (an account removed by hand) would otherwise reuse a number.
    next_label = highest_label + 1
    for ds_user_id, sessionid in normalized.items():
        if ds_user_id in written:
            continue
        username = usernames.get(ds_user_id, "")
        if not username and labels:
            username = labels.get(ds_user_id, "")
        label = f"# account{next_label}"
        if username:
            label += f" @{username}"
        output.extend([label, sessionid])
        next_label += 1
        changed = True

    text = "\n".join(output).rstrip() + "\n"
    if not changed and existed:
        _tighten_mode(target)
        return 0
    if not existed and not text.strip():
        return 0

    if existed:
        backup = target.with_name(target.name + ".bak")
        try:
            _write_private(backup, old_text)
        except OSError as exc:
            # Without a usable backup a failed write would lose the old file.
            print_error(
                f"Could not back up {target}: {exc}. Leaving it unchanged."
            )
            return 0
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(
            f"{target.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        _write_private(tmp, text)
        tmp.replace(target)
    except OSError as exc:
        print_error(f"Could not update {target}: {exc}")
        return 0
    return len(normalized)
