"""Batch Instagram account signup.

Instagram accounts are created through Instagram's web sign-up form in a real
browser. The mobile private-API sign-up is not usable any more: the CAA
``contactpoint_email_new`` action answers 404 and ``accounts/create/`` answers
404/403. The web client still drives ``caa_registration_homepage_submit``, so a
headless Firefox session is the path that actually creates an account.

One account per iteration:

1. draw a fresh residential exit and point one browser at it;
2. generate an identity (username, password, name, birthday, mailbox alias);
3. submit the form, receive the 6-digit code over IMAP, enter it;
4. read the ``sessionid`` cookie the web client was issued;
5. validate and save it as an account, pinned to the exit that created it;
6. merge it into the sessionid file and append it to the credentials file.

Nothing is retried automatically. Instagram counts sign-up attempts per exit
and per mailbox, and a failed submit may still have created an account, so a
second attempt could duplicate it.
"""

from __future__ import annotations

import email
import imaplib
import json
import os
import random
import re
import secrets
import string
import time
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, unquote, urlparse

import requests

from .instagram_api import exit_profile, mask_proxy, normalize_proxy_url
from .proxy_manager import RESIDENTIAL_MIN_BYTES
from .session_refresh import (
    SessionidUpdate,
    append_credential,
    merge_sessionids,
    sessionid_ds,
)
from .utils import print_error, print_status, print_success

try:
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:  # pragma: no cover - depends on the venv
    sync_playwright = None

SIGNUP_URL = "https://www.instagram.com/accounts/emailsignup/"
DEFAULT_EMAIL_TEMPLATE = "ig{tag}@{domain}"
MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)
_IMAP_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_DEFAULT_SYMBOLS = "!@#$%^&*"


@dataclass
class SignupMailbox:
    """One IMAP login used for signup confirmation codes."""

    user: str
    password: str


def _parse_imap_accounts(cfg: Dict) -> Tuple[SignupMailbox, ...]:
    """Parse ``IG_SIGNUP_IMAP_ACCOUNTS`` into mailbox logins.

    One ``user:password`` entry per line, separated by newlines or ``;``. The
    password is everything after the first colon so it may contain ``:``, and it
    keeps interior spaces (Google app passwords are often shown spaced). If the
    value contains no colon it is treated as a path to a file in the same
    format. Passwords from the environment are never written to config.yml,
    logs, or the account store.
    """
    raw = os.getenv("IG_SIGNUP_IMAP_ACCOUNTS") or ""
    if not raw.strip():
        return ()
    text = raw
    if ":" not in raw:
        candidate = Path(raw.strip()).expanduser()
        try:
            if candidate.is_file():
                text = candidate.read_text(encoding="utf-8-sig")
        except OSError:
            text = raw
    domain = str(cfg.get("signup_email_domain") or "").strip().lstrip("@")
    mailboxes: List[SignupMailbox] = []
    seen: set = set()
    for entry in text.replace(";", "\n").splitlines():
        line = entry.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        user, password = line.split(":", 1)
        user = user.strip()
        password = password.strip()
        if not user or not password:
            continue
        if "@" not in user and domain:
            user = f"{user}@{domain}"
        if user.lower() in seen:
            continue
        seen.add(user.lower())
        mailboxes.append(SignupMailbox(user, password))
    return tuple(mailboxes)


@dataclass
class SignupSettings:
    """Static signup inputs, validated once before any account is attempted."""

    email_domain: str
    imap_host: str
    imap_user: str
    imap_password: str
    imap_port: int = 993
    imap_folder: str = "INBOX"
    email_template: str = DEFAULT_EMAIL_TEMPLATE
    headless: bool = True
    code_timeout: float = 300.0
    delay: float = 120.0
    username_prefix: str = ""
    mailboxes: Tuple[SignupMailbox, ...] = ()

    def pool(self) -> Tuple[SignupMailbox, ...]:
        """Mailboxes to draw from; one account is created per draw."""
        if self.mailboxes:
            return self.mailboxes
        return (SignupMailbox(self.imap_user, self.imap_password),)

    @classmethod
    def from_config(
        cls, config: Dict, email_domain: str = ""
    ) -> "SignupSettings":
        """Build settings from config.yml, raising ``ValueError`` on gaps."""
        cfg = dict(config or {})
        domain = (email_domain or str(cfg.get("signup_email_domain") or "")).strip()
        domain = domain.lstrip("@").lower()
        if not domain or "@" in domain or "." not in domain or " " in domain:
            raise ValueError(
                "Signup needs a mailbox domain: set signup_email_domain in "
                "config.yml or pass --signup-email-domain (for example "
                "example.com)."
            )
        template = str(
            cfg.get("signup_email_template") or DEFAULT_EMAIL_TEMPLATE
        ).strip()
        if "{tag}" not in template or "{domain}" not in template:
            raise ValueError(
                "signup_email_template must contain {tag} and {domain}, for "
                "example ig{tag}@{domain} or signup+{tag}@{domain}."
            )
        host = str(cfg.get("signup_imap_host") or "").strip()
        if not host:
            raise ValueError(
                "Signup needs signup_imap_host in config.yml (the IMAP server "
                "that receives the confirmation codes)."
            )
        mailboxes = _parse_imap_accounts(cfg)
        if not mailboxes:
            # A numbered key such as IG_SIGNUP_IMAP_ACCOUNTS_1 is not read.
            # Falling through to signup_imap_user would silently sign up from
            # a different mailbox than the operator listed, burning the old
            # one's limit, so say so instead.
            misnamed = sorted(
                key
                for key in os.environ
                if key.startswith("IG_SIGNUP_IMAP_ACCOUNTS")
                and key != "IG_SIGNUP_IMAP_ACCOUNTS"
            )
            if misnamed:
                raise ValueError(
                    f"{', '.join(misnamed)} is not read. Put every mailbox in "
                    ".env as its own IG_SIGNUP_IMAP_ACCOUNTS=user:password "
                    "line (repeated key, no suffix); otherwise the run falls "
                    "back to signup_imap_user."
                )
        user = str(cfg.get("signup_imap_user") or "").strip()
        password = str(os.getenv("IG_SIGNUP_IMAP_PASSWORD") or "")
        if mailboxes:
            user = user or mailboxes[0].user
            password = password or mailboxes[0].password
        else:
            if not user:
                raise ValueError(
                    "Signup needs signup_imap_user in config.yml, or "
                    "IG_SIGNUP_IMAP_ACCOUNTS for several mailboxes."
                )
            if not password:
                raise ValueError(
                    "Set IG_SIGNUP_IMAP_PASSWORD for "
                    f"{user}@{host}, or IG_SIGNUP_IMAP_ACCOUNTS for several "
                    "mailboxes; the password is read from the environment "
                    "only and is never written to the sessionid or "
                    "credentials files."
                )
            mailboxes = (SignupMailbox(user, password),)
        try:
            port = int(cfg.get("signup_imap_port") or 993)
        except (TypeError, ValueError):
            port = 993
        if not 1 <= port <= 65535:
            port = 993
        try:
            code_timeout = float(cfg.get("signup_code_timeout") or 300)
        except (TypeError, ValueError):
            code_timeout = 300.0
        try:
            delay = (
                float(cfg["signup_delay"])
                if cfg.get("signup_delay") is not None
                else 120.0
            )
        except (TypeError, ValueError):
            delay = 120.0
        return cls(
            email_domain=domain,
            imap_host=host,
            imap_user=user,
            imap_password=password,
            imap_port=port,
            imap_folder=str(cfg.get("signup_imap_folder") or "INBOX").strip()
            or "INBOX",
            email_template=template,
            headless=bool(cfg.get("signup_headless", True)),
            code_timeout=max(30.0, code_timeout),
            delay=max(0.0, delay),
            # Empty by default: a person-shaped handle from a name pair reads
            # as a real account, while "reporter1234" is a farm fingerprint.
            username_prefix=str(cfg.get("signup_username_prefix") or "").strip(),
            mailboxes=tuple(mailboxes),
        )


@dataclass
class SignupIdentity:
    username: str
    password: str
    email: str
    full_name: str
    year: int
    month: int
    day: int


@dataclass
class SignupAttempt:
    """Result of one browser pass. The sessionid is never printed."""

    username: str
    submitted: bool = False
    sessionid: str = ""
    ds_user_id: str = ""
    error: str = ""
    # True when the confirmation email arrived but the session was not
    # captured: the account exists and must be kept, not reported as failed.
    account_exists: bool = False
    # True once the sign-up page itself loaded. A run that never got that far
    # submitted nothing, so another exit can be tried safely.
    page_loaded: bool = False
    # True when the exit failed the pre-browser screen (TCP or HTTP page load)
    # before any form or identity was submitted. Such exits are skipped
    # without counting against the browser retry budget.
    preflight_failed: bool = False
    # True when Instagram rejected the confirmation code it had just mailed.
    # The code is correct, so this is a mailbox-level block: another identity
    # on the same mailbox only burns an exit, and the mailbox must be paused.
    code_rejected: bool = False
    # Every browser cookie for the new session, including csrftoken/mid/
    # ig_did. The private API client gets the same set so the first call
    # does not look like a cookie-less copy of a web session. Never printed.
    cookies: Dict[str, str] = field(default_factory=dict, repr=False)


@dataclass
class SignupResult:
    username: str
    email: str
    ok: bool
    message: str = ""
    proxy: str = ""


# ------------------------------------------------------------------ identity
def _mailbox_local(user: str) -> str:
    return (user or "").split("@", 1)[0].strip()


def build_email(
    settings: SignupSettings, tag: str, mailbox: Optional[SignupMailbox] = None
) -> str:
    """Render the alias template for one account.

    ``{tag}`` is a unique token, ``{domain}`` is ``signup_email_domain`` and
    ``{user}`` is the local part of the mailbox doing the confirming, so several
    Gmail accounts can each own their own plus-addressed aliases.
    """
    user = mailbox.user if mailbox else settings.imap_user
    return (
        settings.email_template.replace("{tag}", tag)
        .replace("{domain}", settings.email_domain)
        .replace("{user}", _mailbox_local(user))
    )


def make_password(length: int = 14) -> str:
    """Return a password Instagram's form accepts.

    The form rejects letters and digits alone ("Input Password is invalid"), so
    every class is guaranteed: lower, upper, digit and a symbol.
    """
    pools = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        _DEFAULT_SYMBOLS,
    )
    chars = [secrets.choice(pool) for pool in pools]
    alphabet = string.ascii_letters + string.digits + _DEFAULT_SYMBOLS
    chars.extend(secrets.choice(alphabet) for _ in range(max(4, length - len(chars))))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# Names used to build an account that looks like a person instead of a
# numbered bot. Instagram scores the username and display name it is given, so
# "reporter1234" and a shared "Reporter" display name are exactly the shape a
# farm produces. These are common given/family names, mixed across locales.
FIRST_NAMES = (
    "aaron", "adrian", "aisha", "alejandro", "alexis", "amara", "amelia",
    "andre", "andres", "angela", "anika", "antonio", "arjun", "asha",
    "aurelio", "beatriz", "bianca", "brandon", "brian", "camila", "carla",
    "carlos", "carmen", "chloe", "clara", "daniel", "daniela", "darius",
    "david", "diego", "dmitri", "elena", "eli", "emilia", "emma", "enrique",
    "esther", "ethan", "fatima", "felix", "fernanda", "gabriel", "gabriela",
    "grace", "hana", "hassan", "helena", "henry", "hugo", "ines", "isaac",
    "isabel", "ivan", "jasmine", "javier", "jenna", "joel", "jorge", "julia",
    "karim", "kate", "kevin", "laila", "laura", "leo", "lidia", "lucas",
    "lucia", "luis", "maja", "manuel", "marcos", "maria", "marina", "marta",
    "mateo", "maya", "melissa", "mia", "miguel", "nadia", "naomi", "nathan",
    "nicolas", "nina", "noah", "olivia", "omar", "oscar", "paolo", "paula",
    "pedro", "priya", "rafael", "ravi", "rebecca", "ricardo", "rosa",
    "ruben", "sabrina", "salma", "samuel", "sara", "sofia", "stefan",
    "susan", "tania", "tariq", "teresa", "thomas", "tomas", "valeria",
    "victor", "violeta", "yasmin", "yusuf", "zara", "zoe",
)
LAST_NAMES = (
    "acosta", "adams", "aguilar", "almeida", "alvarez", "andersen", "arroyo",
    "bailey", "bakker", "barbosa", "bennett", "bhatt", "blanco", "brennan",
    "brooks", "cabrera", "campos", "cardoso", "carrasco", "castillo",
    "castro", "chandra", "chen", "costa", "cruz", "dasilva", "delgado",
    "diaz", "dubois", "duran", "espinoza", "evans", "farias", "ferreira",
    "figueroa", "fischer", "flores", "fontaine", "fuentes", "gallo",
    "garcia", "garza", "gomez", "gonzalez", "gutierrez", "hernandez",
    "hoffman", "ibrahim", "iglesias", "jacobs", "jansen", "jimenez",
    "kaur", "keller", "khan", "kim", "kumar", "larsen", "leal", "lopez",
    "luna", "maldonado", "marino", "martinez", "medina", "mendoza",
    "miller", "molina", "montero", "morales", "moreau", "moreno", "murphy",
    "navarro", "nguyen", "novak", "nunez", "oliveira", "ortega", "ortiz",
    "pacheco", "palmer", "park", "patel", "pearson", "pena", "peralta",
    "perez", "petrov", "quinn", "ramirez", "ramos", "reddy", "reid",
    "reyes", "ribeiro", "rivera", "roberts", "rojas", "romano", "rosales",
    "ruiz", "salazar", "sanchez", "santana", "santos", "schmidt", "silva",
    "singh", "soto", "suarez", "tapia", "torres", "trevino", "valdez",
    "vargas", "vasquez", "vega", "velasquez", "verma", "vidal", "walsh",
    "wang", "weber", "young", "zamora", "zapata",
)


def _human_name() -> Tuple[str, str]:
    """Return one plausible ``(first, last)`` pair."""
    return secrets.choice(FIRST_NAMES), secrets.choice(LAST_NAMES)


def _username_from_name(first: str, last: str) -> str:
    """Build a valid, person-shaped handle from a name pair.

    Instagram accepts letters, digits, periods and underscores, up to 30
    characters, and rejects a trailing period. These shapes carry no digits on
    purpose. A name followed by a number ("carlasingh8223") is the exact shape
    a bulk-registration farm produces, and Instagram scores it accordingly; a
    collision is answered by choosing another person, never by numbering this
    one.
    """
    # A bare pair of common names is registered many times over, so shapes that
    # keep a middle initial or a surname initial are tried too. All of them stay
    # digit-free: a name plus a number is what a registration farm produces.
    middle = secrets.choice("abcdefghijklmnoprstv")
    shapes = (
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first}{last}",
        f"{first}.{middle}.{last}",
        f"{first}{middle}.{last}",
        f"{first}_{middle}_{last}",
        f"{first[0]}.{middle}.{last}",
        f"{first}.{last[0]}",
        f"{first[0]}.{last}",
        f"{first[0]}{last}",
        f"{first}_{last[0]}",
        f"{first}{last[0]}{middle}",
    )
    username = secrets.choice(shapes)
    username = re.sub(r"[^a-z0-9._]", "", username.lower())[:30]
    return username.rstrip("._")


def _username_taken_text(text: str, username: str = "") -> bool:
    """True when the page says this username cannot be registered.

    Instagram checks availability inline, while the form is still open and
    nothing has been submitted. That is a free retry: a different handle on the
    same form, identity and exit costs nothing. When ``username`` is supplied,
    an older error naming a previous handle does not count, so a retry waits
    for Instagram's answer about the new handle.
    """
    lowered = " ".join((text or "").lower().split())
    taken = "username" in lowered and (
        "is not available" in lowered
        or "isn't available" in lowered
        or "already taken" in lowered
    )
    if taken and username:
        return username.strip().lower() in lowered
    return taken


def _alternate_person(current: str) -> Tuple[str, str, str]:
    """Return a different person for a handle that turned out to be taken.

    Instagram reports a taken handle while the form is still open, so nothing
    was created and the identity can be replaced for free. The replacement is
    a new name and a new handle, never the same name with digits appended: a
    real person's name plus a number is the signature of a registration farm,
    and accounts shaped that way come back suspended. The display name must
    move with the handle, which the caller re-fills from the identity.
    """
    for _ in range(60):
        first, last = _human_name()
        candidate = _username_from_name(first, last)
        if candidate and candidate != current:
            return first, last, candidate
    raise RuntimeError("could not build an unused person-shaped handle")


def build_identity(
    settings: SignupSettings, mailbox: Optional[SignupMailbox] = None
) -> SignupIdentity:
    """Create one fresh identity. Call once per attempt, never reuse it."""
    tag = secrets.token_hex(5)
    first, last = _human_name()
    username = _username_from_name(first, last)
    prefix = re.sub(r"[^a-z0-9._]", "", settings.username_prefix.lower())[:12]
    if prefix:
        # An explicit prefix is opt-in; the default is a person-shaped handle.
        username = f"{prefix}{secrets.token_hex(4)}"[:30]
    full_name = f"{first.capitalize()} {last.capitalize()}"
    year = 1975 + secrets.randbelow(30)
    month = 1 + secrets.randbelow(12)
    day = 1 + secrets.randbelow(27)
    return SignupIdentity(
        username=username,
        password=make_password(),
        email=build_email(settings, tag, mailbox),
        full_name=full_name,
        year=year,
        month=month,
        day=day,
    )


# ------------------------------------------------------------------- mailbox
class _TextExtractor(HTMLParser):
    """Collect visible text from an HTML mail part, skipping script/style."""

    _BLOCK_TAGS = frozenset(
        (
            "address",
            "article",
            "blockquote",
            "br",
            "div",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "hr",
            "li",
            "ol",
            "p",
            "pre",
            "section",
            "table",
            "td",
            "th",
            "tr",
            "ul",
        )
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in self._BLOCK_TAGS:
            self.parts.append(" ")

    def handle_startendtag(self, tag, attrs):
        if tag in self._BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag in self._BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

    def text(self) -> str:
        return " ".join("".join(self.parts).split())


def _decode_header_value(value) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(str(value))))
    except Exception:
        return str(value)


def _header_text(message: Message, name: str) -> str:
    return _decode_header_value(message.get(name))


def _body_text(message: Message) -> str:
    """Concatenate every text part, plain first, so HTML-only mail is read."""
    plain: List[str] = []
    html: List[str] = []
    for part in message.walk():
        try:
            if part.get_content_maintype() != "text":
                continue
            subtype = part.get_content_subtype()
            if subtype not in ("plain", "html"):
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                try:
                    content = payload.decode(charset, errors="replace")
                except LookupError:
                    content = payload.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                content = str(content)
            if subtype == "html":
                extractor = _TextExtractor()
                try:
                    extractor.feed(content)
                    extractor.close()
                    content = extractor.text()
                except Exception:
                    pass
                html.append(content)
            else:
                plain.append(content)
        except Exception:
            # One malformed MIME part must not hide the confirmation code.
            continue
    return "\n".join(plain + html)


def message_code(message: Message) -> str:
    """Return the confirmation code from one Instagram mail, or ``""``.

    Only mail that mentions Instagram is considered, so an unrelated six-digit
    number in the same mailbox cannot be submitted by mistake. The subject is
    checked first because Instagram puts the code there.
    """
    subject = _header_text(message, "Subject")
    sender = " ".join(
        _header_text(message, header)
        for header in ("From", "Reply-To", "Sender")
    )
    if "instagram" not in f"{sender} {subject}".lower():
        return ""
    match = _CODE_RE.search(subject)
    if match:
        return match.group(1)
    body = _body_text(message)
    for match in _CODE_RE.finditer(body):
        window = body[max(0, match.start() - 80) : match.end() + 80].lower()
        if "code" in window or "confirmation" in window:
            return match.group(1)
    return ""


def _recipient_matches(message: Message, address: str) -> bool:
    """True when one of the delivery headers names this exact alias."""
    wanted = address.strip().lower()
    if not wanted:
        return False
    raw: List[str] = []
    for header in ("To", "Cc", "Delivered-To", "X-Original-To"):
        values = message.get_all(header) or []
        for value in values:
            decoded = _decode_header_value(value)
            if decoded:
                raw.append(decoded)
    return any(
        addr.strip().lower() == wanted for _, addr in getaddresses(raw) if addr
    )


def _imap_date(days_back: int = 2) -> str:
    stamp = time.gmtime(time.time() - days_back * 86400)
    return f"{stamp.tm_mday:02d}-{_IMAP_MONTHS[stamp.tm_mon - 1]}-{stamp.tm_year}"


class ImapMailbox:
    """Read confirmation codes from one IMAP inbox.

    ``connect`` is injectable so tests can drive the search/fetch logic without
    a network mailbox; it defaults to :class:`imaplib.IMAP4_SSL`.
    """

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        folder: str = "INBOX",
        connect=None,
        poll: float = 2.0,
    ) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password  # never printed
        self.folder = folder
        self.poll = max(0.1, poll)
        self._connect = connect or imaplib.IMAP4_SSL
        self._connection = None
        # UIDs already examined for an alias and found code-less or addressed
        # to someone else. IMAP messages do not change, so polling does not
        # need to download them again on every pass.
        self._misses: set = set()

    def _open(self):
        if self._connection is not None:
            return self._connection
        connection = None
        try:
            if self._connect is imaplib.IMAP4_SSL:
                connection = self._connect(
                    self.host, self.port, timeout=20.0
                )
            else:
                connection = self._connect(self.host, self.port)
            status, _ = connection.login(self.user, self.password)
            if status != "OK":
                raise imaplib.IMAP4.error(f"IMAP login failed: {status}")
            status, _ = connection.select(self.folder, readonly=True)
            if status != "OK":
                raise imaplib.IMAP4.error(
                    f"IMAP folder {self.folder!r} could not be selected: {status}"
                )
        except Exception:
            if connection is not None:
                self._close_connection(connection)
            raise
        self._connection = connection
        return connection

    @staticmethod
    def _close_connection(connection) -> None:
        try:
            connection.close()
        except Exception:
            pass
        try:
            connection.logout()
        except Exception:
            pass

    def close(self) -> None:
        connection, self._connection = self._connection, None
        if connection is None:
            return
        self._close_connection(connection)

    def wait_for_code(self, address: str, timeout: float = 300.0) -> str:
        """Poll the inbox until a code for ``address`` arrives."""
        deadline = time.time() + max(0.0, float(timeout))
        while True:
            try:
                code = self.latest_code(address)
            except (imaplib.IMAP4.error, OSError, EOFError):
                self.close()
                code = ""
            if code:
                return code
            remaining = deadline - time.time()
            if remaining <= 0:
                return ""
            time.sleep(min(self.poll, remaining))

    @staticmethod
    def _fetch_uid(connection, uid: int, spec: str) -> bytes:
        """Fetch one message body/header spec as bytes, or ``b""``."""
        status, parts = connection.uid("FETCH", str(uid), spec)
        if status != "OK" or not parts:
            return b""
        pieces = []
        for part in parts:
            if not isinstance(part, tuple) or len(part) < 2:
                continue
            payload = part[1]
            if isinstance(payload, str):
                payload = payload.encode("utf-8", errors="replace")
            if isinstance(payload, bytes):
                pieces.append(payload)
        return b"".join(pieces)

    def latest_code(self, address: str) -> str:
        """Return the newest code addressed to ``address``, or ``""``.

        Headers are fetched first and the full message only when the subject
        does not already carry the code. Gmail keeps every plus-addressed alias
        in one inbox, so fetching full bodies of all recent mail on every poll
        was the slowest part of a signup; examined UIDs for this alias are also
        remembered and skipped on later polls.
        """
        connection = self._open()
        wanted = address.strip().lower()
        # The alias is unique per account, so recent mail for it can only be
        # this signup. BODY.PEEK keeps the mail unread either way.
        criteria = f'(SINCE "{_imap_date()}")'
        status, data = connection.uid("SEARCH", None, criteria)
        if status != "OK" or not data:
            return ""
        raw_uids = []
        for chunk in data:
            if isinstance(chunk, bytes):
                raw_uids.extend(chunk.split())
            elif isinstance(chunk, str):
                raw_uids.extend(chunk.encode("ascii", errors="ignore").split())
        numeric_uids = sorted(
            {int(uid) for uid in raw_uids if uid.isdigit()}, reverse=True
        )
        header_spec = (
            "(BODY.PEEK[HEADER.FIELDS "
            "(FROM REPLY-TO SENDER SUBJECT TO CC DELIVERED-TO X-ORIGINAL-TO)])"
        )
        for uid in numeric_uids[:200]:
            miss_key = (wanted, uid)
            if miss_key in self._misses:
                continue
            raw = self._fetch_uid(connection, uid, header_spec)
            if not raw:
                continue
            try:
                message = email.message_from_bytes(raw)
            except Exception:
                continue
            if not _recipient_matches(message, address):
                self._misses.add(miss_key)
                continue
            code = message_code(message)
            if not code:
                # The subject did not carry it; fetch the body only for the
                # message that is actually addressed to this alias.
                body_raw = self._fetch_uid(connection, uid, "(BODY.PEEK[])")
                if body_raw:
                    try:
                        full_message = email.message_from_bytes(body_raw)
                    except Exception:
                        full_message = None
                    if full_message is not None:
                        code = message_code(full_message)
            if code:
                return code
            self._misses.add(miss_key)
        return ""


# ------------------------------------------------------------------- browser
def _proxy_host(proxy: Optional[str]) -> str:
    """Return the exit host. Accepts bare ``host:port`` and full URLs."""
    normalized = normalize_proxy_url(proxy or "") or ""
    try:
        parsed = urlparse(normalized)
        _ = parsed.port
    except ValueError:
        return ""
    return parsed.hostname or ""


def browser_proxy(proxy: Optional[str]) -> Optional[Dict[str, str]]:
    """Translate a proxy URL into Playwright's proxy dictionary."""
    if not proxy:
        return None
    normalized = normalize_proxy_url(proxy) or ""
    try:
        parsed = urlparse(normalized)
        port_number = parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{port_number}" if port_number else ""
    settings = {"server": f"{parsed.scheme or 'http'}://{host}{port}"}
    if parsed.username:
        settings["username"] = unquote(parsed.username)
    if parsed.password:
        settings["password"] = unquote(parsed.password)
    return settings


def _proxy_loads_signup(
    proxy: Optional[str], timeout: float = 12.0
) -> bool:
    """Check the exit still renders the sign-up form before starting Firefox.

    The refresh screen runs minutes before batch signup, and free proxies die
    or get rate-limited in between. A TCP-only check lets those exits burn a
    browser launch and a retry slot; this HTTP screen makes each bad exit cheap
    to skip so the batch can draw the next one. Nothing is submitted here.
    """
    if not proxy:
        return True
    normalized = normalize_proxy_url(proxy) or ""
    if not normalized:
        return False
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) "
            "Gecko/20100101 Firefox/129.0"
        ),
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        with requests.get(
            SIGNUP_URL,
            proxies={"http": normalized, "https": normalized},
            timeout=(5.0, max(1.0, float(timeout))),
            stream=True,
            allow_redirects=True,
            headers=headers,
        ) as response:
            if response.status_code != 200:
                return False
            if "/challenge" in str(response.url).lower():
                return False
            size = 0
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                size += len(chunk)
                if size >= RESIDENTIAL_MIN_BYTES:
                    return True
            return False
    except requests.RequestException:
        return False
    except Exception:
        return False


# Common desktop screens. The viewport is derived from one of these so
# window.innerWidth, window.outerHeight and screen.* stay mutually consistent;
# Playwright's default leaves screen at 1366x768 whatever viewport is asked for,
# which is a mismatch no real browser shows.
_SCREENS = (
    (1366, 768),
    (1440, 900),
    (1536, 864),
    (1600, 900),
    (1920, 1080),
)

# Headless Firefox reports navigator.webdriver === true, the standard
# automation flag. Instagram's sign-up endpoint scores it. These shims run
# before any page script and only remove artifacts the automation harness adds;
# they do not spoof anything a normal Firefox would not report.
_FINGERPRINT_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
const _def = (target, key, value) =>
    Object.defineProperty(target, key, {get: () => value});
_def(screen, 'width', %(sw)d);
_def(screen, 'height', %(sh)d);
_def(screen, 'availWidth', %(sw)d);
_def(screen, 'availHeight', %(sh_avail)d);
_def(window, 'outerWidth', %(sw)d);
_def(window, 'outerHeight', %(sh)d);
"""


def browser_fingerprint() -> Dict[str, object]:
    """Return a coherent viewport plus the shim script for one attempt.

    One screen is drawn per account so the batch is not a single repeated
    resolution, and every value derived from it agrees.
    """
    width, height = secrets.choice(_SCREENS)
    # A real window leaves room for browser chrome (title bar, tab strip,
    # toolbar) above the viewport, so innerHeight must stay below outerHeight.
    chrome = 111 if height >= 800 else 95
    viewport_height = height - chrome
    script = _FINGERPRINT_SCRIPT % {
        "sw": width,
        "sh": height,
        "sh_avail": height - 40,
    }
    return {
        "viewport": {"width": width, "height": viewport_height},
        "script": script,
    }


def _short_error(text: str) -> str:
    collapsed = " ".join((text or "").split())
    return collapsed[:240]


def _timezone_id(profile: Optional[Dict[str, object]]) -> Optional[str]:
    """Return a usable IANA zone from an ip-api profile, or ``None``."""
    value = (profile or {}).get("timezone")
    return str(value) if value else None


def _scrub(
    text: str,
    proxy: Optional[str],
    extra_secrets: Sequence[str] = (),
) -> str:
    """Drop proxy credentials and known secrets before text is printed/saved."""
    text = text or ""
    if proxy:
        raw = str(proxy)
        normalized = normalize_proxy_url(raw) or raw
        masked = mask_proxy(normalized)
        for value in sorted({raw, normalized}, key=len, reverse=True):
            if value:
                text = text.replace(value, masked)
        try:
            parsed = urlparse(normalized)
            credentials = [parsed.password, parsed.username]
        except ValueError:
            credentials = []
        for credential in credentials:
            if not credential:
                continue
            decoded = unquote(credential)
            variants = {
                credential,
                decoded,
                quote(decoded, safe=""),
                quote(decoded, safe="!$&'()*+,;=:@"),
            }
            for variant in sorted(variants, key=len, reverse=True):
                if variant:
                    text = text.replace(variant, "***")
    for secret in extra_secrets:
        if secret:
            text = text.replace(str(secret), "***")
    return text


def _visible_locator(locator, prefer_last: bool = False):
    try:
        count = locator.count()
    except Exception:
        return None
    if count <= 0:
        return None
    if prefer_last:
        indexes = range(count - 1, max(-1, count - 11), -1)
    else:
        indexes = range(min(count, 10))
    for index in indexes:
        item = locator.nth(index)
        try:
            if item.is_visible():
                return item
        except Exception:
            continue
    return None


def _wait_locator(
    page, factories, timeout: float = 45.0, prefer_last: bool = False
):
    deadline = time.time() + max(0.0, float(timeout))
    while True:
        for factory in factories:
            try:
                locator = factory()
            except Exception:
                continue
            item = _visible_locator(locator, prefer_last=prefer_last)
            if item is not None:
                return item
        if time.time() >= deadline:
            return None
        page.wait_for_timeout(200)


def _submit_factories(page):
    return (
        lambda: page.get_by_role(
            "button",
            name=re.compile(r"^(submit|sign up|create account|next)$", re.I),
        ),
        lambda: page.get_by_role(
            "button", name=re.compile(r"submit|sign up|create account", re.I)
        ),
        lambda: page.get_by_text("Submit", exact=True),
        lambda: page.locator('button[type="submit"]'),
    )


def _submit_is_enabled(submit) -> bool:
    """Whether the sign-up submit control is clickable.

    Instagram's Submit is a ``div[role=button]`` that carries
    ``aria-disabled="true"`` and ``tabindex="-1"`` while its inline username
    check is running. Clicking it in that state is a silent no-op: the form
    never submits, no error appears, and the attempt looks like an unexplained
    timeout.
    """
    try:
        if submit.is_disabled():
            return False
    except Exception:
        pass
    for attribute, blocked in (("aria-disabled", "true"), ("tabindex", "-1")):
        try:
            if (submit.get_attribute(attribute) or "").strip().lower() == blocked:
                return False
        except Exception:
            pass
    return True


def _inline_invalid_text(text: str) -> bool:
    """True when the inline availability check refused a field."""
    lowered = " ".join((text or "").lower().split())
    return any(
        marker in lowered
        for marker in (
            "username is invalid",
            "mobile number or email is invalid",
        )
    )


def _username_valid_text(text: str) -> bool:
    """True once Instagram's inline username check has positively passed.

    The form renders "Input Username is being validated." while the check is
    in flight and "Input Username is valid." once it answers. Before that
    status appears, Submit can still look enabled for a moment; clicking then
    is a silent no-op or trips a taken-handle reload.
    """
    lowered = " ".join((text or "").lower().split())
    return (
        "username is valid" in lowered
        or "username is available" in lowered
    )


# How long Submit must stay enabled, with no refusal and no "being validated"
# marker, before the click counts as safe.
_SUBMIT_SETTLE_SECONDS = 2.5


def _wait_submit_ready(page, submit, username: str, timeout: float = 20.0) -> str:
    """Wait for Submit to really be ready, or report an inline refusal.

    Returns ``"enabled"``, ``"taken"``, ``"username_invalid"``, ``"invalid"``
    or ``"disabled"``. The username availability check runs after the fields
    are filled and before the button is clickable, so waiting here is what
    makes the submit actually send instead of clicking aria-disabled. The
    button also looks enabled for a moment *before* that check starts, and a
    click in that window either does nothing or races the answer, so readiness
    needs either Instagram's positive validation text or a button that has
    stayed enabled for ``_SUBMIT_SETTLE_SECONDS`` with no pending marker. The
    error text is checked first because Instagram can enable the button while
    still showing an inline refusal (for example "Input Mobile number or email
    is invalid."); clicking in that state is also a no-op.
    """
    deadline = time.time() + max(0.0, float(timeout))
    enabled_since = 0.0
    while True:
        text = _page_text(page)
        if _username_taken_text(text, username):
            return "taken"
        lowered = " ".join((text or "").lower().split())
        if "username is invalid" in lowered:
            return "username_invalid"
        if _inline_invalid_text(text):
            return "invalid"
        pending = "being validated" in lowered or "please wait" in lowered
        if _submit_is_enabled(submit) and not pending:
            if _username_valid_text(text):
                return "enabled"
            now = time.monotonic()
            if not enabled_since:
                enabled_since = now
            elif now - enabled_since >= _SUBMIT_SETTLE_SECONDS:
                return "enabled"
        else:
            enabled_since = 0.0
        if time.time() >= deadline:
            return "disabled"
        page.wait_for_timeout(250)


def _field_factories(page, labels, selectors):
    factories = [
        (lambda pattern=pattern: page.get_by_label(pattern))
        for pattern in labels
    ]
    factories.extend(
        (lambda selector=selector: page.locator(selector))
        for selector in selectors
    )
    return factories


def _fill_required(page, factories, value: str, description: str) -> None:
    field = _wait_locator(page, factories, timeout=20.0)
    if field is None:
        raise RuntimeError(f"signup form field not found: {description}")
    field.fill(value)


def _dismiss_consent(page) -> None:
    for name in (
        "Allow all cookies",
        "Accept all cookies",
        "Accept all",
        "Accept cookies",
        "Accept",
        "Only allow essential cookies",
        "Decline optional cookies",
        "Decline optional",
        "Not now",
    ):
        try:
            locator = page.get_by_role("button", name=name, exact=True)
            if locator.count() <= 0:
                continue
            item = _visible_locator(locator)
            if item is not None:
                item.click(timeout=1500)
                return
        except Exception:
            continue


def _select_birthday_option(page, label: str, value: str) -> None:
    factories = _field_factories(
        page,
        [re.compile(rf"^(select\s+)?{label}$", re.I)],
        (
            f'select[name="{label.lower()}"]',
            f'select[aria-label*="Select {label.title()}"]',
            f'[aria-label*="Select {label.title()}"]',
        ),
    )
    trigger = _wait_locator(page, factories, timeout=30.0)
    if trigger is None:
        raise RuntimeError(f"birthday field not found: {label}")
    try:
        tag = trigger.evaluate("el => el.tagName")
    except Exception:
        tag = ""
    if str(tag).upper() == "SELECT":
        try:
            trigger.select_option(label=value)
            return
        except Exception:
            fallback = str(value).zfill(2) if label == "day" else str(value)
            trigger.select_option(value=fallback)
            return
    # The combobox is a styled div, so a plain click can be intercepted by the
    # overlay it opens. Fall back to a forced click and then to the keyboard,
    # which is also how the field behaves for a real user.
    try:
        trigger.click(timeout=8000)
    except Exception:
        try:
            trigger.click(force=True, timeout=8000)
        except Exception:
            trigger.press("Enter")
    option = _wait_locator(
        page,
        (
            lambda: page.get_by_role("option", name=value, exact=True),
            lambda: page.get_by_role(
                "option", name=re.compile(rf"^{re.escape(value)}$", re.I)
            ),
            lambda: page.get_by_text(value, exact=True),
        ),
        timeout=10.0,
        prefer_last=True,
    )
    if option is None:
        raise RuntimeError(f"birthday option not found: {label}={value}")
    try:
        option.click(timeout=8000)
    except Exception:
        option.click(force=True, timeout=8000)
    page.wait_for_timeout(150)


def _refill_form_for_resubmit(page, identity: SignupIdentity) -> None:
    """Put the email/username/password/name back after React re-renders.

    Instagram answers a taken handle by re-rendering the form, which drops the
    values the script filled. The next submit then fails client-side validation
    ("Input Password is invalid"), which looks like a rejected signup but never
    reaches the server. Re-filling before every submit keeps a handle retry
    free instead of turning it into a failed attempt.
    """
    values = (
        (
            [re.compile(r"^(mobile number or email|email|email address|mobile number)$", re.I)],
            ('input[name="email"]', 'input[name="emailAddress"]', 'input[type="email"]', 'input[name="phone_number"]'),
            identity.email,
        ),
        (
            [re.compile(r"^password$", re.I)],
            ('input[name="password"]', 'input[type="password"]'),
            identity.password,
        ),
        (
            [re.compile(r"^(full name|name)$", re.I)],
            (
                'input[name="fullname"]',
                'input[name="fullName"]',
                'input[name="full_name"]',
            ),
            identity.full_name,
        ),
        (
            [re.compile(r"^username$", re.I)],
            ('input[name="username"]', 'input[autocomplete="username"]'),
            identity.username,
        ),
    )
    for labels, selectors, value in values:
        field = _wait_locator(
            page, _field_factories(page, labels, selectors), timeout=10.0
        )
        if field is None:
            continue
        try:
            if (field.input_value() or "") == value:
                continue
        except Exception:
            pass
        try:
            field.fill("")
            field.fill(value)
        except Exception:
            continue


def _select_birthday(page, identity: SignupIdentity) -> None:
    for label, value in (
        ("month", MONTHS[identity.month - 1]),
        ("day", str(identity.day)),
        ("year", str(identity.year)),
    ):
        _select_birthday_option(page, label, value)


def _page_text(page) -> str:
    """Read the page body, tolerating a navigation in progress."""
    try:
        return page.inner_text("body")
    except Exception:
        return ""


_ERROR_MARKERS = (
    "invalid",
    "isn't available",
    "is not available",
    "already taken",
    "already in use",
    "try again",
    "something went wrong",
    "too many attempts",
    "temporarily blocked",
    "suspended",
    "we suspect automated behavior",
    "confirm you're a person",
    "confirm you are a person",
    "please wait a few minutes",
    "couldn't create",
    "could not create",
    "didn't work",
)
_CODE_MARKERS = (
    "confirmation code",
    "enter the code",
    "security code",
    "check your email",
    "we sent a code",
    "sent a code",
    "verify your email",
)
_TERMS_MARKERS = (
    "read and agree to our terms",
    "key points you should know",
    "agree to our terms",
)
_CHALLENGE_MARKERS = (
    "help us confirm it",
    "complete the confirmation step",
)
_SESSION_ERROR_MARKERS = _ERROR_MARKERS + (
    "incorrect",
    "wrong code",
    "invalid code",
    "expired",
    "invalid or has expired",
)


def _page_error_message(text: str) -> str:
    collapsed = " ".join((text or "").split())
    lowered = collapsed.lower()
    positions = [
        lowered.find(marker)
        for marker in _ERROR_MARKERS
        if lowered.find(marker) >= 0
    ]
    if positions:
        index = min(positions)
        start = max(0, index - 80)
        end = min(len(collapsed), index + 200)
        return _short_error(collapsed[start:end])
    return _short_error(collapsed)


def _code_fields(page, include_generic: bool = True):
    fields = [
        page.locator('input[maxlength="6"]'),
        page.locator('input[autocomplete="one-time-code"]'),
        page.locator('input[name="confirmationCode"]'),
        page.locator('input[name="email_confirmation_code"]'),
    ]
    if include_generic:
        fields.append(page.locator('input[inputmode="numeric"]'))
    return tuple(fields)


def _has_split_code_inputs(page) -> bool:
    locator = page.locator('input[maxlength="1"]')
    try:
        count = locator.count()
    except Exception:
        return False
    visible = 0
    for index in range(min(count, 12)):
        try:
            if locator.nth(index).is_visible():
                visible += 1
                if visible >= 6:
                    return True
        except Exception:
            continue
    return False


def _has_code_field(page) -> bool:
    for locator in _code_fields(page, include_generic=False):
        if _visible_locator(locator) is not None:
            return True
    return _has_split_code_inputs(page)


def _looks_like_code_step(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _CODE_MARKERS)


def _looks_like_terms_step(text: str) -> bool:
    lowered = " ".join((text or "").lower().split())
    return any(marker in lowered for marker in _TERMS_MARKERS)


def _looks_like_challenge_step(text: str) -> bool:
    lowered = " ".join((text or "").lower().split())
    return any(marker in lowered for marker in _CHALLENGE_MARKERS)


def _has_captcha_frame(page) -> bool:
    try:
        locator = page.locator("#captcha-recaptcha")
        return _visible_locator(locator) is not None
    except Exception:
        return False


_COOKIE_WORDS = re.compile(r"cookie", re.I)


def _accept_terms(page) -> bool:
    """Click the Agree/Accept control on Instagram's terms confirmation.

    The match is deliberately narrow. A cookie banner also offers "Accept
    all", and clicking that instead of the terms control would leave the
    dialog open while looking like progress, so any control that mentions
    cookies is refused.
    """
    strict = re.compile(
        r"^(i agree|agree|accept|accept terms)(\b.*)?$", re.I
    )
    fallback = re.compile(r"^(continue|next|ok|got it)$", re.I)
    factories = (
        lambda: page.get_by_role("button", name=strict),
        lambda: page.get_by_role("link", name=strict),
        lambda: page.get_by_text(strict, exact=True),
        lambda: page.get_by_role("button", name=fallback),
        lambda: page.get_by_role("link", name=fallback),
        lambda: page.get_by_text(fallback, exact=True),
    )
    for group in (factories[:3], factories[3:]):
        button = _wait_locator(page, group, timeout=1.0, prefer_last=True)
        if button is None:
            continue
        try:
            label = " ".join(
                str(part or "")
                for part in (
                    button.inner_text(),
                    button.get_attribute("aria-label"),
                )
            )
        except Exception:
            label = ""
        if _COOKIE_WORDS.search(label):
            continue
        try:
            button.click(timeout=5000)
            return True
        except Exception:
            continue
    return False


def _registration_error_text(text: str) -> bool:
    """True when Instagram refused the submit with its generic toast.

    This arrives *before* the code step and, on a mailbox that is already
    rate-limited, is how the block surfaces instead of a code rejection. No
    confirmation mail is sent in that case, so nothing was created.
    """
    lowered = " ".join((text or "").lower().split())
    return "error occurred during your registration" in lowered


def _code_rejected_text(text: str) -> bool:
    """True when Instagram rejected the code it just mailed to this alias."""
    lowered = " ".join((text or "").lower().split())
    return "confirmation code" in lowered and (
        "invalid or has expired" in lowered
        or "incorrect" in lowered
        or "wrong code" in lowered
    )


def _code_step_ready(page, text: str) -> bool:
    return _looks_like_code_step(text) or _has_code_field(page)


def _wait_for_form_result(
    page, timeout: float = 30.0, username: str = ""
) -> str:
    """Wait for the code step; error text alone is not a verdict.

    Instagram renders "An error occurred during your registration. Please try
    again." *while it is creating the account* and switching to the code
    screen, and the confirmation email is already on its way at that point.
    Returning on the error marker abandoned accounts that did exist, so only
    the code step or the deadline ends this wait; the caller reports the error
    text if the code step never appears. A taken username is the one other
    settled verdict, because the form stays open with no account created.
    """
    deadline = time.time() + max(0.0, float(timeout))
    text = ""
    accepted_terms = False
    while True:
        text = _page_text(page)
        if _code_step_ready(page, text):
            return text
        # A taken username is settled, not transient: the form stays put and
        # nothing was created, so the caller can retry the handle at once
        # instead of waiting out the full deadline.
        if _username_taken_text(text, username):
            return text
        if _looks_like_challenge_step(text) or _has_captcha_frame(page):
            return text
        if _looks_like_terms_step(text) and not accepted_terms:
            if _accept_terms(page):
                accepted_terms = True
                page.wait_for_timeout(500)
                continue
            return text
        if time.time() >= deadline:
            return text
        page.wait_for_timeout(500)


def _enter_confirmation_code(page, code: str) -> bool:
    factories = [
        (lambda locator=locator: locator) for locator in _code_fields(page)
    ]
    field = _wait_locator(page, factories, timeout=15.0)
    if field is not None:
        field.click()
        try:
            field.fill("")
        except Exception:
            pass
        field.press_sequentially(code, delay=90)
        return True
    deadline = time.time() + 15.0
    while True:
        locator = page.locator('input[maxlength="1"]')
        try:
            count = locator.count()
        except Exception:
            count = 0
        visible = []
        for index in range(min(count, 12)):
            item = locator.nth(index)
            try:
                if item.is_visible():
                    visible.append(item)
            except Exception:
                continue
        if len(visible) >= len(code):
            for item, digit in zip(visible, code):
                try:
                    item.click()
                    item.fill(digit)
                except Exception:
                    item.fill(digit)
            return True
        if time.time() >= deadline:
            return False
        page.wait_for_timeout(200)


def _click_continue(page) -> None:
    button = _wait_locator(
        page,
        (
            lambda: page.get_by_role(
                "button",
                name=re.compile(r"^(continue|confirm|next|submit|verify)$", re.I),
            ),
            lambda: page.get_by_role(
                "button", name=re.compile(r"continue|confirm|next|verify", re.I)
            ),
            lambda: page.get_by_text("Continue", exact=True),
            lambda: page.get_by_text("Confirm", exact=True),
            lambda: page.get_by_text("Next", exact=True),
        ),
        timeout=8.0,
    )
    if button is not None:
        try:
            button.click()
        except Exception:
            pass
        return
    field = _visible_locator(page.locator('input[maxlength="6"]'))
    if field is not None:
        try:
            field.press("Enter")
        except Exception:
            pass


def _wait_for_session(context, page, timeout: float) -> Dict[str, str]:
    deadline = time.time() + timeout
    cookies: Dict[str, str] = {}
    while True:
        try:
            cookies = {item["name"]: item["value"] for item in context.cookies()}
        except Exception:
            cookies = cookies or {}
        if cookies.get("sessionid"):
            return cookies
        try:
            if page.is_closed():
                return cookies
        except Exception:
            pass
        lowered = _page_text(page).lower()
        if any(marker in lowered for marker in _SESSION_ERROR_MARKERS):
            return cookies
        if time.time() >= deadline:
            return cookies
        try:
            page.wait_for_timeout(1000)
        except Exception:
            return cookies


def _classify_navigation_error(exc: Exception) -> str:
    name = type(exc).__name__.lower()
    raw = str(exc)
    lowered = raw.lower()
    if "timeout" in name or "timeout" in lowered or "deadline exceeded" in lowered:
        return "signup page timed out while loading"
    if any(
        token in lowered
        for token in (
            "err_proxy",
            "ns_error_proxy",
            "err_tunnel",
            "proxy connection",
            "proxy authentication",
            "socks",
        )
    ):
        return "proxy connection failed while loading the signup page"
    if any(
        token in lowered
        for token in (
            "err_name_not_resolved",
            "err_internet_disconnected",
            "server not found",
            "ns_error_unknown_host",
        )
    ):
        return "could not resolve or reach Instagram"
    if "closed" in lowered or "target page" in lowered:
        return "browser closed while loading the signup page"
    return f"{type(exc).__name__}: {_short_error(raw)}"


def _is_blocked_url(url: str) -> bool:
    try:
        path = urlparse(url or "").path.lower()
    except Exception:
        return False
    return any(
        token in path
        for token in (
            "/challenge",
            "/checkpoint",
            "/accounts/login",
            "/accounts/suspended",
            "/accounts/disabled",
        )
    )


def _fill_signup_form(page, identity: SignupIdentity) -> None:
    """Fill every field of the sign-up form with ``identity``.

    Raises RuntimeError when a required field is missing. A retry after a taken
    username reloads the page first, so this runs on a fresh form; the
    resubmit re-check also covers a React re-render that drops values.
    """
    _fill_required(
        page,
        _field_factories(
            page,
            [
                re.compile(
                    r"^(mobile number or email|email|email address|mobile number)$",
                    re.I,
                )
            ],
            (
                'input[name="email"]',
                'input[name="emailAddress"]',
                'input[type="email"]',
                'input[name="phone_number"]',
            ),
        ),
        identity.email,
        "email",
    )
    _dismiss_consent(page)
    _fill_required(
        page,
        _field_factories(
            page,
            [re.compile(r"^password$", re.I)],
            ('input[name="password"]', 'input[type="password"]'),
        ),
        identity.password,
        "password",
    )
    _fill_required(
        page,
        _field_factories(
            page,
            [re.compile(r"^(full name|name)$", re.I)],
            (
                'input[name="fullname"]',
                'input[name="fullName"]',
                'input[name="full_name"]',
            ),
        ),
        identity.full_name,
        "full name",
    )
    _fill_required(
        page,
        _field_factories(
            page,
            [re.compile(r"^username$", re.I)],
            (
                'input[name="username"]',
                'input[autocomplete="username"]',
            ),
        ),
        identity.username,
        "username",
    )
    _select_birthday(page, identity)
    # Selecting a birthday re-renders the form, and a re-render can drop the
    # password the script already typed. Submit would then be refused by
    # client-side validation ("Input Password is invalid") without ever
    # reaching Instagram, so re-check the values here.
    _refill_form_for_resubmit(page, identity)


def signup_in_browser(
    settings: SignupSettings,
    identity: SignupIdentity,
    proxy: Optional[str],
    mailbox: ImapMailbox,
) -> SignupAttempt:
    """Create one account through the web form and return its session cookie."""
    if sync_playwright is None:
        raise RuntimeError(
            "Playwright is not installed. Run: "
            ".venv/bin/pip install playwright && "
            ".venv/bin/playwright install firefox"
        )
    attempt = SignupAttempt(username=identity.username)
    proxy_settings = browser_proxy(proxy)
    if proxy and proxy_settings is None:
        attempt.error = "invalid signup proxy; refusing to launch without an exit"
        return attempt
    if proxy and not _proxy_loads_signup(proxy):
        attempt.error = (
            "proxy could not load the signup page; no page was loaded"
        )
        attempt.preflight_failed = True
        return attempt
    extra_secrets = (identity.password, mailbox.password)
    profile = exit_profile(proxy) if proxy else None
    timezone_id = _timezone_id(profile)
    with sync_playwright() as playwright:
        browser = playwright.firefox.launch(
            headless=settings.headless,
            proxy=proxy_settings,
            # A WebRTC connection would leak this host's IP next to the exit.
            firefox_user_prefs={"media.peerconnection.enabled": False},
        )
        context = None
        try:
            fingerprint = browser_fingerprint()
            try:
                context = browser.new_context(
                    locale="en-US",
                    timezone_id=timezone_id,
                    viewport=fingerprint["viewport"],
                )
            except Exception:
                if not timezone_id:
                    raise
                # Fail open when ip-api returned a zone the browser rejects.
                context = browser.new_context(
                    locale="en-US",
                    timezone_id=None,
                    viewport=fingerprint["viewport"],
                )
            context.add_init_script(fingerprint["script"])
            page = context.new_page()
            page.set_default_timeout(30000)
            try:
                response = page.goto(
                    SIGNUP_URL, wait_until="domcontentloaded", timeout=30000
                )
            except Exception as exc:
                attempt.error = _short_error(
                    _scrub(
                        _classify_navigation_error(exc), proxy, extra_secrets
                    )
                )
                return attempt
            if response is not None and response.status >= 400:
                attempt.error = f"signup page returned HTTP {response.status}"
                return attempt
            if _is_blocked_url(page.url):
                attempt.error = (
                    "Instagram redirected signup to a login or challenge page"
                )
                return attempt
            # Not "loaded" yet: a 200 that renders a consent wall has no form
            # to fill, and nothing has been submitted, so another exit is safe.
            _dismiss_consent(page)
            collisions = 0
            clicked_this_page = False
            text = ""
            submit = None

            def reload_with_alternate():
                nonlocal collisions
                collisions += 1
                previous = identity.username
                first, last, candidate = _alternate_person(previous)
                identity.username = candidate
                identity.full_name = f"{first.capitalize()} {last.capitalize()}"
                attempt.username = identity.username
                print_status(
                    f"Username @{previous} is taken; reloading the signup "
                    f"form as {identity.full_name} @{identity.username} "
                    "(no numbered variant of a taken name)."
                )
                try:
                    reloaded = page.goto(
                        SIGNUP_URL, wait_until="domcontentloaded", timeout=30000
                    )
                except Exception as exc:
                    return None, _short_error(
                        _scrub(
                            _classify_navigation_error(exc), proxy, extra_secrets
                        )
                    )
                if reloaded is not None and reloaded.status >= 400:
                    return None, f"signup reload returned HTTP {reloaded.status}"
                if _is_blocked_url(page.url):
                    return None, (
                        "Instagram redirected signup to a login or challenge page"
                    )
                _dismiss_consent(page)
                try:
                    _fill_signup_form(page, identity)
                except Exception as exc:
                    return None, _short_error(
                        _scrub(
                            f"{type(exc).__name__}: {exc}",
                            proxy,
                            extra_secrets,
                        )
                    )
                next_submit = _wait_locator(
                    page, _submit_factories(page), timeout=20.0
                )
                if next_submit is None:
                    return None, "sign-up submit button was not found"
                return next_submit, ""

            try:
                _fill_signup_form(page, identity)
            except Exception as exc:
                attempt.error = _short_error(
                    _scrub(
                        f"{type(exc).__name__}: {exc}",
                        proxy,
                        extra_secrets,
                    )
                )
                return attempt
            submit = _wait_locator(
                page, _submit_factories(page), timeout=30.0
            )
            if submit is None:
                attempt.error = "sign-up submit button was not found"
                return attempt

            while True:
                # The username availability check disables Submit until it
                # answers. Clicking while aria-disabled does nothing at all,
                # which used to leave the form open until the deadline.
                state = _wait_submit_ready(
                    page, submit, identity.username, timeout=20.0
                )
                if state in ("taken", "username_invalid"):
                    if collisions >= 3:
                        attempt.error = (
                            "the exit rejected every candidate username as "
                            "unavailable or invalid (three different people); "
                            "its availability check is not usable, no account "
                            "was created"
                        )
                        return attempt
                    submit, error = reload_with_alternate()
                    if error:
                        attempt.error = error
                        return attempt
                    clicked_this_page = False
                    continue
                if state != "enabled":
                    text = _page_text(page)
                    detail = (
                        _page_error_message(text) if state == "invalid" else ""
                    )
                    attempt.error = _short_error(
                        _scrub(
                            detail
                            or (
                                "the sign-up submit button stayed disabled; "
                                "the exit's username availability check did "
                                "not finish (no account was created)"
                            ),
                            proxy,
                            extra_secrets,
                        )
                    )
                    return attempt
                if not clicked_this_page:
                    # Every field was filled and Submit really rendered and
                    # enabled. From here the form may reach Instagram, so a
                    # retry on another exit could create a second account.
                    attempt.page_loaded = True
                    attempt.submitted = True
                    submit.click()
                    clicked_this_page = True
                    text = _wait_for_form_result(
                        page, username=identity.username
                    )
                if _code_step_ready(page, text) or not _username_taken_text(
                    text, identity.username
                ):
                    break
                if collisions >= 3:
                    attempt.error = (
                        "the exit rejected every candidate username as "
                        "unavailable (three different people); its "
                        "availability check is not usable, no account was "
                        "created"
                    )
                    return attempt
                submit, error = reload_with_alternate()
                if error:
                    attempt.error = error
                    return attempt
                clicked_this_page = False

            if not _code_step_ready(page, text):
                challenge = _looks_like_challenge_step(
                    text
                ) or _has_captcha_frame(page)
                # The page can still show the form next to an error toast after
                # the submit was accepted. The confirmation email is the only
                # ground truth, so check it before calling the attempt failed.
                # A CAPTCHA block happens before any account or email, so do
                # not sit on the long mailbox timeout for it.
                early_code = mailbox.wait_for_code(
                    identity.email,
                    min(
                        10.0 if challenge else 60.0,
                        settings.code_timeout,
                    ),
                )
                if early_code:
                    attempt.account_exists = True
                    attempt.error = (
                        "account created, but the code screen did not appear; "
                        "confirm the email code manually, then log in with the "
                        "password saved in the credentials file"
                    )
                    return attempt
                if challenge:
                    attempt.error = (
                        "Instagram stopped the sign-up for a CAPTCHA security "
                        "check on this exit (no confirmation email arrived)"
                    )
                    return attempt
                if _looks_like_terms_step(text):
                    attempt.error = (
                        "Instagram showed its terms confirmation but it could "
                        "not be accepted (no confirmation email arrived)"
                    )
                    return attempt
                if _registration_error_text(text):
                    # The submit was refused before the code step and no
                    # confirmation mail followed, so nothing was created. Not
                    # retried here: a retry on another exit is still a gamble
                    # because this toast can also appear mid-creation, and a
                    # duplicate account is worse than a lost attempt.
                    attempt.error = (
                        "Instagram refused the registration (no confirmation "
                        "email was sent, so no account was created); retry "
                        "later or from another exit"
                    )
                    return attempt
                attempt.error = _short_error(
                    _scrub(
                        _page_error_message(text)
                        or "the sign-up form was not accepted",
                        proxy,
                        extra_secrets,
                    )
                )
                return attempt

            code = mailbox.wait_for_code(identity.email, settings.code_timeout)
            if not code:
                attempt.error = "no confirmation code arrived"
                return attempt

            if not _enter_confirmation_code(page, code):
                attempt.error = "the confirmation code input was not found"
                return attempt
            _click_continue(page)

            cookies = _wait_for_session(context, page, 30.0)
            sessionid = cookies.get("sessionid") or ""
            if sessionid:
                # The session cookie is issued while Instagram is still
                # finishing the signup redirect. Closing the page at once can
                # leave the account half-established, and the first private
                # API call then comes back as a challenge. Let the final page
                # settle for a moment before taking the cookie out of the
                # browser; a full networkidle wait usually timed out on the
                # feed's background requests.
                try:
                    page.wait_for_load_state("networkidle", timeout=15000)
                except Exception:
                    pass
                try:
                    page.wait_for_timeout(3000)
                except Exception:
                    pass
            if not sessionid:
                page_text = _page_text(page)
                # A code that was just mailed and typed verbatim cannot be
                # "invalid or expired" by accident: Instagram is refusing this
                # mailbox. Report that instead of a generic failure.
                if _code_rejected_text(page_text):
                    attempt.code_rejected = True
                attempt.error = _short_error(
                    _scrub(
                        _page_error_message(page_text)
                        or "Instagram did not issue a session cookie",
                        proxy,
                        extra_secrets,
                    )
                )
                return attempt
            attempt.sessionid = sessionid
            attempt.ds_user_id = cookies.get("ds_user_id") or sessionid_ds(sessionid)
            attempt.cookies = {
                str(name): str(value)
                for name, value in cookies.items()
                if name and value
            }
            return attempt
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            attempt.error = _short_error(
                _scrub(message, proxy, extra_secrets)
            )
            return attempt
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
            try:
                browser.close()
            except Exception:
                pass


# -------------------------------------------------------------------- driver
def signup_available() -> bool:
    """True when Playwright is importable, so signup can start at all."""
    return sync_playwright is not None


def _valid_exit(proxy: Optional[str]) -> bool:
    """True for a usable ``host:port`` exit. Junk lines must not burn an identity."""
    normalized = normalize_proxy_url(proxy or "")
    if not normalized:
        return False
    try:
        parsed = urlparse(normalized)
        port = parsed.port
    except ValueError:
        return False
    host = parsed.hostname or ""
    if not host or port is None:
        return False
    return True


def load_signup_proxies(path: str | Path) -> List[str]:
    """Read one proxy URL per line; blank lines and ``#`` comments are skipped."""
    source = Path(path).expanduser()
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        print_error(f"Could not read the signup proxy file {source}: {exc}")
        return []
    proxies: List[str] = []
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        normalized = normalize_proxy_url(raw)
        if not _valid_exit(normalized):
            # A live signup costs one identity and one exit; refuse junk lines
            # here instead of letting the browser fail after the identity is
            # generated (which would also count against the exit host).
            print_error(f"Skipping signup exit without host:port: {raw}")
            continue
        if normalized not in proxies:
            proxies.append(normalized)
    return proxies


def _draw_proxy(
    proxies: Sequence[str], blocked_hosts: set, used_hosts: set
) -> Optional[str]:
    """Pick a fresh exit. One account per host, never a sibling's exit."""
    for proxy in proxies:
        normalized = normalize_proxy_url(proxy) or proxy
        host = _proxy_host(normalized)
        if not host or host in blocked_hosts or host in used_hosts:
            continue
        used_hosts.add(host)
        return normalized
    return None


def _pick_mailbox(
    pool: Sequence[SignupMailbox], retired: set, start: int
) -> Optional[SignupMailbox]:
    """Return the next mailbox that Instagram has not rate-limited yet.

    ``pool`` is drawn round-robin from ``start`` so accounts are spread across
    mailboxes instead of exhausting one. A mailbox in ``retired`` has already
    rejected a code it mailed itself, so another identity on it cannot succeed
    and is skipped. ``None`` means every mailbox is retired.
    """
    if not pool:
        return None
    for offset in range(len(pool)):
        entry = pool[(start + offset) % len(pool)]
        if entry.user not in retired:
            return entry
    return None


def _existing_usernames(store, credentials_path: str | Path) -> set:
    names: set = set()
    accounts = getattr(store, "accounts", None)
    if callable(accounts):
        try:
            for record in accounts():
                username = str(getattr(record, "username", "")).strip().lstrip("@")
                if username:
                    names.add(username.lower())
        except Exception:
            pass
    try:
        text = Path(credentials_path).expanduser().read_text(encoding="utf-8")
    except OSError:
        text = ""
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        username = raw.split(":", 1)[0].strip().lstrip("@")
        if username:
            names.add(username.lower())
    return names


def _fresh_identity(
    settings: SignupSettings,
    used_usernames: set,
    used_emails: set,
    mailbox: Optional[SignupMailbox] = None,
) -> SignupIdentity:
    for _ in range(100):
        identity = build_identity(settings, mailbox)
        username = identity.username.lower()
        email = identity.email.lower()
        if username in used_usernames or email in used_emails:
            continue
        used_usernames.add(username)
        used_emails.add(email)
        return identity
    raise RuntimeError("could not generate a unique signup identity")


def _signup_with_fresh_exits(
    settings: SignupSettings,
    identity: SignupIdentity,
    proxy: Optional[str],
    mailbox: ImapMailbox,
    proxies: Sequence[str],
    blocked_hosts: set,
    used_hosts: set,
    direct_label: Optional[str],
    attempts: int = 5,
):
    """Run one signup, retrying only runs that never loaded the page.

    A failed navigation or a 429 stub submitted nothing, so another exit is
    safe and costs no identity. Once the form has loaded the submit may have
    reached Instagram, and a retry could duplicate the account, so that attempt
    is final. ``_draw_proxy`` marks each host used, keeping the retries on
    distinct exits.
    """
    attempt = signup_in_browser(settings, identity, proxy, mailbox)
    tries = 1
    preflight_skips = 0
    current = proxy
    while (
        not attempt.page_loaded
        and not attempt.submitted
        and direct_label is None
    ):
        if attempt.preflight_failed:
            # Nothing was submitted on that exit; skipping it costs no
            # identity and should not consume the browser retry budget.
            if preflight_skips >= 25:
                break
            preflight_skips += 1
            next_proxy = _draw_proxy(proxies, blocked_hosts, used_hosts)
            if next_proxy is None:
                break
            print_status(
                f"Exit {mask_proxy(current)} could not load the sign-up "
                "page; trying another exit."
            )
            current = next_proxy
            attempt = signup_in_browser(settings, identity, current, mailbox)
            continue
        if tries >= attempts:
            break
        next_proxy = _draw_proxy(proxies, blocked_hosts, used_hosts)
        if next_proxy is None:
            break
        tries += 1
        print_status(
            f"Retrying @{identity.username} on a fresh exit "
            f"({tries}/{attempts}); the previous page never loaded."
        )
        current = next_proxy
        attempt = signup_in_browser(settings, identity, current, mailbox)
    return attempt, current


def run_batch_signup(
    store,
    count: int,
    settings: SignupSettings,
    proxies: Sequence[str],
    *,
    direct: bool = False,
    sessionid_path: str | Path,
    credentials_path: str | Path,
    delay: Optional[float] = None,
) -> List[SignupResult]:
    """Create ``count`` accounts, saving each one into the account store.

    Accounts are created one at a time with a jittered pause. A failed attempt
    is reported and the batch moves on: a timed-out submit may already have
    created the account, so it is never repeated on the same mailbox. The one
    exception is a mailbox that rejected a code it had just mailed -- nothing
    was created there, so the account is retried on the next live mailbox
    instead of being lost. If Instagram created the account but the session
    could not be saved, the credentials are still appended so the operator can
    log in by hand later.
    """
    results: List[SignupResult] = []
    if count <= 0:
        return results
    if sync_playwright is None:
        # Nothing can be created without the browser; fail once instead of
        # burning an identity and an exit per account.
        print_error(
            "Playwright is not installed. Run: "
            ".venv/bin/pip install playwright && "
            ".venv/bin/playwright install firefox"
        )
        return results
    normalized_proxies: List[str] = []
    for raw in proxies or ():
        normalized = normalize_proxy_url(raw) if raw else None
        if normalized and normalized not in normalized_proxies:
            normalized_proxies.append(normalized)
    proxies = normalized_proxies
    blocked_hosts = {
        _proxy_host(item) for item in store.used_proxies() if _proxy_host(item)
    }
    blocked_hosts.update(
        _proxy_host(item)
        for item in (store.config.get("proxy_exclude") or [])
        if _proxy_host(item)
    )
    used_hosts: set = set()
    used_usernames = _existing_usernames(store, credentials_path)
    used_emails: set = set()
    pause = settings.delay if delay is None else max(0.0, float(delay))
    pool = settings.pool()
    mailboxes: Dict[str, ImapMailbox] = {}
    # Only a mailbox that rejected a code it had just mailed justifies a retry,
    # because nothing was created there. Every other failure (a taken username,
    # a registration error toast, a dead exit) already spent an identity and an
    # exit, so it counts against ``count`` and the batch moves on. The budget
    # therefore grows by one only for that one case, and is bounded by the
    # number of mailboxes available to fall back to.
    retired: set = set()
    spare = len(pool) - 1
    budget = count
    created = 0
    attempt_no = 0
    mailbox_cursor = 0
    try:
        while created < count and attempt_no < budget:
            attempt_no += 1
            if attempt_no > 1 and pause:
                wait = pause * random.uniform(0.8, 1.2)
                print_status(f"Pausing {wait:.0f}s before the next signup...")
                time.sleep(wait)
            entry = _pick_mailbox(pool, retired, mailbox_cursor)
            if entry is None:
                print_error(
                    "Every configured signup mailbox has been rate-limited by "
                    "Instagram. Add another mailbox to "
                    "IG_SIGNUP_IMAP_ACCOUNTS and run the batch again; the "
                    "remaining accounts were not attempted."
                )
                break
            mailbox_cursor = (mailbox_cursor + 1) % len(pool)
            proxy = None if direct else _draw_proxy(proxies, blocked_hosts, used_hosts)
            if not direct and proxy is None:
                print_error(
                    "No unused signup exit is left. Signup needs one "
                    "residential exit per account; add more lines to the "
                    "signup proxy file."
                )
                break
            mailbox = mailboxes.get(entry.user)
            if mailbox is None:
                mailbox = ImapMailbox(
                    settings.imap_host,
                    settings.imap_port,
                    entry.user,
                    entry.password,
                    settings.imap_folder,
                )
                mailboxes[entry.user] = mailbox
            secret_scrub = (entry.password,)
            try:
                identity = _fresh_identity(
                    settings, used_usernames, used_emails, entry
                )
            except Exception as exc:
                message = _short_error(
                    _scrub(
                        f"{type(exc).__name__}: {exc}",
                        proxy,
                        secret_scrub,
                    )
                )
                print_error(message)
                results.append(
                    SignupResult("", "", False, message, proxy or "")
                )
                continue
            secret_scrub = (identity.password, entry.password)
            print_status(
                f"Signing up @{identity.username} <{identity.email}> via "
                f"{mask_proxy(proxy)}..."
            )
            try:
                attempt, proxy = _signup_with_fresh_exits(
                    settings,
                    identity,
                    proxy,
                    mailbox,
                    proxies,
                    blocked_hosts,
                    used_hosts,
                    "direct" if direct else None,
                )
            except Exception as exc:
                message = _short_error(
                    _scrub(
                        f"{type(exc).__name__}: {exc}", proxy, secret_scrub
                    )
                )
                print_error(f"@{identity.username}: {message}")
                results.append(
                    SignupResult(
                        identity.username, identity.email, False, message, proxy or ""
                    )
                )
                continue

            if not attempt.sessionid:
                message = _short_error(
                    _scrub(
                        attempt.error or "signup did not complete",
                        proxy,
                        secret_scrub,
                    )
                )
                if not attempt.account_exists:
                    print_error(f"@{identity.username}: {message}")
                    results.append(
                        SignupResult(
                            identity.username,
                            identity.email,
                            False,
                            message,
                            proxy or "",
                        )
                    )
                    if attempt.code_rejected:
                        # The code was correct and Instagram still refused it,
                        # so this mailbox is blocked for signups. Nothing was
                        # created, so the account is retried on the next live
                        # mailbox rather than burning the slot.
                        retired.add(entry.user)
                        closed = mailboxes.pop(entry.user, None)
                        if closed is not None:
                            closed.close()
                        live = len(pool) - len(retired)
                        if spare > 0:
                            # Nothing was created, so this account still needs
                            # an attempt: grant it one more slot on the next
                            # live mailbox.
                            spare -= 1
                            budget += 1
                        print_error(
                            "Instagram rejected a confirmation code it had "
                            f"just mailed to {entry.user}; that mailbox is "
                            f"rate-limited for signups. Falling back to "
                            f"another mailbox ({live} left)."
                        )
                    continue
                # Instagram created the account and mailed the code, but the
                # browser did not reach the session cookie step. Keep the
                # password so it can be confirmed and logged in by hand; a
                # retry would duplicate the account.
                saved_credentials = False
                try:
                    saved_credentials = bool(
                        append_credential(
                            credentials_path, identity.username, identity.password
                        )
                    )
                except Exception:
                    saved_credentials = False
                if saved_credentials:
                    message = (
                        "account created (confirmation email received) but the "
                        "session was not captured; credentials appended for a "
                        "manual login"
                    )
                else:
                    message = (
                        "account created (confirmation email received) but the "
                        "session was not captured and credentials could not be "
                        "appended"
                    )
                print_error(f"@{identity.username}: {message}")
                results.append(
                    SignupResult(
                        identity.username,
                        identity.email,
                        False,
                        message,
                        proxy or "",
                    )
                )
                continue

            ds_user_id = attempt.ds_user_id or sessionid_ds(attempt.sessionid)
            import_error = ""
            import_reason = ""
            saved = False
            # A free exit can drop a single request while the browser session
            # is still valid. Probing again through the same pinned exit
            # creates nothing (the account already exists), so one retry is
            # safe; switching exits is not, because the session belongs to
            # the IP that created it. A final verdict (suspended, checkpoint,
            # rejected, throttled) is not retried: the same probe would just
            # ask Instagram the same question again.
            for retry in range(2):
                try:
                    import_kwargs = dict(proxy=proxy, direct=direct)
                    if attempt.cookies:
                        import_kwargs["cookies"] = attempt.cookies
                    saved = bool(
                        store.import_session(
                            attempt.sessionid,
                            identity.username,
                            **import_kwargs,
                        )
                    )
                except Exception as exc:
                    saved = False
                    import_reason = ""
                    import_error = _short_error(
                        _scrub(
                            f"{type(exc).__name__}: {exc}", proxy, secret_scrub
                        )
                    )
                else:
                    import_reason = str(
                        getattr(store, "last_import_error", "") or ""
                    )
                if saved or retry or import_reason not in ("", "unreachable"):
                    break
                time.sleep(2)
            if not saved:
                # The account exists, so keep the password even though the
                # session could not be adopted.
                credentials_saved = False
                try:
                    credentials_saved = bool(
                        append_credential(
                            credentials_path,
                            identity.username,
                            identity.password,
                        )
                    )
                except Exception as exc:
                    credentials_saved = False
                    print_error(
                        f"@{identity.username}: could not append credentials: "
                        + _short_error(
                            _scrub(
                                f"{type(exc).__name__}: {exc}",
                                proxy,
                                secret_scrub,
                            )
                        )
                    )
                if credentials_saved:
                    message = (
                        "account created but the session could not be saved; "
                        "credentials appended for a manual login"
                    )
                else:
                    message = (
                        "account created but the session could not be saved, "
                        "and credentials could not be appended"
                    )
                if import_error:
                    message += f" ({import_error})"
                elif import_reason:
                    detail = {
                        "suspended": "Instagram suspended the account",
                        "checkpoint": "checkpoint required",
                        "rejected": "sessionid rejected",
                        "throttled": "rate limited by Instagram",
                        "mismatch": "session belongs to another username",
                        "no_exit": "no usable exit for the session check",
                        "unreachable": "exit unreachable during the session check",
                        "malformed": "malformed sessionid",
                    }.get(import_reason, import_reason)
                    message += f" ({detail})"
                print_error(f"@{identity.username}: {message}")
                results.append(
                    SignupResult(
                        identity.username, identity.email, False, message, proxy or ""
                    )
                )
                continue

            wiring_errors: List[str] = []
            try:
                if not append_credential(
                    credentials_path, identity.username, identity.password
                ):
                    wiring_errors.append("credentials could not be appended")
            except Exception as exc:
                wiring_errors.append("credentials could not be appended")
                print_error(
                    f"@{identity.username}: could not append credentials: "
                    + _short_error(
                        _scrub(
                            f"{type(exc).__name__}: {exc}",
                            proxy,
                            secret_scrub,
                        )
                    )
                )
            if ds_user_id:
                try:
                    written = merge_sessionids(
                        sessionid_path,
                        {
                            ds_user_id: SessionidUpdate(
                                ds_user_id,
                                attempt.sessionid,
                                identity.username,
                                verified=True,
                            )
                        },
                    )
                    if not written:
                        try:
                            current = Path(sessionid_path).expanduser().read_text(
                                encoding="utf-8"
                            )
                        except OSError:
                            current = ""
                        if attempt.sessionid.strip() not in current:
                            wiring_errors.append(
                                "sessionid file could not be updated"
                            )
                except Exception as exc:
                    wiring_errors.append("sessionid file could not be updated")
                    print_error(
                        f"@{identity.username}: could not update sessionid file: "
                        + _short_error(
                            _scrub(
                                f"{type(exc).__name__}: {exc}",
                                proxy,
                                secret_scrub,
                            )
                        )
                    )
            else:
                wiring_errors.append(
                    "sessionid has no user id so the sessionid file was not updated"
                )
            if wiring_errors:
                message = (
                    "account created and session saved, but "
                    + "; ".join(wiring_errors)
                )
                print_error(f"@{identity.username}: {message}")
                results.append(
                    SignupResult(
                        identity.username, identity.email, False, message, proxy or ""
                    )
                )
                continue
            print_success(
                f"@{identity.username} created and saved "
                f"(sessionid file and credentials updated)"
            )
            results.append(
                SignupResult(identity.username, identity.email, True, "", proxy or "")
            )
            created += 1
    finally:
        for mailbox in mailboxes.values():
            mailbox.close()
    return results


def write_signup_json(
    path: str | Path,
    results: Sequence[SignupResult],
    requested: Optional[int] = None,
) -> bool:
    """Write a sanitized signup summary. No password or sessionid is included."""
    target = Path(path).expanduser()
    attempted = len(results)
    payload = {
        "generated_at": int(time.time()),
        "summary": {
            "requested": attempted if requested is None else int(requested),
            "attempted": attempted,
            "created": sum(1 for item in results if item.ok),
            "failed": sum(1 for item in results if not item.ok),
        },
        "results": [
            {
                "username": item.username,
                "email": item.email,
                "proxy": mask_proxy(
                    normalize_proxy_url(item.proxy) or item.proxy
                ),
                "ok": item.ok,
                "message": _scrub(item.message, item.proxy),
            }
            for item in results
        ],
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.chmod(target, 0o600)
    except OSError as exc:
        print_error(f"Could not write {target}: {exc}")
        return False
    return True
