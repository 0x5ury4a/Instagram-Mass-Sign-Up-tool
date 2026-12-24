import yaml
from typing import Dict, List
import getpass
import os
from pathlib import Path
from colorama import Fore, Style
from pyfiglet import figlet_format
from termcolor import colored

def print_banner():
    """Print tool banner"""
    banner = figlet_format("InstaSignup V2", font="slant")
    print(colored(banner, "cyan"))
    print(colored("by:0x5ury4a", "yellow"))
    print("="*50)

def print_status(message: str):
    """Print status message"""
    print(f"{Fore.BLUE}[*]{Style.RESET_ALL} {message}")

def print_success(message: str):
    """Print success message"""
    print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {message}")

def print_error(message: str):
    """Print error message"""
    print(f"{Fore.RED}[-]{Style.RESET_ALL} {message}")

def read_sessionids(path: str = "") -> List[str]:
    """Read one or more browser ``sessionid`` values.

    A file may contain one sessionid per line. Blank lines and lines starting
    with ``#`` are ignored, so entries can be labeled with a comment. The
    ``IG_SESSIONID`` environment variable is read the same way. Without either,
    a single value is read from a hidden prompt.
    """
    if path:
        try:
            # utf-8-sig drops a BOM so the first sessionid is not prefixed by
            # an invisible character that makes it fail validation.
            raw = Path(path).expanduser().read_text(encoding="utf-8-sig")
        except OSError as exc:
            print_error(f"Could not read {path}: {exc}")
            return []
    else:
        raw = os.getenv("IG_SESSIONID") or ""
        if not raw:
            try:
                raw = getpass.getpass(
                    "Instagram sessionid (input hidden): "
                )
            except (EOFError, KeyboardInterrupt):
                print()
                return []

    values: List[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        values.append(line)
    return values


# Keys whose value is a list, one entry per line. Repeating one of these in
# .env appends instead of overwriting, which is how several signup mailboxes
# are written. Every other key holds a single value, so a repeat is a mistake
# and is reported rather than silently resolved to the last line.
_DOTENV_LIST_KEYS = frozenset({"IG_SIGNUP_IMAP_ACCOUNTS"})


def _load_dotenv(path: Path) -> None:
    """Load ``KEY=VALUE`` lines into the environment without overriding it.

    ``config.yml`` is committed, so secrets (the signup mailbox password) live
    in a gitignored ``.env`` next to it. Real environment variables win, which
    keeps one-off ``IG_SIGNUP_IMAP_PASSWORD=... cmd`` overrides working.

    A repeated key whose value is a list is joined with newlines; any other
    repeated key is reported once so it cannot silently collapse to one line.
    """
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    values: Dict[str, str] = {}
    repeated: set = set()
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("export "):
            raw = raw[len("export ") :].strip()
        if "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not key:
            continue
        if key in values:
            if key in _DOTENV_LIST_KEYS and value:
                values[key] = f"{values[key]}\n{value}"
            elif key not in _DOTENV_LIST_KEYS:
                repeated.add(key)
            continue
        values[key] = value
    for key in sorted(repeated):
        if key in os.environ:
            # A real environment variable wins outright, so the duplicates in
            # the file are irrelevant.
            continue
        print_error(
            f".env sets {key} more than once; only the first line is used. "
            "Put several mailboxes in IG_SIGNUP_IMAP_ACCOUNTS as "
            "user:password lines."
        )
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value


def load_config() -> Dict:
    """Load configuration from config.yml, resolved against the repo root."""
    # Resolve from this module's location, never the shell's cwd.
    root = Path(__file__).resolve().parent.parent
    _load_dotenv(root / ".env")
    config_path = str(root / "config.yml")

    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as exc:
            print_error(f"Could not load config.yml: {exc}")
            return {}
        # A hand-mangled config can parse to a list or scalar; callers always
        # expect a mapping, so fall back to an empty config instead of raising
        # AttributeError on the first .get().
        return data if isinstance(data, dict) else {}
    return {}
