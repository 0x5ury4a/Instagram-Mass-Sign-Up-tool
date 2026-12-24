#!/usr/bin/env python3
"""InstaSignup V2 entry point.

Creates Instagram accounts through the web sign-up form and saves them in a
format a reporter tool can use. Also builds a validated residential exit list.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from colorama import init

from src.account_store import AccountStore
from src.proxy_manager import ProxyManager
from src.session_refresh import DEFAULT_SESSIONID_PATH
from src.signup import (
    SignupSettings,
    load_signup_proxies,
    run_batch_signup,
    signup_available,
    write_signup_json,
)
from src.utils import (
    load_config,
    print_banner,
    print_error,
    print_status,
    print_success,
)

init(autoreset=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="InstaSignup V2 - create Instagram accounts through the web sign-up form"
    )
    parser.add_argument(
        "--refresh-proxies",
        action="store_true",
        help="scrape and validate a fresh public proxy pool, then exit",
    )
    parser.add_argument(
        "--residential",
        action="store_true",
        help=(
            "with --refresh-proxies: keep only non-hosting exits that render "
            "Instagram's sign-up form, and write them to signup_proxy_file"
        ),
    )
    parser.add_argument(
        "--proxy-file",
        metavar="PATH",
        help="use this proxy list instead of scraping public sources",
    )
    parser.add_argument(
        "--batch-signup",
        dest="batch_signup",
        action="store_true",
        help=(
            "create new accounts through Instagram's web sign-up form, save "
            "each one, and exit; needs a mailbox IMAP account and one "
            "residential exit per account"
        ),
    )
    parser.add_argument(
        "--signup-count",
        dest="signup_count",
        type=int,
        metavar="N",
        help="accounts to create with --batch-signup (default: 1, max 25)",
    )
    parser.add_argument(
        "--signup-email-domain",
        dest="signup_email_domain",
        metavar="DOMAIN",
        help=(
            "mailbox domain for signup aliases (overrides "
            "signup_email_domain in config.yml)"
        ),
    )
    parser.add_argument(
        "--signup-proxy-file",
        dest="signup_proxy_file",
        metavar="PATH",
        help=(
            "residential exits for --batch-signup, one scheme://host:port per "
            "line; one fresh exit is used per account"
        ),
    )
    parser.add_argument(
        "--signup-delay",
        dest="signup_delay",
        type=float,
        metavar="SECONDS",
        help="jittered pause between signups (default from config.yml)",
    )
    parser.add_argument(
        "--signup-timeout",
        dest="signup_timeout",
        type=float,
        metavar="SECONDS",
        help="how long to wait for the confirmation email (default: 300)",
    )
    parser.add_argument(
        "--signup-visible",
        dest="signup_visible",
        action="store_true",
        help="show the signup browser window instead of running headless",
    )
    parser.add_argument(
        "--sessionid-file",
        dest="sessionid_file",
        metavar="PATH",
        help=(
            "write created sessionids here (default: .ig-sessionid); one per "
            "line, blank and # comment lines ignored"
        ),
    )
    parser.add_argument(
        "--credentials-file",
        dest="credentials_file",
        metavar="PATH",
        help=(
            "append created username:password lines here (default: "
            "credentials_file from config.yml, credentials.txt); mode 0600"
        ),
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        help="run without proxies (ties every new account to this host's IP)",
    )
    parser.add_argument(
        "--output-json",
        dest="output_json",
        metavar="PATH",
        help="write a sanitized JSON summary of the signup batch to PATH",
    )
    return parser.parse_args()


def resolve_credentials_path(config: dict, override: str = "") -> Path:
    raw = (override or config.get("credentials_file") or "credentials.txt").strip()
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path(__file__).resolve().parent / path
    return path


def signup_accounts(store: AccountStore, args, config: dict) -> int:
    """Create new accounts and save their sessions and credentials."""
    try:
        settings = SignupSettings.from_config(
            config, email_domain=args.signup_email_domain or ""
        )
    except ValueError as exc:
        print_error(str(exc))
        return 2
    if args.signup_visible:
        settings.headless = False
    if args.signup_timeout is not None:
        settings.code_timeout = args.signup_timeout
    if args.signup_delay is not None:
        settings.delay = args.signup_delay

    if not signup_available():
        print_error(
            "Playwright is not installed, so signup cannot start. Run: "
            ".venv/bin/pip install playwright && "
            ".venv/bin/playwright install firefox"
        )
        return 2

    source = args.signup_proxy_file or config.get("signup_proxy_file") or ""
    proxies = load_signup_proxies(source) if source and not args.direct else []
    if not args.direct and not proxies:
        if source:
            print_error(
                f"No usable signup exit in {source}. Signup needs one "
                "residential exit per line; the public datacenter pool is "
                "refused by Instagram's sign-up endpoints."
            )
        else:
            print_error(
                "Signup needs one residential exit per account: set "
                "signup_proxy_file in config.yml or pass --signup-proxy-file. "
                "The public datacenter pool is refused by Instagram's "
                "sign-up endpoints, and --direct ties every new account to "
                "this IP."
            )
        return 2
    if args.direct:
        print_status(
            "Signup note: every account is created from this network's IP; "
            "Instagram can link accounts that share an exit."
        )

    count = args.signup_count if args.signup_count is not None else 1
    destination = args.sessionid_file or str(DEFAULT_SESSIONID_PATH)
    credentials_path = resolve_credentials_path(config, args.credentials_file or "")
    exits = "direct connection" if args.direct else f"{len(proxies)} signup exit(s)"
    print_status(f"Batch signup: {count} account(s) via {exits}.")

    results = run_batch_signup(
        store,
        count,
        settings,
        proxies,
        direct=bool(args.direct),
        sessionid_path=destination,
        credentials_path=credentials_path,
        delay=settings.delay,
    )
    created = sum(1 for item in results if item.ok)
    if results:
        # A retired mailbox makes the batch retry an account, so there can be
        # more results than accounts requested. Clamp the remainder: it is a
        # count of accounts never reached, which cannot be negative.
        not_attempted = max(0, count - created - (len(results) - created))
        print_status(
            f"Signup finished: {created} created, "
            f"{len(results) - created} failed, "
            f"{not_attempted} not attempted (of {count} requested)."
        )
    if created == count:
        print_success(
            "New accounts are saved in "
            f"{store.accounts_dir.name}/, in {Path(destination).expanduser()}, "
            f"and in {credentials_path}."
        )
    if args.output_json and write_signup_json(
        args.output_json, results, requested=count
    ):
        print_status(f"Saved signup summary to {args.output_json}")
    if not results:
        return 1
    return 0 if created == count else 1


async def main() -> int:
    args = parse_args()
    print_banner()
    config = load_config()

    if args.residential and not args.refresh_proxies:
        print_error(
            "--residential only applies to --refresh-proxies; it builds a "
            "signup exit list instead of the general proxy pool."
        )
        return 2
    if args.batch_signup:
        if args.refresh_proxies:
            print_error(
                "--batch-signup is a standalone mode; it cannot be combined "
                "with --refresh-proxies."
            )
            return 2
        if args.proxy_file:
            print_error(
                "--proxy-file does not apply to --batch-signup; pass "
                "--signup-proxy-file instead."
            )
            return 2
        if args.direct and args.signup_proxy_file:
            print_error(
                "--direct and --signup-proxy-file are mutually exclusive; a "
                "direct signup ignores the exit list."
            )
            return 2
        if args.signup_count is not None and not 1 <= args.signup_count <= 25:
            print_error("--signup-count must be between 1 and 25.")
            return 2
        if args.signup_delay is not None and not (
            0 <= args.signup_delay < float("inf")
        ):
            print_error("--signup-delay must be a finite, non-negative number.")
            return 2
        if args.signup_timeout is not None and not (
            30 <= args.signup_timeout < float("inf")
        ):
            print_error(
                "--signup-timeout must be a finite number of seconds, at "
                "least 30 (the same floor config.yml applies)."
            )
            return 2
    else:
        if (
            args.signup_count is not None
            or args.signup_email_domain
            or args.signup_proxy_file
            or args.signup_delay is not None
            or args.signup_timeout is not None
            or args.signup_visible
            or args.sessionid_file
            or args.credentials_file
            or args.output_json
            or args.direct
        ):
            print_error(
                "--signup-count, --signup-email-domain, --signup-proxy-file, "
                "--signup-delay, --signup-timeout, --signup-visible, "
                "--sessionid-file, --credentials-file, --output-json, and "
                "--direct are only supported with --batch-signup."
            )
            return 2
        if args.proxy_file and not args.refresh_proxies:
            print_error("--proxy-file is only supported with --refresh-proxies.")
            return 2
        if not args.refresh_proxies:
            print_error(
                "Choose a mode: --batch-signup or --refresh-proxies "
                "(add --residential for signup exits)."
            )
            return 2

    if args.proxy_file:
        config["proxy_file"] = args.proxy_file
    if args.direct:
        config["proxy_file"] = None
        config["use_proxy"] = False

    proxy_manager = ProxyManager(config.get("proxy_file"), config=config)
    if args.refresh_proxies:
        proxy_manager.residential = bool(args.residential)
        scope = "signup exits" if args.residential else "proxies"
        print_status(f"Refreshing {scope} from public sources...")
        count = await proxy_manager.refresh_proxies()
        if count:
            print_success(
                f"Proxy pool ready: {count} working {scope} in "
                f"{proxy_manager.output_path}"
            )
            if args.residential:
                print_status(
                    "Point signup at this list with --signup-proxy-file "
                    f"{proxy_manager.residential_file} (one account per exit; "
                    "run the refresh again when the list runs out)."
                )
            return 0
        print_error("Could not find any working proxies right now. Try again shortly.")
        return 1

    # Playwright's sync API refuses to start inside a running event loop, so
    # the whole signup batch runs in a worker thread.
    store = AccountStore(config, proxy_manager)
    return await asyncio.to_thread(signup_accounts, store, args, config)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
