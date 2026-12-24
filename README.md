# 🆕 InstaSignup V2

**A standalone Python CLI for creating Instagram accounts through the web sign-up form, with residential exit building, mailbox IMAP verification, and automatic session export.**

InstaSignup V2 focuses only on account creation. It drives a real Firefox browser with Playwright, builds human-shaped identities, confirms each new account through an IMAP mailbox, and saves the result in the same sessionid/credentials formats used by **InstaReporter V2**.

> [!WARNING]
> **Educational purposes only.** This project is provided for learning about browser automation, Playwright, IMAP verification flows, residential proxy screening, and security testing. Use it **only where automated account creation is permitted and lawful**, and only with mailboxes, emails, and networks you own or are authorized to use. Do not use it to spam, evade platform enforcement, or violate Instagram's Terms of Use or any law. The authors accept no liability for misuse, account restrictions, or legal consequences.

---

## ✨ Feature Highlights

| Feature | What it does |
| --- | --- |
| 🧑‍💻 **Web Sign-Up Automation** | Opens Instagram's real web sign-up form in Playwright Firefox (headless by default, `--signup-visible` for debugging). |
| 🏠 **Residential Exit Builder** | Scrapes public proxy sources, screens out hosting ASNs with `ip-api.com`, checks that exits load the real sign-up page, and writes `residential.txt`. |
| 🎯 **One Fresh Exit Per Account** | Each new account uses its own unused residential exit; exits pinned to saved accounts are skipped so accounts aren't linked. |
| 📬 **Mailbox IMAP Verification** | Reads confirmation codes directly from Gmail/IMAP, supports a single mailbox or multiple mailboxes, and rotates across live mailboxes. |
| 📧 **Plus-Address Aliases** | Renders aliases from a template such as `{user}+{tag}@{domain}`, so one Gmail inbox can receive codes for many accounts. |
| 🧑 **Human-Shaped Identities** | Generates realistic usernames and matching display names, strong mixed-character passwords, and adult birthdates instead of numbered bot handles. |
| 🖥️ **Browser Fingerprint Hygiene** | Keeps viewport/window/screen values coherent, removes `navigator.webdriver`, disables WebRTC leaks, and aligns the browser timezone with the exit IP. |
| 💾 **Automatic Saving** | Validates and stores each account under `sessions/`, appends credentials to `credentials.txt`, and writes sessionids to `.ig-sessionid`. |
| 📊 **Sanitized JSON Summary** | Optional `--output-json` writes a clean summary of created/failed accounts without passwords or sessionids. |
| ⛔ **No Blind Retries** | A submitted signup is never retried automatically, preventing duplicate accounts after a timeout. |

---

## 📋 Requirements

- Python **3.10 or newer**
- **Playwright** with **Firefox** installed
- An IMAP-enabled mailbox (for example a Gmail account with an app password)
- A residential proxy list (`residential.txt`), one exit per account
- Network access to `instagram.com` and `imap.gmail.com` (or your configured IMAP host)

> Direct mode (`--direct`) exists for local testing, but every account would share this host's IP. Instagram can link accounts that share an exit; residential exits are the intended path.

---

## 🚀 Install

```bash
git clone https://github.com/0x5ury4a/Instagram-Mass-Sign-Up-tool.git InstaSignupV2
cd InstaSignupV2

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
playwright install firefox
```

On a fresh Linux machine that may be missing browser libraries:

```bash
playwright install --with-deps firefox
```

Run the CLI with the virtual environment active:

```bash
python3 instasignup.py --help
# or directly:
.venv/bin/python instasignup.py --help
```

---

## ⚡ Quick Start

### 1. Configure a mailbox

Copy the example environment file and protect it:

```bash
cp .env.example .env
chmod 600 .env
```

Set the IMAP settings in `config.yml`:

```yaml
signup_email_domain: "gmail.com"
signup_email_template: "{user}+{tag}@{domain}"
signup_imap_host: "imap.gmail.com"
signup_imap_port: 993
signup_imap_user: "yourname@gmail.com"
signup_imap_folder: INBOX
```

Put the mailbox **app password** in `.env` (never in `config.yml`):

```env
IG_SIGNUP_IMAP_PASSWORD=your-google-app-password
```

For several mailboxes, use repeated `IG_SIGNUP_IMAP_ACCOUNTS` lines instead:

```env
IG_SIGNUP_IMAP_ACCOUNTS=one@gmail.com:app password one
IG_SIGNUP_IMAP_ACCOUNTS=two@gmail.com:app password two
```

- Use a Gmail **app password**, not your normal Google password.
- The password is everything after the first colon, so spaces are allowed.
- Accounts rotate across mailboxes. A mailbox Instagram rate-limits for signup codes is retired and the attempt falls back to another live mailbox.

### 2. Build a residential exit list

```bash
python3 instasignup.py --refresh-proxies --residential
```

This scrapes public proxy sources, removes hosting/datacenter exits, keeps exits that actually load `https://www.instagram.com/accounts/emailsignup/` with a browser user agent, and writes the survivors to `residential.txt` (or `signup_proxy_file` from `config.yml`).

```bash
# Use your own candidate list instead of public sources
python3 instasignup.py --refresh-proxies --residential --proxy-file candidates.txt
```

> This screening is intentionally strict and can take several minutes. Public residential exits are scarce and short-lived; run the refresh again when `residential.txt` is empty.

### 3. Create accounts

```bash
# Create one account using the first unused exit in residential.txt
python3 instasignup.py --batch-signup --signup-count 1 \
  --signup-proxy-file residential.txt

# Create three accounts and write a summary
python3 instasignup.py --batch-signup --signup-count 3 \
  --signup-proxy-file residential.txt \
  --output-json signup-summary.json

# Watch the browser for debugging
python3 instasignup.py --batch-signup --signup-count 1 \
  --signup-proxy-file residential.txt --signup-visible
```

Each created account is saved in three places:

1. `sessions/` — per-account session, metadata, and device profile, validated against Instagram.
2. `.ig-sessionid` — sessionid lines (or the path passed to `--sessionid-file`).
3. `credentials.txt` — `username:password` lines with `0600` permissions (or `--credentials-file`).

The sessionid and credentials files use the same format as **InstaReporter V2**, so you can move them into the reporter repository and import/login the accounts there.

---

## 🎛️ Command-Line Options

| Flag | Description |
| --- | --- |
| `--batch-signup` | Create accounts through the web sign-up form and exit. |
| `--signup-count N` | Number of accounts to create, `1–25` (default 1). |
| `--signup-email-domain DOMAIN` | Mailbox domain for alias generation (overrides `signup_email_domain`). |
| `--signup-proxy-file PATH` | Residential exit list for signup, one `scheme://host:port` per line. One fresh exit is used per account. |
| `--signup-delay SECONDS` | Jittered pause between accounts (default from `config.yml`, 120 seconds). |
| `--signup-timeout SECONDS` | How long to wait for a confirmation email; minimum 30, default 300. |
| `--signup-visible` | Show the Playwright Firefox window instead of running headless. |
| `--sessionid-file PATH` | Write created sessionids to PATH (default `.ig-sessionid`). |
| `--credentials-file PATH` | Append created `username:password` lines to PATH (default `credentials.txt`). |
| `--direct` | Run without proxies. Every account shares this host's IP. |
| `--output-json PATH` | Write a sanitized JSON summary of the batch. |
| `--refresh-proxies` | Scrape and validate a fresh public proxy pool, then exit. |
| `--residential` | With `--refresh-proxies`, keep only non-hosting exits that render Instagram's sign-up page and write them to `signup_proxy_file`. |
| `--proxy-file PATH` | Candidate proxy list for `--refresh-proxies --residential` instead of public sources. |

Run `python3 instasignup.py --help` for the complete list and validation rules.

---

## 🧠 How Signup Works

1. **Identity generation** — creates a person-shaped username and matching display name, a 14-character password containing upper/lower/digit/symbol characters, an adult birthdate, and a plus-addressed mailbox alias from `signup_email_template`.
2. **Exit selection** — draws one unused residential exit for the account, skipping hosts pinned to already-saved accounts or listed in `proxy_exclude`.
3. **Browser launch** — Playwright Firefox opens the sign-up page through that exit, with coherent screen/viewport geometry, hidden automation markers, disabled WebRTC leaks, and a timezone matching the exit IP when the lookup is available.
4. **Form submission** — fills the identity, waits for Instagram's inline username check, and submits the form.
5. **Confirmation code** — searches the IMAP mailbox for Instagram mail addressed to the alias and submits the code verbatim.
6. **Session validation** — imports the resulting session through the same pinned exit, saves it under `sessions/`, appends credentials/sessionid, and reports the result.

### Mailbox throttling and retry behavior

- Instagram rate-limits signups **per mailbox**. If Instagram rejects a confirmation code it just emailed to a mailbox, that mailbox is retired for the run and the attempt continues on the next live mailbox. No account was created in that case, so retrying is safe.
- A **submitted signup is never retried automatically**. A timeout or browser error may happen after Instagram already created the account; retrying would create a duplicate.
- If Instagram created the account but the session could not be captured, the `username:password` pair is still appended to `credentials.txt` for manual login or confirmation.
- Every configured mailbox being rate-limited ends the batch cleanly and reports the remaining accounts as not attempted.

### Identity and pacing defaults

- Usernames default to digit-free, human-shaped handles (for example `lucia.medina`), and display names match the name pair. Setting `signup_username_prefix` switches to numbered handles, which look more automated.
- `signup_delay` defaults to 120 seconds, with ±20% jitter, because signup is a stronger automation signal than routine activity.
- `signup_code_timeout` accepts at least 30 seconds. Confirmation e-mails can arrive late; use `--signup-visible` and a larger timeout when debugging.

---

## ⚙️ Configuration

Edit `config.yml`. Relative paths resolve against the repository root.

| Key | Description |
| --- | --- |
| `session_file`, `accounts_dir` | Session storage paths; accounts are saved under `sessions/`. |
| `credentials_file` | Credentials output path (default `credentials.txt`, mode `0600`). |
| `signup_email_domain` | Mailbox domain for signup aliases. |
| `signup_email_template` | Alias template with `{user}`, `{tag}`, and `{domain}`. |
| `signup_imap_host`, `signup_imap_port`, `signup_imap_folder` | IMAP server and folder for confirmation mail. |
| `signup_imap_user` | Single mailbox address; its password comes from `IG_SIGNUP_IMAP_PASSWORD`. |
| `signup_proxy_file` | Residential exit list (default `residential.txt`). |
| `signup_headless` | Run the browser headless (`true` by default). |
| `signup_code_timeout` | Seconds to wait for the confirmation email (minimum 30). |
| `signup_delay` | Pause between accounts in seconds. |
| `signup_username_prefix` | Empty for human-shaped handles; set a prefix only for numbered test handles. |
| `use_proxy`, `proxy`, `proxy_exclude`, `proxy_residential_only` | Proxy pool behavior for session validation. |
| `align_device_to_exit` | Match the session device timezone/country to the exit IP. |
| `request_delay`, `session_proxy_retries`, `login_proxy_attempts`, `login_timeout` | Validation/session timing and retry settings. |

Environment variables:

- `IG_SIGNUP_IMAP_PASSWORD` — single-mailbox IMAP app password
- `IG_SIGNUP_IMAP_ACCOUNTS` — one or more `user:password` mailbox entries (repeated lines or a file path)
- `IG_DEBUG=1` — enable raw `instagrapi` debug logging

> **Keep secrets out of Git.** `.gitignore` excludes `.env`, `.ig-sessionid`, `credentials.txt`, `residential.txt`, `sessions/`, and local proxy lists. Never paste mailbox passwords, generated account passwords, or sessionid values into issues or chat.

---

## 🛡️ Security & Operational Notes

- Mailbox app passwords grant access to the mailbox; keep `.env` at `0600` and never commit it.
- Generated account passwords are stored in `credentials.txt` so accounts can be logged in later; protect that file.
- Sessionid cookies are bearer credentials; `.ig-sessionid` and `sessions/` must stay private.
- Prefer your own trusted residential exits. Public proxies are untrusted and unreliable.
- Do not loop failed signups or hammer the same mailbox; respect cooldowns and rate limits.
- Use `--output-json` for summaries; it deliberately excludes passwords and sessionids.

---

## ⚠️ Disclaimer

> **Educational purposes only.** This software is intended for learning, testing, and authorized research. Use it only on mailboxes, networks, and environments you control or have permission to use, and only where automated account creation is permitted by law and platform terms. Misuse may violate Instagram's Terms of Use and applicable laws. The authors and contributors are not responsible for any misuse, account suspension, or legal consequences resulting from use of this project.

---

## 📄 License

MIT License — see [`LICENSE`](LICENSE).
