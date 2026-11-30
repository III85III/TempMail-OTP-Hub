# MailPulse (TempMail-OTP-Hub / Pool-Gen)

> **Self-hosted disposable email generator, temporary mail client, and live OTP & verification link receiver in pure Go — featuring 18+ domains (`catchmail.io`, `GuerrillaMail`, `TempMail.io`, `Mail.tm`), frosted-glass animated web UI, custom prefixes, auto-fallback, and concurrent batch generation.**

[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20Stdlib)-brightgreen?style=flat-square)](#)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-blue?style=flat-square)](#)
[![Release](https://img.shields.io/github/v/release/III85III/TempMail-OTP-Hub?style=flat-square)](https://github.com/III85III/TempMail-OTP-Hub/releases/latest)

---

## Highlights

- **Multi-Provider Disposable Email & Domain Selector:** Generate instant temporary emails across `catchmail.io`, `GuerrillaMail` (`sharklasers.com`, `guerrillamail.com`, `grr.la`, `spam4.me`, `pokemail.net`, and more), `TempMail.io` (live public domains), and `Mail.tm`.
- **Automatic OTP & Verification Link Extraction:** Smart regex & HTML-sanitizing engine extracts 4–8 digit verification codes (including dashed codes like `123-456` and keyword-anchored OTPs) and activation/magic links from plain-text and HTML emails.
- **Live Provider Health Monitor & Auto-Fallback:** Built-in `/api/health` status bar checks latency and availability of every mail provider, with optional automatic failover during batch generation.
- **Instant Alerts & Auto-Copy OTP:** Optional Web Audio chime, browser desktop notifications, and automatic clipboard copy when a new verification code arrives.
- **Custom Prefix & Batch Account Pool:** Set any custom username prefix, generate multiple accounts concurrently, search/filter saved accounts, and export as `.txt` or `.json`.
- **Animated Frosted-Glass Web Dashboard:** Calm dark UI with live ambient animations, sandboxed HTML email preview, and zero external dependencies (100% Go standard library).

---

## Quick Start

### Option 1: Download Pre-Built Release (Windows — No Go Required)
1. Download **`MailPulse-Pool-Gen-windows-amd64.zip`** from the [Latest Release](https://github.com/III85III/TempMail-OTP-Hub/releases/latest).
2. Extract the `.zip` archive to any folder.
3. Double-click **`run_pool_gen.bat`** (or run `pool-gen.exe`).
4. Your browser opens automatically at **`http://127.0.0.1:8585`**.

### Option 2: Build & Run from Source (Windows / Linux / macOS)
Requires [Go 1.22+](https://golang.org/dl/):
```bash
git clone https://github.com/III85III/TempMail-OTP-Hub.git
cd TempMail-OTP-Hub

# Run directly
go run .

# Or build binary
go build -o pool-gen.exe .   # Windows
go build -o pool-gen .       # Linux / macOS
```

---

## CLI Options

```text
Usage of pool-gen:
  -port int
        Port to listen on (default 8585)
  -creds string
        Path to accounts credentials file (default "accounts_credentials.txt")
  -open-browser
        Open dashboard in browser on startup (default true)
```

---

## REST API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/domains` | `GET` | List available domains across all supported providers. |
| `/api/health` | `GET` | Check live availability and latency of each provider. |
| `/api/accounts` | `GET` | List saved local accounts. |
| `/api/accounts?email=...` | `DELETE` | Remove a single saved account (`?all=1` clears all). |
| `/api/new-email?domain=...&provider=...&prefix=...` | `POST` | Generate one disposable email address. |
| `/api/messages?email=...&password=...` | `GET` | Fetch inbox messages, latest OTP, and verification link. |
| `/api/start-batch?count=N&domain=...&provider=...&prefix=...&fallback=1` | `POST` | Start concurrent batch account generation. |
| `/api/stop-batch` | `POST` | Cancel active batch generation. |
| `/api/batch-status` | `GET` | Query live batch progress, successes, and errors. |

---

## Security & Privacy Notice

- Intended for software testing, QA registration flows, development, and temporary inbox management.
- **Never commit `accounts_credentials.txt`** to public version control; it is excluded by `.gitignore`.
- Runs 100% locally with zero telemetry or tracking.

---

## License

Distributed under the [MIT License](LICENSE).
Built by [III85III](https://github.com/III85III).
