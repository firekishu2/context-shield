# Context-Shield (`Token-Guard` + `Secret-Gate`)

A zero-dependency security and context-hygiene plugin for **Claude Code** that combines two essential protections into one lightweight package:

1. **Secret-Gate** — Prevents Claude Code from reading `.env` / private key / credential files into context and blocks hardcoded API keys, tokens, or private keys from being written or committed.
2. **Token-Guard** — Prevents context bloat by blocking full reads of lockfiles, minified bundles, `node_modules/`, and oversized files (>250 KB without line slices), and breaks repetitive tool-failure loops after 3 consecutive identical failures.

---

## Features

| Guard | Hook Event | Target Tools | What It Does |
| --- | --- | --- | --- |
| **Secret Read Guard** | `PreToolUse` | `Read`, `Grep`, `Glob` | Blocks `.env*` (allows `.env.example`/`.sample`/`.template`), `*.pem`, `*.key`, `id_rsa`, `.ssh/`, `.aws/`, `*credentials*.json`, `.npmrc`, `.pypirc` |
| **Token Bloat Guard** | `PreToolUse` | `Read`, `Grep`, `Glob` | Blocks lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`), `*.min.js`, `*.min.css`, `*.map`, `node_modules/`, `dist/`, and files >250 KB unless `offset`/`limit` is passed |
| **Secret Write & Commit Guard** | `PreToolUse` | `Write`, `Edit`, `MultiEdit`, `Bash` | Scans payloads and `git diff --cached` (on `git commit`) for AWS, GitHub, OpenAI/Anthropic, Stripe, Slack, Google API keys, and private key blocks |
| **Loop Breaker** | `PostToolUse` | `*` | Detects 3 consecutive identical tool failures in a session and injects a `systemMessage` instructing Claude to stop looping and change strategy |

### Included Skills
- `/secret-scan` — Runs `scripts/secret_scan.py` across the workspace to find leaked credentials or tracked sensitive files.
- `/context-audit` — Audits large files, `.gitignore`, and `.claudeignore` coverage to keep token usage lean.

---

## Installation (Claude Code)

Add this repository as a marketplace and install the plugin:

```bash
claude plugin marketplace add firekishu2/context-shield
claude plugin install context-shield@context-shield
```

Or inside an active Claude Code session:

```text
/plugin marketplace add firekishu2/context-shield
/plugin install context-shield@context-shield
```

---

## Configuration

Optional environment variables:

- `CONTEXT_SHIELD_MAX_READ_BYTES` — Maximum un-sliced `Read` size in bytes (default: `256000` / 250 KB).
- `CONTEXT_SHIELD_LOOP_THRESHOLD` — Consecutive identical tool failures before triggering the loop breaker (default: `3`).

---

## Running Tests & Standalone Scanner

Requires only Python 3.10+ (standard library only, zero external packages):

```bash
python3 -m unittest discover -s tests -v
python3 scripts/secret_scan.py .
```

---

## License

MIT
