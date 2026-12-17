---
name: secret-scan
description: Scan the workspace and staged git diff for hardcoded API keys, tokens, private keys, and unignored .env files before committing.
---

# Secret Scan

Run the bundled scanner on the current repository:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/secret_scan.py" .
```

1. Report any findings with file path, line number, and matched rule name (never print raw secret values in full—redact middle characters).
2. Check if `.env` or credential files are tracked by `git ls-files`.
3. Recommend remediation: move secrets to `.env`, add to `.gitignore`, and rotate any exposed credentials.
