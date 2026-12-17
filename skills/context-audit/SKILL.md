---
name: context-audit
description: Audit a repository for token-bloating files (lockfiles, minified bundles, huge assets), missing .gitignore/.claudeignore entries, and context hygiene improvements.
---

# Context Audit

Run a fast context-hygiene audit on the current workspace:

1. Find files larger than 250 KB (excluding `.git/` and `node_modules/`) and list the top 15 largest files.
2. Check whether `.gitignore` and `.claudeignore` exist and whether common bloat directories (`dist/`, `build/`, `.next/`, `coverage/`, `*.min.js`, `*.map`) are ignored.
3. Recommend concise `.claudeignore` additions and `CLAUDE.md` reading rules so Claude Code stays fast and avoids context bloat.
