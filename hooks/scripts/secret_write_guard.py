#!/usr/bin/env python3
"""PreToolUse hook for Write/Edit/MultiEdit/Bash: blocks hardcoded secrets & staged secret commits."""

from __future__ import annotations

import json
import re
import subprocess
import sys

from common import extract_paths_from_tool_input, find_secrets, is_sensitive_path


def _extract_write_text(tool_input: dict) -> str:
    parts: list[str] = []
    for key in ("content", "new_string", "command"):
        val = tool_input.get(key)
        if isinstance(val, str):
            parts.append(val)
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict) and isinstance(item.get("new_string"), str):
                parts.append(item["new_string"])
    return "\n".join(parts)


def _check_staged_diff() -> list[str]:
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "-U0"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return []
        added_lines = [
            line[1:]
            for line in res.stdout.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        ]
        return find_secrets("\n".join(added_lines))
    except Exception:
        return []


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}

    for path in extract_paths_from_tool_input(tool_input):
        reason = is_sensitive_path(path)
        if reason:
            print(f"[context-shield:secret-gate] {reason}", file=sys.stderr)
            return 2

    text = _extract_write_text(tool_input)
    hits = find_secrets(text)
    if hits:
        joined = ", ".join(dict.fromkeys(hits))
        print(
            f"[context-shield:secret-gate] Blocked {tool_name}: detected potential secret ({joined}). "
            "Use environment variables or .env (gitignored) instead of hardcoding credentials.",
            file=sys.stderr,
        )
        return 2

    if tool_name == "Bash":
        cmd = tool_input.get("command") or ""
        if re.search(r"\bgit\s+commit\b", cmd):
            staged_hits = _check_staged_diff()
            if staged_hits:
                joined = ", ".join(dict.fromkeys(staged_hits))
                print(
                    f"[context-shield:secret-gate] Blocked `git commit`: staged diff contains potential secret ({joined}). "
                    "Unstage and rotate the credential before committing.",
                    file=sys.stderr,
                )
                return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
