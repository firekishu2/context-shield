#!/usr/bin/env python3
"""PostToolUse hook: detects repetitive tool-failure loops and warns the agent."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

LOOP_THRESHOLD = int(os.environ.get("CONTEXT_SHIELD_LOOP_THRESHOLD", "3"))


def _state_file(session_id: str) -> Path:
    safe_id = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"context-shield-loop-{safe_id}.json"


def _is_error(payload: dict) -> bool:
    resp = payload.get("tool_response")
    if isinstance(resp, dict):
        if resp.get("isError") or resp.get("is_error") or resp.get("error"):
            return True
        exit_code = resp.get("exitCode") or resp.get("exit_code") or resp.get("returncode")
        if isinstance(exit_code, int) and exit_code != 0:
            return True
    return False


def _signature(payload: dict) -> str:
    tool = payload.get("tool_name", "")
    inp = payload.get("tool_input") or {}
    key_part = inp.get("file_path") or inp.get("path") or inp.get("command") or ""
    raw = f"{tool}:{key_part[:160]}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    session_id = str(payload.get("session_id") or "default")
    sf = _state_file(session_id)

    try:
        state = json.loads(sf.read_text()) if sf.exists() else {}
    except Exception:
        state = {}

    if not _is_error(payload):
        state = {"last_sig": "", "streak": 0}
        try:
            sf.write_text(json.dumps(state))
        except OSError:
            pass
        return 0

    sig = _signature(payload)
    if state.get("last_sig") == sig:
        streak = int(state.get("streak", 1)) + 1
    else:
        streak = 1

    state = {"last_sig": sig, "streak": streak}
    try:
        sf.write_text(json.dumps(state))
    except OSError:
        pass

    if streak >= LOOP_THRESHOLD:
        tool = payload.get("tool_name", "tool")
        msg = (
            f"[context-shield:token-guard] Loop breaker triggered: `{tool}` failed "
            f"{streak} times in a row with the same target. Stop repeating this call, "
            "re-read the error output, and try a different approach."
        )
        print(json.dumps({"systemMessage": msg}))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
