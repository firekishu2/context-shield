#!/usr/bin/env python3
"""PreToolUse hook for Read/Grep/Glob: blocks secret files and token-bloating reads."""

from __future__ import annotations

import json
import sys

from common import extract_paths_from_tool_input, is_bloated_path, is_sensitive_path


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}

    has_slice = (
        tool_name == "Read"
        and (tool_input.get("limit") is not None or tool_input.get("offset") is not None)
    )

    for path in extract_paths_from_tool_input(tool_input):
        reason = is_sensitive_path(path)
        if reason:
            print(f"[context-shield:secret-gate] {reason}", file=sys.stderr)
            return 2

        bloat = is_bloated_path(path, check_size=not has_slice)
        if bloat:
            print(f"[context-shield:token-guard] {bloat}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
