#!/usr/bin/env python3
"""Standalone repository secret & bloat scanner for Context-Shield."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hooks" / "scripts"))
from common import find_secrets, is_sensitive_path  # noqa: E402

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}


def scan_repo(root: Path) -> int:
    findings = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))
            sens = is_sensitive_path(rel)
            if sens:
                print(f"[SENSITIVE_PATH] {rel}: {sens}")
                findings += 1
                continue
            try:
                if fpath.stat().st_size > 512 * 1024:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                hits = find_secrets(line)
                if hits:
                    print(f"[SECRET] {rel}:{idx} -> {', '.join(hits)}")
                    findings += 1
    if findings == 0:
        print("context-shield: clean (0 secret findings).")
    return 1 if findings > 0 else 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    raise SystemExit(scan_repo(target.resolve()))
