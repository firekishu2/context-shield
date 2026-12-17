"""Shared rules and detectors for Context-Shield hooks."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable

MAX_READ_BYTES = int(os.environ.get("CONTEXT_SHIELD_MAX_READ_BYTES", str(250 * 1024)))

SENSITIVE_PATH_PATTERNS = [
    re.compile(r"(?:^|/)\.env(?:\..+)?$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.ssh(?:/|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)\.aws(?:/|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)\.gnupg(?:/|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore)$", re.IGNORECASE),
    re.compile(r"(?:^|/).*(?:credentials|secrets?|service[-_]?account).*\.json$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.npmrc$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.pypirc$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.netrc$", re.IGNORECASE),
]

ALLOWED_ENV_EXAMPLES = (".env.example", ".env.sample", ".env.template")

BLOAT_PATH_PATTERNS = [
    re.compile(r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|poetry\.lock|composer\.lock)$", re.IGNORECASE),
    re.compile(r"\.min\.(?:js|css)$", re.IGNORECASE),
    re.compile(r"(?:^|/)(?:node_modules|\.git/objects|dist|build|\.next|\.nuxt)/", re.IGNORECASE),
    re.compile(r"\.map$", re.IGNORECASE),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("OpenAI / Anthropic API Key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----")),
    ("Generic Secret Assignment", re.compile(r"(?i)\b(?:api_key|secret_key|access_token|auth_token|private_key|client_secret)\s*[:=]\s*['\"][A-Za-z0-9/+=._-]{20,}['\"]")),
]


def normalize_path(raw: str) -> str:
    return raw.replace("\\", "/").strip()


def is_sensitive_path(path_str: str) -> str | None:
    p = normalize_path(path_str)
    if not p:
        return None
    base = os.path.basename(p).lower()
    if base in ALLOWED_ENV_EXAMPLES:
        return None
    for pat in SENSITIVE_PATH_PATTERNS:
        if pat.search(p):
            return f"Blocked sensitive credential/key path: {path_str}"
    return None


def is_bloated_path(path_str: str, check_size: bool = True) -> str | None:
    p = normalize_path(path_str)
    if not p:
        return None
    for pat in BLOAT_PATH_PATTERNS:
        if pat.search(p):
            return f"Blocked token-bloating file/directory ({path_str}). Use targeted grep or line ranges if needed."
    if check_size:
        try:
            fp = Path(path_str)
            if fp.is_file() and fp.stat().st_size > MAX_READ_BYTES:
                kb = fp.stat().st_size // 1024
                return f"Blocked large file ({path_str}, {kb} KB > {MAX_READ_BYTES // 1024} KB limit). Read specific line ranges (offset/limit) or use Grep."
        except OSError:
            pass
    return None


def find_secrets(text: str) -> list[str]:
    if not text:
        return []
    hits: list[str] = []
    for label, pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return hits


def extract_paths_from_tool_input(tool_input: dict) -> Iterable[str]:
    for key in ("file_path", "path", "target_file", "notebook_path"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            yield val.strip()
