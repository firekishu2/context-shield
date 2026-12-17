"""Unit tests for Context-Shield hooks."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "hooks" / "scripts"


def _run_hook(script: str, payload: dict) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )


class TestContextShieldHooks(unittest.TestCase):
    def test_blocks_env_read(self) -> None:
        res = _run_hook("secret_and_bloat_guard.py", {"tool_name": "Read", "tool_input": {"file_path": "/app/.env"}})
        self.assertEqual(res.returncode, 2)
        self.assertIn("secret-gate", res.stderr)

    def test_allows_env_example_read(self) -> None:
        res = _run_hook("secret_and_bloat_guard.py", {"tool_name": "Read", "tool_input": {"file_path": "/app/.env.example"}})
        self.assertEqual(res.returncode, 0)

    def test_blocks_lockfile_read(self) -> None:
        res = _run_hook("secret_and_bloat_guard.py", {"tool_name": "Read", "tool_input": {"file_path": "/app/package-lock.json"}})
        self.assertEqual(res.returncode, 2)
        self.assertIn("token-guard", res.stderr)

    def test_blocks_large_file_without_slice_and_allows_slice(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
            tmp.write("x" * (260 * 1024))
            p = tmp.name
        try:
            blocked = _run_hook("secret_and_bloat_guard.py", {"tool_name": "Read", "tool_input": {"file_path": p}})
            self.assertEqual(blocked.returncode, 2)
            allowed = _run_hook("secret_and_bloat_guard.py", {"tool_name": "Read", "tool_input": {"file_path": p, "offset": 1, "limit": 50}})
            self.assertEqual(allowed.returncode, 0)
        finally:
            Path(p).unlink(missing_ok=True)

    def test_blocks_hardcoded_secret_write(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        res = _run_hook("secret_write_guard.py", {"tool_name": "Write", "tool_input": {"file_path": "cfg.py", "content": f'KEY = "{fake_aws}"'}})
        self.assertEqual(res.returncode, 2)
        self.assertIn("AWS Access Key ID", res.stderr)

    def test_allows_clean_write(self) -> None:
        res = _run_hook("secret_write_guard.py", {"tool_name": "Write", "tool_input": {"file_path": "app.py", "content": "print('hello')\n"}})
        self.assertEqual(res.returncode, 0)

    def test_loop_breaker_triggers_after_three_failures(self) -> None:
        sid = "test-loop-session-1"
        payload = {
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": {"command": "pytest"},
            "tool_response": {"isError": True},
        }
        r1 = _run_hook("loop_breaker.py", payload)
        r2 = _run_hook("loop_breaker.py", payload)
        r3 = _run_hook("loop_breaker.py", payload)
        self.assertEqual(r1.stdout.strip(), "")
        self.assertEqual(r2.stdout.strip(), "")
        out = json.loads(r3.stdout)
        self.assertIn("Loop breaker triggered", out["systemMessage"])


if __name__ == "__main__":
    unittest.main()
