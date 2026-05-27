# Тесты платформенного контекста выполнения команд.
from __future__ import annotations

import subprocess

from securitm_audit_agent.platform.context import AuditContext


def test_run_cmd_returns_timeout_result(monkeypatch) -> None:
    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=1, output="partial")

    monkeypatch.setattr(subprocess, "run", _raise_timeout)

    ctx = AuditContext(agent_version="test", command_timeout=1)
    result = ctx.run_cmd(["slow-command"])

    assert result.returncode == 124
    assert "Command timed out after 1s" in result.stderr
    assert result.stdout == "partial"


def test_run_cmd_limits_output(monkeypatch) -> None:
    completed = subprocess.CompletedProcess(
        args=["cmd"],
        returncode=0,
        stdout="abcdef",
        stderr="",
    )
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: completed)

    ctx = AuditContext(agent_version="test", command_output_limit=3)
    result = ctx.run_cmd(["cmd"])

    assert result.stdout == "abc\n...(truncated)"
