# Контекст доступа к данным хоста для проверок.
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, Optional

from securitm_audit_agent.platform.facts import (
    get_fqdn,
    get_hostname,
    get_os_release,
    get_primary_ip,
)


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str


class AuditContext:
    def __init__(
        self,
        agent_version: str,
        command_timeout: int | float | None = 30,
        command_output_limit: int | None = 200_000,
    ) -> None:
        self.agent_version = agent_version
        self.command_timeout = command_timeout
        self.command_output_limit = command_output_limit
        self._host_facts = self._collect_host_facts()

    @property
    def host_facts(self) -> Dict[str, Any]:
        # Возвращаем копию, чтобы факты нельзя было случайно изменить снаружи.
        return dict(self._host_facts)

    def read_file(self, path: str) -> Optional[str]:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                return handle.read()
        except (FileNotFoundError, PermissionError):
            return None

    def stat(self, path: str) -> Optional[os.stat_result]:
        try:
            return os.stat(path)
        except (FileNotFoundError, PermissionError):
            return None

    def list_dir(self, path: str) -> Optional[list[str]]:
        try:
            return sorted(os.listdir(path))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return None

    def run_cmd(
        self,
        args: list[str],
        timeout: int | float | None = None,
        output_limit: int | None = None,
    ) -> CommandResult:
        # Унифицированный запуск команд с захватом stdout/stderr.
        effective_timeout = self.command_timeout if timeout is None else timeout
        effective_output_limit = self.command_output_limit if output_limit is None else output_limit
        try:
            completed = subprocess.run(
                args,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=effective_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            return CommandResult(
                args=args,
                returncode=124,
                stdout=self._limit_output(stdout, effective_output_limit),
                stderr=self._limit_output(
                    f"Command timed out after {effective_timeout}s\n{stderr}",
                    effective_output_limit,
                ),
            )
        return CommandResult(
            args=args,
            returncode=completed.returncode,
            stdout=self._limit_output(completed.stdout or "", effective_output_limit),
            stderr=self._limit_output(completed.stderr or "", effective_output_limit),
        )

    def _limit_output(self, value: str, limit: int | None) -> str:
        if limit is None or limit <= 0 or len(value) <= limit:
            return value
        return value[:limit] + "\n...(truncated)"

    def _collect_host_facts(self) -> Dict[str, Any]:
        # Сбор базовых сведений о хосте для отчета.
        hostname = get_hostname()
        fqdn = get_fqdn()
        ip_address = get_primary_ip(self.run_cmd)
        os_release = get_os_release(self.read_file)
        return {
            "hostname": hostname,
            "fqdn": fqdn,
            "ip": ip_address,
            "os_release": os_release,
        }
