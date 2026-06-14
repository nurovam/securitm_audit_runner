# Тесты CLI-хелперов для синхронизации задач.
from __future__ import annotations

import json
import logging
import stat
from types import SimpleNamespace

from securitm_audit_agent.cli import (
    _build_asset_blocked_tasks,
    _build_task_payload,
    _render_fields,
    _sync_fail_tasks,
    _write_unsynced_tasks,
)
from securitm_audit_agent.core import Status


class FakeTaskClient:
    def __init__(self, created: bool) -> None:
        self.created = created
        self.payloads = []
        self.deduplicate = []
        self.rate_limit_retries = []
        self.rate_limit_backoff = []

    def create_task_if_missing(
        self,
        payload,
        deduplicate=True,
        rate_limit_retries=0,
        rate_limit_backoff=30.0,
        local_lock_dir=None,
    ):
        self.payloads.append(payload)
        self.deduplicate.append(deduplicate)
        self.rate_limit_retries.append(rate_limit_retries)
        self.rate_limit_backoff.append(rate_limit_backoff)
        return {"uuid": "task-1"}, self.created


def test_sync_fail_tasks_logs_created_task(caplog) -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_created",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            )
        ]
    )
    client = FakeTaskClient(created=True)

    with caplog.at_level(logging.INFO):
        _sync_fail_tasks(client, report, {"author_name": "agent"}, {"hostname": "host"}, "asset-1")

    assert "Created task for check_created" in caplog.text
    assert len(client.payloads) == 1
    assert client.deduplicate == [True]


def test_sync_fail_tasks_can_skip_deduplication() -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_created",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            )
        ]
    )
    client = FakeTaskClient(created=True)

    _sync_fail_tasks(
        client,
        report,
        {"author_name": "agent", "deduplicate": False},
        {"hostname": "host"},
        "asset-1",
    )

    assert client.deduplicate == [False]


def test_sync_fail_tasks_logs_existing_task_without_false_success(caplog) -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_existing",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            )
        ]
    )
    client = FakeTaskClient(created=False)

    with caplog.at_level(logging.INFO):
        _sync_fail_tasks(client, report, {"author_name": "agent"}, {"hostname": "host"}, "asset-1")

    assert "Task for check_existing already exists and is still open; skipping duplicate creation" in caplog.text
    assert "Created task for check_existing" not in caplog.text
    assert len(client.payloads) == 1


class FailingTaskClient:
    def create_task_if_missing(
        self,
        payload,
        deduplicate=True,
        rate_limit_retries=0,
        rate_limit_backoff=30.0,
        local_lock_dir=None,
    ):
        raise RuntimeError("api failed")


def test_sync_fail_tasks_returns_unsynced_payloads_on_error(caplog) -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_failed",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            )
        ]
    )
    client = FailingTaskClient()

    with caplog.at_level(logging.ERROR):
        unsynced = _sync_fail_tasks(client, report, {"author_name": "agent"}, {"hostname": "host"}, "asset-1")

    assert len(unsynced) == 1
    assert unsynced[0]["check_id"] == "check_failed"
    assert unsynced[0]["payload"]["assets"] == ["asset-1"]
    assert "api failed" in unsynced[0]["error"]
    assert "Failed to sync task for check_failed" in caplog.text


def test_sync_fail_tasks_passes_rate_limit_settings() -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_failed",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            )
        ]
    )
    client = FakeTaskClient(created=True)

    _sync_fail_tasks(
        client,
        report,
        {
            "author_name": "agent",
            "deduplicate": False,
            "rate_limit_retries": 5,
            "rate_limit_backoff": 12,
        },
        {"hostname": "host"},
        "asset-1",
    )

    assert client.deduplicate == [False]
    assert client.rate_limit_retries == [5]
    assert client.rate_limit_backoff == [12.0]


def test_sync_fail_tasks_pauses_after_configured_request_batch(monkeypatch) -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id=f"check_failed_{index}",
                status=Status.FAIL,
                message=f"msg {index}",
                evidence=f"evidence {index}",
                remediation="fix",
                severity="high",
            )
            for index in range(3)
        ]
    )
    client = FakeTaskClient(created=True)
    sleeps = []

    monkeypatch.setattr("securitm_audit_agent.cli.time.sleep", sleeps.append)

    _sync_fail_tasks(
        client,
        report,
        {
            "author_name": "agent",
            "deduplicate": False,
            "request_batch_size": 2,
            "request_batch_pause": 7,
        },
        {"hostname": "host"},
        "asset-1",
    )

    assert len(client.payloads) == 3
    assert sleeps == [7.0]


def test_write_unsynced_tasks_writes_json_file(tmp_path) -> None:
    output_path = tmp_path / "tasks.json"
    tasks = [{"check_id": "check-1", "payload": {"name": "Task 1"}, "error": "boom"}]

    _write_unsynced_tasks(str(output_path), tasks)

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["tasks"][0]["check_id"] == "check-1"
    assert stat.S_IMODE(output_path.stat().st_mode) == 0o600


def test_build_asset_blocked_tasks_keeps_fail_payloads_without_creating_tasks() -> None:
    report = SimpleNamespace(
        results=[
            SimpleNamespace(
                check_id="check_failed",
                status=Status.FAIL,
                message="msg",
                evidence="evidence",
                remediation="fix",
                severity="high",
            ),
            SimpleNamespace(
                check_id="check_ok",
                status=Status.OK,
                message="ok",
                evidence=None,
                remediation="",
                severity="low",
            ),
        ]
    )

    blocked = _build_asset_blocked_tasks(
        report,
        {"author_name": "agent"},
        {"hostname": "host"},
        "asset sync failed",
    )

    assert len(blocked) == 1
    assert blocked[0]["reason"] == "asset_sync_failed"
    assert blocked[0]["error"] == "asset sync failed"
    assert "assets" not in blocked[0]["payload"]


def test_render_fields_keeps_unknown_placeholders() -> None:
    rendered = _render_fields(
        {"Название": "{hostname}", "Unknown": "{missing}"},
        {"hostname": "host-1"},
    )

    assert rendered == {"Название": "host-1", "Unknown": "{missing}"}


def test_task_payload_decodes_newlines_in_templates() -> None:
    result = SimpleNamespace(
        check_id="check_created",
        status=Status.FAIL,
        message="msg",
        evidence="evidence",
        remediation="fix",
        severity="high",
    )

    payload = _build_task_payload(
        result,
        {
            "author_name": "agent",
            "desc_template": "Host: {hostname}\\nUnknown: {missing}",
        },
        {"hostname": "host"},
        None,
    )

    assert payload["desc"] == "Host: host\nUnknown: {missing}"
