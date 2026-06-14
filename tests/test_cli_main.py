# CLI subprocess smoke tests for production-facing behavior.
from __future__ import annotations

import os
import subprocess
import sys


def test_dry_run_fails_for_unknown_check_id(tmp_path) -> None:
    config_path = tmp_path / "audit.yml"
    config_path.write_text(
        """
audit:
  checks:
    builtin: true
    enabled:
      - missing_check
securitm:
  enabled: false
""",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [sys.executable, "-m", "securitm_audit_agent", "-c", str(config_path), "--dry-run"],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    assert completed.returncode == 2
    assert "Unknown check_id" in completed.stderr


def test_api_sync_failure_can_fail_process(tmp_path) -> None:
    config_path = tmp_path / "audit.yml"
    report_path = tmp_path / "report.json"
    fallback_path = tmp_path / "fallback.json"
    config_path.write_text(
        f"""
audit:
  checks:
    builtin: true
    enabled:
      - ssh_root_login
  output:
    json: "{report_path}"
securitm:
  enabled: true
  base_url: "http://127.0.0.1:9"
  token_env: "SECURITM_TEST_TOKEN"
  verify_ssl: true
  timeout: 0.2
  retries: 0
  fail_on_sync_error: true
  assets:
    asset_type_slug: "computer-test"
    import_template: "Template"
    import_name_field: "Название"
    import_fields:
      Название: "{{hostname}}"
  tasks:
    fallback_output_json: "{fallback_path}"
""",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["SECURITM_TEST_TOKEN"] = "token"

    completed = subprocess.run(
        [sys.executable, "-m", "securitm_audit_agent", "-c", str(config_path), "--no-api"],
        check=False,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert completed.returncode == 0

    completed = subprocess.run(
        [sys.executable, "-m", "securitm_audit_agent", "-c", str(config_path)],
        check=False,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    assert completed.returncode == 1
    assert "Failed to sync asset with SecurITM" in completed.stderr
