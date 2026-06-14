# Production Readiness Report

**Project:** SecurITM Audit Agent (`securitm-audit-agent`)  
**Version:** 0.2.0  
**Review date:** 2026-06-14  
**Reviewer role:** Senior Software Architect + Production Readiness Reviewer + QA Lead  
**Repository root:** `/home/amir/Projects/AuditAgent/audit_agent/securitm_audit_runner`

<div style="page-break-after: always;"></div>

## 1. Executive Summary

### 1.1 Краткий вывод

Проект представляет собой Python CLI-агент для локального аудита Linux-хоста, генерации JSON/PDF-отчётов и опциональной синхронизации `FAIL`-результатов в SecurITM как задач, привязанных к активу.

Локальный сценарий аудита без API подтверждён: CLI запускается, `dry-run` работает, полный `--no-api` smoke-run завершился успешно, `ruff`, `compileall`, `pip check` и все unit-тесты прошли.

Основной риск находится не в локальном выполнении проверок, а в production-эксплуатации с включённой записью в SecurITM: retry-стратегия неполная, дедупликация не атомарная, сбои интеграции не отражаются в exit code, конфигурация не валидируется схемой, а полноценный mock/live API сценарий не подтверждён.

### 1.2 Final readiness verdict

**Verdict: Not ready**

Уточнение: проект можно использовать для контролируемого локального аудита и генерации отчётов в режиме `--no-api` / с выключенным `securitm.enabled`. Для unattended production-режима с созданием активов и задач в SecurITM проект пока не готов.

### 1.3 Главные причины вердикта

1. SecurITM retry/backoff покрывает только часть API-сценариев; 429/5xx/read-timeout для asset lookup/import и task lookup не имеют полноценной обработки.
2. Поиск актива выгружает весь тип активов и фильтрует на клиенте, что плохо масштабируется и повышает риск rate limit.
3. Дедупликация задач построена как `GET before POST` и не защищает от дублей при параллельных запусках.
4. CLI возвращает успешный exit code при сбоях синхронизации SecurITM, если fallback-файл был записан или ошибка только залогирована.
5. Конфигурация загружается как произвольный `dict` без схемы, строгих типов и системной валидации.
6. Интеграционные тесты не поднимают полноценный mock HTTP API и не проверяют end-to-end сценарий CLI с включённым SecurITM.
7. Reports/fallback/debug-логи могут содержать host facts, evidence, имена пользователей, пути и payload задач без режима редактирования чувствительных данных.

---

## 2. Scope of Review

### 2.1 Что проверено

- Архитектура пакета, модульная структура и границы ответственности.
- CLI entrypoints: `python -m securitm_audit_agent` и `securitm-audit`.
- Конфигурационная модель: `configs/audit.yml.example`, `configs/audit.screencast.yml.example`, ignored local configs.
- Core execution: registry, runner, report model, status semantics.
- Platform layer: host facts, file/stat/list operations, command execution with timeout and output limit.
- Built-in checks and `met_rekom_linux` plugin.
- SecurITM API client and task/asset synchronization flow.
- JSON/PDF report generation implementation.
- Unit tests and CI workflow.
- Documentation: README, README.en, backlog, manual checks policy, changelog, contributing, screencast docs.
- Security-relevant patterns: token handling, TLS verify, debug logging, fallback/report files, hardcoded URLs/UUID/token patterns.

### 2.2 Что не подтверждено

- Live SecurITM API integration was **not checked**: no real token was used and no external SecurITM calls were made.
- Real cloud API behavior for `/api/v1/assets/get/{slug}`, `/api/v1/assets/import`, `/api/v2/tasks`, `/api/v2/tasks/create` is **not confirmed**.
- Actual production Linux baseline correctness against an official external standard is **not confirmed**; review is based on repository code and tests only.
- Coverage percentage is **not confirmed** because no coverage tool/config is present and coverage was not requested as a separate dependency install.
- Packaging install in a fresh clean venv was **not repeated** during this review because required dependencies were already present and tests/CLI passed in the current environment.

### 2.3 Commands executed

Detailed stdout/stderr is in Appendix A. Key results:

| Command | Result |
|---|---|
| `python --version` | Pass: Python 3.12.13 |
| `python -m pytest -q` | Pass: 45 passed |
| `python -m ruff check .` | Pass: All checks passed |
| `python -m compileall securitm_audit_agent` | Pass |
| `python -m pip check` | Pass: No broken requirements found |
| `python -m securitm_audit_agent --version` | Pass: `securitm-audit 0.2.0` |
| `python -m securitm_audit_agent --help` | Pass |
| `python -m securitm_audit_agent --dry-run` | Pass: 36 planned checks |
| `securitm-audit --version` | Pass |
| `securitm-audit --help` | Pass |
| `python -m securitm_audit_agent -c /tmp/securitm_audit_review.yml --no-api -o /tmp/securitm_audit_review_report.json -v` | Pass: report saved to `/tmp` |

---

## 3. Project Overview

### 3.1 Description based on repository

`securitm-audit-agent` is a Python 3.10+ package exposing a CLI command `securitm-audit`. It runs local Linux audit checks, aggregates results into `AuditReport`, writes JSON, optionally writes PDF via `reportlab`, and can synchronize failed checks to SecurITM by ensuring a host asset exists and creating/reusing open tasks.

### 3.2 Main components

| Component | Files | Responsibility |
|---|---|---|
| CLI orchestration | `securitm_audit_agent/cli.py` | Config load, plugin load, audit execution, output writing, SecurITM sync |
| Config loading | `securitm_audit_agent/config.py` | YAML/JSON load and `.example` fallback |
| Core contracts | `securitm_audit_agent/core/*.py` | Check metadata, statuses, registry, runner, report model |
| Platform context | `securitm_audit_agent/platform/*.py` | Host facts, file access, stat/list, command execution |
| Built-in checks | `securitm_audit_agent/checks/builtin.py` | Minimal SSH/password/UID checks |
| Linux baseline plugin | `securitm_audit_agent/plugins/met_rekom_linux.py` | Main baseline checks by `met_*` IDs |
| SecurITM client | `securitm_audit_agent/integrations/securitm.py` | HTTP calls for assets/tasks, retry subset, dedup lookup |
| Reporting | `securitm_audit_agent/reporting/pdf.py` | Optional PDF report generation |
| Tests | `tests/*.py` | Unit tests for runner, config, context, CLI helpers, SecurITM client |
| CI | `.github/workflows/ci.yml` | Install, lint, compile, dry-run, tests on Python 3.13 |

### 3.3 Text data-flow diagram

```text
YAML/JSON config
  -> CLI resolves config path and loads dict
  -> CheckRegistry registers built-ins and configured plugins
  -> AuditContext collects host facts and exposes read/stat/list/run_cmd
  -> AuditRunner executes enabled checks with params
  -> AuditReport aggregates host, timestamps, version, results
  -> JSON output is written
  -> optional PDF output is written
  -> if API is enabled:
       -> SecurITMClient finds or imports host asset
       -> for each FAIL result:
            -> build task payload
            -> find existing open task by name/legacy name and host in desc
            -> create task if missing
            -> write fallback JSON for unsynced/asset-blocked payloads
```

### 3.4 Architecture assessment

Strengths:

- Small, readable package structure with clear core/platform/integration/reporting folders.
- Runner isolates individual check failures as `ERROR`, so one broken check does not abort the full audit.
- Platform context centralizes command timeout and output truncation.
- PDF support is optional and lazily imported.
- SecurITM token is expected from an environment variable, not from tracked config.
- Manual-only checks are documented and excluded from default profile.

Weaknesses:

- `cli.py` is a production orchestration hub mixing config coercion, plugin loading, output writing, API sync, payload rendering and fallback handling.
- Config is untyped and not schema-validated.
- SecurITM client contains both transport logic and business logic for deduplication/name matching.
- Integration reliability is not yet strong enough for unattended production.
- Check parsers for SSH/sudo are intentionally simple and can miss real-world include/match semantics.

---

## 4. Test Results

### 4.1 Automated test execution

| Test/Check | Command | Result | Evidence |
|---|---|---|---|
| Unit tests | `python -m pytest -q` | Pass | `45 passed in 0.22s` |
| Test collection | `python -m pytest --collect-only -q` | Pass | `45 tests collected` |
| Ruff lint | `python -m ruff check .` | Pass | `All checks passed!` |
| Compile | `python -m compileall securitm_audit_agent` | Pass | Package compiled without errors |
| Dependency consistency | `python -m pip check` | Pass | `No broken requirements found.` |
| CLI version | `python -m securitm_audit_agent --version` | Pass | `securitm-audit 0.2.0` |
| CLI help | `python -m securitm_audit_agent --help` | Pass | Help text rendered |
| CLI dry-run | `python -m securitm_audit_agent --dry-run` | Pass | 36 planned checks printed |
| Console script | `securitm-audit --version`, `securitm-audit --help` | Pass | Entrypoint works |
| Local no-API smoke | temp config in `/tmp` | Pass | JSON report saved to `/tmp/securitm_audit_review_report.json` |

### 4.2 Test scenarios covered

Confirmed by test names and code:

- Runner behavior for unknown check IDs and check exceptions.
- Report duration serialization.
- Config `.example` fallback.
- Default exclusion of manual-only checks.
- Command timeout and output truncation in `AuditContext`.
- Selected built-in checks.
- Selected `met_rekom_linux` checks: cron directory file scan, passwd/group/shadow secure modes, home dir system account exclusion.
- Task payload generation, newline decoding, unknown placeholders.
- Unsynced task fallback JSON.
- Asset-blocked task payload generation.
- Deduplication lookup behavior, legacy task name fallback, host parsing from task description.
- SecurITM task create redirect handling.
- SecurITM task create 429 retry with `Retry-After` and exhausted retry case.

### 4.3 Important scenarios not sufficiently covered

- Full CLI subprocess run with `securitm.enabled: true` against a mock HTTP server.
- Real HTTP retry behavior through `requests.Session` adapters.
- 429/5xx/read-timeout handling for asset lookup/import and task lookup.
- Concurrency/race conditions in deduplication.
- Config schema validation and invalid config values.
- All 36 default `met_rekom_linux` checks.
- SSH include/match behavior and sudoers include/parser edge cases.
- File permission behavior for generated report/fallback files.
- PDF generation from CLI in tests.
- Live SecurITM compatibility.

### 4.4 Sufficiency assessment

Current tests are meaningful for core unit behavior and several SecurITM helper paths. They are not sufficient as a production confidence gate for write-enabled SecurITM integration. The project needs API-level tests with a mock server and failure matrix before unattended production use.

---

## 5. Production Readiness Checklist

| Area | Status | Evidence | Recommendation |
|---|---|---|---|
| Local CLI execution | Pass | `--help`, `--version`, `--dry-run`, `--no-api` smoke passed | Keep as supported controlled mode |
| Unit tests | Pass | `45 passed` | Add integration and config-negative tests |
| Lint/compile | Pass | Ruff and compileall passed | Expand lint rules beyond `F` when project stabilizes |
| Packaging metadata | Pass | `pyproject.toml` has dependencies and console script | Add release/tag process enforcement |
| CI | Pass | `.github/workflows/ci.yml` runs lint, compile, dry-run, tests | Add API mock tests and artifact checks |
| Config examples | Warning | Examples are clear but not schema-validated | Add typed config model and validation errors |
| Secret storage | Pass | Token read via env var; no hardcoded token found in searched text | Document env and avoid printing secrets |
| TLS defaults | Warning | `verify_ssl: true` by default, but can be false without warning | Warn/fail on `verify_ssl=false` unless explicit unsafe flag |
| API timeout | Pass | HTTP calls pass `timeout=self.timeout` | Validate timeout types/ranges |
| API retry/backoff | Fail | GET adapter retries only connect; task 429 only for create | Implement uniform bounded retry strategy |
| Rate limit handling | Warning | Task create handles 429; other endpoints do not | Add 429 handling to relevant GET/import flows |
| Deduplication | Warning | Existing open task precheck exists, but check-then-create is non-atomic | Add idempotency key/server-side uniqueness strategy |
| Dry-run/safe mode | Warning | `--dry-run` exists but does not validate unknown enabled IDs | Validate plan against registry in dry-run |
| API failure diagnosability | Warning | Errors logged and fallback written, but exit code remains success | Add sync summary and fail-on-sync-error mode |
| Logging | Warning | Debug logs can include payload/body snippets | Add redaction and logging policy |
| Reports/fallback confidentiality | Warning | Reports/fallback contain host/evidence/payload data; default file permissions | Add secure file mode and docs |
| External API live compatibility | Not checked | No live SecurITM call made | Validate against staging before production |
| Documentation | Warning | README is strong; troubleshooting and exit-code semantics incomplete | Add production runbook/troubleshooting |
| Manual checks | Warning | Manual-only checks documented and excluded by default | Keep explicit; automate or separate profiles |

---

## 6. Findings

### 6.1 Critical

No Critical findings were confirmed from the repository state.

### 6.2 High

#### F-001

**Severity:** High  
**Category:** Reliability / Integration

**Что найдено:**  
SecurITM retry/backoff policy is incomplete. `requests` retry is configured only for `GET`, only for connect failures, with `read=0` and `status=0`. Custom 429 retry exists only for task creation. Asset lookup, asset import and task lookup do not have consistent handling for 429/5xx/read timeouts.

**Почему это важно:**  
In production, transient API failures and rate limits are expected. Partial retry means a single temporary failure can block asset sync or task sync and move payloads to fallback or silently end with incomplete API state.

**Где найдено:**  
`securitm_audit_agent/integrations/securitm.py:41-49`, `84-94`, `129-154`, `202-218`

**Как проверить:**  
Run a mock SecurITM API returning 429/500/502/read-timeout for `get_assets`, `import_assets`, `get_tasks`, and `create_task`. Only task create 429 has custom retry coverage in current tests.

**Рекомендация:**  
Implement a central retry policy with bounded exponential backoff and jitter. Respect `Retry-After` for 429. Cover 500/502/503/504 and read timeouts where safe. For non-idempotent POSTs, add idempotency keys or explicit no-retry decisions with clear fallback.

**Production impact:**  
High probability of incomplete SecurITM synchronization during temporary API instability.

#### F-002

**Severity:** High  
**Category:** Integration / Architecture

**Что найдено:**  
Asset lookup downloads all assets for an asset type and filters by name client-side. Field query construction is manual and unencoded. There is no confirmed API-side filter, pagination loop, or bounded result handling.

**Почему это важно:**  
Large SecurITM tenants can have many assets. Full-type export can become slow, hit rate limits, leak more metadata into process memory/log contexts, or miss records if the API paginates.

**Где найдено:**  
`securitm_audit_agent/integrations/securitm.py:54-81`; also tracked as open backlog item in `docs/BACKLOG.md`.

**Как проверить:**  
Mock `get_assets` with paginated/large responses and measure calls/time. Inspect generated URL: `?uuid&name&Hostname` is assembled by joining raw field names.

**Рекомендация:**  
Use an API-side filter/search endpoint if available. If not, implement pagination, URL encoding, explicit limits, and clear diagnostics when result sets are too large.

**Production impact:**  
High scaling and reliability risk for real SecurITM environments.

#### F-003

**Severity:** High  
**Category:** Reliability / UX / Integration

**Что найдено:**  
CLI can return success even when SecurITM synchronization fails. Asset sync exceptions are logged, fallback payloads may be written, and execution returns normally. Task sync failures are collected and fallback is written, but no non-zero exit is produced.

**Почему это важно:**  
Schedulers and CI/CD automation depend on exit codes. A production job can appear green even though tasks were not created in SecurITM.

**Где найдено:**  
`securitm_audit_agent/cli.py:427-446`, `453-457`

**Как проверить:**  
Enable SecurITM in a temp config, point `base_url` to a failing local endpoint, run CLI, then inspect process exit code and fallback output.

**Рекомендация:**  
Add an explicit sync result summary and a config/CLI option such as `--fail-on-api-sync-error`. Consider writing sync status into the JSON report.

**Production impact:**  
High risk of false-success operational monitoring.

#### F-004

**Severity:** High  
**Category:** Reliability / Integration

**Что найдено:**  
Task deduplication is a non-atomic `GET before POST` check. Concurrent runs can both observe no open task and then both create a task. There is no idempotency key, server-side unique external reference, lock, or post-create reconciliation.

**Почему это важно:**  
In scheduled production runs, manual retries, or parallel hosts sharing names/templates, duplicate tasks can be created despite `deduplicate: true`.

**Где найдено:**  
`securitm_audit_agent/integrations/securitm.py:253-284`

**Как проверить:**  
Run two agent instances concurrently against a mock API that returns empty lookup responses until both POSTs arrive. Both will create tasks.

**Рекомендация:**  
Use a deterministic external key in payload if SecurITM supports it, enforce uniqueness server-side, or implement a locking/reconciliation strategy. Keep precheck as optimization, not as the only correctness guarantee.

**Production impact:**  
Duplicate task creation, noisy remediation workflow, unreliable metrics.

### 6.3 Medium

#### F-005

**Severity:** Medium  
**Category:** Architecture / Reliability

**Что найдено:**  
Configuration is loaded as a raw dictionary without a schema. Type conversions are scattered through CLI helpers. Some invalid values will crash late or behave unexpectedly; for example `bool("false")` evaluates to `True` if a JSON/string config supplies `"false"`.

**Почему это важно:**  
Production config mistakes should fail early with precise messages. Late crashes or silent coercion are hard to diagnose and can change safety behavior.

**Где найдено:**  
`securitm_audit_agent/config.py:34-53`, `securitm_audit_agent/cli.py:91`, `127-130`, `168-171`, `370-392`

**Как проверить:**  
Create a temp config with string booleans, invalid integers, negative retry values, unknown top-level keys, or malformed `audit.params`, then run CLI.

**Рекомендация:**  
Introduce a typed config model with validation, defaults, range checks and clear errors. Validate before executing checks or API calls.

**Production impact:**  
Misconfiguration can lead to surprising runtime behavior or failed jobs.

#### F-006

**Severity:** Medium  
**Category:** Security / Reliability

**Что найдено:**  
Reports, fallback files and debug logs can contain host facts, evidence, file paths, user names, task payloads and API response bodies. Files are written through `Path.write_text`, using process default permissions. Local ignored configs currently have `-rw-rw-r--`.

**Почему это важно:**  
Audit outputs are operationally sensitive. They may reveal hostnames, usernames, filesystem paths, misconfigurations and remediation details.

**Где найдено:**  
`securitm_audit_agent/cli.py:258-262`, `329-334`; `securitm_audit_agent/integrations/securitm.py:91`, `158`, `179-185`, `349-366`; observed `stat` for `configs/audit.yml` and `configs/audit.screencast.yml`.

**Как проверить:**  
Run CLI with `-vv` and inspect logs/fallback/report files. Check file modes with `stat`.

**Рекомендация:**  
Create sensitive outputs with mode `0600` where possible, document data classification, add optional redaction for evidence/payload/debug body, and avoid logging full payloads by default.

**Production impact:**  
Possible leakage of host and audit data through logs or artifacts.

#### F-007

**Severity:** Medium  
**Category:** Tests / Integration

**Что найдено:**  
There are useful unit tests, but no full mock HTTP API tests and no subprocess end-to-end CLI tests with `securitm.enabled: true`. Existing integration tests mostly monkeypatch client methods and session methods.

**Почему это важно:**  
Production confidence for SecurITM sync requires verifying real request URLs, params, payloads, status handling, retries, fallback and exit behavior together.

**Где найдено:**  
`tests/test_securitm_client.py`, `tests/test_cli.py`; `python -m pytest --collect-only -q` collected 45 tests.

**Как проверить:**  
Review test collection and note absence of a mock server fixture or CLI subprocess test enabling API sync.

**Рекомендация:**  
Add mock HTTP server tests for happy path and failure matrix: 401/403/404/422/429/500, invalid JSON, read timeout, redirect, pagination/large assets, duplicate races.

**Production impact:**  
Integration regressions can pass unit tests and fail only in real SecurITM.

#### F-008

**Severity:** Medium  
**Category:** Reliability / Tests

**Что найдено:**  
Some audit checks use simplified text parsing. SSH root login reads only `/etc/ssh/sshd_config` and does not evaluate include directories or `Match` blocks. Sudo restrictions are detected by simple substring checks rather than a normalized sudoers parser.

**Почему это важно:**  
Real Linux configurations often use include files and context-specific directives. Simplified parsing can produce false positives or false negatives.

**Где найдено:**  
`securitm_audit_agent/checks/builtin.py:20-39`; `securitm_audit_agent/plugins/met_rekom_linux.py:95-105`, `216-225`

**Как проверить:**  
Create fake contexts with `Include /etc/ssh/sshd_config.d/*.conf`, `Match` blocks, sudoers aliases and include files, then compare expected effective config against check result.

**Рекомендация:**  
Prefer effective-config tools where available (`sshd -T`, `visudo`/`cvtsudoers`) or implement documented parsers with tests for include/match/alias cases.

**Production impact:**  
Audit report may misrepresent actual host compliance.

#### F-009

**Severity:** Medium  
**Category:** Architecture

**Что найдено:**  
`cli.py` is doing too many production responsibilities: config access, type coercion, plugin load, report writing, PDF handling, SecurITM orchestration, task payload rendering and fallback persistence.

**Почему это важно:**  
As more integrations and checks are added, a monolithic CLI entrypoint increases change risk and makes isolated testing harder.

**Где найдено:**  
`securitm_audit_agent/cli.py:1-461`

**Как проверить:**  
Review function list and call graph in `cli.py`; note that most production orchestration is implemented in one module.

**Рекомендация:**  
Split into `config_model`, `audit_service`, `report_service`, `securitm_sync_service`, and `payload_renderer` modules while preserving CLI as a thin adapter.

**Production impact:**  
Medium maintainability risk and higher chance of regressions during feature work.

#### F-010

**Severity:** Medium  
**Category:** UX / Reliability

**Что найдено:**  
`--dry-run` prints configured check IDs but does not validate that they are registered. The actual runner handles missing checks as `ERROR`, but dry-run can still report a plan as if it is valid.

**Почему это важно:**  
Dry-run is used as a safety check. It should catch config typos before production runs.

**Где найдено:**  
`securitm_audit_agent/cli.py:311-316`; runner unknown-check behavior in `securitm_audit_agent/core/runner.py`.

**Как проверить:**  
Create a temp config with `audit.checks.enabled: ["missing_check"]` and run `--dry-run`; it will print the missing check instead of failing validation.

**Рекомендация:**  
Validate enabled check IDs against the registry during dry-run and return non-zero on missing checks.

**Production impact:**  
Misconfigured check profiles can pass dry-run and fail later during real execution.

### 6.4 Low

#### F-011

**Severity:** Low  
**Category:** Security / UX

**Что найдено:**  
`verify_ssl` defaults to true, which is good, but disabling it has no explicit warning or unsafe-mode acknowledgement.

**Почему это важно:**  
Operators may disable TLS verification during troubleshooting and accidentally keep it in production.

**Где найдено:**  
`configs/audit.yml.example:69`, `securitm_audit_agent/cli.py:370`, `securitm_audit_agent/integrations/securitm.py:31-33`

**Как проверить:**  
Set `verify_ssl: false` and run with `-v`; there is no dedicated warning.

**Рекомендация:**  
Log a warning when TLS verification is disabled, and document it as a non-production setting.

**Production impact:**  
Reduced transport security if misconfigured.

#### F-012

**Severity:** Low  
**Category:** Docs / UX

**Что найдено:**  
README is strong for quick start and config, but production runbook details are incomplete: exit-code semantics, fallback handling process, troubleshooting decision tree, data classification and safe artifact retention are not fully specified.

**Почему это важно:**  
Another engineer can start the project, but production operations still need clear run/alert/remediate guidance.

**Где найдено:**  
`README.md`, `README.en.md`, `docs/MANUAL_CHECKS.md`, `docs/BACKLOG.md`

**Как проверить:**  
Look for documented exit codes, alerting criteria, fallback replay steps, report retention policy and SecurITM error troubleshooting.

**Рекомендация:**  
Add `docs/PRODUCTION_RUNBOOK.md` or a README section covering operational behavior and support playbooks.

**Production impact:**  
Operational ambiguity during incidents.

### 6.5 Info

#### F-013

**Severity:** Info  
**Category:** Architecture / Tests

**Что найдено:**  
Manual-only checks are implemented as `SKIP` and excluded from the default profile. This is documented and intentional.

**Почему это важно:**  
This is a known limitation, not a defect, but production users must understand that the default profile is not a complete automation of every documented control.

**Где найдено:**  
`configs/audit.yml.example:42-48`, `docs/MANUAL_CHECKS.md`, `securitm_audit_agent/plugins/met_rekom_linux.py:265-304`, `421-433`

**Как проверить:**  
Run `python -m securitm_audit_agent --dry-run`; manual-only IDs are absent from the default planned checks.

**Рекомендация:**  
Keep manual-only checks in a separate explicit profile or automate them with the tools already listed in documentation.

**Production impact:**  
Acceptable known limitation if documented in deployment scope.

---

## 7. Risk Register

| Risk | Probability | Impact | Mitigation | Owner suggestion |
|---|---|---|---|---|
| Transient SecurITM API failure prevents task/asset sync | High | High | Unified retry/backoff and failure exit mode | Integration owner |
| Large asset type causes slow asset lookup or rate limit | Medium | High | API-side search or paginated bounded lookup | Integration owner |
| Duplicate SecurITM tasks under concurrent runs | Medium | High | Idempotency key/server-side uniqueness/lock | Integration owner |
| Automation treats failed sync as successful | Medium | High | Non-zero exit or explicit `--fail-on-api-sync-error` | CLI owner |
| Misconfigured YAML/JSON changes behavior unexpectedly | Medium | Medium | Typed schema validation and config tests | Core owner |
| Sensitive host data leaks through reports/fallback/debug logs | Medium | Medium | Redaction, secure file permissions, retention docs | Security owner |
| Audit checks produce false positives/negatives on real configs | Medium | Medium | Effective-config tools and parser tests | Checks owner |
| Manual-only checks are mistaken for automated coverage | Low | Medium | Separate profiles and report summary of manual controls | Product/Docs owner |
| PDF/report writing fails due path/permission/font issues | Low | Medium | Better output validation and tested PDF CLI path | Reporting owner |
| CI misses integration regressions | Medium | Medium | Add mock API matrix in CI | QA owner |

---

## 8. Recommended Roadmap

### 8.1 Must fix before production

1. Implement robust SecurITM retry/backoff policy for asset lookup/import, task lookup and task create, including 429 and selected 5xx/read-timeout cases.
2. Replace full asset-type export with API-side search or safe paginated lookup.
3. Add a production-visible failure mode for SecurITM sync errors: exit code, JSON sync status, and/or `--fail-on-api-sync-error`.
4. Make task creation idempotent beyond precheck lookup: deterministic external key, server-side uniqueness, or locking/reconciliation.
5. Add typed config validation with clear errors and range checks.
6. Add mock HTTP API integration tests for the main SecurITM flows and failure matrix.

### 8.2 Should fix soon

1. Add redaction and secure file mode for reports/fallback files that contain sensitive evidence.
2. Validate `--dry-run` plans against the registry.
3. Add tests for invalid config values and malformed API responses.
4. Improve SSH/sudo check accuracy using effective-config tooling or parser coverage.
5. Split `cli.py` into smaller service modules.
6. Add a production runbook with exit codes, fallback handling and troubleshooting.

### 8.3 Nice to have

1. Add coverage measurement and minimum coverage threshold.
2. Expand Ruff rules beyond only `F` once the codebase is ready.
3. Add PDF generation smoke test.
4. Add structured logging option for production.
5. Add a command to validate config without executing checks.

### 8.4 Future improvements

1. Automate currently manual-only checks with `osquery`, `cvtsudoers`, `AIDE` or equivalent tools.
2. Add profile management for different Linux distributions and hardening standards.
3. Add safe fallback replay tooling for unsynced SecurITM task payloads.
4. Add signed release/tag workflow and release artifacts.

---

## 9. Final Verdict

### 9.1 Can this be released?

**Not for unattended production with SecurITM write integration.**

The local audit/reporting mode is usable under operator control. The write-enabled SecurITM integration should remain controlled/staging-only until the must-fix items are addressed and validated against a mock API and a staging SecurITM environment.

### 9.2 Release conditions

Minimum conditions for production:

- SecurITM integration failure must be visible to automation.
- Asset lookup must be scalable and bounded.
- Retry/backoff must be consistent across API endpoints.
- Task creation must be idempotent under retries and parallel runs.
- Config must fail fast on invalid values.
- Integration tests must cover the main API failure matrix.

### 9.3 Blockers

- F-001: incomplete retry/backoff coverage.
- F-002: unbounded/full asset lookup.
- F-003: sync failures do not make CLI fail.
- F-004: non-atomic deduplication.
- F-005/F-007: no schema validation and insufficient integration test coverage.

### 9.4 Known limitations acceptable for next stage

- Manual-only checks can remain if clearly scoped and excluded from default automation.
- Local PDF dependency/font availability can remain optional if JSON is the primary artifact.
- Some parser simplifications can remain if documented and backed by tests for expected environments.

---

## 10. Appendix

### Appendix A. Commands and outputs

| Command | Exit | Key stdout/stderr |
|---|---:|---|
| `pwd` | 0 | `/home/amir/Projects/AuditAgent/audit_agent/securitm_audit_runner` |
| `git status --short` | 0 | empty before report creation |
| `python --version` | 0 | `Python 3.12.13` |
| `python -m pytest --version` | 0 | `pytest 9.1.0` |
| `python -m ruff --version` | 0 | `ruff 0.15.17` |
| `python -m pip show PyYAML requests reportlab pytest ruff` | 0 | PyYAML 6.0.3; requests 2.34.2; reportlab 4.5.1; pytest 9.1.0; ruff 0.15.17. Stderr/stdout included pip cache warning: `/home/amir/.cache/pip` not writable. |
| `python -m pip check` | 0 | `No broken requirements found.` Same pip cache warning. |
| `python -m ruff check .` | 0 | `All checks passed!` |
| `python -m compileall securitm_audit_agent` | 0 | Package directories listed and compiled without errors |
| `python -m pytest -q` | 0 | `45 passed in 0.22s` |
| `python -m pytest --collect-only -q` | 0 | `45 tests collected in 0.11s` |
| `python -m securitm_audit_agent --version` | 0 | `securitm-audit 0.2.0` |
| `python -m securitm_audit_agent --help` | 0 | Help text rendered for `-c`, `-o`, `--no-api`, `--dry-run`, `--version`, `-v` |
| `python -m securitm_audit_agent --dry-run` | 0 | 36 planned `met_*` checks printed |
| `securitm-audit --version` | 0 | `securitm-audit 0.2.0` |
| `securitm-audit --help` | 0 | Help text rendered |
| `cp configs/audit.yml.example /tmp/securitm_audit_review.yml` | 0 | Temporary review config created outside repo |
| `perl -0pi -e ... /tmp/securitm_audit_review.yml` | 0 | Removed PDF output fields from temp config to avoid overwriting repo artifacts |
| `python -m securitm_audit_agent -c /tmp/securitm_audit_review.yml --no-api -o /tmp/securitm_audit_review_report.json -v` | 0 | `INFO Report saved to /tmp/securitm_audit_review_report.json` |
| `python -m json.tool /tmp/securitm_audit_review_report.json` | 0 | Smoke report had 36 results: 8 OK, 26 FAIL, 2 SKIP on the review host. Host-specific result, not production target assessment. |
| `stat -c %A:%U:%G:%n configs/audit.yml` | 0 | `-rw-rw-r--:amir:amir:configs/audit.yml` |
| `stat -c %A:%U:%G:%n configs/audit.screencast.yml` | 0 | `-rw-rw-r--:amir:amir:configs/audit.screencast.yml` |
| `rg -n -i "(token|password|secret|authorization|bearer|api[_-]?key|private[_-]?key|verify_ssl|base_url|uuid|https?://|SECURITM)" ...` | 0 | Found token-env/config/docs/test references; no hardcoded real bearer token was confirmed in searched text |

### Appendix B. Project structure

```text
.
├── .github/workflows/ci.yml
├── CHANGELOG.md
├── CONTRIBUTING.md
├── README.md
├── README.en.md
├── configs/
│   ├── audit.yml.example
│   └── audit.screencast.yml.example
├── docs/
│   ├── BACKLOG.md
│   ├── MANUAL_CHECKS.md
│   └── SCREENCAST_SCENARIO.md
├── pyproject.toml
├── requirements.txt
├── scripts/screencast_demo.sh
├── securitm_audit_agent/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── config.py
│   ├── checks/builtin.py
│   ├── core/base.py
│   ├── core/registry.py
│   ├── core/report.py
│   ├── core/runner.py
│   ├── integrations/securitm.py
│   ├── platform/context.py
│   ├── platform/facts.py
│   ├── platform/protocols.py
│   ├── plugins/met_rekom_linux.py
│   └── reporting/pdf.py
└── tests/
    ├── helpers.py
    ├── test_builtin_checks.py
    ├── test_cli.py
    ├── test_config.py
    ├── test_core_runner.py
    ├── test_met_rekom_linux.py
    ├── test_platform_context.py
    └── test_securitm_client.py
```

Ignored local/generated files observed:

- `.venv/`, `.pytest_cache/`, `.ruff_cache/`
- `audit-report.json`, `audit-report.pdf`
- `securitm-task-fallback.json`
- `configs/audit.yml`, `configs/audit.screencast.yml`
- `securitm_audit_agent.egg-info/`
- `__pycache__/` directories
- reference PDFs ignored by `*.pdf`

### Appendix C. Key files reviewed

- `pyproject.toml`
- `requirements.txt`
- `.gitignore`
- `.github/workflows/ci.yml`
- `README.md`
- `README.en.md`
- `CHANGELOG.md`
- `CONTRIBUTING.md`
- `docs/BACKLOG.md`
- `docs/MANUAL_CHECKS.md`
- `docs/SCREENCAST_SCENARIO.md`
- `configs/audit.yml.example`
- `configs/audit.screencast.yml.example`
- `scripts/screencast_demo.sh`
- `securitm_audit_agent/cli.py`
- `securitm_audit_agent/config.py`
- `securitm_audit_agent/core/base.py`
- `securitm_audit_agent/core/registry.py`
- `securitm_audit_agent/core/runner.py`
- `securitm_audit_agent/core/report.py`
- `securitm_audit_agent/platform/context.py`
- `securitm_audit_agent/platform/facts.py`
- `securitm_audit_agent/platform/protocols.py`
- `securitm_audit_agent/checks/builtin.py`
- `securitm_audit_agent/plugins/met_rekom_linux.py`
- `securitm_audit_agent/integrations/securitm.py`
- `securitm_audit_agent/reporting/pdf.py`
- `securitm_audit_agent/reporting/__init__.py`
- all files under `tests/`
