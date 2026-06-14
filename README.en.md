# SecurITM Audit Agent

Local CLI tool for auditing a Linux host with a plugin system, JSON/PDF reports,
and SecurITM integration.

## Current Status

The project already supports:
- local Linux security checks;
- `AuditReport` generation;
- JSON report generation;
- optional PDF report generation;
- host asset lookup/creation in SecurITM;
- creating or reusing open SecurITM tasks for `FAIL` results;
- writing a fallback JSON file for tasks that could not be synced via the API.

Important caveats:
- the working config is **not** tracked in Git;
- the repository only ships `configs/audit.yml.example`;
- SecurITM task creation remains the least reliable part of the project because it depends on real cloud API behavior.

## First Run

Create your local working config first:

```bash
cp configs/audit.yml.example configs/audit.yml
```

Then fill in:
- SecurITM settings;
- asset type;
- import template;
- `author_uuid` / `responsible_uuid` if needed.

Important:
- for `--dry-run` and basic project inspection the CLI can fall back to `configs/audit.yml.example` if `configs/audit.yml` is still missing;
- for real local settings and SecurITM integration you still need your own `configs/audit.yml`.

## Quick Start From the Repository

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install ".[pdf]"   # optional, only if you need PDF output
cp configs/audit.yml.example configs/audit.yml
python -m securitm_audit_agent -c configs/audit.yml --dry-run
python -m securitm_audit_agent -c configs/audit.yml -o audit-report.json
```

Quick inspection from a clean clone:

```bash
python -m securitm_audit_agent --dry-run
```

## Package Installation

Minimal install without PDF:

```bash
pip install .
```

Install with PDF support:

```bash
pip install ".[pdf]"
```

Install for development:

```bash
pip install ".[dev]"
```

CLI entrypoint after install:

```bash
securitm-audit -c configs/audit.yml --dry-run
```

## Usage

```bash
python -m securitm_audit_agent -c configs/audit.yml -o audit-report.json
securitm-audit -c configs/audit.yml -o audit-report.json
```

Disable API integration:

```bash
python -m securitm_audit_agent -c configs/audit.yml --no-api
```

Dry-run:

```bash
python -m securitm_audit_agent -c configs/audit.yml --dry-run
```

## CLI Flags

- `-c`, `--config` — YAML/JSON config path. Default: `configs/audit.yml`.
- `-o`, `--output` — JSON report path. Overrides `audit.output.json`.
- `--no-api` — disable SecurITM integration.
- `--dry-run` — print the execution plan and exit.
- `-v`, `--verbose` — logging verbosity. Supports `-v` and `-vv`.

## Configuration

Tracked template:

```text
configs/audit.yml.example
```

Local working file:

```text
configs/audit.yml
```

The working file is Git-ignored on purpose.

Key config blocks:
- `audit.checks.builtin`
- `audit.checks.enabled`
- `audit.plugins`
- `audit.params`
- `audit.output.json`
- `audit.output.pdf`
- `audit.output.pdf_font_path`

## PDF

PDF export is enabled through `audit.output.pdf`.

For Cyrillic text you need a TTF font with Cyrillic support, for example:

```text
/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
```

If `reportlab` or the configured font is unavailable, JSON output will still be produced and the PDF failure will only be logged.

`requirements.txt` only contains the core runtime dependencies. PDF support is enabled separately via the `.[pdf]` extra.

## Plugins

The repository currently ships a baseline plugin:

```text
securitm_audit_agent.plugins.met_rekom_linux
```

It implements a baseline set of Linux hardening checks.
Some requirements are still manual-only and return `SKIP`.
See `docs/MANUAL_CHECKS.md`.
Manual-only checks are **not** enabled in `configs/audit.yml.example` by default,
so the baseline profile stays fully automatic and the first run is less noisy.

## SecurITM Integration

To enable API integration:

1. Set `securitm.enabled: true` in `configs/audit.yml`.
2. Export your token:

```bash
export SECURITM_TOKEN="YOUR_TOKEN"
```

Important config keys:
- `securitm.base_url`
- `securitm.token_env`
- `securitm.timeout`
- `securitm.retries`
- `securitm.retry_backoff`
- `securitm.fail_on_sync_error`
- `securitm.assets.asset_type_slug`
- `securitm.assets.import_template`
- `securitm.assets.import_fields`
- `securitm.assets.visibility_retries`
- `securitm.assets.visibility_backoff`
- `securitm.assets.lookup_page_size`
- `securitm.assets.lookup_max_pages`
- `securitm.assets.lookup_max_items`
- `securitm.tasks.author_uuid`
- `securitm.tasks.responsible_uuid`
- `securitm.tasks.fallback_output_json`
- `securitm.tasks.deduplicate`
- `securitm.tasks.rate_limit_retries`
- `securitm.tasks.rate_limit_backoff`
- `securitm.tasks.request_batch_size`
- `securitm.tasks.request_batch_pause`
- `securitm.tasks.local_lock_dir`

The config is validated before checks and API calls start. String values such as
`"false"` are not accepted as booleans, and negative retry/timeout values fail fast.

Every `FAIL` result is still created as a separate task, so each check can keep its own
status and metrics. If SecurITM returns `429 Too Many Requests`, the agent retries the
same task after `Retry-After` or a configured backoff. Safe transient API scenarios also
use bounded retry/backoff. The agent can pause after each `request_batch_size` task
submission; for the current cloud scenario, `20` is the recommended starting point.

Deduplication uses a local lock for `task name + host`, then searches existing open tasks
by exact name and legacy normalized name. This reduces duplicate creation during parallel
runs on the same host. For distributed runs across different hosts, use a single scheduler
or server-side idempotency if SecurITM supports it.

JSON reports and fallback task files are written with file mode `0600` because they may
contain host facts, paths, usernames and audit evidence. If `securitm.fail_on_sync_error`
is `true`, asset/task synchronization failures make the CLI exit with a non-zero code.

## Known Limitations

- The CLI can bootstrap from `configs/audit.yml.example`, but a real local `configs/audit.yml` is still required for customized runs and API integration.
- SecurITM task creation is protected by retry/backoff, fallback files, local locking and pre-create lookup, but final compatibility must still be validated against the target staging API.
- When the task API fails, the agent can save unsynced task payloads into `securitm-task-fallback.json` for manual follow-up.
- Some baseline checks are intentionally manual and return `SKIP`.
- Some baseline checks may be noisy on system accounts and system-owned paths.

## Project Docs

- Main Russian README: `README.md`
- Backlog: `docs/BACKLOG.md`
- Contributing: `CONTRIBUTING.md`
- Manual checks policy: `docs/MANUAL_CHECKS.md`
- Changelog: `CHANGELOG.md`
