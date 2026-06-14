# Presentation Notes

## Короткий pitch

SecurITM Audit Agent — локальный CLI-агент для Linux baseline-аудита, который формирует JSON/PDF-отчёты и может синхронизировать `FAIL`-результаты в SecurITM как задачи, привязанные к активу.

## Что показывать

1. `python -m securitm_audit_agent --dry-run`
   - показывает валидированный план проверок;
   - падает на неизвестных `check_id`, поэтому конфиг-профиль проверяется до запуска.

2. `python -m securitm_audit_agent -c configs/audit.yml --no-api`
   - локальный аудит без внешних API;
   - JSON создаётся с правами `0600`.

3. SecurITM integration story
   - токен только через env;
   - timeout/retry/backoff в конфиге;
   - bounded asset lookup;
   - fallback JSON для несинхронизированных задач;
   - `fail_on_sync_error` для CI/scheduler;
   - локальный lock против дублей при параллельных запусках на одном хосте.

4. Quality gate
   - `ruff`;
   - `compileall`;
   - `pytest`;
   - CLI subprocess smoke tests;
   - SecurITM retry tests.

## Что честно проговорить

- Live SecurITM staging validation всё равно нужен перед production.
- Локальный lock снижает риск дублей на одном хосте, но распределённая идемпотентность зависит от SecurITM API или единого scheduler.
- Manual-only проверки остаются отдельным documented scope.
- Некоторые Linux-проверки используют pragmatic parsing; для enterprise-hardening следующая итерация — effective-config tooling (`sshd -T`, `cvtsudoers`, `osquery`, `AIDE`).

## Текущий статус ветки

Ветка закрывает основные production-readiness блокеры из review:

- config validation;
- bounded SecurITM lookup;
- retry/backoff hardening;
- visible sync failure mode;
- safer report/fallback permissions;
- local duplicate protection;
- expanded tests and docs.
