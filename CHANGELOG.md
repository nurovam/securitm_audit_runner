# Changelog

Все заметные изменения проекта фиксируются в этом файле.

## [Unreleased]

### Added

- Добавлен CLI-флаг `--version`.
- Добавлены `audit.runtime.command_timeout` и `audit.runtime.command_output_limit`.
- Добавлен режим `securitm.tasks.deduplicate` для управления предварительным поиском задач.
- Добавлена обработка `429 Too Many Requests` при создании задач SecurITM с повторами и паузой после пачки отправок.
- Добавлены `securitm.timeout`, `securitm.retries` и `securitm.retry_backoff`.
- Добавлены `securitm.assets.visibility_retries` и `securitm.assets.visibility_backoff`.
- Добавлены `securitm.fail_on_sync_error`, лимиты `securitm.assets.lookup_*` и `securitm.tasks.local_lock_dir`.
- Добавлены параметры `paths`, `timeout`, `output_limit` для проверки `met_2_3_9_suid_sgid_perms`.
- Добавлена валидация конфигурации до запуска проверок и API-вызовов.
- Добавлены CLI subprocess smoke-тесты и mock/fake API-тесты для SecurITM retry-сценариев.

### Changed

- Команды ОС теперь ограничиваются timeout и лимитом вывода.
- Шаблоны задач и полей импорта теперь безопасно оставляют неизвестные placeholders без падения.
- `desc_template` поддерживает реальные переносы строк и legacy-запись с `\n`.
- Дедупликация задач SecurITM берёт локальный lock, сначала ищет точное имя, затем legacy-имя без квадратных скобок.
- JSON-отчёты и fallback-файлы теперь записываются с режимом `0600`.
- `--dry-run` теперь валидирует `check_id` из конфига и падает на неизвестных проверках.
- Если актив не удалось синхронизировать, задачи не создаются, но их payload сохраняется в fallback с причиной `asset_sync_failed`.
- При `securitm.fail_on_sync_error: true` сбои синхронизации SecurITM завершают CLI с ненулевым кодом.

## [0.2.0] - 2026-04-14

### Added

- Единый backlog проекта и правила ведения репозитория.
- CLI entrypoint через `pyproject.toml`.
- Базовый набор unit-тестов и GitHub Actions workflow.
- Типизированный протокол контекста аудита.

### Changed

- PDF-экспорт стал ленивым и перестал валить запуск без `reportlab`.
- Поток интеграции с SecurITM стал устойчивее к сбоям API.
- Создание задач в SecurITM стало защищено от простых дублей.
- Перед созданием задачи агент сначала ищет уже существующую открытую задачу и не создаёт дубликат, если она ещё не закрыта.
- Проверка системного cron теперь проверяет файлы внутри `cron.*` каталогов.
- Плагин `met_rekom_linux` больше не использует shell для листинга каталогов.

### Documentation

- Добавлен English README.
- Добавлена документация по manual checks.
