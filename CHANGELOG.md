# Changelog

Все заметные изменения проекта фиксируются в этом файле.

## [Unreleased]

### Added

- Добавлен CLI-флаг `--version`.
- Добавлены `audit.runtime.command_timeout` и `audit.runtime.command_output_limit`.
- Добавлен режим `securitm.tasks.deduplicate` для управления предварительным поиском задач.
- Добавлены `securitm.timeout`, `securitm.retries` и `securitm.retry_backoff`.
- Добавлены `securitm.assets.visibility_retries` и `securitm.assets.visibility_backoff`.
- Добавлены `securitm.assets.lookup_page_size` и `securitm.assets.lookup_max_pages`.
- Добавлены параметры `paths`, `timeout`, `output_limit` для проверки `met_2_3_9_suid_sgid_perms`.

### Changed

- Команды ОС теперь ограничиваются timeout и лимитом вывода.
- Шаблоны задач и полей импорта теперь безопасно оставляют неизвестные placeholders без падения.
- `desc_template` поддерживает реальные переносы строк и legacy-запись с `\n`.
- Дедупликация задач SecurITM сначала ищет точное имя, затем legacy-имя без квадратных скобок.
- Если актив не удалось синхронизировать, задачи не создаются, но их payload сохраняется в fallback с причиной `asset_sync_failed`.
- Поиск актива теперь ограничен постраничным проходом вместо безграничного локального перебора.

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
