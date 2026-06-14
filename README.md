# SecurITM Audit Agent

Локальный CLI-инструмент для аудита Linux-хоста с plugin system, JSON/PDF-отчётами
и интеграцией с SecurITM.

## Текущее состояние

Проект уже умеет:
- запускать локальные проверки безопасности;
- формировать `AuditReport`;
- сохранять отчёты в JSON;
- сохранять PDF-отчёт при наличии зависимостей;
- искать и создавать актив в SecurITM;
- создавать или переиспользовать открытые задачи в SecurITM по результатам `FAIL`;
- сохранять fallback JSON для задач, которые не удалось синхронизировать с API.

Что важно понимать:
- рабочий конфиг **не хранится** в Git;
- в репозитории хранится только шаблон `configs/audit.yml.example`;
- создание задач в SecurITM зависит от фактического поведения облачного API и остаётся самым нестабильным участком проекта.

## Управление Проектом

- План исправлений и техдолга: `docs/BACKLOG.md`
- Правила работы с репозиторием: `CONTRIBUTING.md`
- Changelog: `CHANGELOG.md`
- English README: `README.en.md`
- Политика ручных проверок: `docs/MANUAL_CHECKS.md`

## Первый запуск

Сначала подготовьте рабочий конфиг:

```bash
cp configs/audit.yml.example configs/audit.yml
```

После этого заполните в `configs/audit.yml`:
- параметры SecurITM;
- тип актива;
- шаблон импорта;
- при необходимости `author_uuid` / `responsible_uuid`.

Важно:
- для `--dry-run` и чтения структуры проекта CLI умеет использовать `configs/audit.yml.example`, если `configs/audit.yml` ещё не создан;
- для реальной локальной настройки и интеграции с SecurITM всё равно нужен собственный `configs/audit.yml`.

## Быстрый старт из репозитория

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install ".[pdf]"   # опционально, если нужен PDF-отчёт
cp configs/audit.yml.example configs/audit.yml
python -m securitm_audit_agent -c configs/audit.yml --dry-run
python -m securitm_audit_agent -c configs/audit.yml -o audit-report.json
```

Быстрый просмотр из чистого клона:

```bash
python -m securitm_audit_agent --dry-run
```

## Готовый Сценарий Для Скринкаста

Для записи demo не обязательно собирать команды вручную.
В репозитории есть отдельный набор файлов:

- `configs/audit.screencast.yml.example`
- `scripts/screencast_demo.sh`
- `docs/SCREENCAST_SCENARIO.md`

Быстрый старт:

```bash
cp configs/audit.screencast.yml.example configs/audit.screencast.yml
./scripts/screencast_demo.sh prepare
./scripts/screencast_demo.sh dry-run
./scripts/screencast_demo.sh local
./scripts/screencast_demo.sh api
./scripts/screencast_demo.sh api-repeat
```

Полный сценарий и ожидаемые шаги описаны в `docs/SCREENCAST_SCENARIO.md`.

## Установка пакета

Минимальная установка без PDF:

```bash
pip install .
```

Установка с поддержкой PDF:

```bash
pip install ".[pdf]"
```

Установка для разработки и запуска тестов:

```bash
pip install ".[dev]"
```

После установки CLI доступен как команда:

```bash
securitm-audit -c configs/audit.yml --dry-run
```

## Использование

Базовый запуск:

```bash
python -m securitm_audit_agent -c configs/audit.yml -o audit-report.json
# или после установки пакета
securitm-audit -c configs/audit.yml -o audit-report.json
```

Запуск без интеграции с API:

```bash
python -m securitm_audit_agent -c configs/audit.yml --no-api
```

План проверок без выполнения:

```bash
python -m securitm_audit_agent -c configs/audit.yml --dry-run
```

## Все флаги CLI

- `-c`, `--config` — путь к конфигурации YAML/JSON. По умолчанию `configs/audit.yml`.
- `-o`, `--output` — путь к JSON-отчёту. Переопределяет `audit.output.json`.
- `--no-api` — отключить интеграцию с SecurITM.
- `--dry-run` — вывести список проверок и выйти.
- `--version` — вывести версию агента и выйти.
- `-v`, `--verbose` — уровень логирования. Поддерживаются `-v` и `-vv`.

Проверка версии:

```bash
python -m securitm_audit_agent --version
# securitm-audit 0.2.0
```

## Конфигурация

Основной шаблон лежит в:

```text
configs/audit.yml.example
```

Рабочий файл:

```text
configs/audit.yml
```

Он игнорируется Git и предназначен только для локальной среды.

Ключевые блоки:
- `audit.checks.builtin` — включить built-in проверки.
- `audit.checks.enabled` — список активных `check_id`.
- `audit.plugins` — список модулей плагинов.
- `audit.params` — параметры проверок.
- `audit.output.json` — путь к JSON-отчёту.
- `audit.output.pdf` — путь к PDF-отчёту.
- `audit.output.pdf_font_path` — путь к TTF-шрифту с кириллицей.
- `audit.runtime.command_timeout` — общий timeout команд ОС в секундах.
- `audit.runtime.command_output_limit` — лимит stdout/stderr для команд ОС.

Для тяжёлых проверок можно задавать отдельные параметры. Например:

```yaml
audit:
  params:
    met_2_3_9_suid_sgid_perms:
      paths:
        - "/"
      timeout: 60
      output_limit: 200000
```

## PDF

PDF включается через `audit.output.pdf`.

Для русских символов нужен TTF-шрифт с поддержкой кириллицы, например:

```text
/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
```

Если `reportlab` или шрифт недоступны, JSON-отчёт всё равно будет создан,
а ошибка PDF будет только залогирована.

`requirements.txt` содержит только базовые runtime-зависимости. Поддержка PDF
подключается отдельно через extra `.[pdf]`.

## Плагины

В проект включён базовый плагин:

```text
securitm_audit_agent.plugins.met_rekom_linux
```

Он покрывает набор baseline-проверок по методическим рекомендациям для Linux.
Часть требований остаётся manual-only и возвращает `SKIP`.
Подробности вынесены в `docs/MANUAL_CHECKS.md`.
По умолчанию manual-only проверки **не** включены в `configs/audit.yml.example`,
чтобы baseline-профиль оставался автоматическим и не зашумлял first-run.

Подключение плагина через конфиг:

```yaml
audit:
  plugins:
    - "securitm_audit_agent.plugins.met_rekom_linux"
  checks:
    builtin: false
```

Каждый плагин должен экспортировать функцию:

```python
register(registry)
```

## Интеграция с SecurITM

Для включения интеграции:

1. В `configs/audit.yml` установите `securitm.enabled: true`.
2. Экспортируйте токен:

```bash
export SECURITM_TOKEN="ВАШ_ТОКЕН"
```

Основные поля:
- `securitm.base_url` — адрес сервиса, для облака `https://service.securitm.ru`.
- `securitm.token_env` — имя переменной окружения с токеном.
- `securitm.timeout` — timeout HTTP-запросов к SecurITM в секундах.
- `securitm.retries` — количество повторов для безопасных API-запросов и rate-limit сценариев.
- `securitm.retry_backoff` — backoff между повторами.
- `securitm.fail_on_sync_error` — завершать CLI с ненулевым кодом, если SecurITM sync не удался.
- `securitm.assets.asset_type_slug` — slug типа актива.
- `securitm.assets.import_template` — шаблон импорта.
- `securitm.assets.import_fields` — поля импорта, обычно через `{hostname}`, `{fqdn}`, `{ip}`.
- `securitm.assets.visibility_retries` — сколько раз повторить поиск актива после импорта.
- `securitm.assets.visibility_backoff` — пауза между повторными поисками актива после импорта.
- `securitm.assets.lookup_page_size` — размер страницы при поиске актива.
- `securitm.assets.lookup_max_pages` — максимальное число страниц поиска актива.
- `securitm.assets.lookup_max_items` — защитный лимит количества просмотренных активов.
- `securitm.tasks.author_uuid` — UUID автора задачи.
- `securitm.tasks.responsible_uuid` — UUID ответственного.
- `securitm.tasks.fallback_output_json` — JSON-файл для задач, которые не удалось синхронизировать с API.
- `securitm.tasks.deduplicate` — искать открытую задачу перед созданием. Если `true`, токену нужны права `Задачи -> просмотр` и `Задачи -> создание`. Если `false`, агент сразу создаёт задачи и не делает предварительный `GET`.
- `securitm.tasks.rate_limit_retries` — сколько раз повторять создание задачи после `429 Too Many Requests`.
- `securitm.tasks.rate_limit_backoff` — базовая пауза перед повтором, если API не вернул `Retry-After`.
- `securitm.tasks.request_batch_size` — сколько задач отправлять подряд перед профилактической паузой.
- `securitm.tasks.request_batch_pause` — пауза после каждых `request_batch_size` отправок.
- `securitm.tasks.local_lock_dir` — каталог локальных lock-файлов для защиты от дублей при параллельных запусках на одном хосте.

Конфиг валидируется до запуска проверок и API-вызовов. Строки вроде `"false"` больше не принимаются как boolean, отрицательные retry/timeout значения отклоняются сразу.

Дедупликация сначала берёт локальный lock на пару `task name + host`, затем ищет задачу по точному имени, а затем по legacy-формату без квадратных скобок. Это нужно для совместимости с задачами, созданными предыдущими версиями агента, и снижает риск дублей при параллельных запусках на одном хосте.

Каждый `FAIL` создаётся отдельной задачей, чтобы по каждой проверке можно было контролировать статус и метрики. Если SecurITM возвращает `429 Too Many Requests`, агент повторяет отправку этой же задачи после `Retry-After` или после рассчитанной паузы. `GET`-операции и безопасные transient-сценарии API также используют ограниченный retry/backoff. Дополнительно агент может делать профилактическую паузу после каждых `request_batch_size` задач; для текущего облачного сценария рекомендуемое стартовое значение — `20`.

Задачи создаются только после успешной привязки к активу. Если актив не найден или импорт актива завершился ошибкой, задачи не отправляются в SecurITM, а их payload сохраняется в `securitm.tasks.fallback_output_json` с причиной `asset_sync_failed`. При `securitm.fail_on_sync_error: true` такой запуск завершится с ненулевым exit code. Это сохраняет бизнес-логику: каждая задача должна указывать, на каком активе выполнять исправление.

JSON-отчёт и fallback-файлы записываются с режимом `0600`, потому что они могут содержать сведения о хосте, путях, пользователях и evidence проверок.

Практическое замечание: для облачного API SecurITM в этом проекте используется endpoint создания задач `/api/v2/tasks/create`. В публичной документации может встречаться `/api/v2/tasks`, но в текущем рабочем сценарии менять endpoint не нужно.

## Известные ограничения

- CLI по умолчанию работает и от `configs/audit.yml.example`, но для реальной локальной настройки и интеграции нужен собственный `configs/audit.yml`.
- Создание задач в SecurITM защищено retry/backoff, fallback, локальным lock и предварительным поиском, но финальную совместимость всё равно нужно подтверждать на staging API конкретного контура.
- При сбое task API агент может сохранить неотправленные payload в `securitm-task-fallback.json` для ручной обработки.
- Если актив не синхронизировался, задачи не создаются, потому что связь с активом обязательна для процесса закрытия задач.
- Если включён `securitm.tasks.deduplicate`, API-токен должен иметь право просмотра задач, иначе предварительный поиск может вернуть 403. Для распределённых запусков на разных хостах всё ещё нужна серверная идемпотентность или единый scheduler.
- Часть baseline-checks остаётся ручной и возвращает `SKIP`.
- Часть baseline-checks может давать шумные `FAIL` на системных аккаунтах и специфичных системных путях.

## Тесты

Локальный запуск:

```bash
pytest
```
