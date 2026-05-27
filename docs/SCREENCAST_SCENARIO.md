# Screencast Scenario

Этот сценарий собирает основной функционал проекта в одну демонстрацию:

1. подготовка локального конфига;
2. `dry-run` с показом плана проверок;
3. локальный запуск без API;
4. запуск с интеграцией в SecurITM;
5. повторный запуск с переиспользованием уже открытых задач;
6. просмотр JSON/PDF-отчётов и fallback-файла.

## Что показывает сценарий

- загрузку конфига и plugin system;
- выполнение baseline-проверок;
- формирование JSON- и PDF-отчётов;
- поиск/создание актива в SecurITM;
- создание задач по `FAIL`;
- защиту от дублей задач при повторном запуске.

## Файлы сценария

- шаблон: `configs/audit.screencast.yml.example`
- локальный рабочий файл: `configs/audit.screencast.yml`
- helper-скрипт: `scripts/screencast_demo.sh`

## Подготовка

Скопируйте шаблон:

```bash
cp configs/audit.screencast.yml.example configs/audit.screencast.yml
```

Заполните в `configs/audit.screencast.yml`:

- `securitm.enabled: true`, если хотите показать интеграцию;
- `securitm.assets.asset_type_slug`;
- `securitm.assets.import_template`;
- при необходимости `author_uuid` и `responsible_uuid`.

Экспортируйте токен:

```bash
export SECURITM_TOKEN="ВАШ_ТОКЕН"
```

## Пошаговый план для записи

### 1. Подготовка

```bash
./scripts/screencast_demo.sh prepare
```

Показывает:
- откуда берётся локальный конфиг;
- какие файлы отчётов будут создаваться.

### 2. План проверок

```bash
./scripts/screencast_demo.sh dry-run
```

Показывает:
- какие `check_id` входят в demo-профиль;
- что dry-run работает без выполнения самих проверок.

### 3. Локальный запуск без API

```bash
./scripts/screencast_demo.sh local
```

Показывает:
- выполнение проверок;
- создание `audit-report.screencast.json`;
- создание `audit-report.screencast.pdf`.

### 4. Запуск с API

```bash
./scripts/screencast_demo.sh api
```

Показывает:
- поиск/создание актива;
- создание задач в SecurITM по `FAIL`.

### 5. Повторный запуск

```bash
./scripts/screencast_demo.sh api-repeat
```

Показывает:
- повторный `GET` по задачам;
- пропуск `POST`, если задача уже существует для того же `Host` и того же имени.

Ожидаемый лог:

```text
INFO Task for met_2_1_2_ssh_root_login already exists and is still open; skipping duplicate creation
```

### 6. Просмотр итогов

```bash
./scripts/screencast_demo.sh show
```

Показывает:
- какие отчёты созданы;
- есть ли `securitm-task-fallback.screencast.json`.

## Быстрый вариант

Если хотите прогнать весь сценарий последовательно:

```bash
./scripts/screencast_demo.sh all
```

## Рекомендации для записи

- Используйте именно `configs/audit.screencast.yml`, а не основной `configs/audit.yml`.
- Для записи оставьте 2-3 гарантированно показательных `FAIL`, чтобы лог был коротким.
- Перед повторным запуском не меняйте `name_template` и строку `Host:` в `desc`, иначе дедупликация по задаче не сработает.
- Если облачный API SecurITM ответит ошибкой, покажите `securitm-task-fallback.screencast.json` как резервный путь.
