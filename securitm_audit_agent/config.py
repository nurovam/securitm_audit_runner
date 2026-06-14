# Загрузка конфигурации из YAML/JSON файлов.
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Mapping, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


class ConfigValidationError(ValueError):
    pass


def resolve_config_path(path: str | Path) -> Tuple[Path, bool]:
    """Возвращает путь к рабочему конфигу или к шаблону .example.

    Если основной файл отсутствует, но рядом лежит шаблон `*.example`,
    используем его как безопасный read-only fallback для первого запуска.
    """
    config_path = Path(path)
    if config_path.exists():
        return config_path, False

    example_path = config_path.with_name(config_path.name + ".example")
    if example_path.exists():
        return example_path, True

    raise FileNotFoundError(
        f"Config not found: {config_path}. Expected either {config_path} "
        f"or template {example_path}."
    )


def load_config(path: str | Path) -> Dict[str, Any]:
    config_path = Path(path)
    suffixes = config_path.suffixes
    if suffixes[-2:] in ([".yml", ".example"], [".yaml", ".example"]):
        config_format = ".yml"
    elif suffixes[-2:] == [".json", ".example"]:
        config_format = ".json"
    else:
        config_format = config_path.suffix

    # Формат определяем по расширению файла.
    if config_format in {".yml", ".yaml"}:
        if yaml is None:
            raise RuntimeError("PyYAML is required for YAML configs")
        return yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}

    if config_format == ".json":
        return json.loads(config_path.read_text(encoding="utf-8"))

    raise ValueError("Unsupported config format; use .yml, .yaml, or .json")


def validate_config(config: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and normalize the user-facing config dictionary.

    The loader intentionally stays format-only. This function owns the semantic
    contract used by the CLI so bad production configs fail before checks or API
    calls start.
    """
    root = _mapping(config, "config")
    normalized: Dict[str, Any] = dict(root)

    audit = _mapping(normalized.get("audit", {}), "audit")
    normalized["audit"] = dict(audit)
    _validate_audit(normalized["audit"])

    securitm = _mapping(normalized.get("securitm", {}), "securitm")
    normalized["securitm"] = dict(securitm)
    _validate_securitm(normalized["securitm"])

    return normalized


def _validate_audit(audit: Dict[str, Any]) -> None:
    checks = _mapping(audit.get("checks", {}), "audit.checks")
    audit["checks"] = dict(checks)
    if "builtin" in audit["checks"]:
        audit["checks"]["builtin"] = _bool(audit["checks"]["builtin"], "audit.checks.builtin")
    if "enabled" in audit["checks"] and audit["checks"]["enabled"] is not None:
        audit["checks"]["enabled"] = _str_list(audit["checks"]["enabled"], "audit.checks.enabled")

    if "plugins" in audit and audit["plugins"] is not None:
        audit["plugins"] = _str_list(audit["plugins"], "audit.plugins")

    output = _mapping(audit.get("output", {}), "audit.output")
    audit["output"] = dict(output)
    for key in ("json", "pdf", "pdf_font_path"):
        if key in audit["output"] and audit["output"][key] is not None:
            audit["output"][key] = _str(audit["output"][key], f"audit.output.{key}")

    runtime = _mapping(audit.get("runtime", {}), "audit.runtime")
    audit["runtime"] = dict(runtime)
    if "command_timeout" in audit["runtime"]:
        audit["runtime"]["command_timeout"] = _positive_number(
            audit["runtime"]["command_timeout"],
            "audit.runtime.command_timeout",
        )
    if "command_output_limit" in audit["runtime"]:
        audit["runtime"]["command_output_limit"] = _positive_int(
            audit["runtime"]["command_output_limit"],
            "audit.runtime.command_output_limit",
        )

    params = _mapping(audit.get("params", {}), "audit.params")
    audit["params"] = dict(params)
    for check_id, value in audit["params"].items():
        _mapping(value, f"audit.params.{check_id}")


def _validate_securitm(securitm: Dict[str, Any]) -> None:
    securitm["enabled"] = _bool(securitm.get("enabled", False), "securitm.enabled")
    if "base_url" in securitm and securitm["base_url"] is not None:
        securitm["base_url"] = _str(securitm["base_url"], "securitm.base_url")
    if "token_env" in securitm and securitm["token_env"] is not None:
        securitm["token_env"] = _str(securitm["token_env"], "securitm.token_env")
    securitm["verify_ssl"] = _bool(securitm.get("verify_ssl", True), "securitm.verify_ssl")
    securitm["timeout"] = _positive_number(securitm.get("timeout", 30), "securitm.timeout")
    securitm["retries"] = _non_negative_int(securitm.get("retries", 0), "securitm.retries")
    securitm["retry_backoff"] = _non_negative_number(
        securitm.get("retry_backoff", 0.5),
        "securitm.retry_backoff",
    )
    securitm["fail_on_sync_error"] = _bool(
        securitm.get("fail_on_sync_error", True),
        "securitm.fail_on_sync_error",
    )

    assets = _mapping(securitm.get("assets", {}), "securitm.assets")
    securitm["assets"] = dict(assets)
    _validate_assets(securitm["assets"])

    tasks = _mapping(securitm.get("tasks", {}), "securitm.tasks")
    securitm["tasks"] = dict(tasks)
    _validate_tasks(securitm["tasks"])


def _validate_assets(assets: Dict[str, Any]) -> None:
    for key in ("asset_type_slug", "import_template", "name_field", "import_name_field"):
        if key in assets and assets[key] is not None:
            assets[key] = _str(assets[key], f"securitm.assets.{key}")
    assets["visibility_retries"] = _positive_int(
        assets.get("visibility_retries", 3),
        "securitm.assets.visibility_retries",
    )
    assets["visibility_backoff"] = _non_negative_number(
        assets.get("visibility_backoff", 1.0),
        "securitm.assets.visibility_backoff",
    )
    assets["lookup_page_size"] = _positive_int(
        assets.get("lookup_page_size", 100),
        "securitm.assets.lookup_page_size",
    )
    assets["lookup_max_pages"] = _positive_int(
        assets.get("lookup_max_pages", 10),
        "securitm.assets.lookup_max_pages",
    )
    assets["lookup_max_items"] = _positive_int(
        assets.get("lookup_max_items", 1000),
        "securitm.assets.lookup_max_items",
    )
    import_fields = _mapping(assets.get("import_fields", {}), "securitm.assets.import_fields")
    assets["import_fields"] = dict(import_fields)


def _validate_tasks(tasks: Dict[str, Any]) -> None:
    tasks["enabled"] = _bool(tasks.get("enabled", True), "securitm.tasks.enabled")
    tasks["deduplicate"] = _bool(tasks.get("deduplicate", True), "securitm.tasks.deduplicate")
    for key in ("author_name", "author_uuid", "responsible_uuid", "fallback_output_json"):
        if key in tasks and tasks[key] is not None:
            tasks[key] = _str(tasks[key], f"securitm.tasks.{key}")
    for key in ("name_template", "desc_template"):
        if key in tasks and tasks[key] is not None:
            tasks[key] = _str(tasks[key], f"securitm.tasks.{key}")
    if "priority" in tasks and tasks["priority"] is not None:
        tasks["priority"] = _non_negative_int(tasks["priority"], "securitm.tasks.priority")
    if "deadline_days" in tasks and tasks["deadline_days"] is not None:
        tasks["deadline_days"] = _positive_int(tasks["deadline_days"], "securitm.tasks.deadline_days")
    tasks["desc_max_length"] = _positive_int(
        tasks.get("desc_max_length", 5000),
        "securitm.tasks.desc_max_length",
    )
    tasks["rate_limit_retries"] = _non_negative_int(
        tasks.get("rate_limit_retries", 3),
        "securitm.tasks.rate_limit_retries",
    )
    tasks["rate_limit_backoff"] = _non_negative_number(
        tasks.get("rate_limit_backoff", 30.0),
        "securitm.tasks.rate_limit_backoff",
    )
    tasks["request_batch_size"] = _non_negative_int(
        tasks.get("request_batch_size", 20),
        "securitm.tasks.request_batch_size",
    )
    tasks["request_batch_pause"] = _non_negative_number(
        tasks.get("request_batch_pause", 60.0),
        "securitm.tasks.request_batch_pause",
    )
    tasks["local_lock_dir"] = _str(
        tasks.get("local_lock_dir", "/tmp/securitm-audit-agent"),
        "securitm.tasks.local_lock_dir",
    )


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigValidationError(f"{path} must be a mapping")
    return value


def _str(value: Any, path: str) -> str:
    if not isinstance(value, str):
        raise ConfigValidationError(f"{path} must be a string")
    return value


def _bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigValidationError(f"{path} must be a boolean")
    return value


def _str_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list):
        raise ConfigValidationError(f"{path} must be a list")
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ConfigValidationError(f"{path}[{index}] must be a non-empty string")
        result.append(item)
    return result


def _positive_int(value: Any, path: str) -> int:
    result = _int(value, path)
    if result <= 0:
        raise ConfigValidationError(f"{path} must be greater than 0")
    return result


def _non_negative_int(value: Any, path: str) -> int:
    result = _int(value, path)
    if result < 0:
        raise ConfigValidationError(f"{path} must be greater than or equal to 0")
    return result


def _int(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigValidationError(f"{path} must be an integer")
    return value


def _positive_number(value: Any, path: str) -> int | float:
    result = _number(value, path)
    if result <= 0:
        raise ConfigValidationError(f"{path} must be greater than 0")
    return result


def _non_negative_number(value: Any, path: str) -> int | float:
    result = _number(value, path)
    if result < 0:
        raise ConfigValidationError(f"{path} must be greater than or equal to 0")
    return result


def _number(value: Any, path: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigValidationError(f"{path} must be a number")
    return value
