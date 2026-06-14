# Клиент для API SecurITM (активы и задачи).
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import tempfile
import time
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set
from urllib.parse import quote, urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class SecurITMClient:
    _STATUS_PREFIX_RE = re.compile(r"^\[(?P<status>[A-Z]+)\]\s+(?P<rest>.+)$")
    _HOST_LINE_RE = re.compile(r"^Host:\s*(?P<host>.+)$", re.MULTILINE)
    _RETRYABLE_GET_STATUS_CODES = {429, 500, 502, 503, 504}
    _RETRYABLE_POST_STATUS_CODES = {429, 503, 504}

    def __init__(
        self,
        base_url: str,
        token: str,
        verify_ssl: bool = True,
        timeout: int = 30,
        retries: int = 0,
        retry_backoff: float = 0.5,
    ) -> None:
        self.logger = logging.getLogger(__name__)
        self.base_url = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.retries = max(0, retries)
        self.retry_backoff = max(0.0, retry_backoff)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
        )
        if self.retries > 0:
            retry = Retry(
                total=self.retries,
                connect=self.retries,
                read=0,
                status=0,
                backoff_factor=self.retry_backoff,
                allowed_methods=frozenset({"GET"}),
            )
            adapter = HTTPAdapter(max_retries=retry)
            self.session.mount("https://", adapter)
            self.session.mount("http://", adapter)

    def get_assets(
        self,
        asset_type_slug: str,
        fields: Optional[Iterable[str]] = None,
        page: Optional[int] = None,
        per_page: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        # API выгрузки активов по типу (slug).
        url = f"{self.base_url}/api/v1/assets/get/{asset_type_slug}"
        if fields:
            encoded_fields = "&".join(quote(field, safe="") for field in fields)
            url = f"{url}?{encoded_fields}"
        params: Dict[str, Any] = {}
        if page is not None:
            params["page"] = page
        if per_page is not None:
            params["perPage"] = per_page
        self.logger.debug("SecurITM GET assets url=%s", url)
        response = self._request_with_retries(
            "GET",
            url,
            params=params or None,
            retry_status_codes=self._RETRYABLE_GET_STATUS_CODES,
        )
        payload = response.json()
        return self._extract_items(payload)

    def find_asset_by_name(
        self,
        asset_type_slug: str,
        name: str,
        name_field: str = "name",
        lookup_page_size: int = 100,
        lookup_max_pages: int = 10,
        lookup_max_items: int = 1000,
    ) -> Optional[Dict[str, Any]]:
        requested_fields = ["uuid", "name"]
        if name_field not in requested_fields:
            requested_fields.append(name_field)

        seen_items = 0
        page_size = max(1, lookup_page_size)
        max_pages = max(1, lookup_max_pages)
        max_items = max(1, lookup_max_items)
        for page in range(1, max_pages + 1):
            assets = self.get_assets(
                asset_type_slug,
                fields=requested_fields,
                page=page,
                per_page=page_size,
            )
            seen_items += len(assets)
            if seen_items > max_items:
                raise RuntimeError(
                    "Asset lookup exceeded configured item limit "
                    f"(asset_type_slug={asset_type_slug!r}, name_field={name_field!r}, "
                    f"lookup_max_items={max_items})"
                )
            for asset in assets:
                candidate = asset.get(name_field) or asset.get("name")
                if not isinstance(candidate, str):
                    continue
                if candidate.strip().lower() == name.strip().lower():
                    return asset
            if len(assets) < page_size:
                break
        return None

    def import_assets(self, template: str, assets: List[Dict[str, Any]]) -> Dict[str, Any]:
        # Импорт активов через шаблон SecurITM.
        url = f"{self.base_url}/api/v1/assets/import"
        payload = {
            "template": template,
            "assets": assets,
        }
        self.logger.debug(
            "SecurITM POST assets/import template=%s asset_count=%s field_keys=%s",
            template,
            len(assets),
            sorted({key for asset in assets for key in asset.keys()}),
        )
        response = self._request_with_retries(
            "POST",
            url,
            json=payload,
            retry_status_codes=self._RETRYABLE_POST_STATUS_CODES,
        )
        return response.json() if response.content else {}

    def ensure_asset(
        self,
        asset_type_slug: str,
        name_field: str,
        template: str,
        import_fields: Dict[str, Any],
        asset_name: str,
        visibility_retries: int = 3,
        visibility_backoff: float = 1.0,
        lookup_page_size: int = 100,
        lookup_max_pages: int = 10,
        lookup_max_items: int = 1000,
    ) -> Dict[str, Any]:
        name = asset_name.strip()
        if not name:
            raise ValueError("Asset name is missing")

        asset = self.find_asset_by_name(
            asset_type_slug,
            name,
            name_field=name_field,
            lookup_page_size=lookup_page_size,
            lookup_max_pages=lookup_max_pages,
            lookup_max_items=lookup_max_items,
        )
        if asset:
            return asset

        try:
            self.import_assets(template, [import_fields])
        except requests.RequestException:
            asset = self.find_asset_by_name(
                asset_type_slug,
                name,
                name_field=name_field,
                lookup_page_size=lookup_page_size,
                lookup_max_pages=lookup_max_pages,
                lookup_max_items=lookup_max_items,
            )
            if asset:
                return asset
            raise
        # Повторный поиск после импорта.
        attempts = max(1, visibility_retries)
        for attempt in range(1, attempts + 1):
            asset = self.find_asset_by_name(
                asset_type_slug,
                name,
                name_field=name_field,
                lookup_page_size=lookup_page_size,
                lookup_max_pages=lookup_max_pages,
                lookup_max_items=lookup_max_items,
            )
            if asset:
                return asset
            if attempt < attempts and visibility_backoff > 0:
                time.sleep(visibility_backoff)
        raise RuntimeError(
            "Asset import did not return a visible asset "
            f"(asset_name={name!r}, asset_type_slug={asset_type_slug!r}, "
            f"name_field={name_field!r}, template={template!r}, attempts={attempts})"
        )

    def create_task(
        self,
        payload: Dict[str, Any],
        rate_limit_retries: int = 0,
        rate_limit_backoff: float = 30.0,
    ) -> Dict[str, Any]:
        # В облаке создание задач идёт через отдельный endpoint /create.
        attempts = max(0, rate_limit_retries) + 1
        for attempt in range(1, attempts + 1):
            try:
                return self._post_task_once(payload)
            except requests.HTTPError as exc:
                response = exc.response
                status_code = getattr(response, "status_code", None)
                if status_code != 429 or attempt >= attempts:
                    raise
                delay = self._retry_delay(response, rate_limit_backoff, attempt)
                self.logger.warning(
                    "SecurITM task create rate-limited; retrying in %.1fs (attempt %s/%s)",
                    delay,
                    attempt + 1,
                    attempts,
                )
                if delay > 0:
                    time.sleep(delay)
            except requests.ConnectionError as exc:
                if attempt >= attempts:
                    raise
                delay = max(0.0, rate_limit_backoff) * attempt
                self._log_retry(
                    "POST",
                    f"{self.base_url}/api/v2/tasks/create",
                    delay,
                    attempt,
                    attempts,
                    type(exc).__name__,
                )
                if delay > 0:
                    time.sleep(delay)
        raise RuntimeError("unreachable task create retry state")

    def _post_task_once(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}/api/v2/tasks/create"
        self.logger.debug(
            "SecurITM POST tasks name=%s has_asset=%s desc_length=%s",
            payload.get("name"),
            bool(payload.get("assets")),
            len(str(payload.get("desc") or "")),
        )
        response = self.session.post(
            url,
            json=payload,
            verify=self.verify_ssl,
            timeout=self.timeout,
            allow_redirects=False,
        )
        if getattr(response, "is_redirect", False) or getattr(response, "is_permanent_redirect", False):
            location = response.headers.get("Location")
            if not location:
                raise RuntimeError("Task creation endpoint redirected without Location header")
            redirect_url = urljoin(url, location)
            self.logger.debug("SecurITM POST tasks redirect location=%s", redirect_url)
            response = self.session.post(
                redirect_url,
                json=payload,
                verify=self.verify_ssl,
                timeout=self.timeout,
                allow_redirects=False,
            )
        self.logger.debug(
            "SecurITM POST tasks response status=%s url=%s content_type=%s body=%s",
            getattr(response, "status_code", "unknown"),
            getattr(response, "url", url),
            response.headers.get("Content-Type") if getattr(response, "headers", None) else None,
            self._short_text(getattr(response, "text", "")),
        )
        self._raise_for_status(response)
        return response.json() if response.content else {}

    def _retry_delay(self, response: requests.Response, fallback: float, attempt: int) -> float:
        retry_after = response.headers.get("Retry-After") if getattr(response, "headers", None) else None
        if retry_after:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                try:
                    retry_at = parsedate_to_datetime(retry_after)
                    return max(0.0, retry_at.timestamp() - time.time())
                except (TypeError, ValueError, OverflowError):
                    pass
        return max(0.0, fallback) * attempt

    def get_tasks(
        self,
        filters: Optional[Dict[str, Any]] = None,
        page: int = 1,
        per_page: int = 100,
    ) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/api/v2/tasks"
        params: Dict[str, Any] = {
            "page": page,
            "perPage": per_page,
        }
        if filters:
            params["filters"] = json.dumps(filters, ensure_ascii=False)
        self.logger.debug("SecurITM GET tasks params=%s", self._short_json(params))
        response = self._request_with_retries(
            "GET",
            url,
            params=params,
            retry_status_codes=self._RETRYABLE_GET_STATUS_CODES,
        )
        payload = response.json()
        return self._extract_items(payload)

    def find_open_task(self, name: str, host_name: Optional[str] = None) -> Optional[Dict[str, Any]]:
        task = self._find_open_task_by_filter_name(name, expected_name=name, host_name=host_name)
        if task:
            return task

        normalized = self._normalize_task_name(name)
        if normalized != name:
            return self._find_open_task_by_filter_name(
                normalized,
                expected_name=name,
                host_name=host_name,
            )
        return None

    def _find_open_task_by_filter_name(
        self,
        filter_name: str,
        expected_name: str,
        host_name: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        filters: Dict[str, Any] = {
            "fields": [
                {"name": filter_name, "op": "eq"},
                {"is_done": 0, "op": "eq"},
            ]
        }
        tasks = self.get_tasks(filters=filters, per_page=100)
        for task in tasks:
            if self._task_matches(task, expected_name, host_name):
                return task
        return None

    def create_task_if_missing(
        self,
        payload: Dict[str, Any],
        deduplicate: bool = True,
        rate_limit_retries: int = 0,
        rate_limit_backoff: float = 30.0,
        local_lock_dir: Optional[str] = None,
    ) -> tuple[Dict[str, Any], bool]:
        name = str(payload.get("name") or "").strip()
        host_name = self._extract_host_from_desc(payload.get("desc"))

        with self._task_lock(name, host_name, local_lock_dir if deduplicate else None):
            if deduplicate and name:
                existing = self.find_open_task(name, host_name=host_name)
                if existing:
                    return existing, False

            try:
                created = self.create_task(
                    payload,
                    rate_limit_retries=rate_limit_retries,
                    rate_limit_backoff=rate_limit_backoff,
                )
            except requests.HTTPError:
                existing = self._find_existing_after_create_error(name, host_name, deduplicate)
                if existing:
                    return existing, False
                raise

            created_task = self._extract_task_object(created)
            if created_task:
                return created_task, True
            if created:
                self.logger.warning(
                    "SecurITM POST tasks returned no task object status=200 url=%s body=%s",
                    f"{self.base_url}/api/v2/tasks/create",
                    self._short_json(created),
                )
            existing = self._find_existing_after_create_error(name, host_name, deduplicate)
            if existing:
                return existing, False
            return {"name": name} if name else {}, True

    def _find_existing_after_create_error(
        self,
        name: str,
        host_name: Optional[str],
        deduplicate: bool,
    ) -> Optional[Dict[str, Any]]:
        if not deduplicate or not name:
            return None
        try:
            return self.find_open_task(name, host_name=host_name)
        except requests.RequestException as exc:
            self.logger.warning("SecurITM post-create dedup lookup failed: %s", exc)
            return None

    def _extract_items(self, payload: Any) -> List[Dict[str, Any]]:
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if not isinstance(payload, dict):
            return []

        data = payload.get("data")
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            data_objects = data.get("objects")
            if isinstance(data_objects, list):
                return [item for item in data_objects if isinstance(item, dict)]

        nested_items = payload.get("items")
        if isinstance(nested_items, list):
            return [item for item in nested_items if isinstance(item, dict)]

        objects = payload.get("objects")
        if isinstance(objects, list):
            return [item for item in objects if isinstance(item, dict)]

        return []

    def _extract_task_object(self, payload: Any) -> Optional[Dict[str, Any]]:
        if isinstance(payload, dict):
            if any(key in payload for key in ("uuid", "id", "name")):
                return payload
            data = payload.get("data")
            if isinstance(data, dict) and not isinstance(data.get("objects"), list):
                if any(key in data for key in ("uuid", "id", "name")):
                    return data
        return None

    def _task_matches(self, task: Dict[str, Any], name: str, host_name: Optional[str] = None) -> bool:
        task_name = str(task.get("name") or "").strip()
        if self._normalize_task_name(task_name) != self._normalize_task_name(name):
            return False
        is_done = task.get("is_done")
        if is_done not in (0, False, None):
            return False
        if host_name:
            task_host = self._extract_host_from_desc(task.get("desc"))
            if task_host != host_name:
                return False
        return True

    def _normalize_task_name(self, name: str) -> str:
        normalized = name.strip()
        match = self._STATUS_PREFIX_RE.match(normalized)
        if not match:
            return normalized
        return f"{match.group('status')} {match.group('rest').strip()}"

    def _extract_host_from_desc(self, desc: Any) -> Optional[str]:
        if not isinstance(desc, str):
            return None
        match = self._HOST_LINE_RE.search(desc)
        if not match:
            return None
        host = match.group("host").strip().lower()
        return host or None

    def _raise_for_status(self, response: requests.Response) -> None:
        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            # Добавляем тело ответа для диагностики ошибок API.
            body = ""
            try:
                payload = response.json()
                body = json.dumps(payload, ensure_ascii=False)
            except ValueError:
                body = response.text or ""
            if len(body) > 2000:
                body = body[:2000] + "...(truncated)"
            request = getattr(response, "request", None)
            method = getattr(request, "method", "unknown")
            url = getattr(response, "url", "unknown")
            message = f"{method} {url} -> {exc} | response body: {body}"
            raise requests.HTTPError(message, response=response) from None

    def _request_with_retries(
        self,
        method: str,
        url: str,
        retry_status_codes: Set[int],
        **kwargs: Any,
    ) -> requests.Response:
        attempts = self.retries + 1
        last_exc: Optional[BaseException] = None
        request = getattr(self.session, method.lower())
        for attempt in range(1, attempts + 1):
            try:
                response = request(url, verify=self.verify_ssl, timeout=self.timeout, **kwargs)
                self._raise_for_status(response)
                return response
            except requests.HTTPError as exc:
                last_exc = exc
                response = exc.response
                status_code = getattr(response, "status_code", None)
                if status_code not in retry_status_codes or attempt >= attempts:
                    raise
                delay = self._retry_delay(response, self.retry_backoff, attempt)
                self._log_retry(method, url, delay, attempt, attempts, status_code)
                if delay > 0:
                    time.sleep(delay)
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_exc = exc
                if attempt >= attempts:
                    raise
                delay = max(0.0, self.retry_backoff) * attempt
                self._log_retry(method, url, delay, attempt, attempts, type(exc).__name__)
                if delay > 0:
                    time.sleep(delay)
        raise RuntimeError(f"unreachable retry state for {method} {url}") from last_exc

    def _log_retry(
        self,
        method: str,
        url: str,
        delay: float,
        attempt: int,
        attempts: int,
        reason: object,
    ) -> None:
        self.logger.warning(
            "SecurITM %s %s retrying in %.1fs after %s (attempt %s/%s)",
            method,
            url,
            delay,
            reason,
            attempt + 1,
            attempts,
        )

    @contextlib.contextmanager
    def _task_lock(
        self,
        name: str,
        host_name: Optional[str],
        local_lock_dir: Optional[str],
    ) -> Iterator[None]:
        if not local_lock_dir or not name:
            yield
            return

        try:
            import fcntl
        except ImportError:  # pragma: no cover - Linux production path has fcntl.
            yield
            return

        lock_root = local_lock_dir or os.path.join(tempfile.gettempdir(), "securitm-audit-agent")
        os.makedirs(lock_root, mode=0o700, exist_ok=True)
        key = hashlib.sha256(f"{name}\0{host_name or ''}".encode("utf-8")).hexdigest()
        lock_path = os.path.join(lock_root, f"task-{key}.lock")
        with open(lock_path, "w", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _short_json(self, payload: Any, limit: int = 600) -> str:
        text = json.dumps(payload, ensure_ascii=False)
        return self._short_text(text, limit=limit)

    def _short_text(self, text: str, limit: int = 600) -> str:
        if len(text) <= limit:
            return text
        return text[:limit] + "...(truncated)"
