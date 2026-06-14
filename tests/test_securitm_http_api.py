# Mock HTTP API tests for SecurITM transport behavior.
from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from requests.adapters import HTTPAdapter

import pytest

from securitm_audit_agent.integrations.securitm import SecurITMClient


class _RetryHandler(BaseHTTPRequestHandler):
    calls: ClassVar[list[str]] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        self.__class__.calls.append(self.path)
        if len(self.__class__.calls) == 1:
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "0")
            self.end_headers()
            self.wfile.write(b'{"error":"rate limited"}')
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"data": [{"uuid": "asset-1", "name": "host-1"}]}).encode())


def test_get_assets_retries_http_429_with_mock_api() -> None:
    _RetryHandler.calls = []
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _RetryHandler)
    except (OSError, PermissionError, socket.error) as exc:
        pytest.skip(f"loopback sockets are not available in this sandbox: {exc}")

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        client = SecurITMClient(
            base_url=f"http://127.0.0.1:{server.server_port}",
            token="token",
            retries=1,
            retry_backoff=0,
        )

        client.session.mount("http://", HTTPAdapter(max_retries=0))
        client.session.mount("https://", HTTPAdapter(max_retries=0))

        assets = client.get_assets(
            "computer-test",
            fields=["uuid", "name"],
            page=1,
            per_page=100,
        )
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert assets == [{"uuid": "asset-1", "name": "host-1"}]
    assert len(_RetryHandler.calls) == 2
    assert _RetryHandler.calls[0].startswith("/api/v1/assets/get/computer-test?uuid&name")
    assert "page=1" in _RetryHandler.calls[0]
    assert "perPage=100" in _RetryHandler.calls[0]
