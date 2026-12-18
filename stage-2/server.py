#!/usr/bin/env python3
"""Exposure Stage 1 HTTP service entry point."""

from __future__ import annotations

import os
import sys
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from exposure import api
from exposure.dashboard import DASHBOARD_CONTENT_TYPE, DASHBOARD_HTML_BYTES
from exposure.errors import ApiError, validation_error
from exposure.jsonio import json_bytes
from exposure.state import StateStore

MAX_BODY_BYTES = 64 * 1024 * 1024


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address, handler_class, store: StateStore) -> None:
        self.store = store
        super().__init__(server_address, handler_class)


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ExposureHTTPServer

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def __getattr__(self, name: str):
        if name.startswith("do_") and len(name) > 3:
            method = name[3:]
            return lambda: self._handle(method)
        raise AttributeError(name)

    def send_error(self, code, message=None, explain=None) -> None:
        try:
            status = int(code)
        except (TypeError, ValueError):
            status = 400
        self.close_connection = True
        if status == 501:
            status = 404
            code_text = "not_found"
            message = "route not found"
        elif status == 400:
            code_text = "validation_failed"
        elif status in (413, 414, 431):
            code_text = "validation_failed"
        else:
            code_text = "http_error"
        payload = json_bytes(
            {
                "error": {
                    "code": code_text,
                    "message": str(message or "HTTP request error"),
                }
            }
        )
        try:
            reason = HTTPStatus(status).phrase
        except ValueError:
            reason = "Error"
        try:
            response = (
                f"HTTP/1.1 {status} {reason}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            self.wfile.write(response)
            if getattr(self, "command", None) != "HEAD":
                self.wfile.write(payload)
            self.wfile.flush()
        except Exception:
            self.close_connection = True

    def _body_error(self, message: str) -> ApiError:
        self.close_connection = True
        return validation_error(message)

    def _read_chunked_body(self) -> bytes:
        data = bytearray()
        try:
            while True:
                line = self.rfile.readline(1025)
                if not line:
                    raise ValueError("unexpected EOF in chunked body")
                if len(line) > 1024 and not line.endswith(b"\n"):
                    raise ValueError("chunk header line too long")
                size_text = line.strip().split(b";", 1)[0]
                if not size_text:
                    raise ValueError("missing chunk size")
                size = int(size_text, 16)
                if size < 0:
                    raise ValueError("negative chunk size")
                if len(data) + size > MAX_BODY_BYTES:
                    raise ValueError("request body too large")
                if size == 0:
                    for _ in range(100):
                        trailer = self.rfile.readline(1025)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    else:
                        raise ValueError("too many chunk trailers")
                    break
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise ValueError("incomplete chunk")
                data.extend(chunk)
                if self.rfile.read(2) != b"\r\n":
                    raise ValueError("malformed chunk terminator")
        except Exception as exc:
            raise self._body_error(f"malformed request body: {exc}") from exc
        return bytes(data)

    def _read_body(self) -> bytes:
        transfer_values = self.headers.get_all("Transfer-Encoding") or []
        length_values = self.headers.get_all("Content-Length") or []
        if len(length_values) > 1:
            raise self._body_error("multiple Content-Length headers")
        if len(transfer_values) > 1:
            raise self._body_error("multiple Transfer-Encoding headers")
        if transfer_values:
            if length_values:
                raise self._body_error("conflicting Transfer-Encoding and Content-Length")
            if transfer_values[0].lower().strip() != "chunked":
                raise self._body_error("unsupported Transfer-Encoding")
            return self._read_chunked_body()
        if not length_values:
            return b""
        length_header = length_values[0].strip()
        try:
            length = int(length_header)
        except ValueError as exc:
            raise self._body_error("invalid Content-Length") from exc
        if length < 0:
            raise self._body_error("invalid Content-Length")
        if length > MAX_BODY_BYTES:
            raise self._body_error("request body too large")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise self._body_error("incomplete request body")
        return data

    def _route(
        self, method: str, path: str, query: str, body: bytes
    ) -> tuple[int, bytes | None, str]:
        store = self.server.store
        if method == "GET" and path == "/health":
            return 200, json_bytes({"status": "ok"}), "application/json"
        if method in ("GET", "HEAD") and path == "/dashboard":
            return 200, DASHBOARD_HTML_BYTES, DASHBOARD_CONTENT_TYPE
        with store.lock:
            status, payload = api.dispatch(store, method, path, query, self.headers, body)
            return status, payload, "application/json"

    def _send(
        self, status: int, body: bytes | None, content_type: str = "application/json"
    ) -> None:
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body is not None and self.command != "HEAD":
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

    def _handle(self, method: str) -> None:
        try:
            body = self._read_body()
            try:
                split = urlsplit(self.path)
            except ValueError as exc:
                raise validation_error("malformed request target") from exc
            status, response_body, content_type = self._route(
                method, split.path, split.query, body
            )
            self._send(status, response_body, content_type)
        except ApiError as exc:
            self._send(exc.status, json_bytes(exc.envelope()), "application/json")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            try:
                self._send(
                    500,
                    json_bytes(
                        {
                            "error": {
                                "code": "internal_error",
                                "message": "internal server error",
                            }
                        }
                    ),
                    "application/json",
                )
            except Exception:
                self.close_connection = True

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_TRACE(self) -> None:
        self._handle("TRACE")

    def do_CONNECT(self) -> None:
        self._handle("CONNECT")


def create_server(host: str, port: int, data_dir: str) -> ExposureHTTPServer:
    store = StateStore(data_dir)
    return ExposureHTTPServer((host, port), ExposureHandler, store)


def main() -> int:
    port_text = os.environ.get("PORT", "8080")
    try:
        port = int(port_text)
    except ValueError:
        print(f"invalid PORT: {port_text!r}", file=sys.stderr, flush=True)
        return 2
    data_dir = os.environ.get("DATA_DIR", "./data")
    server = create_server("0.0.0.0", port, data_dir)
    print(f"listening on 0.0.0.0:{port} data_dir={data_dir}", file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
