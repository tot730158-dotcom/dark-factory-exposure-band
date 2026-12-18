#!/usr/bin/env python3
"""Exposure Stage 1 HTTP service entry point."""

from __future__ import annotations

import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from exposure.errors import ApiError, not_found, validation_error
from exposure.jsonio import parse_json_object
from exposure.state import StateStore


def json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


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

    def _read_chunked_body(self) -> bytes:
        data = bytearray()
        try:
            while True:
                line = self.rfile.readline()
                if not line:
                    raise ValueError("unexpected EOF in chunked body")
                size_text = line.split(b";", 1)[0].strip()
                size = int(size_text, 16)
                if size < 0:
                    raise ValueError("negative chunk size")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise ValueError("incomplete chunk")
                data.extend(chunk)
                ending = self.rfile.read(2)
                if ending not in (b"\r\n", b"\n"):
                    raise ValueError("malformed chunk terminator")
        except Exception as exc:
            raise validation_error(f"malformed request body: {exc}") from exc
        return bytes(data)

    def _read_body(self) -> bytes:
        transfer = self.headers.get("Transfer-Encoding")
        if transfer is not None and "chunked" in transfer.lower():
            return self._read_chunked_body()
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return b""
        try:
            length = int(length_header)
        except ValueError as exc:
            raise validation_error("invalid Content-Length") from exc
        if length < 0:
            raise validation_error("invalid Content-Length")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        return data

    def _route(self, method: str, path: str, body: bytes) -> tuple[int, bytes | None]:
        store = self.server.store
        if method == "GET" and path == "/health":
            return 200, json_bytes({"status": "ok"})
        if method == "POST" and path == "/_test/reset":
            parsed = parse_json_object(body)
            with store.lock:
                store.reset(parsed)
            return 204, None
        if method == "POST" and path == "/_test/import":
            parsed = parse_json_object(body)
            with store.lock:
                store.import_document(parsed)
            return 204, None
        if method == "GET" and path == "/_test/export":
            with store.lock:
                data = store.export_bytes()
            return 200, data
        raise not_found("route not found")

    def _send(self, status: int, body: bytes | None) -> None:
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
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
            split = urlsplit(self.path)
            status, response_body = self._route(method, split.path, body)
            self._send(status, response_body)
        except ApiError as exc:
            self._send(exc.status, json_bytes(exc.envelope()))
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
