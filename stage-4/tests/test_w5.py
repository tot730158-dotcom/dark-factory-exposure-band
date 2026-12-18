"""Stage 1 W5 tests: HTTP hardening, malformed requests, delivery files."""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

STAGE1 = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE1 not in sys.path:
    sys.path.insert(0, STAGE1)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def raw_http(port, payload: bytes, timeout=5.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(payload)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


class ServerProcess:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.port = free_port()
        self.proc = None

    def start(self):
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = self.data_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "server.py"],
            cwd=STAGE1,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                _, err = self.proc.communicate()
                raise RuntimeError(f"server exited early: {err!r}")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if resp.status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not become healthy")

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc is not None:
            try:
                self.proc.stderr.close()
            except Exception:
                pass
            self.proc = None


def http_request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, payload
    finally:
        conn.close()


class HttpHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.server = ServerProcess(os.path.join(self.tmp.name, "data"))
        self.server.start()
        self.port = self.server.port
        st, payload = http_request(
            self.port, "POST", "/_test/reset",
            {
                "teams": [{"team_id": "t1", "token": "team-token"}],
                "deployments": [],
                "feed_token": "feed-token",
                "scanner_token": "scanner-token",
                "ops_token": "ops-token",
            },
        )
        self.assertEqual(st, 204, payload)

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def assert_json_error(self, response: bytes, status: int, code: str):
        head, _, body = response.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(f"HTTP/1.1 {status}".encode()), head)
        self.assertIn(b"application/json", head)
        doc = json.loads(body)
        self.assertEqual(set(doc.keys()), {"error"})
        self.assertEqual(set(doc["error"].keys()), {"code", "message"})
        self.assertEqual(doc["error"]["code"], code)
        self.assertNotIn(b"Traceback", body)

    def test_unusual_methods_return_json_not_found_or_forbidden(self):
        for method in ["PROPFIND", "MKCOL", "FOO", "TRACE", "OPTIONS", "DELETE", "PATCH"]:
            response = raw_http(
                self.port, f"{method} /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode()
            )
            self.assert_json_error(response, 404, "not_found")
        response = raw_http(
            self.port,
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        # Empty body reset is validation_failed, not a server crash.
        self.assert_json_error(response, 422, "validation_failed")

    def test_malformed_request_line_and_headers_return_json(self):
        response = raw_http(self.port, b"BADREQUEST\r\n\r\n")
        self.assertIn(b"application/json", response)
        self.assertIn(b'"error"', response)
        self.assertNotIn(b"Traceback", response)
        response = raw_http(
            self.port,
            b"GET /health HTTP/1.1\r\nHost: x\r\nBad Header Line\r\nConnection: close\r\n\r\n",
        )
        self.assertIn(b"application/json", response)
        self.assertNotIn(b"Traceback", response)

    def test_content_length_and_transfer_encoding_validation(self):
        cases = [
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\nConnection: close\r\n\r\n", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\nConnection: close\r\n\r\n", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n", "validation_failed"),
            (b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\n", "validation_failed"),
        ]
        for payload, code in cases:
            response = raw_http(self.port, payload)
            self.assert_json_error(response, 422, code)
        # State unchanged after all malformed requests.
        st, payload = http_request(self.port, "GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(payload)["state"]["ops_token"], "ops-token")

    def test_chunked_body_valid_and_invalid_terminator(self):
        reset_doc = json.dumps({
            "teams": [{"team_id": "t9", "token": "tt9"}],
            "deployments": [],
            "feed_token": "f9", "scanner_token": "s9", "ops_token": "o9",
        }).encode()
        chunked = (
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + f"{len(reset_doc):x}\r\n".encode() + reset_doc + b"\r\n0\r\n\r\n"
        )
        response = raw_http(self.port, chunked)
        self.assertTrue(response.startswith(b"HTTP/1.1 204"), response[:120])
        st, payload = http_request(self.port, "GET", "/_test/export")
        self.assertEqual(json.loads(payload)["state"]["ops_token"], "o9")
        # LF-only chunk terminator is malformed.
        bad = (
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + f"{len(reset_doc):x}\r\n".encode() + reset_doc + b"\n0\r\n\r\n"
        )
        response = raw_http(self.port, bad)
        self.assert_json_error(response, 422, "validation_failed")
        # Incomplete trailing chunk.
        incomplete = (
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nabc"
        )
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(incomplete)
            sock.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                data += piece
        self.assert_json_error(data, 422, "validation_failed")


class DeliveryFilesTests(unittest.TestCase):
    def test_dockerfile_run_and_dockerignore_static(self):
        from pathlib import Path
        dockerfile = Path(STAGE1, "Dockerfile").read_text(encoding="utf-8")
        runmd = Path(STAGE1, "RUN.md").read_text(encoding="utf-8")
        dockerignore = Path(STAGE1, ".dockerignore").read_text(encoding="utf-8")
        for needle in [
            "FROM python:3.12-slim",
            "PYTHONUNBUFFERED=1",
            "PORT=8080",
            "DATA_DIR=/data",
            "COPY server.py /app/server.py",
            "COPY exposure /app/exposure",
            "VOLUME [\"/data\"]",
            "EXPOSE 8080",
            "CMD [\"python3\", \"-u\", \"server.py\"]",
        ]:
            self.assertIn(needle, dockerfile)
        for forbidden in ["pip install", "apt-get", "curl ", "wget "]:
            self.assertNotIn(forbidden, dockerfile)
        for needle in [
            "docker build -t exposure-stage4 .",
            "docker run -d --name exposure-stage4 -p 8080:8080 -e PORT=8080 exposure-stage4",
            "curl -i http://127.0.0.1:8080/health",
            "curl -i http://127.0.0.1:8080/dashboard",
            "docker stop exposure-stage4",
            "docker start exposure-stage4",
            "stage-4/",
            "PORT=8080 DATA_DIR=./data python3 -u server.py",
        ]:
            self.assertIn(needle, runmd)
        for ignored in ["tests/", "data/", "__pycache__/"]:
            self.assertIn(ignored, dockerignore)

    def test_only_stdlib_and_local_imports(self):
        import ast
        allowed_stdlib = {
            "__future__", "hashlib", "json", "os", "re", "sys", "threading",
            "traceback", "uuid", "urllib", "http", "typing", "dataclasses",
            "functools",
        }
        local_packages = {"exposure"}
        files = [os.path.join(STAGE1, "server.py")]
        for root, _, names in os.walk(os.path.join(STAGE1, "exposure")):
            for name in names:
                if name.endswith(".py"):
                    files.append(os.path.join(root, name))
        for path in files:
            from pathlib import Path
            tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, allowed_stdlib | local_packages, f"{path}: {top}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, allowed_stdlib | local_packages, f"{path}: {top}")


if __name__ == "__main__":
    unittest.main()
