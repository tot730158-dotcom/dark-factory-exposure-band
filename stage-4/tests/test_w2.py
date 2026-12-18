"""Stage 1 W2 tests: tokens, releases, advisories, idempotency, state transfer."""

from __future__ import annotations

import copy
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

STAGE1 = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE1 not in sys.path:
    sys.path.insert(0, STAGE1)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def raw_call(port, method, path, *, headers=None, body_bytes=None, timeout=15.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body_bytes, headers=dict(headers or {}))
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, payload
    finally:
        conn.close()


def api_call(
    port,
    method,
    path,
    *,
    token=None,
    key=None,
    body=None,
    raw_body=None,
    extra_headers=None,
):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if raw_body is not None:
        data = raw_body
        headers.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    status, payload = raw_call(port, method, path, headers=headers, body_bytes=data)
    return status, payload


def reset_body(**overrides):
    body = {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [6]},
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }
    body.update(overrides)
    return body


class ServerProcess:
    def __init__(self, data_dir: str, port: int | None = None):
        self.data_dir = data_dir
        self.port = port or free_port()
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
                status, _ = raw_call(self.port, "GET", "/health", timeout=1.0)
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not become healthy")

    def kill(self, sig=9):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(timeout=10)
        if self.proc is not None:
            try:
                self.proc.stderr.close()
            except Exception:
                pass
            self.proc = None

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


def recompute_checksum(state_obj):
    payload = {
        "format": "exposure-stage1-export",
        "version": 1,
        "schema": "exposure-stage1-state",
        "state": state_obj,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    forged = dict(payload)
    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return forged


class W2Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.server = self.start_server()
        self.port = self.server.port
        status, _ = api_call(self.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204)

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start_server(self, data_dir=None, port=None):
        path = data_dir or os.path.join(self.tmp.name, f"data-{len(self.servers)}")
        server = ServerProcess(path, port)
        server.start()
        self.servers.append(server)
        return server

    def export(self, server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def export_raw(self, server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return payload

    def call(self, method, path, **kwargs):
        kwargs.setdefault("token", "ops-token")
        return api_call(self.port, method, path, **kwargs)

    def assert_error(self, status, payload, expected_status, code):
        self.assertEqual(status, expected_status, payload)
        doc = json.loads(payload)
        self.assertEqual(set(doc.keys()), {"error"})
        self.assertEqual(set(doc["error"].keys()), {"code", "message"})
        self.assertEqual(doc["error"]["code"], code)
        self.assertIsInstance(doc["error"]["message"], str)
        return doc

    def assert_422(self, status, payload):
        return self.assert_error(status, payload, 422, "validation_failed")


class AuthAndRoutingTests(W2Base):
    def test_401_and_403_each_endpoint(self):
        endpoints = [
            ("POST", "/tokens", {"role": "feed", "token": "new-feed", "day": 1}, "ops-token", "feed-token"),
            ("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "feed-token", "ops-token"),
            ("POST", "/advisories", {
                "advisory_id": "A1", "package": "a",
                "ranges": [{"introduced": None, "fixed": None}],
                "severity": 50, "likelihood": 50, "day": 0,
            }, "feed-token", "ops-token"),
            ("POST", "/advisories/A1/exploited", {"day": 1}, "feed-token", "ops-token"),
            ("GET", "/advisories/A1", None, "ops-token", "feed-token"),
        ]
        for method, path, body, allowed, wrong in endpoints:
            for token in [None, "unknown-token", "wrong-prefix"]:
                headers = {}
                if token == "wrong-prefix":
                    headers["Authorization"] = "Basic abc"
                elif token is not None:
                    headers["Authorization"] = f"Bearer {token}"
                if body is not None:
                    data = json.dumps(body).encode()
                    headers["Content-Type"] = "application/json"
                    headers["Idempotency-Key"] = "k-auth"
                else:
                    data = None
                status, payload = raw_call(self.port, method, path, headers=headers, body_bytes=data)
                self.assert_error(status, payload, 401, "unauthenticated")
            for header in ["Bearer", "Bearer ", "bearer ops-token", "Token ops-token"]:
                headers = {"Authorization": header}
                data = None
                if body is not None:
                    data = json.dumps(body).encode()
                    headers["Content-Type"] = "application/json"
                    headers["Idempotency-Key"] = "k-auth"
                status, payload = raw_call(self.port, method, path, headers=headers, body_bytes=data)
                self.assert_error(status, payload, 401, "unauthenticated")
            for token in ["feed-token", "scanner-token", "team-token-1", "team-token-2", "ops-token"]:
                if token == allowed:
                    continue
                headers = {"Authorization": f"Bearer {token}"}
                data = None
                if body is not None:
                    data = json.dumps(body).encode()
                    headers["Content-Type"] = "application/json"
                    headers["Idempotency-Key"] = "k-auth"
                status, payload = raw_call(self.port, method, path, headers=headers, body_bytes=data)
                self.assert_error(status, payload, 403, "forbidden")
        self.assertEqual(self.export()["state"]["highest_day"], 0)

    def test_path_and_route_edges(self):
        # Unknown routes and wrong methods are 404 JSON.
        for method, path in [("GET", "/tokens"), ("POST", "/advisories/A1"),
                             ("POST", "/unknown"), ("GET", "/unknown2")]:
            status, payload = api_call(self.port, method, path, token="ops-token", body={})
            self.assert_error(status, payload, 404, "not_found")
        # Unknown path id vs invalid path id for feed exploited.
        status, payload = self.call(
            "POST", "/advisories/unknown/exploited",
            token="feed-token", key="k1", raw_body=b"{bad",
        )
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.call(
            "POST", "/advisories/bad%20id/exploited",
            token="feed-token", key="k1", raw_body=b"{bad",
        )
        self.assert_422(status, payload)
        status, payload = self.call(
            "POST", "/advisories/" + "x" * 65 + "/exploited",
            token="feed-token", key="k1", body={"day": 1},
        )
        self.assert_422(status, payload)
        # Ops GET advisory path handling.
        status, payload = self.call("GET", "/advisories/bad%20id")
        self.assert_422(status, payload)
        status, payload = self.call("GET", "/advisories/" + "x" * 65)
        self.assert_422(status, payload)
        status, payload = self.call("GET", "/advisories/missing")
        self.assert_error(status, payload, 404, "not_found")
        # Auth/may precede path handling.
        status, payload = self.call("GET", "/advisories/missing", token="feed-token")
        self.assert_error(status, payload, 403, "forbidden")
        status, payload = self.call("POST", "/advisories/missing/exploited",
                                    token=None, key="k", body={"day": 1})
        self.assert_error(status, payload, 401, "unauthenticated")


class TokenTests(W2Base):
    def test_token_body_validation(self):
        baseline = self.export_raw()
        bad_bodies = [
            {}, [],
            {"role": "feed", "token": "x"},
            {"role": "feed", "day": 1},
            {"role": "feed", "token": ""},
            {"role": "feed", "token": 5},
            {"role": "feed", "token": "x", "day": -1},
            {"role": "feed", "token": "x", "day": True},
            {"role": "feed", "token": "x", "day": 1.0},
            {"role": "feed", "token": "x", "day": "1"},
            {"role": "ops", "token": "x", "day": 1},
            {"role": "team", "token": "x", "day": 1},
            {"role": "feed", "token": "x", "day": 1, "extra": 1},
            {"role": "feed", "team_id": "t1", "token": "x", "day": 1},
            {"team_id": "t1", "token": "x"},
            {"team_id": "", "token": "x", "day": 1},
            {"team_id": "bad id", "token": "x", "day": 1},
            {"team_id": "t1", "token": "x", "day": 1, "extra": 1},
            {"team_id": 5, "token": "x", "day": 1},
            {"token": "x", "day": 1},
        ]
        for index, body in enumerate(bad_bodies):
            status, payload = self.call(
                "POST", "/tokens", token="ops-token", key=f"bad-{index}", body=body
            )
            self.assert_422(status, payload)
        status, payload = self.call(
            "POST", "/tokens", token="ops-token", key="bad-raw", raw_body=b"{"
        )
        self.assert_422(status, payload)
        # Missing/invalid key with otherwise valid body.
        valid = {"role": "feed", "token": "new-feed", "day": 1}
        status, payload = self.call("POST", "/tokens", token="ops-token", body=valid)
        self.assert_422(status, payload)
        for key in ["", "k" * 201]:
            status, payload = self.call(
                "POST", "/tokens", token="ops-token", key=key, body=valid
            )
            self.assert_422(status, payload)
        self.assertEqual(self.export_raw(), baseline)

    def test_token_rotation_all_callers(self):
        # Rotate feed.
        status, payload = self.call(
            "POST", "/tokens",
            body={"role": "feed", "token": "feed-new", "day": 5}, key="t-feed",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), {"token": {"role": "feed", "day": 5}})
        self.assertNotIn(b"feed-new", payload)
        doc = self.export()
        self.assertEqual(doc["state"]["highest_day"], 5)
        self.assertEqual(doc["state"]["feed_token"], "feed-new")
        self.assertEqual(
            doc["state"]["token_changes"][-1],
            {"role": "feed", "team_id": None, "old_token": "feed-token",
             "new_token": "feed-new", "day": 5},
        )
        self.assertIn("feed-token", doc["state"]["used_tokens"])
        self.assertIn("feed-new", doc["state"]["used_tokens"])
        # Old feed token unknown; new token acts as feed.
        status, payload = self.call("POST", "/releases", token="feed-token", key="old",
                                    body={"package": "a", "version": "1.0.0", "day": 5})
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = self.call("POST", "/releases", token="feed-new", key="new",
                                    body={"package": "a", "version": "1.0.0", "day": 5})
        self.assertEqual(status, 201, payload)

        # Rotate scanner.
        status, payload = self.call(
            "POST", "/tokens",
            body={"role": "scanner", "token": "scanner-new", "day": 6}, key="t-scanner",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), {"token": {"role": "scanner", "day": 6}})
        status, payload = self.call("POST", "/releases", token="scanner-token", key="s-old",
                                    body={"package": "b", "version": "1.0.0", "day": 6})
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = self.call("POST", "/releases", token="scanner-new", key="s-new",
                                    body={"package": "b", "version": "1.0.0", "day": 6})
        self.assert_error(status, payload, 403, "forbidden")

        # Rotate team t1.
        status, payload = self.call(
            "POST", "/tokens",
            body={"team_id": "t1", "token": "team1-new", "day": 7}, key="t-team1",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), {"token": {"team_id": "t1", "day": 7}})
        self.assertNotIn(b"team1-new", payload)
        status, payload = self.call("GET", "/advisories/whatever", token="team-token-1")
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = self.call("GET", "/advisories/whatever", token="team1-new")
        self.assert_error(status, payload, 403, "forbidden")
        status, payload = self.call("GET", "/advisories/whatever", token="team-token-2")
        self.assert_error(status, payload, 403, "forbidden")
        doc = self.export()
        self.assertEqual(doc["state"]["highest_day"], 7)
        self.assertEqual(doc["state"]["teams"]["t1"]["token"], "team1-new")
        self.assertEqual(doc["state"]["teams"]["t2"]["token"], "team-token-2")

    def test_token_taken_unknown_team_and_stale(self):
        # Existing and historical tokens are taken.
        status, payload = self.call(
            "POST", "/tokens", body={"role": "feed", "token": "feed-new", "day": 3}, key="k1"
        )
        self.assertEqual(status, 200, payload)
        baseline = self.export()
        attempts = [
            ({"role": "feed", "token": "feed-token", "day": 4}, "reuse-old"),
            ({"role": "feed", "token": "feed-new", "day": 4}, "reuse-current"),
            ({"role": "scanner", "token": "ops-token", "day": 4}, "reuse-other-role"),
            ({"team_id": "t2", "token": "team-token-1", "day": 4}, "reuse-other-team"),
            ({"team_id": "t1", "token": "feed-new", "day": 4}, "reuse-historical"),
        ]
        for body, key in attempts:
            status, payload = self.call("POST", "/tokens", body=body, key=key)
            self.assert_error(status, payload, 409, "token_taken")
            doc = self.export()
            self.assertEqual(doc["state"]["highest_day"], 3)
            self.assertEqual(doc["state"]["token_changes"], baseline["state"]["token_changes"])
        # Unknown team => 404, even with a taken token.
        for index, (team_id, tok) in enumerate([("nope", "fresh-a"), ("nope", "feed-new")]):
            status, payload = self.call(
                "POST", "/tokens",
                body={"team_id": team_id, "token": tok, "day": 10}, key=f"unknown-{index}",
            )
            self.assert_error(status, payload, 404, "not_found")
            self.assertEqual(self.export()["state"]["highest_day"], 3)
        # Stale day (lower than 3) is 409 stale_time before state checks.
        status, payload = self.call(
            "POST", "/tokens",
            body={"role": "feed", "token": "fresh-b", "day": 2}, key="stale-token",
        )
        self.assert_error(status, payload, 409, "stale_time")
        status, payload = self.call(
            "POST", "/tokens",
            body={"team_id": "nope", "token": "fresh-b", "day": 2}, key="stale-unknown",
        )
        self.assert_error(status, payload, 409, "stale_time")

    def test_feed_keeps_idempotency_keys_across_rotation(self):
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="rel-key",
            body={"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.assertEqual(status, 201, payload)
        original = payload
        status, payload = self.call(
            "POST", "/tokens", body={"role": "feed", "token": "feed-new", "day": 2}, key="rot"
        )
        self.assertEqual(status, 200, payload)
        # Retry with the new token, same caller identity and key/body.
        status, payload = self.call(
            "POST", "/releases", token="feed-new", key="rel-key",
            body={"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(payload, original)
        doc = self.export()
        self.assertEqual(len(doc["state"]["releases"]), 1)

    def test_token_history_survives_restart_and_import(self):
        data_dir = os.path.join(self.tmp.name, "token-durable")
        s1 = self.start_server(data_dir=data_dir)
        api_call(s1.port, "POST", "/_test/reset", body=reset_body())
        api_call(s1.port, "POST", "/tokens", token="ops-token", key="r1",
                 body={"role": "feed", "token": "feed-new", "day": 5})
        api_call(s1.port, "POST", "/tokens", token="ops-token", key="r2",
                 body={"role": "feed", "token": "feed-newer", "day": 6})
        api_call(s1.port, "POST", "/tokens", token="ops-token", key="r3",
                 body={"team_id": "t1", "token": "team1-new", "day": 7})
        doc = self.export(s1)
        self.assertEqual(len(doc["state"]["token_changes"]), 3)
        s1.kill(9)
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        status, payload = api_call(s2.port, "GET", "/advisories/x", token="feed-token")
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = api_call(s2.port, "GET", "/advisories/x", token="feed-new")
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = api_call(s2.port, "GET", "/advisories/x", token="feed-newer")
        self.assert_error(status, payload, 403, "forbidden")
        status, payload = api_call(s2.port, "POST", "/tokens", token="ops-token", key="taken",
                                   body={"role": "feed", "token": "feed-token", "day": 8})
        self.assert_error(status, payload, 409, "token_taken")

        # Export/import preserves token history too.
        s3 = self.start_server()
        status, payload = api_call(s3.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.export(s3), doc)
        status, payload = api_call(s3.port, "GET", "/advisories/x", token="feed-new")
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = api_call(s3.port, "GET", "/advisories/x", token="feed-newer")
        self.assert_error(status, payload, 403, "forbidden")
        status, payload = api_call(s3.port, "POST", "/tokens", token="ops-token", key="taken",
                                   body={"role": "feed", "token": "feed-new", "day": 8})
        self.assert_error(status, payload, 409, "token_taken")


class ReleaseTests(W2Base):
    def test_release_semantics_and_validation(self):
        # Minimal and boundary valid releases.
        cases = [
            ("a", "0.0.0", 0),
            ("a" + "b" * 63, "999999999.999999999.999999999", 1),
            ("libz", "1.9.0", 2),
            ("libz", "1.10.0", 3),
        ]
        for index, (package, version, day) in enumerate(cases):
            status, payload = self.call(
                "POST", "/releases", token="feed-token", key=f"rel-{index}",
                body={"package": package, "version": version, "day": day},
            )
            self.assertEqual(status, 201, payload)
            self.assertEqual(
                json.loads(payload),
                {"release": {"ecosystem": "plain", "package": package, "version": version, "day": day, "requires": []}},
            )
        doc = self.export()
        self.assertEqual(doc["state"]["highest_day"], 3)
        self.assertEqual(len(doc["state"]["releases"]), 4)

        # Duplicate conflicts; stale check precedes already_released.
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="dup",
            body={"package": "libz", "version": "1.9.0", "day": 3},
        )
        self.assert_error(status, payload, 409, "already_released")
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="dup-stale",
            body={"package": "libz", "version": "1.9.0", "day": 2},
        )
        self.assert_error(status, payload, 409, "stale_time")

        baseline = self.export_raw()
        bad = [
            {}, [], {"package": "libz", "version": "1.9.0"},
            {"package": "libz", "version": "1.9.0", "day": 4, "extra": 1},
            {"package": "Libz", "version": "1.9.0", "day": 4},
            {"package": "", "version": "1.9.0", "day": 4},
            {"package": "a" * 65, "version": "1.9.0", "day": 4},
            {"package": "a", "version": "01.0.0", "day": 4},
            {"package": "a", "version": "1.0", "day": 4},
            {"package": "a", "version": "1000000000.0.0", "day": 4},
            {"package": "a", "version": 1, "day": 4},
            {"package": "a", "version": "1.0.0", "day": -1},
            {"package": "a", "version": "1.0.0", "day": True},
            {"package": "a", "version": "1.0.0", "day": 4.0},
            {"package": "a", "version": "1.0.0", "day": "4"},
            {"package": 1, "version": "1.0.0", "day": 4},
        ]
        for index, body in enumerate(bad):
            status, payload = self.call(
                "POST", "/releases", token="feed-token", key=f"badrel-{index}", body=body
            )
            self.assert_422(status, payload)
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="badrel-raw", raw_body=b"{"
        )
        self.assert_422(status, payload)
        # Missing key with stale day => 422 validation_failed before stale_time.
        status, payload = self.call(
            "POST", "/releases", token="feed-token",
            body={"package": "a", "version": "1.1.0", "day": 0},
        )
        self.assert_422(status, payload)
        self.assertEqual(self.export_raw(), baseline)

    def test_release_idempotency_replay_and_reuse(self):
        body = {"package": "libz", "version": "1.0.0", "day": 4}
        status, first = self.call(
            "POST", "/releases", token="feed-token", key="k1", body=body
        )
        self.assertEqual(status, 201, first)
        # Semantic equal body with different key order and whitespace.
        raw = b'{ "day" : 4 , "version" : "1.0.0" , "package" : "libz" }'
        status, replay = self.call(
            "POST", "/releases", token="feed-token", key="k1", raw_body=raw
        )
        self.assertEqual(status, 201, replay)
        self.assertEqual(replay, first)
        self.assertEqual(len(self.export()["state"]["releases"]), 1)
        # Different body => reuse 409, original record preserved.
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="k1",
            body={"package": "libz", "version": "1.0.1", "day": 4},
        )
        self.assert_error(status, payload, 409, "idempotency_key_reuse")
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="k1", body=body
        )
        self.assertEqual(status, 201)
        self.assertEqual(payload, first)
        # Body validation still precedes repeated-key lookup.
        status, payload = self.call(
            "POST", "/releases", token="feed-token", key="k1",
            body={"package": "BAD", "version": "1.0.0", "day": 4},
        )
        self.assert_422(status, payload)
        # Different path same key => reuse.
        status, payload = self.call(
            "POST", "/advisories", token="feed-token", key="k1",
            body={"advisory_id": "A1", "package": "libz",
                  "ranges": [{"introduced": None, "fixed": None}],
                  "severity": 1, "likelihood": 1, "day": 4},
        )
        self.assert_error(status, payload, 409, "idempotency_key_reuse")
        # Same key on another caller is independent.
        status, payload = self.call(
            "POST", "/tokens", token="ops-token", key="k1",
            body={"role": "feed", "token": "feed-new", "day": 4},
        )
        self.assertEqual(status, 200, payload)
        # Key 1 and 200 chars are valid.
        for key in ["x", "k" * 200]:
            status, payload = self.call(
                "POST", "/releases", token="feed-new", key=key,
                body={"package": "other", "version": "1.0." + str(len(key) % 10), "day": 4},
            )
            self.assertEqual(status, 201, payload)


class AdvisoryTests(W2Base):
    def valid_advisory(self, advisory_id="A1", **overrides):
        body = {
            "advisory_id": advisory_id,
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 3,
        }
        body.update(overrides)
        return body

    def test_advisory_create_get_exploit(self):
        # Boundaries and range null cases.
        cases = [
            self.valid_advisory("A0", severity=0, likelihood=0, ranges=[
                {"introduced": None, "fixed": None}
            ]),
            self.valid_advisory("A1", severity=100, likelihood=1000, ranges=[
                {"introduced": None, "fixed": "1.0.0"},
                {"introduced": "2.0.0", "fixed": None},
                {"introduced": "1.0.0", "fixed": "1.0.1"},
            ] + [{"introduced": f"{i}.0.0", "fixed": f"{i}.1.0"} for i in range(3, 10)]),
        ]
        for index, body in enumerate(cases):
            status, payload = self.call(
                "POST", "/advisories", token="feed-token", key=f"adv-{index}", body=body
            )
            self.assertEqual(status, 201, payload)
            expected = {
                "advisory_id": body["advisory_id"],
                "ecosystem": "plain",
                "package": body["package"],
                "ranges": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": body["day"],
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }
            self.assertEqual(json.loads(payload), {"advisory": expected})
            status, payload = self.call("GET", f"/advisories/{body['advisory_id']}")
            self.assertEqual(status, 200, payload)
            self.assertEqual(json.loads(payload), {"advisory": expected})

        baseline = self.export_raw()
        bad = [
            {},
            {**self.valid_advisory("B1"), "extra": 1},
            {k: v for k, v in self.valid_advisory("B2").items() if k != "ranges"},
            {**self.valid_advisory("B3"), "advisory_id": "bad id"},
            {**self.valid_advisory("B4"), "advisory_id": ""},
            {**self.valid_advisory("B5"), "package": "BAD"},
            {**self.valid_advisory("B6"), "ranges": []},
            {**self.valid_advisory("B7"), "ranges": [
                {"introduced": None, "fixed": None}
            ] * 11},
            {**self.valid_advisory("B8"), "ranges": [{"introduced": None}]},
            {**self.valid_advisory("B9"), "ranges": [
                {"introduced": None, "fixed": None, "x": 1}
            ]},
            {**self.valid_advisory("B10"), "ranges": [
                {"introduced": "1.2.0", "fixed": "1.2.0"}
            ]},
            {**self.valid_advisory("B11"), "ranges": [
                {"introduced": "1.3.0", "fixed": "1.2.0"}
            ]},
            {**self.valid_advisory("B12"), "ranges": [
                {"introduced": "01.0.0", "fixed": None}
            ]},
            {**self.valid_advisory("B13"), "severity": -1},
            {**self.valid_advisory("B14"), "severity": 101},
            {**self.valid_advisory("B15"), "severity": True},
            {**self.valid_advisory("B16"), "severity": 1.0},
            {**self.valid_advisory("B17"), "likelihood": -1},
            {**self.valid_advisory("B18"), "likelihood": 1001},
            {**self.valid_advisory("B19"), "likelihood": False},
            {**self.valid_advisory("B20"), "day": -1},
            {**self.valid_advisory("B21"), "day": True},
        ]
        for index, body in enumerate(bad):
            status, payload = self.call(
                "POST", "/advisories", token="feed-token", key=f"badadv-{index}", body=body
            )
            self.assert_422(status, payload)
        self.assertEqual(self.export_raw(), baseline)

        # Package without release is allowed; exploit flow.
        status, payload = self.call(
            "POST", "/advisories", token="feed-token", key="adv-dup",
            body=self.valid_advisory("A0", day=3),
        )
        self.assert_error(status, payload, 409, "already_exists")
        status, payload = self.call(
            "POST", "/advisories", token="feed-token", key="adv-dup-stale",
            body=self.valid_advisory("A0", day=2),
        )
        self.assert_error(status, payload, 409, "stale_time")
        # Exploit flag.
        status, payload = self.call(
            "POST", "/advisories/A0/exploited", token="feed-token", key="exp-1",
            body={"day": 9},
        )
        self.assertEqual(status, 200, payload)
        adv0 = json.loads(payload)["advisory"]
        self.assertEqual(adv0["exploited_day"], 9)
        self.assertEqual(adv0["advisory_id"], "A0")
        self.assertEqual(self.export()["state"]["highest_day"], 9)
        status, payload = self.call("GET", "/advisories/A0")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["advisory"], adv0)
        status, payload = self.call(
            "POST", "/advisories/A0/exploited", token="feed-token", key="exp-2",
            body={"day": 10},
        )
        self.assert_error(status, payload, 409, "already_exploited")
        status, payload = self.call(
            "POST", "/advisories/A0/exploited", token="feed-token", key="exp-stale",
            body={"day": 8},
        )
        self.assert_error(status, payload, 409, "stale_time")
        # Exploited body/key validation.
        for index, body in enumerate([{}, {"day": 10, "x": 1}, {"day": -1}, {"day": True}, []]):
            status, payload = self.call(
                "POST", "/advisories/A1/exploited", token="feed-token",
                key=f"bad-exp-{index}", body=body,
            )
            self.assert_422(status, payload)
        status, payload = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token",
            raw_body=b"{",
        )
        self.assert_422(status, payload)
        status, payload = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token",
            body={"day": 10},
        )
        self.assert_422(status, payload)

    def test_advisory_idempotency_refusals_and_replay_before_stale(self):
        body = self.valid_advisory("A1", day=4)
        status, first = self.call(
            "POST", "/advisories", token="feed-token", key="a1", body=body
        )
        self.assertEqual(status, 201, first)
        # Advance highest day.
        self.assertEqual(self.call(
            "POST", "/advisories", token="feed-token", key="a2",
            body=self.valid_advisory("A2", day=20),
        )[0], 201)
        # Replay creation after stale day.
        status, replay = self.call(
            "POST", "/advisories", token="feed-token", key="a1", body=body
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay, first)
        # Stale refusal record replays exactly.
        stale_body = self.valid_advisory("A3", day=1)
        status, stale_first = self.call(
            "POST", "/advisories", token="feed-token", key="stale-a3", body=stale_body
        )
        self.assert_error(status, stale_first, 409, "stale_time")
        status, stale_replay = self.call(
            "POST", "/advisories", token="feed-token", key="stale-a3", body=stale_body
        )
        self.assertEqual(status, 409)
        self.assertEqual(stale_replay, stale_first)
        self.assertNotIn("A3", self.export()["state"]["advisories"])
        # already_exists refusal replays.
        dup_body = self.valid_advisory("A1", day=20)
        status, dup_first = self.call(
            "POST", "/advisories", token="feed-token", key="dup-a1", body=dup_body
        )
        self.assert_error(status, dup_first, 409, "already_exists")
        status, dup_replay = self.call(
            "POST", "/advisories", token="feed-token", key="dup-a1", body=dup_body
        )
        self.assertEqual(status, 409)
        self.assertEqual(dup_replay, dup_first)
        # Exploited success and replay; refusal replay.
        status, exp_first = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token", key="e1",
            body={"day": 21},
        )
        self.assertEqual(status, 200, exp_first)
        self.assertEqual(self.export()["state"]["highest_day"], 21)
        status, exp_replay = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token", key="e1",
            body={"day": 21},
        )
        self.assertEqual(status, 200)
        self.assertEqual(exp_replay, exp_first)
        status, exp_dup = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token", key="e2",
            body={"day": 22},
        )
        self.assert_error(status, exp_dup, 409, "already_exploited")
        status, exp_dup_replay = self.call(
            "POST", "/advisories/A1/exploited", token="feed-token", key="e2",
            body={"day": 22},
        )
        self.assertEqual(status, 409)
        self.assertEqual(exp_dup_replay, exp_dup)
        # Unknown team refusal replay.
        status, unk = self.call(
            "POST", "/tokens", token="ops-token", key="unk-team",
            body={"team_id": "missing", "token": "x-token", "day": 25},
        )
        self.assert_error(status, unk, 404, "not_found")
        status, unk_replay = self.call(
            "POST", "/tokens", token="ops-token", key="unk-team",
            body={"team_id": "missing", "token": "x-token", "day": 25},
        )
        self.assertEqual(status, 404)
        self.assertEqual(unk_replay, unk)
        self.assertEqual(self.export()["state"]["highest_day"], 21)
        # token_taken refusal replay.
        status, taken = self.call(
            "POST", "/tokens", token="ops-token", key="taken-key",
            body={"role": "feed", "token": "feed-token", "day": 25},
        )
        self.assert_error(status, taken, 409, "token_taken")
        status, taken_replay = self.call(
            "POST", "/tokens", token="ops-token", key="taken-key",
            body={"role": "feed", "token": "feed-token", "day": 25},
        )
        self.assertEqual(status, 409)
        self.assertEqual(taken_replay, taken)
        # already_released refusal replay.
        status, dup_rel = self.call(
            "POST", "/releases", token="feed-token", key="dup-rel-key",
            body={"package": "libz", "version": "1.0.0", "day": 22},
        )
        self.assertEqual(status, 201, dup_rel)
        status, dup_rel2 = self.call(
            "POST", "/releases", token="feed-token", key="dup-rel-key2",
            body={"package": "libz", "version": "1.0.0", "day": 22},
        )
        self.assert_error(status, dup_rel2, 409, "already_released")
        status, dup_rel2_replay = self.call(
            "POST", "/releases", token="feed-token", key="dup-rel-key2",
            body={"package": "libz", "version": "1.0.0", "day": 22},
        )
        self.assertEqual(status, 409)
        self.assertEqual(dup_rel2_replay, dup_rel2)


class StateTransferAndConcurrencyTests(W2Base):
    def populate(self, server=None):
        server = server or self.server
        port = server.port
        assert api_call(port, "POST", "/tokens", token="ops-token", key="t1",
                        body={"role": "feed", "token": "feed-new", "day": 1})[0] == 200
        assert api_call(port, "POST", "/releases", token="feed-new", key="r1",
                        body={"package": "libz", "version": "1.0.0", "day": 2})[0] == 201
        assert api_call(port, "POST", "/releases", token="feed-new", key="r1",
                        body={"package": "libz", "version": "1.0.0", "day": 2})[0] == 201
        assert api_call(port, "POST", "/advisories", token="feed-new", key="a1",
                        body={"advisory_id": "A1", "package": "libz",
                              "ranges": [{"introduced": "0.9.0", "fixed": "1.2.0"}],
                              "severity": 75, "likelihood": 120, "day": 3})[0] == 201
        assert api_call(port, "POST", "/advisories/A1/exploited", token="feed-new", key="e1",
                        body={"day": 4})[0] == 200
        # A refusal record too.
        assert api_call(port, "POST", "/releases", token="feed-new", key="r-dup",
                        body={"package": "libz", "version": "1.0.0", "day": 4})[0] == 409

    def test_populated_roundtrip_restart_replay(self):
        self.populate()
        doc = self.export()
        state = doc["state"]
        self.assertEqual(state["highest_day"], 4)
        self.assertEqual(len(state["releases"]), 1)
        self.assertEqual(len(state["advisories"]), 1)
        self.assertEqual(len(state["token_changes"]), 1)
        self.assertGreaterEqual(len(state["idempotency"]["feed"]), 4)

        data_dir = os.path.join(self.tmp.name, "w2-durable")
        s1 = self.start_server(data_dir=data_dir)
        api_call(s1.port, "POST", "/_test/reset", body=reset_body())
        self.populate(s1)
        doc = self.export(s1)
        s1.kill(9)
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        # Replay success after restart exact body, no double effect.
        status, payload = api_call(
            s2.port, "POST", "/releases", token="feed-new", key="r1",
            body={"package": "libz", "version": "1.0.0", "day": 2},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(payload), {
            "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2, "requires": []}
        })
        # Replay refusal after restart exact body.
        status, payload = api_call(
            s2.port, "POST", "/releases", token="feed-new", key="r-dup",
            body={"package": "libz", "version": "1.0.0", "day": 4},
        )
        self.assert_error(status, payload, 409, "already_released")
        self.assertEqual(len(self.export(s2)["state"]["releases"]), 1)
        # Old feed token stays unknown, new works.
        status, payload = api_call(
            s2.port, "POST", "/releases", token="feed-token", key="after-old",
            body={"package": "new", "version": "1.0.0", "day": 5},
        )
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = api_call(
            s2.port, "POST", "/releases", token="feed-new", key="after-new",
            body={"package": "new", "version": "1.0.0", "day": 5},
        )
        self.assertEqual(status, 201, payload)

        # Import into fresh instance.
        s3 = self.start_server()
        status, payload = api_call(s3.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.export(s3), doc)
        status, payload = api_call(
            s3.port, "POST", "/releases", token="feed-new", key="r1",
            body={"package": "libz", "version": "1.0.0", "day": 2},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(payload), {
            "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2, "requires": []}
        })
        status, payload = api_call(
            s3.port, "POST", "/releases", token="feed-new", key="r-dup",
            body={"package": "libz", "version": "1.0.0", "day": 4},
        )
        self.assert_error(status, payload, 409, "already_released")
        # New request after import respects highest day.
        status, payload = api_call(
            s3.port, "POST", "/releases", token="feed-new", key="stale-after-import",
            body={"package": "new", "version": "1.0.0", "day": 3},
        )
        self.assert_error(status, payload, 409, "stale_time")
        status, payload = api_call(
            s3.port, "POST", "/releases", token="feed-new", key="ok-after-import",
            body={"package": "new", "version": "1.0.0", "day": 5},
        )
        self.assertEqual(status, 201, payload)

    def test_forged_imports_rejected_atomically(self):
        self.populate()
        doc = self.export()
        target = self.start_server()
        status, _ = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204)
        baseline = self.export_raw(target)

        bad_docs = []

        def forge(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            bad_docs.append(recompute_checksum(state))

        forge(lambda s: s["releases"][0].__setitem__("version", "01.0.0"))
        forge(lambda s: s["releases"].append({"package": "x", "version": "1.0.0", "day": 2}))
        forge(lambda s: s.__setitem__("releases", []))  # idempotency success disagrees
        forge(lambda s: s["advisories"]["A1"].__setitem__("severity", 101))
        forge(lambda s: s["advisories"]["A1"].__setitem__("exploited_day", 2))
        forge(lambda s: s["advisories"]["A1"].__setitem__("extra", 1))
        forge(lambda s: s["token_changes"][0].__setitem__("new_token", "feed-token"))
        forge(lambda s: s["token_changes"].append(
            {"role": "feed", "team_id": None, "old_token": "feed-new",
             "new_token": "feed-new", "day": 5}
        ))
        forge(lambda s: s["used_tokens"].append("ghost"))
        forge(lambda s: s.__setitem__("used_tokens", list(reversed(s["used_tokens"]))))
        forge(lambda s: s["idempotency"]["feed"].__setitem__(
            "r1", {**s["idempotency"]["feed"]["r1"], "extra": 1}
        ))
        forge(lambda s: s["idempotency"]["feed"].__setitem__(
            "r1", {**s["idempotency"]["feed"]["r1"],
                   "response_body": {"release": {"package": "libz",
                                                 "version": "9.9.9", "day": 2}}}
        ))
        forge(lambda s: s["idempotency"]["feed"].__setitem__(
            "r1", {**s["idempotency"]["feed"]["r1"], "path": "/unknown"}
        ))
        forge(lambda s: s["idempotency"].__setitem__("team:t9", {"k": {}}))
        forge(lambda s: s["idempotency"]["feed"].pop("r1"))
        forge(lambda s: s.__setitem__("highest_day", 3))
        forge(lambda s: s.__setitem__("highest_day", True))
        forge(lambda s: s.__setitem__("scans", [{}]))
        forge(lambda s: s["deployments"]["d1"].__setitem__(
            "packages", [{"package": "libz", "version": "1.0.0"}]
        ))

        for index, bad in enumerate(bad_docs):
            status, payload = api_call(target.port, "POST", "/_test/import", body=bad)
            self.assert_422(status, payload)
            self.assertEqual(self.export_raw(target), baseline, f"case {index}")

    def test_refusal_records_roundtrip_and_restart(self):
        port = self.port
        # Create entities.
        self.assertEqual(api_call(port, "POST", "/releases", token="feed-token", key="r1",
                                  body={"package": "p", "version": "1.0.0", "day": 5})[0], 201)
        self.assertEqual(api_call(port, "POST", "/advisories", token="feed-token", key="a1",
                                  body={"advisory_id": "A1", "package": "p",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 50, "likelihood": 50, "day": 6})[0], 201)
        self.assertEqual(api_call(port, "POST", "/advisories/A1/exploited", token="feed-token",
                                  key="e1", body={"day": 7})[0], 200)
        # Refusals of every stored kind.
        self.assertEqual(api_call(port, "POST", "/releases", token="feed-token", key="rdup",
                                  body={"package": "p", "version": "1.0.0", "day": 7})[0], 409)
        self.assertEqual(api_call(port, "POST", "/releases", token="feed-token", key="rstale",
                                  body={"package": "q", "version": "1.0.0", "day": 1})[0], 409)
        self.assertEqual(api_call(port, "POST", "/advisories", token="feed-token", key="adup",
                                  body={"advisory_id": "A1", "package": "p",
                                        "ranges": [{"introduced": None, "fixed": None}],
                                        "severity": 1, "likelihood": 1, "day": 7})[0], 409)
        self.assertEqual(api_call(port, "POST", "/advisories", token="feed-token", key="astale",
                                  body={"advisory_id": "A2", "package": "p",
                                        "ranges": [{"introduced": None, "fixed": None}],
                                        "severity": 1, "likelihood": 1, "day": 2})[0], 409)
        self.assertEqual(api_call(port, "POST", "/advisories/A1/exploited", token="feed-token",
                                  key="edup", body={"day": 8})[0], 409)
        self.assertEqual(api_call(port, "POST", "/advisories/A1/exploited", token="feed-token",
                                  key="estale", body={"day": 3})[0], 409)
        self.assertEqual(api_call(port, "POST", "/tokens", token="ops-token", key="tunk",
                                  body={"team_id": "nope", "token": "tnew", "day": 8})[0], 404)
        self.assertEqual(api_call(port, "POST", "/tokens", token="ops-token", key="ttaken",
                                  body={"role": "feed", "token": "feed-token", "day": 8})[0], 409)
        self.assertEqual(api_call(port, "POST", "/tokens", token="ops-token", key="tstale",
                                  body={"role": "feed", "token": "fresh", "day": 4})[0], 409)
        doc = self.export()
        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.export(target), doc)
        status, payload = api_call(target.port, "POST", "/releases", token="feed-token",
                                   key="rdup",
                                   body={"package": "p", "version": "1.0.0", "day": 7})
        self.assert_error(status, payload, 409, "already_released")
        status, payload = api_call(target.port, "POST", "/tokens", token="ops-token",
                                   key="tunk",
                                   body={"team_id": "nope", "token": "tnew", "day": 8})
        self.assert_error(status, payload, 404, "not_found")

    def test_highest_day_and_stale_refusal_import_consistency(self):
        status, _ = api_call(self.port, "POST", "/releases", token="feed-token",
                             key="r1", body={"package": "p", "version": "1.0.0", "day": 5})
        self.assertEqual(status, 201)
        status, _ = api_call(self.port, "POST", "/releases", token="feed-token",
                             key="k2", body={"package": "q", "version": "1.0.0", "day": 4})
        self.assertEqual(status, 409)
        doc = self.export()
        self.assertEqual(doc["state"]["highest_day"], 5)

        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        baseline = self.export_raw(target)

        # highest_day must equal the max recorded day.
        state = copy.deepcopy(doc["state"])
        state["highest_day"] = 99
        status, payload = api_call(target.port, "POST", "/_test/import",
                                   body=recompute_checksum(state))
        self.assert_422(status, payload)
        self.assertEqual(self.export_raw(target), baseline)

        # A stale_time refusal must have request day strictly below highest_day.
        for bad_day in [5, 6, 500]:
            state = copy.deepcopy(doc["state"])
            state["idempotency"]["feed"]["k2"]["request_body"]["day"] = bad_day
            status, payload = api_call(target.port, "POST", "/_test/import",
                                       body=recompute_checksum(state))
            self.assert_422(status, payload)
            self.assertEqual(self.export_raw(target), baseline)

        # The valid document still imports and behaves from highest day 5.
        fresh = self.start_server()
        status, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        status, payload = api_call(fresh.port, "POST", "/releases", token="feed-token",
                                   key="r6", body={"package": "z", "version": "1.0.0", "day": 6})
        self.assertEqual(status, 201, payload)

        # Uninitialized fresh state must have highest_day 0.
        empty_server = self.start_server()
        empty_doc = self.export(empty_server)
        empty_state = copy.deepcopy(empty_doc["state"])
        empty_state["highest_day"] = 1
        status, payload = api_call(target.port, "POST", "/_test/import",
                                   body=recompute_checksum(empty_state))
        self.assert_422(status, payload)
        self.assertEqual(self.export_raw(target), baseline)

    def test_reset_clears_extended_state(self):
        self.populate()
        status, _ = api_call(self.port, "POST", "/_test/reset", body=reset_body(
            feed_token="feed-reset", scanner_token="scanner-reset", ops_token="ops-reset",
            teams=[{"team_id": "t9", "token": "team-reset"}],
            deployments=[{"deployment_id": "d9", "team_id": "t9",
                          "criticality": 1, "windows": [0]}],
        ))
        self.assertEqual(status, 204)
        state = self.export()["state"]
        self.assertEqual(state["highest_day"], 0)
        self.assertEqual(state["feed_token"], "feed-reset")
        self.assertEqual(state["releases"], [])
        self.assertEqual(state["advisories"], {})
        self.assertEqual(state["token_changes"], [])
        self.assertEqual(state["idempotency"], {})
        self.assertEqual(state["used_tokens"], sorted([
            "feed-reset", "scanner-reset", "ops-reset", "team-reset"
        ]))
        status, payload = api_call(self.port, "POST", "/releases", token="feed-new",
                                   key="k", body={"package": "a", "version": "1.0.0", "day": 0})
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = api_call(self.port, "GET", "/advisories/A1")
        self.assert_error(status, payload, 401, "unauthenticated")

    def test_concurrent_same_key_release_and_distinct_releases(self):
        def worker_same(index):
            return api_call(
                self.port, "POST", "/releases", token="feed-token", key="same-key",
                body={"package": "libz", "version": "1.0.0", "day": 5},
            )

        results = []
        barrier = threading.Barrier(20)
        def run_same():
            barrier.wait()
            results.append(worker_same(0))
        threads = [threading.Thread(target=run_same) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(len(results), 20)
        self.assertTrue(all(st == 201 for st, _ in results), results)
        self.assertEqual(len({payload for _, payload in results}), 1)
        doc = self.export()
        self.assertEqual(len(doc["state"]["releases"]), 1)
        self.assertEqual(doc["state"]["highest_day"], 5)

        outcomes = []
        lock = threading.Lock()
        def run_distinct(i):
            st, payload = api_call(
                self.port, "POST", "/releases", token="feed-token", key=f"k-{i}",
                body={"package": f"pkg-{i}", "version": "1.0.0", "day": 6},
            )
            with lock:
                outcomes.append((st, payload))
        threads = [threading.Thread(target=run_distinct, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertTrue(all(st == 201 for st, _ in outcomes), outcomes)
        doc = self.export()
        self.assertEqual(len(doc["state"]["releases"]), 21)
        self.assertEqual(doc["state"]["highest_day"], 6)
        self.assertEqual(len(doc["state"]["idempotency"]["feed"]), 21)


if __name__ == "__main__":
    unittest.main()
