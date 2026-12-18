"""Stage 1 W1 tests: validators, reset/export/import, durability, auth scaffold."""

from __future__ import annotations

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

from exposure import auth  # noqa: E402
from exposure.errors import ApiError  # noqa: E402
from exposure.state import validate_export_document, validate_reset_body  # noqa: E402
from exposure.validation import (  # noqa: E402
    is_int,
    validate_criticality,
    validate_day,
    validate_id,
    validate_package,
    validate_range,
    validate_ranges,
    validate_version,
    validate_windows,
    version_in_range,
    version_tuple,
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_request(port, method, path, body=None, headers=None, timeout=15.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = dict(headers or {})
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, dict(resp.getheaders()), payload
    finally:
        conn.close()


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
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"server exited early: {out!r} {err!r}")
            try:
                status, _, _ = http_request(self.port, "GET", "/health", timeout=1.0)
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
                self.proc.stdout.close()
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
                self.proc.stdout.close()
                self.proc.stderr.close()
            except Exception:
                pass
            self.proc = None


class ValidatorTests(unittest.TestCase):
    def assertBad(self, fn, *args):
        with self.assertRaises(ApiError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_versions(self):
        self.assertEqual(version_tuple("0.0.0"), (0, 0, 0))
        self.assertEqual(
            version_tuple("999999999.999999999.999999999"),
            (999999999, 999999999, 999999999),
        )
        self.assertGreater(version_tuple("1.10.0"), version_tuple("1.9.0"))
        self.assertEqual(validate_version("1.2.3"), "1.2.3")
        for bad in [
            "01.0.0", "1.00.0", "1.2.03", "1000000000.0.0", "0.1000000000.0",
            "0.0.1000000000", "1.2", "1.2.3.4", " 1.2.3", "1.2.3 ", "1.2.3\n",
            "v1.2.3", "-1.2.3", "1.2.3-alpha", "", 1, None, True,
        ]:
            self.assertBad(validate_version, bad)

    def test_ranges(self):
        rng = validate_range({"introduced": "1.0.0", "fixed": "1.2.0"})
        self.assertTrue(version_in_range("1.0.0", rng))
        self.assertTrue(version_in_range("1.1.9", rng))
        self.assertFalse(version_in_range("0.9.9", rng))
        self.assertFalse(version_in_range("1.2.0", rng))
        only_intro = validate_range({"introduced": "1.0.0", "fixed": None})
        self.assertTrue(version_in_range("999.0.0", only_intro))
        self.assertFalse(version_in_range("0.9.0", only_intro))
        only_fixed = validate_range({"introduced": None, "fixed": "2.0.0"})
        self.assertTrue(version_in_range("0.0.0", only_fixed))
        self.assertFalse(version_in_range("2.0.0", only_fixed))
        both_null = validate_range({"introduced": None, "fixed": None})
        self.assertTrue(version_in_range("123.456.789", both_null))
        self.assertBad(validate_range, {"introduced": "1.2.0", "fixed": "1.2.0"})
        self.assertBad(validate_range, {"introduced": "1.3.0", "fixed": "1.2.0"})
        self.assertBad(validate_range, {"introduced": "1.0.0"})
        self.assertBad(validate_range, {"introduced": "1.0.0", "fixed": None, "x": 1})
        self.assertBad(validate_range, {"introduced": 1, "fixed": None})
        self.assertEqual(len(validate_ranges([{"introduced": None, "fixed": None}])), 1)
        self.assertBad(validate_ranges, [])
        self.assertBad(validate_ranges, [{"introduced": None, "fixed": None}] * 11)

    def test_names_ids_days(self):
        self.assertEqual(validate_package("a"), "a")
        self.assertEqual(validate_package("a" + "b" * 63), "a" + "b" * 63)
        for bad in ["", "A", "-a", "a_b", "a.b", "a" * 65, "a b", 1, None]:
            self.assertBad(validate_package, bad)
        self.assertEqual(validate_id("x"), "x")
        self.assertEqual(validate_id("A_b-.:9" + "z" * 57), "A_b-.:9" + "z" * 57)
        for bad in ["", "a/b", "a b", "a" * 65, "a\n", 1, None, True]:
            self.assertBad(validate_id, bad)
        self.assertEqual(validate_day(0), 0)
        self.assertEqual(validate_day(10**12), 10**12)
        for bad in [-1, True, False, 1.0, "1", None]:
            self.assertBad(validate_day, bad)

    def test_windows_criticality(self):
        self.assertEqual(validate_windows([3, 0, 6]), [3, 0, 6])
        for bad in [[], [1, 1], [-1], [7], [1.0], ["1"], [True], "0,1", None]:
            self.assertBad(validate_windows, bad)
        for good in [1, 2, 3, 4, 5]:
            self.assertEqual(validate_criticality(good), good)
        for bad in [0, 6, True, False, 3.0, "3", None]:
            self.assertBad(validate_criticality, bad)
        self.assertTrue(is_int(3))
        self.assertFalse(is_int(True))
        self.assertFalse(is_int(3.0))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start(self, data_dir=None, port=None):
        data_dir = data_dir or os.path.join(self.tmp.name, f"data-{len(self.servers)}")
        server = ServerProcess(data_dir, port)
        server.start()
        self.servers.append(server)
        return server

    def export(self, server):
        status, _, payload = http_request(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def test_health_and_unknown_route(self):
        server = self.start()
        status, headers, body = http_request(server.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        status, headers, body = http_request(server.port, "GET", "/nope")
        self.assertEqual(status, 404)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertEqual(json.loads(body)["error"]["code"], "not_found")
        status, _, body = http_request(server.port, "POST", "/nope", body={})
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["error"]["code"], "not_found")
        status, _, body = http_request(server.port, "POST", "/health", body={})
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["error"]["code"], "not_found")

    def test_fresh_export_and_import(self):
        a = self.start()
        fresh = self.export(a)
        self.assertEqual(fresh["state"]["highest_day"], 0)
        self.assertIsNone(fresh["state"]["feed_token"])
        b = self.start()
        status, _, body = http_request(
            b.port, "POST", "/_test/import", body=fresh
        )
        self.assertEqual(status, 204, body)
        self.assertEqual(self.export(b), fresh)

    def test_reset_valid_and_invalid(self):
        server = self.start()
        status, _, body = http_request(server.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204, body)
        self.assertEqual(body, b"")
        doc = self.export(server)
        state = doc["state"]
        self.assertEqual(state["highest_day"], 0)
        self.assertEqual(state["feed_token"], "feed-token")
        self.assertEqual(state["scanner_token"], "scanner-token")
        self.assertEqual(state["ops_token"], "ops-token")
        self.assertEqual(set(state["teams"].keys()), {"t1", "t2"})
        self.assertEqual(state["teams"]["t1"]["token"], "team-token-1")
        self.assertEqual(state["deployments"]["d1"]["windows"], [0, 3])
        self.assertEqual(state["deployments"]["d2"]["criticality"], 5)
        self.assertEqual(state["used_tokens"], sorted([
            "feed-token", "scanner-token", "ops-token", "team-token-1", "team-token-2"
        ]))
        self.assertEqual(state["releases"], [])
        self.assertEqual(state["advisories"], {})
        self.assertEqual(state["scans"], [])
        self.assertEqual(state["changes"], [])
        self.assertEqual(state["exposures"], {})
        self.assertEqual(state["plans"], {})
        self.assertEqual(state["idempotency"], {})

        baseline = self.export(server)
        invalid_payloads = []
        def add(mutator):
            payload = reset_body()
            mutator(payload)
            invalid_payloads.append(payload)

        for key in ["teams", "deployments", "feed_token", "scanner_token", "ops_token"]:
            add(lambda p, k=key: p.pop(k))
        add(lambda p: p.__setitem__("extra", 1))
        add(lambda p: p.__setitem__("teams", "nope"))
        add(lambda p: p.__setitem__("deployments", {}))
        add(lambda p: p["teams"].append({"team_id": "t3"}))
        add(lambda p: p["teams"].append({"team_id": "t3", "token": "x", "extra": 1}))
        add(lambda p: p["teams"].append("nope"))
        add(lambda p: p["teams"].append({"team_id": "t1", "token": "other"}))
        add(lambda p: p["teams"].append({"team_id": "t3", "token": "team-token-1"}))
        add(lambda p: p["teams"].append({"team_id": "t3", "token": "ops-token"}))
        add(lambda p: p["teams"].append({"team_id": "", "token": "new-token"}))
        add(lambda p: p["teams"].append({"team_id": "bad id", "token": "new-token"}))
        add(lambda p: p["teams"].append({"team_id": "t3", "token": ""}))
        add(lambda p: p["teams"].append({"team_id": "t3", "token": 5}))
        add(lambda p: p["teams"][0].__setitem__("team_id", 5))
        add(lambda p: p.__setitem__("feed_token", ""))
        add(lambda p: p.__setitem__("feed_token", "scanner-token"))
        add(lambda p: p.__setitem__("feed_token", "team-token-1"))
        add(lambda p: p.__setitem__("scanner_token", "ops-token"))
        add(lambda p: p.__setitem__("ops_token", None))
        add(lambda p: p["deployments"].append({"deployment_id": "d3"}))
        add(lambda p: p["deployments"].append({
            "deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0], "extra": 1
        }))
        add(lambda p: p["deployments"].append({
            "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]
        }))
        add(lambda p: p["deployments"].append({
            "deployment_id": "d3", "team_id": "missing", "criticality": 3, "windows": [0]
        }))
        add(lambda p: p["deployments"].append({
            "deployment_id": "bad id", "team_id": "t1", "criticality": 3, "windows": [0]
        }))
        for crit in [0, 6, True, False, 3.0, "3", None]:
            add(lambda p, c=crit: p["deployments"][0].__setitem__("criticality", c))
        for win in [[], [1, 1], [-1], [7], [1.0], ["1"], [True], "0", None]:
            add(lambda p, w=win: p["deployments"][0].__setitem__("windows", w))
        add(lambda p: p.pop("teams"))
        add(lambda p: p["deployments"][0].pop("windows"))

        for index, payload in enumerate(invalid_payloads):
            status, _, body = http_request(server.port, "POST", "/_test/reset", body=payload)
            self.assertEqual(status, 422, f"case {index}: {payload!r} -> {status} {body!r}")
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(server), baseline, f"state changed on case {index}")

        for raw in [b"", b"{", b"null", b"[]", b'"x"', b'{"teams": [], "teams": []}',
                    b'{"teams": [], "deployments": [], "feed_token": "a", '
                    b'"scanner_token": "b", "ops_token": "c", "feed_token": "d"}']:
            status, _, body = http_request(server.port, "POST", "/_test/reset", body=raw)
            self.assertEqual(status, 422, f"raw {raw!r} -> {status} {body!r}")
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(server), baseline)

        status, _, body = http_request(
            server.port, "POST", "/_test/reset",
            body={"teams": [], "deployments": [], "feed_token": "f",
                  "scanner_token": "s", "ops_token": "o"},
        )
        self.assertEqual(status, 204)
        self.assertEqual(self.export(server)["state"]["deployments"], {})

    def test_sigkill_durability_after_reset_and_import(self):
        data_dir = os.path.join(self.tmp.name, "durable")
        server = self.start(data_dir=data_dir)
        status, _, _ = http_request(server.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204)
        expected = self.export(server)
        server.kill(9)

        server2 = self.start(data_dir=data_dir)
        self.assertEqual(self.export(server2), expected)

        other = self.start()
        other_reset = reset_body(
            teams=[{"team_id": "t9", "token": "team-token-9"}],
            deployments=[{"deployment_id": "d9", "team_id": "t9", "criticality": 1, "windows": [5]}],
            feed_token="feed-9", scanner_token="scanner-9", ops_token="ops-9",
        )
        status, _, _ = http_request(other.port, "POST", "/_test/reset", body=other_reset)
        self.assertEqual(status, 204)
        imported_doc = self.export(other)
        status, _, _ = http_request(server2.port, "POST", "/_test/import", body=imported_doc)
        self.assertEqual(status, 204)
        server2.kill(9)

        server3 = self.start(data_dir=data_dir)
        self.assertEqual(self.export(server3), imported_doc)

    def test_export_import_roundtrip_and_rejections(self):
        source = self.start()
        status, _, _ = http_request(source.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204)
        doc = self.export(source)
        self.assertEqual(doc["format"], "exposure-stage2-export")
        self.assertEqual(doc["version"], 2)
        self.assertTrue(doc["checksum"].startswith("sha256:"))
        self.assertEqual(len(doc["checksum"]), len("sha256:") + 64)

        target = self.start()
        before = self.export(target)
        status, _, body = http_request(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        self.assertEqual(self.export(target), doc)

        def recompute_checksum(state_obj):
            import hashlib
            payload = {
                "format": "exposure-stage2-export",
                "version": 1,
                "schema": "exposure-stage2-state-v2",
                "state": state_obj,
            }
            canonical = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            forged = dict(payload)
            forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
            return forged

        bad_docs = [
            {},
            [],
            "x",
            {k: v for k, v in doc.items() if k != "format"},
            {k: v for k, v in doc.items() if k != "checksum"},
            {k: v for k, v in doc.items() if k != "state"},
            {**doc, "format": "other"},
            {**doc, "version": 3},
            {**doc, "version": True},
            {**doc, "schema": "other"},
            {**doc, "checksum": "sha256:" + "0" * 64},
            {**doc, "checksum": "md5:abc"},
            {**doc, "extra": 1},
        ]
        tampered = json.loads(json.dumps(doc))
        tampered["state"]["highest_day"] = 5
        bad_docs.append(tampered)
        for index, bad in enumerate(bad_docs):
            status, _, body = http_request(target.port, "POST", "/_test/import", body=bad)
            self.assertEqual(status, 422, f"bad doc {index} -> {status} {body!r}")
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(target), doc)

        import copy
        bad_states = []
        def with_state(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            bad_states.append(recompute_checksum(state))

        bad_states.append(recompute_checksum({}))
        with_state(lambda s: s.__setitem__("highest_day", -1))
        with_state(lambda s: s.__setitem__("highest_day", True))
        with_state(lambda s: s.__setitem__("highest_day", "0"))
        with_state(lambda s: s.__setitem__("extra", 1))
        with_state(lambda s: s.pop("releases"))
        with_state(lambda s: s.__setitem__("releases", [{"package": "a", "version": "1.0.0", "day": 0}]))
        with_state(lambda s: s.__setitem__("advisories", {"A1": {}}))
        with_state(lambda s: s.__setitem__("scans", [{}]))
        with_state(lambda s: s.__setitem__("plans", {"0": {}}))
        with_state(lambda s: s.__setitem__("idempotency", {"ops": {}}))
        with_state(lambda s: s.__setitem__("teams", []))
        with_state(lambda s: s.__setitem__("used_tokens", ["wrong"]))
        with_state(lambda s: s.__setitem__("feed_token", None))
        with_state(lambda s: s.__setitem__("feed_token", s["scanner_token"]))
        with_state(lambda s: s["teams"]["t1"].__setitem__("token", "oops"))
        with_state(lambda s: s["teams"]["t1"].__setitem__("team_id", "wrong"))
        with_state(lambda s: s["deployments"]["d1"].__setitem__("team_id", "missing"))
        with_state(lambda s: s["deployments"]["d1"].__setitem__("criticality", 9))
        with_state(lambda s: s["deployments"]["d1"].__setitem__("packages", [{"package": "a", "version": "1.0.0"}]))
        with_state(lambda s: s["deployments"]["d1"].__setitem__("last_scan_day", 0))
        with_state(lambda s: s["deployments"]["d1"].pop("packages"))
        with_state(lambda s: s["deployments"].__setitem__("d3", dict(s["deployments"]["d1"])))

        for index, bad in enumerate(bad_states):
            status, _, body = http_request(target.port, "POST", "/_test/import", body=bad)
            self.assertEqual(status, 422, f"bad state {index} -> {status} {body!r}")
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(target), doc)

        for raw in [b"", b"{", b"null", b"[]", b'{"format":"x","format":"y"}']:
            status, _, body = http_request(target.port, "POST", "/_test/import", body=raw)
            self.assertEqual(status, 422)
            self.assertEqual(json.loads(body)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(target), doc)

    def test_concurrent_requests_serialized(self):
        server = self.start()
        status, _, _ = http_request(server.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204)
        doc = self.export(server)
        errors = []

        def worker(index):
            try:
                if index % 3 == 0:
                    st, _, payload = http_request(server.port, "GET", "/_test/export")
                    if st != 200 or json.loads(payload) != doc:
                        errors.append(f"export {index}: {st}")
                elif index % 3 == 1:
                    st, _, payload = http_request(
                        server.port, "POST", "/_test/import", body=doc
                    )
                    if st != 204:
                        errors.append(f"import {index}: {st} {payload!r}")
                else:
                    st, _, _ = http_request(server.port, "GET", "/health")
                    if st != 200:
                        errors.append(f"health {index}: {st}")
            except Exception as exc:
                errors.append(f"worker {index}: {exc!r}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(errors, [])
        self.assertEqual(self.export(server), doc)


class AuthScaffoldTests(unittest.TestCase):
    def setUp(self):
        self.state = validate_reset_body(reset_body())

    def assertApiError(self, fn, status, code):
        with self.assertRaises(ApiError) as ctx:
            fn()
        self.assertEqual((ctx.exception.status, ctx.exception.code), (status, code))

    def test_authenticate(self):
        caller = auth.authenticate(self.state, {"Authorization": "Bearer feed-token"})
        self.assertEqual(caller.kind, "feed")
        caller = auth.authenticate(self.state, {"Authorization": "Bearer scanner-token"})
        self.assertEqual(caller.kind, "scanner")
        caller = auth.authenticate(self.state, {"Authorization": "Bearer ops-token"})
        self.assertEqual(caller.kind, "ops")
        caller = auth.authenticate(self.state, {"Authorization": "Bearer team-token-2"})
        self.assertEqual((caller.kind, caller.team_id), ("team", "t2"))
        self.assertEqual(caller.key, "team:t2")
        for headers in [
            {},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer "},
            {"Authorization": "bearer feed-token"},
            {"Authorization": "Basic abc"},
            {"Authorization": "Bearer unknown"},
            {"Authorization": "Bearer  feed-token"},
            {"Authorization": "Bearer feed-token "},
        ]:
            self.assertApiError(
                lambda h=headers: auth.authenticate(self.state, h), 401, "unauthenticated"
            )

    def test_may_and_path(self):
        feed = auth.Caller("feed")
        ops = auth.Caller("ops")
        team1 = auth.Caller("team", "t1")
        self.assertApiError(lambda: auth.require_may(feed, ("ops",)), 403, "forbidden")
        auth.require_may(ops, ("ops",))
        auth.require_may(team1, ("team", "ops"))
        dep = auth.check_deployment_path(self.state, team1, "d1")
        self.assertEqual(dep["deployment_id"], "d1")
        self.assertApiError(
            lambda: auth.check_deployment_path(self.state, team1, "d2"), 404, "not_found"
        )
        self.assertApiError(
            lambda: auth.check_deployment_path(self.state, ops, "missing"), 404, "not_found"
        )
        self.assertApiError(
            lambda: auth.check_deployment_path(self.state, ops, "bad id"), 404, "not_found"
        )
        self.assertEqual(
            auth.check_deployment_path(self.state, ops, "d2")["deployment_id"], "d2"
        )

    def test_stale_day_and_idempotency(self):
        state = self.state
        self.assertEqual(auth.check_stale_time(state, 0), 0)
        auth.accept_day(state, 5, 201)
        self.assertEqual(state["highest_day"], 5)
        auth.accept_day(state, 9, 422)
        self.assertEqual(state["highest_day"], 5)
        auth.accept_day(state, 9, 200)
        self.assertEqual(state["highest_day"], 9)
        auth.check_stale_time(state, 9)
        self.assertApiError(lambda: auth.check_stale_time(state, 8), 409, "stale_time")

        headers = {"Idempotency-Key": "key-1"}
        self.assertEqual(auth.validate_idempotency_key_header(headers), "key-1")
        for bad in [{}, {"Idempotency-Key": ""}, {"Idempotency-Key": "x" * 201}]:
            self.assertApiError(
                lambda h=bad: auth.validate_idempotency_key_header(h),
                422,
                "validation_failed",
            )
        caller = auth.Caller("ops")
        body = {"day": 1, "slots": 2}
        self.assertIsNone(
            auth.check_repeated_idempotency(state, caller, "key-1", "/plans", body)
        )
        auth.store_idempotency_response(state, caller, "key-1", "/plans", body, 201, {"plan": {}})
        self.assertEqual(
            auth.check_repeated_idempotency(state, caller, "key-1", "/plans", body),
            (201, {"plan": {}}),
        )
        self.assertApiError(
            lambda: auth.check_repeated_idempotency(
                state, caller, "key-1", "/plans", {"day": 1, "slots": 3}
            ),
            409,
            "idempotency_key_reuse",
        )
        self.assertApiError(
            lambda: auth.check_repeated_idempotency(
                state, caller, "key-1", "/changes", body
            ),
            409,
            "idempotency_key_reuse",
        )

    def test_pipeline_order(self):
        state = self.state
        pipeline = auth.EndpointPipeline(
            state,
            {"Authorization": "Bearer feed-token", "Idempotency-Key": "k1"},
            "/releases",
        )
        caller = pipeline.run_token()
        self.assertEqual(caller.kind, "feed")
        self.assertApiError(
            lambda: pipeline.run_may(("ops",)), 403, "forbidden"
        )
        pipeline.run_may(("feed",))
        pipeline.run_path_ids(lambda c: None)
        body = pipeline.run_body(lambda: {"day": 3}, requires_idempotency=True)
        self.assertEqual(body, {"day": 3})
        self.assertIsNone(pipeline.run_repeated_idempotency())
        auth.store_idempotency_response(state, caller, "k1", "/releases", body, 201, {"release": {}})
        self.assertEqual(pipeline.run_repeated_idempotency(), (201, {"release": {}}))
        self.assertEqual(pipeline.run_stale_time(3), 3)

        bad_pipeline = auth.EndpointPipeline(
            state, {"Authorization": "Bearer unknown"}, "/releases"
        )
        self.assertApiError(bad_pipeline.run_token, 401, "unauthenticated")

        no_may = auth.EndpointPipeline(
            state, {"Authorization": "Bearer team-token-1"}, "/plans"
        )
        no_may.run_token()
        self.assertApiError(lambda: no_may.run_may(("ops",)), 403, "forbidden")

        stale_pipeline = auth.EndpointPipeline(
            state, {"Authorization": "Bearer ops-token"}, "/plans"
        )
        stale_pipeline.run_token()
        auth.accept_day(state, 10, 200)
        self.assertApiError(lambda: stale_pipeline.run_stale_time(9), 409, "stale_time")
        self.assertEqual(stale_pipeline.run_stale_time(10), 10)


if __name__ == "__main__":
    unittest.main()
