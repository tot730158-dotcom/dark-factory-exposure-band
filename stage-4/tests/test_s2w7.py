"""Stage 2 W7 tests: hardening, malformed HTTP, concurrency, delivery."""

from __future__ import annotations

import copy
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.api import dispatch  # noqa: E402
from exposure.state import (  # noqa: E402
    FORMAT,
    SCHEMA,
    VERSION,
    StateStore,
    _checksum_for,
    validate_export_document,
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def raw_call(port, method, path, *, headers=None, body_bytes=None, timeout=30.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body_bytes, headers=dict(headers or {}))
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, resp.getheader("Content-Type"), payload
    finally:
        conn.close()


def api_call(port, method, path, *, token=None, key=None, body=None, timeout=30.0):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    status, _, payload = raw_call(
        port, method, path, headers=headers, body_bytes=data, timeout=timeout
    )
    return status, payload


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


class Server:
    def __init__(self, data_dir: str, cwd: str = STAGE):
        self.data_dir = data_dir
        self.cwd = cwd
        self.port = free_port()
        self.proc = None

    def start(self):
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = self.data_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "server.py"],
            cwd=self.cwd,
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
                status, _, _ = raw_call(self.port, "GET", "/health", timeout=1.0)
                if status == 200:
                    return self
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


def reset_body():
    return {
        "teams": [
            {"team_id": "t1", "token": "tt1"},
            {"team_id": "t2", "token": "tt2"},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 2,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d3",
                "team_id": "t1",
                "criticality": 5,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
        ],
        "feed_token": "feed",
        "scanner_token": "scan",
        "ops_token": "ops",
    }


def build_rich_stage2_doc():
    """Build a rich Stage 2 state document in-process using the service API."""
    store = StateStore(tempfile.mkdtemp())

    def call(method, path, token=None, key=None, body=None, expected=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None if body is None else json.dumps(body).encode("utf-8")
        status, out = dispatch(store, method, path, "", headers, data)
        if expected is not None:
            assert status == expected, (path, status, out[:300])
        elif status not in (200, 201, 204):
            raise AssertionError((path, status, out[:300]))
        return json.loads(out) if out else None

    call("POST", "/_test/reset", body=reset_body(), expected=204)
    releases = [
        ("plain", "p", "1.0.0", 0, "r1"),
        ("plain", "p", "2.0.0", 0, "r2"),
        ("heron", "h", "1.0.0", 0, "rh1"),
        ("heron", "h", "2.0", 0, "rh2"),
        ("heron", "h", "2.1", 0, "rh3"),
        ("wren", "w", "1.0.0", 0, "rw1"),
        ("wren", "w", "2.0.0-rc.1", 0, "rw2"),
        ("crane", "c", "1.0.0", 0, "rc1"),
        ("crane", "c", "2.0", 0, "rc2"),
    ]
    for eco, package, version, day, key in releases:
        call(
            "POST",
            "/releases",
            "feed",
            key,
            {"ecosystem": eco, "package": package, "version": version, "day": day},
            201,
        )
    call(
        "POST",
        "/releases",
        "feed",
        "rdup",
        {"package": "p", "version": "1.0.0", "day": 0},
        409,
    )
    call(
        "POST",
        "/deployments/d1/scans",
        "scan",
        "s1",
        {
            "day": 0,
            "packages": [
                {"package": "p", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "w", "version": "1.0.0"},
            ],
        },
        200,
    )
    call(
        "POST",
        "/deployments/d2/scans",
        "scan",
        "s2",
        {
            "day": 0,
            "packages": [
                {"package": "p", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "c", "version": "1.0.0"},
            ],
        },
        200,
    )
    call(
        "POST",
        "/deployments/d3/scans",
        "scan",
        "s3",
        {
            "day": 0,
            "packages": [
                {"package": "p", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
            ],
        },
        200,
    )
    advisories = [
        ("A1", "plain", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80),
        ("A2", "heron", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90),
        ("A3", "wren", "w", [{"introduced": "1.0.0", "fixed": "2.0.0-rc.1"}], 70),
        ("A4", "crane", "c", [{"introduced": "1.0.0", "fixed": "2.0"}], 60),
    ]
    for advisory_id, eco, package, ranges, severity in advisories:
        call(
            "POST",
            "/advisories",
            "feed",
            f"a-{advisory_id}",
            {
                "advisory_id": advisory_id,
                "ecosystem": eco,
                "package": package,
                "ranges": ranges,
                "severity": severity,
                "likelihood": 100,
                "day": 0,
            },
            201,
        )
    call("POST", "/advisories/A1/exploited", "feed", "ex1", {"day": 0}, 200)
    call("POST", "/advisories/A1/exploited", "feed", "ex1dup", {"day": 0}, 409)
    call(
        "POST",
        "/releases",
        "feed",
        "r3",
        {"ecosystem": "plain", "package": "p", "version": "3.0.0", "day": 1},
        201,
    )
    call(
        "POST",
        "/yanks",
        "feed",
        "y1",
        {"ecosystem": "heron", "package": "h", "version": "2.0", "day": 1},
        200,
    )
    call(
        "POST",
        "/yanks",
        "feed",
        "ydup",
        {"ecosystem": "heron", "package": "h", "version": "2.0.0", "day": 1},
        409,
    )
    call(
        "POST",
        "/yanks",
        "feed",
        "yunk",
        {"ecosystem": "heron", "package": "h", "version": "9.9", "day": 1},
        409,
    )
    call(
        "POST",
        "/deployments/d1/changes",
        "ops",
        "ch1",
        {"day": 1, "criticality": 4},
        200,
    )
    call(
        "POST",
        "/tokens",
        "ops",
        "tok1",
        {"role": "scanner", "token": "scan2", "day": 1},
        200,
    )
    call(
        "POST",
        "/tokens",
        "ops",
        "toktaken",
        {"role": "scanner", "token": "scan2", "day": 1},
        409,
    )
    call(
        "POST",
        "/freezes",
        "tt2",
        "f1",
        {"deployment_id": "d2", "from": 2, "until": 4, "day": 1},
        201,
    )
    call(
        "POST",
        "/freezes",
        "tt1",
        "f404",
        {"deployment_id": "d2", "from": 2, "until": 4, "day": 1},
        404,
    )
    call("POST", "/plans", "ops", "pl2", {"day": 2, "slots": 2}, 201)
    call("POST", "/plans", "ops", "pl2dup", {"day": 2, "slots": 2}, 409)
    call(
        "POST",
        "/releases",
        "feed",
        "rz",
        {"ecosystem": "plain", "package": "z", "version": "1.0.0", "day": 10},
        201,
    )
    call("POST", "/plans", "ops", "plstale", {"day": 1, "slots": 1}, 409)
    return store.export_document()


def recompute_stage2_checksum(state_obj):
    doc = {
        "format": FORMAT,
        "version": VERSION,
        "schema": SCHEMA,
        "state": state_obj,
        "checksum": _checksum_for(FORMAT, VERSION, SCHEMA, state_obj),
    }
    return doc


class HardeningStateValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_doc = build_rich_stage2_doc()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = Server(self.temp.name).start()
        self.port = self.server.port
        status, payload = api_call(
            self.port, "POST", "/_test/import", body=self.base_doc
        )
        self.assertEqual(status, 204, payload)
        status, raw = api_call(self.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        self.baseline = raw

    def tearDown(self):
        self.server.stop()
        self.temp.cleanup()

    def assert_forged_rejected(self, mutator, label):
        state_obj = copy.deepcopy(self.base_doc["state"])
        mutator(state_obj)
        forged = recompute_stage2_checksum(state_obj)
        status, out = api_call(self.port, "POST", "/_test/import", body=forged)
        self.assertEqual(status, 422, (label, out))
        self.assertEqual(json.loads(out)["error"]["code"], "validation_failed", label)
        status, current = api_call(self.port, "GET", "/_test/export")
        self.assertEqual(current, self.baseline, label)

    def test_native_response_type_tampering_rejected(self):
        def set_leaf(path, value):
            def mutator(st):
                cur = st
                for part in path[:-1]:
                    cur = cur[part]
                cur[path[-1]] = value
            return mutator

        # Release response day: bool/float equality traps.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "r3", "response_body", "release", "day"], True),
            "release response day bool",
        )
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "r3", "response_body", "release", "day"], 1.0),
            "release response day float",
        )
        # Advisory severity/likelihood wrong numeric types.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "a-A1", "response_body", "advisory", "severity"], 80.0),
            "advisory response severity float",
        )
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "a-A1", "response_body", "advisory", "likelihood"], True),
            "advisory response likelihood bool",
        )
        # Exploited response numeric tamper.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "ex1", "response_body", "advisory", "exploited_day"], True),
            "exploited response day bool",
        )
        # Plan response day/slots bool.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "ops", "pl2", "response_body", "plan", "day"], 2.0),
            "plan response day float",
        )
        # Token rotation response day bool.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "ops", "tok1", "response_body", "token", "day"], True),
            "token response day bool",
        )
        # Yank / freeze response day wrong type.
        self.assert_forged_rejected(
            set_leaf(["idempotency", "feed", "y1", "response_body", "yank", "day"], True),
            "yank response day bool",
        )
        self.assert_forged_rejected(
            set_leaf(["idempotency", "team:t2", "f1", "response_body", "freeze", "from"], 2.0),
            "freeze response from float",
        )
        # Response extra/missing fields.
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["feed"]["r1"]["response_body"]["release"].__setitem__("extra", 1),
            "release response extra",
        )
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"]["response_body"]["plan"]["upgrades"][0].pop("ecosystem"),
            "plan upgrade response missing ecosystem",
        )

    def test_plan_yank_freeze_and_upgrade_tampering_rejected(self):
        # The stored plan upgrade ordering/selection must match yanks + freezes + policy.
        plan = self.base_doc["state"]["plans"]["2"]
        self.assertGreaterEqual(len(plan["upgrades"]), 1)
        first = plan["upgrades"][0]

        def replace_upgrade(st, new_upgrades):
            st["plans"]["2"]["upgrades"] = copy.deepcopy(new_upgrades)
            st["idempotency"]["ops"]["pl2"]["response_body"]["plan"]["upgrades"] = copy.deepcopy(new_upgrades)

        # Frozen deployment d2 can never appear in the day-2 plan.
        self.assert_forged_rejected(
            lambda st: replace_upgrade(
                st,
                [
                    {
                        "deployment_id": "d2",
                        "ecosystem": "plain",
                        "package": "p",
                        "version": "2.0.0",
                    }
                ],
            ),
            "plan upgrade frozen deployment",
        )
        # Yanked heron 2.0 cannot be chosen (policy must use 2.1).
        self.assert_forged_rejected(
            lambda st: replace_upgrade(
                st,
                [
                    {
                        "deployment_id": "d1",
                        "ecosystem": "heron",
                        "package": "h",
                        "version": "2.0",
                    }
                ],
            ),
            "plan upgrade yanked release",
        )
        # Non-existent release / missing deployment.
        self.assert_forged_rejected(
            lambda st: replace_upgrade(
                st,
                [
                    {
                        "deployment_id": "d1",
                        "ecosystem": "heron",
                        "package": "h",
                        "version": "9.9",
                    }
                ],
            ),
            "plan upgrade unreleased release",
        )
        self.assert_forged_rejected(
            lambda st: replace_upgrade(
                st,
                [
                    {
                        "deployment_id": "d9",
                        "ecosystem": "plain",
                        "package": "p",
                        "version": "2.0.0",
                    }
                ],
            ),
            "plan upgrade unknown deployment",
        )
        # Dropping required upgrade violates rule 4.
        self.assert_forged_rejected(
            lambda st: replace_upgrade(st, []),
            "plan missing required upgrades",
        )
        # Adding an extra upgrade beyond policy / slots.
        self.assert_forged_rejected(
            lambda st: replace_upgrade(
                st,
                copy.deepcopy(plan["upgrades"]) + [copy.deepcopy(first)],
            ),
            "plan duplicate deployment package upgrade",
        )

    def test_yanks_freezes_exposures_and_context_tampering_rejected(self):
        # Yank duplicate / unknown release / bad order.
        def dup_yank(st):
            st["yanks"].append(copy.deepcopy(st["yanks"][0]))

        def yank_day_before_release(st):
            st["yanks"][0]["day"] = 0
            st["yanks"][0]["version"] = "1.0.0"  # release day 0; make another forged test
            st["yanks"][0]["package"] = "p"
            st["yanks"][0]["ecosystem"] = "plain"

        self.assert_forged_rejected(dup_yank, "duplicate yank")
        self.assert_forged_rejected(
            lambda st: st["yanks"][0].__setitem__("deployment_id", "d1"),
            "yank extra field",
        )
        self.assert_forged_rejected(
            lambda st: st["yanks"][0].__setitem__("day", 11),
            "yank day above highest",
        )
        # Freeze unknown deployment, invalid interval, order.
        self.assert_forged_rejected(
            lambda st: st["freezes"][0].__setitem__("deployment_id", "unknown"),
            "freeze unknown deployment",
        )
        self.assert_forged_rejected(
            lambda st: st["freezes"][0].__setitem__("from", 0),
            "freeze from before request day",
        )
        self.assert_forged_rejected(
            lambda st: st["freezes"][0].__setitem__("until", 1),
            "freeze until before from",
        )
        self.assert_forged_rejected(
            lambda st: st["freezes"][0].__setitem__("day", True),
            "freeze day bool",
        )
        # Exposure consistency.
        key = next(iter(self.base_doc["state"]["exposures"]))
        self.assert_forged_rejected(
            lambda st: st["exposures"][key].__setitem__("fix_by", 999),
            "exposure fix_by tamper",
        )
        self.assert_forged_rejected(
            lambda st: st["exposures"][key].__setitem__("opened_day", 99),
            "exposure opened_day above highest",
        )
        self.assert_forged_rejected(
            lambda st: st["exposures"][key].__setitem__("version", "9.9.9"),
            "exposure version tamper",
        )
        self.assert_forged_rejected(
            lambda st: st["exposures"][key].pop("ecosystem"),
            "exposure missing ecosystem",
        )
        # Plan context tampering: yank/freeze counts, event/exploited context.
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"].__setitem__("request_yank_count", 0),
            "plan hides earlier yank",
        )
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"].__setitem__("request_freeze_count", 0),
            "plan hides earlier freeze",
        )
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"].__setitem__("request_freeze_count", 2),
            "plan freeze context selects future freeze",
        )
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"].__setitem__("plan_event_seq", 99),
            "plan event seq beyond events",
        )
        self.assert_forged_rejected(
            lambda st: st["idempotency"]["ops"]["pl2"].__setitem__(
                "plan_exploited_advisories", []
            ),
            "plan hides prior exploited advisory",
        )
        # Deployment/advisory consistency.
        self.assert_forged_rejected(
            lambda st: st["advisories"]["A1"].__setitem__("exploited_day", 99),
            "advisory exploited day above highest",
        )
        self.assert_forged_rejected(
            lambda st: st["deployments"]["d1"]["packages"][0].__setitem__(
                "version", "1.0.0-other"
            ),
            "deployment invalid version",
        )
        self.assert_forged_rejected(
            lambda st: st["deployments"]["d1"].__setitem__("packages", []),
            "deployment packages mismatch scan",
        )


class ContextDependencyHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = Server(self.temp.name).start()
        self.port = self.server.port

    def tearDown(self):
        self.server.stop()
        self.temp.cleanup()

    def post(self, path, token, key, body, expected):
        status, payload = api_call(
            self.port, "POST", path, token=token, key=key, body=body
        )
        self.assertEqual(status, expected, (path, status, payload))
        return payload

    def export_doc(self):
        status, payload = api_call(self.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def assert_forged_doc_rejected(self, state_obj):
        forged = recompute_stage2_checksum(state_obj)
        status, out = api_call(self.port, "POST", "/_test/import", body=forged)
        self.assertEqual(status, 422, out)
        self.assertEqual(json.loads(out)["error"]["code"], "validation_failed")

    def base_reset(self):
        status, payload = api_call(
            self.port, "POST", "/_test/reset", body=reset_body()
        )
        self.assertEqual(status, 204, payload)

    def test_same_day_success_role_swap_rejected(self):
        self.base_reset()
        self.post(
            "/releases",
            "feed",
            "q1",
            {"package": "q1", "version": "1.0.0", "day": 5},
            201,
        )
        self.post(
            "/releases",
            "feed",
            "q2",
            {"package": "q2", "version": "1.0.0", "day": 5},
            201,
        )
        doc = self.export_doc()
        state = copy.deepcopy(doc["state"])
        self.assertEqual(
            state["idempotency"]["feed"]["q1"]["request_highest_day"], 0
        )
        self.assertEqual(
            state["idempotency"]["feed"]["q2"]["request_highest_day"], 5
        )
        state["idempotency"]["feed"]["q1"]["request_highest_day"] = 5
        state["idempotency"]["feed"]["q2"]["request_highest_day"] = 0
        self.assert_forged_doc_rejected(state)
        # Genuine document remains valid.
        status, payload = api_call(
            self.port, "POST", "/_test/import", body=doc
        )
        self.assertEqual(status, 204, payload)

    def test_scan_release_day_dependency_enforced(self):
        self.base_reset()
        self.post(
            "/releases",
            "feed",
            "r1",
            {"package": "p", "version": "1.0.0", "day": 0},
            201,
        )
        self.post(
            "/deployments/d1/scans",
            "scan",
            "s1",
            {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
            200,
        )
        self.post(
            "/releases",
            "feed",
            "r2",
            {"package": "p", "version": "2.0.0", "day": 5},
            201,
        )
        doc = self.export_doc()
        state = copy.deepcopy(doc["state"])
        # Move p 1.0.0's release to day 5 while keeping the day-0 scan that uses it.
        for release in state["releases"]:
            if release["package"] == "p" and release["version"] == "1.0.0":
                release["day"] = 5
        rec1 = state["idempotency"]["feed"]["r1"]
        rec1["request_body"]["day"] = 5
        rec1["response_body"]["release"]["day"] = 5
        rec1["request_highest_day"] = 0
        rec2 = state["idempotency"]["feed"]["r2"]
        rec2["request_highest_day"] = 5
        self.assert_forged_doc_rejected(state)

    def test_plan_context_scan_and_release_prefix_coherence(self):
        self.base_reset()
        self.post(
            "/releases",
            "feed",
            "q1",
            {"package": "q", "version": "1.0.0", "day": 0},
            201,
        )
        self.post(
            "/releases",
            "feed",
            "p1",
            {"package": "p", "version": "1.0.0", "day": 0},
            201,
        )
        self.post(
            "/releases",
            "feed",
            "p2",
            {"package": "p", "version": "2.0.0", "day": 0},
            201,
        )
        self.post(
            "/deployments/d1/scans",
            "scan",
            "s1",
            {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
            200,
        )
        self.post(
            "/advisories",
            "feed",
            "a1",
            {
                "advisory_id": "A1",
                "package": "p",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 0,
            },
            201,
        )
        self.post("/plans", "ops", "pl", {"day": 0, "slots": 1}, 201)
        doc = self.export_doc()
        self.assertEqual(len(doc["state"]["plans"]["0"]["upgrades"]), 1)
        state = copy.deepcopy(doc["state"])
        # Plan context says it happened before releases p1/p2 (release_count=1),
        # yet its event prefix includes the scan that required release p1.
        state["plans"]["0"]["upgrades"] = []
        state["idempotency"]["ops"]["pl"]["response_body"]["plan"]["upgrades"] = []
        state["idempotency"]["ops"]["pl"]["plan_release_count"] = 1
        self.assert_forged_doc_rejected(state)

    def test_plan_context_exploit_requires_publication_in_prefix(self):
        self.base_reset()
        self.post(
            "/releases",
            "feed",
            "p1",
            {"package": "p", "version": "1.0.0", "day": 0},
            201,
        )
        self.post(
            "/deployments/d1/scans",
            "scan",
            "s1",
            {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
            200,
        )
        self.post(
            "/advisories",
            "feed",
            "a1",
            {
                "advisory_id": "A1",
                "package": "p",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 0,
            },
            201,
        )
        self.post("/advisories/A1/exploited", "feed", "ex1", {"day": 0}, 200)
        self.post("/plans", "ops", "pl", {"day": 0, "slots": 1}, 201)
        doc = self.export_doc()
        state = copy.deepcopy(doc["state"])
        self.assertIn(
            "A1",
            state["idempotency"]["ops"]["pl"]["plan_exploited_advisories"],
        )
        # event_seq=1 includes the scan but excludes the advisory publication event.
        state["idempotency"]["ops"]["pl"]["plan_event_seq"] = 1
        self.assert_forged_doc_rejected(state)


class MalformedHttpAndConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = Server(self.temp.name).start()
        self.port = self.server.port
        status, payload = api_call(self.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204, payload)

    def tearDown(self):
        self.server.stop()
        self.temp.cleanup()

    def assert_json_error_response(self, data: bytes, expected_status=None, allow_health=False):
        head, _, body = data.partition(b"\r\n\r\n")
        self.assertNotIn(b"Traceback", data)
        self.assertIn(b"application/json", head)
        self.assertNotIn(b"HTTP/1.1 500", head)
        self.assertTrue(head.startswith(b"HTTP/1.1 "), head)
        if expected_status is not None:
            self.assertTrue(head.startswith(f"HTTP/1.1 {expected_status}".encode()), head)
        doc = json.loads(body)
        if allow_health and doc == {"status": "ok"}:
            return
        self.assertEqual(set(doc.keys()), {"error"})
        self.assertIn("code", doc["error"])
        self.assertIn("message", doc["error"])

    def test_malformed_http_and_bodies_never_500(self):
        cases = [
            b"BADREQUEST\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: x\r\nBad Header Line\r\nConnection: close\r\n\r\n",
            b"GET /exposures?limit=%FF HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ops\r\nConnection: close\r\n\r\n",
            b"GET /exposures?limit=999 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ops\r\nConnection: close\r\n\r\n",
            b"GET /exposures?limit=1&limit=2 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ops\r\nConnection: close\r\n\r\n",
            b"GET /exposures?after=a/b/c HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ops\r\nConnection: close\r\n\r\n",
            b"GET /exposures?ecosystem=rust HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ops\r\nConnection: close\r\n\r\n",
            b"GET /summary HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\nConnection: close\r\n\r\n",
            b"POST /dashboard HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            b"PROPFIND /dashboard HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
            b"POST /_test/reset HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\n",
            b"POST /_test/import HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
            b"POST /_test/import HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull",
            b"POST /releases HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer feed\r\nIdempotency-Key: k\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{",
            b"POST /releases HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer feed\r\nIdempotency-Key: k\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntrue",
            b"POST /releases HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer feed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ]
        for case in cases:
            response = raw_http(self.port, case)
            self.assert_json_error_response(response, allow_health=True)
        # Invalid UTF-8 JSON body.
        response = raw_http(
            self.port,
            b"POST /releases HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer feed\r\n"
            b"Idempotency-Key: utf\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
            b"Connection: close\r\n\r\n\xff\xfe",
        )
        self.assert_json_error_response(response)
        # State remains at reset.
        status, raw = api_call(self.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["state"]["releases"], [])

    def test_fifty_concurrent_requests_stable(self):
        # Prepare some state so GETs are meaningful.
        status, payload = api_call(
            self.port,
            "POST",
            "/releases",
            token="feed",
            key="r-prep",
            body={"package": "p", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(status, 201, payload)

        def task(index):
            if index % 3 == 0:
                status, _ = api_call(self.port, "GET", "/summary", token="ops", timeout=10)
            elif index % 3 == 1:
                status, _ = api_call(
                    self.port, "GET", "/exposures?limit=50", token="ops", timeout=10
                )
            else:
                status, _ = api_call(self.port, "GET", "/dashboard", timeout=10)
            return status

        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=50) as executor:
            statuses = list(executor.map(task, range(50)))
        elapsed = time.perf_counter() - started
        self.assertEqual(statuses, [200] * 50)
        self.assertLess(elapsed, 10.0, f"concurrent requests took {elapsed:.3f}s")


class DeliveryAndCleanCopyTests(unittest.TestCase):
    def test_delivery_files_for_stage2(self):
        dockerfile = Path(STAGE, "Dockerfile").read_text(encoding="utf-8")
        runmd = Path(STAGE, "RUN.md").read_text(encoding="utf-8")
        dockerignore = Path(STAGE, ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("COPY server.py /app/server.py", dockerfile)
        self.assertIn("COPY exposure /app/exposure", dockerfile)
        self.assertIn("VOLUME [\"/data\"]", dockerfile)
        self.assertIn("EXPOSE 8080", dockerfile)
        self.assertIn("CMD [\"python3\", \"-u\", \"server.py\"]", dockerfile)
        for forbidden in ("pip install", "apt-get", "curl ", "wget "):
            self.assertNotIn(forbidden, dockerfile)
        self.assertNotIn("stage-1", dockerfile)
        self.assertTrue(Path(STAGE, "exposure/dashboard.py").is_file())
        for needle in (
            "Exposure Stage 4",
            "stage-4/",
            "docker build -t exposure-stage4 .",
            "docker run -d --name exposure-stage4 -p 8080:8080 -e PORT=8080 exposure-stage4",
            "curl -i http://127.0.0.1:8080/health",
            "curl -i http://127.0.0.1:8080/dashboard",
            "docker stop exposure-stage4",
            "docker start exposure-stage4",
            "PORT=8080 DATA_DIR=./data python3 -u server.py",
            "GET /_test/export",
            "POST /_test/import",
            "POST /_test/reset",
        ):
            self.assertIn(needle, runmd)
        for ignored in ("tests/", "data/", "__pycache__/", "*.pyc"):
            self.assertIn(ignored, dockerignore)

    def test_clean_stage2_copy_runs_without_stage1_tree(self):
        with tempfile.TemporaryDirectory() as work:
            copy_root = Path(work, "stage-2-copy")
            copy_root.mkdir()
            shutil.copy2(Path(STAGE, "server.py"), copy_root / "server.py")
            shutil.copytree(
                Path(STAGE, "exposure"),
                copy_root / "exposure",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            data_dir = os.path.join(work, "data")
            server = Server(data_dir, cwd=str(copy_root)).start()
            try:
                status, content_type, _ = raw_call(server.port, "GET", "/dashboard")
                self.assertEqual(status, 200)
                self.assertIn("text/html", content_type)
                status, _, payload = raw_call(server.port, "GET", "/health")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(payload), {"status": "ok"})
                status, payload = api_call(
                    server.port, "POST", "/_test/reset", body=reset_body()
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="r1",
                    body={"package": "p", "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    server.port, "GET", "/_test/export"
                )
                self.assertEqual(status, 200)
                doc = json.loads(payload)
                self.assertEqual(doc["state"]["releases"][0]["ecosystem"], "plain")
                status, payload = api_call(
                    server.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(server.port, "GET", "/_test/export")
                self.assertEqual(json.loads(payload), doc)
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
