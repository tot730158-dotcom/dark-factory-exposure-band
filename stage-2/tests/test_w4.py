"""Stage 1 W4 tests: plans, summary/risk, plan idempotency, export/import."""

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

ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def raw_call(port, method, path, *, headers=None, body_bytes=None, timeout=20.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body_bytes, headers=dict(headers or {}))
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, payload
    finally:
        conn.close()


def api_call(port, method, path, *, token=None, key=None, body=None, raw_body=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if raw_body is not None:
        data = raw_body
        headers.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    status, payload = raw_call(port, method, path, headers=headers, body_bytes=data)
    return status, payload


def reset_body(deployments=None, teams=None, **tokens):
    body = {
        "teams": teams if teams is not None else [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": deployments if deployments is not None else [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [6]},
        ],
        "feed_token": tokens.get("feed_token", "feed-token"),
        "scanner_token": tokens.get("scanner_token", "scanner-token"),
        "ops_token": tokens.get("ops_token", "ops-token"),
    }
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


class W4Base(unittest.TestCase):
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

    def reset(self, **kwargs):
        st, payload = api_call(self.port, "POST", "/_test/reset", body=reset_body(**kwargs))
        self.assertEqual(st, 204, payload)

    def export(self, server=None):
        server = server or self.server
        st, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(st, 200)
        return json.loads(payload)

    def export_raw(self, server=None):
        server = server or self.server
        st, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(st, 200)
        return payload

    def assert_error(self, status, payload, expected_status, code):
        self.assertEqual(status, expected_status, payload)
        doc = json.loads(payload)
        self.assertEqual(set(doc.keys()), {"error"})
        self.assertEqual(set(doc["error"].keys()), {"code", "message"})
        self.assertEqual(doc["error"]["code"], code)
        return doc

    def assert_422(self, status, payload):
        return self.assert_error(status, payload, 422, "validation_failed")

    def release(self, package, version, day, key):
        return api_call(
            self.port, "POST", "/releases", token="feed-token", key=key,
            body={"package": package, "version": version, "day": day},
        )

    def scan(self, deployment_id, packages, day, key):
        return api_call(
            self.port, "POST", f"/deployments/{deployment_id}/scans",
            token="scanner-token", key=key,
            body={"day": day, "packages": packages},
        )

    def advisory(self, advisory_id, package, ranges, severity, likelihood, day, key):
        return api_call(
            self.port, "POST", "/advisories", token="feed-token", key=key,
            body={
                "advisory_id": advisory_id, "package": package, "ranges": ranges,
                "severity": severity, "likelihood": likelihood, "day": day,
            },
        )

    def exploit(self, advisory_id, day, key):
        return api_call(
            self.port, "POST", f"/advisories/{advisory_id}/exploited",
            token="feed-token", key=key, body={"day": day},
        )

    def change(self, deployment_id, day, key, **fields):
        body = {"day": day}
        body.update(fields)
        return api_call(
            self.port, "POST", f"/deployments/{deployment_id}/changes",
            token="ops-token", key=key, body=body,
        )

    def plan(self, day, slots, key, token="ops-token"):
        return api_call(
            self.port, "POST", "/plans", token=token, key=key,
            body={"day": day, "slots": slots},
        )

    def summary(self, token="ops-token"):
        return api_call(self.port, "GET", "/summary", token=token)


class PlanAuthValidationTests(W4Base):
    def test_auth_body_key_order_routes(self):
        # Auth checks.
        for token, expected in [(None, 401), ("unknown", 401),
                                ("feed-token", 403), ("scanner-token", 403),
                                ("team-token-1", 403)]:
            st, payload = api_call(
                self.port, "POST", "/plans", token=token, key="k",
                body={"day": 0, "slots": 1},
            )
            if expected == 401:
                self.assert_error(st, payload, 401, "unauthenticated")
            else:
                self.assert_error(st, payload, 403, "forbidden")
        st, payload = api_call(self.port, "POST", "/plans", token="ops-token", key="k",
                               body={"day": 0, "slots": 1})
        self.assertEqual(st, 201, payload)
        # Body validation.
        baseline = self.export_raw()
        bad_bodies = [
            {}, [], {"day": 0}, {"slots": 1},
            {"day": 0, "slots": 1, "extra": 1},
            {"day": -1, "slots": 1},
            {"day": True, "slots": 1},
            {"day": 0.0, "slots": 1},
            {"day": "0", "slots": 1},
            {"day": 0, "slots": -1},
            {"day": 0, "slots": 1001},
            {"day": 0, "slots": True},
            {"day": 0, "slots": 1.0},
            {"day": 0, "slots": "1"},
            {"day": 0, "slots": None},
        ]
        # Reset after initial plan so day0 is free and baseline deterministic.
        self.reset()
        self.assertEqual(self.release("p", "1.0.0", 5, "rel-p")[0], 201)
        baseline = self.export_raw()
        for index, body in enumerate(bad_bodies):
            st, payload = api_call(
                self.port, "POST", "/plans", token="ops-token", key=f"bad-{index}", body=body
            )
            self.assert_422(st, payload)
        for raw in [b"", b"{", b"[]", b"null"]:
            st, payload = api_call(
                self.port, "POST", "/plans", token="ops-token", key="raw-bad", raw_body=raw
            )
            self.assert_422(st, payload)
        # Missing/invalid key with stale body day 0 (highest 5) => 422 before stale.
        st, payload = api_call(self.port, "POST", "/plans", token="ops-token",
                               body={"day": 0, "slots": 0})
        self.assert_422(st, payload)
        for key in ["", "k" * 201]:
            st, payload = api_call(self.port, "POST", "/plans", token="ops-token", key=key,
                                   body={"day": 0, "slots": 0})
            self.assert_422(st, payload)
        self.assertEqual(self.export_raw(), baseline)
        # Summary auth.
        for token, expected in [(None, 401), ("unknown", 401),
                                ("feed-token", 403), ("scanner-token", 403),
                                ("team-token-1", 403)]:
            st, payload = self.summary(token=token)
            if expected == 401:
                self.assert_error(st, payload, 401, "unauthenticated")
            else:
                self.assert_error(st, payload, 403, "forbidden")
        st, payload = self.summary()
        self.assertEqual(st, 200, payload)
        self.assertEqual(json.loads(payload), {
            "day": 5, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        })
        # Unknown/incorrect-method routes remain 404; no extra endpoints.
        for method, path in [("GET", "/plans"), ("POST", "/summary"),
                             ("GET", "/unknown"), ("POST", "/unknown")]:
            st, payload = api_call(self.port, method, path, token="ops-token", body={})
            self.assert_error(st, payload, 404, "not_found")

    def test_plan_one_per_day_refusal_replay_reuse_and_no_side_effects(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "1.2.0", 0, "r2")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r3")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 1, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 10, 1, "a1"
        )[0], 201)
        state_before = self.export()["state"]
        st, first = self.plan(3, 1, "plan1")
        self.assertEqual(st, 201, first)
        expected = {"plan": {"day": 3, "slots": 1, "upgrades": [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ]}}
        self.assertEqual(json.loads(first), expected)
        state_after = self.export()["state"]
        self.assertEqual(state_after["highest_day"], 3)
        # Plan changes nothing a deployment runs, exposures, or scans.
        for key in ["deployments", "exposures", "scans"]:
            self.assertEqual(state_after[key], state_before[key])
        self.assertEqual(state_after["plans"]["3"], expected["plan"])
        # Replay same key/body exact, no new state/journal entry.
        raw_before = self.export_raw()
        st, replay = self.plan(3, 1, "plan1")
        self.assertEqual(st, 201)
        self.assertEqual(replay, first)
        self.assertEqual(self.export_raw(), raw_before)
        # Same day new key => already_planned; replay exact.
        st, dup = self.plan(3, 2, "plan2")
        self.assert_error(st, dup, 409, "already_planned")
        st, dup_replay = self.plan(3, 2, "plan2")
        self.assertEqual(st, 409)
        self.assertEqual(dup_replay, dup)
        self.assertEqual(self.export()["state"]["highest_day"], 3)
        # Same key different body / different path => reuse.
        st, payload = self.plan(3, 2, "plan1")
        self.assert_error(st, payload, 409, "idempotency_key_reuse")
        st, payload = api_call(
            self.port, "POST", "/tokens", token="ops-token", key="plan1",
            body={"role": "feed", "token": "feed-new", "day": 3},
        )
        self.assert_error(st, payload, 409, "idempotency_key_reuse")
        # Stale plan day refusal stored and replayed.
        st, stale = self.plan(2, 1, "plan-stale")
        self.assert_error(st, stale, 409, "stale_time")
        st, stale_replay = self.plan(2, 1, "plan-stale")
        self.assertEqual(st, 409)
        self.assertEqual(stale_replay, stale)
        # Replay original plan after higher day still returns 201 exact.
        self.assertEqual(self.release("z", "1.0.0", 8, "rz")[0], 201)
        st, replay_after = self.plan(3, 1, "plan1")
        self.assertEqual(st, 201)
        self.assertEqual(replay_after, first)
        # slots=0 uses no upgrades and still creates plan/raises day.
        st, zero = self.plan(9, 0, "plan-zero")
        self.assertEqual(st, 201, zero)
        self.assertEqual(json.loads(zero), {"plan": {"day": 9, "slots": 0, "upgrades": []}})
        self.assertEqual(self.export()["state"]["highest_day"], 9)
        # Day already planned at 9 now => already_planned.
        st, payload = self.plan(9, 1, "plan-nine-again")
        self.assert_error(st, payload, 409, "already_planned")


class PlanSelectionTests(W4Base):
    def setUp(self):
        super().setUp()
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])

    def test_starting_policy_oldest_closing_release_and_ranges(self):
        for ver in ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]:
            self.assertEqual(self.release("p", ver, 0, f"r-{ver}")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a1"
        )[0], 201)
        st, payload = self.plan(0, 1, "p1")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])

        # Numeric version order: 1.10.0 > 1.9.0; fixed boundary exclusive.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        self.assertEqual(self.release("q", "1.9.0", 0, "rq1")[0], 201)
        self.assertEqual(self.release("q", "1.10.0", 0, "rq2")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "q", "version": "1.9.0"}], 0, "sq")[0], 200)
        self.assertEqual(self.advisory(
            "Q1", "q", [{"introduced": "1.0.0", "fixed": "1.10.0"}], 50, 10, 0, "aq"
        )[0], 201)
        st, payload = self.plan(0, 1, "pq")
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "q", "version": "1.10.0"}
        ])

        # Ranges with multiple intervals: 1.2.0 is outside every range.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for ver in ["1.0.0", "1.1.0", "1.2.0", "1.4.0"]:
            self.assertEqual(self.release("r", ver, 0, f"rr-{ver}")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "r", "version": "1.0.0"}], 0, "sr")[0], 200)
        self.assertEqual(self.advisory(
            "R1", "r", [
                {"introduced": "1.0.0", "fixed": "1.2.0"},
                {"introduced": "1.3.0", "fixed": "1.5.0"},
            ], 50, 10, 0, "ar"
        )[0], 201)
        st, payload = self.plan(0, 1, "pr")
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "r", "version": "1.2.0"}
        ])

        # No released version outside all ranges => no upgrade even with slots (rule 4).
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for ver in ["1.0.0", "1.1.0"]:
            self.assertEqual(self.release("n", ver, 0, f"rn-{ver}")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "n", "version": "1.0.0"}], 0, "sn")[0], 200)
        self.assertEqual(self.advisory(
            "N1", "n", [{"introduced": None, "fixed": None}], 50, 10, 0, "an"
        )[0], 201)
        st, payload = self.plan(0, 5, "pn")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [])

    def test_windows_day_mod7_and_changes_effective(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0]},
        ])
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a1"
        )[0], 201)
        # Change windows from [0] to [5] at day 5, criticality to 5.
        self.assertEqual(self.change("d1", 5, "ch", criticality=5, windows=[5])[0], 200)
        # Plan day 5 uses new windows [5] => eligible.
        st, payload = self.plan(5, 1, "p5")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        # Plan day 6 (mod 7 = 6) is not in windows [5] => empty upgrades.
        st, payload = self.plan(6, 3, "p6")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [])
        # Plan day 12 (mod 7 = 5) includes windows [5].
        st, payload = self.plan(12, 1, "p12")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])

    def test_ranking_weights_exploited_overdue_criticality_and_ties(self):
        # Different packages per deployment for independent weights.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for pkg in ["p1", "p2", "p3"]:
            self.assertEqual(self.release(pkg, "1.0.0", 0, f"r-{pkg}-1")[0], 201)
            self.assertEqual(self.release(pkg, "2.0.0", 0, f"r-{pkg}-2")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p1", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.scan("d2", [{"package": "p2", "version": "1.0.0"}], 0, "s2")[0], 200)
        self.assertEqual(self.scan("d3", [{"package": "p3", "version": "1.0.0"}], 0, "s3")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 40, 10, 0, "a1"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A2", "p2", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 10, 10, 0, "a2"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A3", "p3", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 20, 10, 0, "a3"
        )[0], 201)
        self.assertEqual(self.exploit("A2", 5, "e2")[0], 200)
        # At day 100: d1 weight 3*40*5=600 (overdue), d2 3*10*10=300 (exploited),
        # d3 3*20=60.
        st, payload = self.plan(100, 1, "rank1")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p1", "version": "2.0.0"}
        ])
        st, payload = self.plan(101, 2, "rank2")
        self.assertEqual(st, 201, payload)
        self.assertEqual(
            [(u["deployment_id"], u["package"]) for u in json.loads(payload)["plan"]["upgrades"]],
            [("d1", "p1"), ("d2", "p2")],
        )
        st, payload = self.plan(102, 3, "rank3")
        self.assertEqual(st, 201, payload)
        self.assertEqual(
            [(u["deployment_id"], u["package"]) for u in json.loads(payload)["plan"]["upgrades"]],
            [("d1", "p1"), ("d2", "p2"), ("d3", "p3")],
        )

        # Tie: lower deployment_id then lower advisory_id.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": ALL_DAYS},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": ALL_DAYS},
        ])
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.scan("d2", [{"package": "p", "version": "1.0.0"}], 0, "s2")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a1"
        )[0], 201)
        st, payload = self.plan(0, 1, "tie1")
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        st, payload = self.plan(1, 2, "tie2")
        self.assertEqual(
            [u["deployment_id"] for u in json.loads(payload)["plan"]["upgrades"]],
            ["d1", "d2"],
        )
        # Tie advisory_id on same deployment but different packages.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": ALL_DAYS},
        ])
        for pkg in ["p", "q"]:
            self.assertEqual(self.release(pkg, "1.0.0", 0, f"r-{pkg}-1")[0], 201)
            self.assertEqual(self.release(pkg, "2.0.0", 0, f"r-{pkg}-2")[0], 201)
        self.assertEqual(self.scan(
            "d1", [{"package": "q", "version": "1.0.0"}, {"package": "p", "version": "1.0.0"}],
            0, "s1",
        )[0], 200)
        self.assertEqual(self.advisory(
            "A2", "q", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "aq"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "ap"
        )[0], 201)
        st, payload = self.plan(0, 1, "adv-tie1")
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        st, payload = self.plan(1, 2, "adv-tie2")
        self.assertEqual(
            [(u["deployment_id"], u["package"]) for u in json.loads(payload)["plan"]["upgrades"]],
            [("d1", "p"), ("d1", "q")],
        )

        # Change criticality affects ranking from change day on: "b" beats "a".
        self.reset(deployments=[
            {"deployment_id": "a", "team_id": "t1", "criticality": 1, "windows": ALL_DAYS},
            {"deployment_id": "b", "team_id": "t1", "criticality": 1, "windows": ALL_DAYS},
        ])
        for pkg in ["p1", "p2"]:
            self.assertEqual(self.release(pkg, "1.0.0", 0, f"r-{pkg}-1")[0], 201)
            self.assertEqual(self.release(pkg, "2.0.0", 0, f"r-{pkg}-2")[0], 201)
        self.assertEqual(self.scan("a", [{"package": "p1", "version": "1.0.0"}], 0, "sa")[0], 200)
        self.assertEqual(self.scan("b", [{"package": "p2", "version": "1.0.0"}], 0, "sb")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a1"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A2", "p2", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a2"
        )[0], 201)
        self.assertEqual(self.change("b", 5, "cb", criticality=5)[0], 200)
        st, payload = self.plan(5, 1, "crit-change")
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "b", "ecosystem": "plain", "package": "p2", "version": "2.0.0"}
        ])

    def test_slots_limit_single_upgrade_per_pair_and_same_pair_advisories(self):
        # Same deployment/package with two advisories: one upgrade only.
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for ver in ["1.0.0", "1.5.0", "2.0.0"]:
            self.assertEqual(self.release("p", ver, 0, f"r-{ver}")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "1.5.0"}], 90, 10, 0, "a1"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A2", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 10, 0, "a2"
        )[0], 201)
        st, payload = self.plan(0, 2, "same-pair")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "1.5.0"}
        ])
        # slots 0 always empty even with open exposures.
        st, payload = self.plan(1, 0, "zero-slots")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [])
        # Empty exposures -> empty upgrades.
        self.reset()
        st, payload = self.plan(0, 5, "empty")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [])


class SummaryTests(W4Base):
    def test_summary_counts_risk_overdue_strict_and_changes(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        st, payload = self.summary()
        self.assertEqual(st, 200, payload)
        self.assertEqual(json.loads(payload), {
            "day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        })
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 10, 0, "a1"
        )[0], 201)
        self.assertEqual(self.advisory(
            "A2", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 95, 10, 0, "a2"
        )[0], 201)
        # Day 0: 2 open, risk 3*(50+95)=435.
        st, payload = self.summary()
        self.assertEqual(json.loads(payload), {
            "day": 0, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 435,
        })
        # Exploit A1 at day 5; A2 fix_by=0+7=7 not overdue yet.
        self.assertEqual(self.exploit("A1", 5, "e1")[0], 200)
        st, payload = self.summary()
        self.assertEqual(json.loads(payload), {
            "day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 1,
            "risk": 3 * 50 * 10 + 3 * 95,
        })
        # Day 7 exactly equals fix_by of A2: not overdue (strict >).
        self.assertEqual(self.release("z", "1.0.0", 7, "rz")[0], 201)
        st, payload = self.summary()
        self.assertEqual(json.loads(payload), {
            "day": 7, "open_exposures": 2, "overdue": 0, "exploited_open": 1,
            "risk": 3 * 50 * 10 + 3 * 95,
        })
        # Day 8 > 7: A2 overdue factor 5.
        self.assertEqual(self.release("y", "1.0.0", 8, "ry")[0], 201)
        st, payload = self.summary()
        self.assertEqual(json.loads(payload), {
            "day": 8, "open_exposures": 2, "overdue": 1, "exploited_open": 1,
            "risk": 3 * 50 * 10 + 3 * 95 * 5,
        })
        # Change criticality to 5 at day 9; summary uses new criticality.
        self.assertEqual(self.change("d1", 9, "c1", criticality=5)[0], 200)
        st, payload = self.summary()
        self.assertEqual(json.loads(payload), {
            "day": 9, "open_exposures": 2, "overdue": 1, "exploited_open": 1,
            "risk": 5 * 50 * 10 + 5 * 95 * 5,
        })
        # Summary has no side effects / no journal entry.
        before = self.export_raw()
        self.assertEqual(self.summary()[0], 200)
        self.assertEqual(self.export_raw(), before)
        self.assertEqual(self.export()["state"]["highest_day"], 9)

    def test_summary_multiple_deployments_and_exploited_multiplier(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": ALL_DAYS},
        ])
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.scan(
            "d1", [{"package": "p", "version": "1.0.0"}], 0, "s1"
        )[0], 200)
        self.assertEqual(self.scan(
            "d2", [{"package": "p", "version": "1.0.0"}], 0, "s2"
        )[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 40, 10, 0, "a1"
        )[0], 201)
        self.assertEqual(self.exploit("A1", 100, "e1")[0], 200)
        # Day 100: fix_by=0+90=90, both overdue and exploited (exploited_day 100 <= 100).
        st, payload = self.summary()
        expected_risk = 3 * 40 * 10 * 5 + 5 * 40 * 10 * 5
        self.assertEqual(json.loads(payload), {
            "day": 100, "open_exposures": 2, "overdue": 2, "exploited_open": 2,
            "risk": expected_risk,
        })


class PlanPersistenceImportTests(W4Base):
    def build_populated(self, server=None):
        port = (server or self.server).port
        assert api_call(port, "POST", "/_test/reset", body=reset_body(
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
            ],
        ))[0] == 204
        for pkg, ver, key in [("p", "1.0.0", "r1"), ("p", "2.0.0", "r2"),
                              ("q", "1.0.0", "rq1"), ("q", "2.0.0", "rq2")]:
            st, payload = api_call(
                port, "POST", "/releases", token="feed-token", key=key,
                body={"package": pkg, "version": ver, "day": 0},
            )
            assert st == 201, (st, payload)
        st, payload = api_call(
            port, "POST", "/deployments/d1/scans", token="scanner-token", key="s1",
            body={"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
        )
        assert st == 200, (st, payload)
        st, payload = api_call(
            port, "POST", "/advisories", token="feed-token", key="a1",
            body={"advisory_id": "A1", "package": "p",
                  "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                  "severity": 75, "likelihood": 10, "day": 0},
        )
        assert st == 201, (st, payload)
        # Plan success day 1, already_planned day1 refusal, stale day0 refusal, plan day2 slots0.
        st, p1 = api_call(port, "POST", "/plans", token="ops-token", key="plan1",
                          body={"day": 1, "slots": 1})
        assert st == 201, (st, p1)
        st, dup = api_call(port, "POST", "/plans", token="ops-token", key="plan-dup",
                           body={"day": 1, "slots": 1})
        assert st == 409, (st, dup)
        st, stale = api_call(port, "POST", "/plans", token="ops-token", key="plan-stale",
                             body={"day": 0, "slots": 1})
        assert st == 409, (st, stale)
        st, p2 = api_call(port, "POST", "/plans", token="ops-token", key="plan2",
                          body={"day": 2, "slots": 0})
        assert st == 201, (st, p2)
        # Later scan and change after plan so historical plan must remain valid.
        st, payload = api_call(
            port, "POST", "/deployments/d1/scans", token="scanner-token", key="s2",
            body={"day": 3, "packages": [{"package": "p", "version": "2.0.0"}]},
        )
        assert st == 200, (st, payload)
        st, payload = api_call(
            port, "POST", "/deployments/d1/changes", token="ops-token", key="ch1",
            body={"day": 4, "criticality": 5},
        )
        assert st == 200, (st, payload)
        return {"p1": p1, "p2": p2, "dup": dup, "stale": stale}

    def test_populated_roundtrip_restart_replay_and_historical_plan(self):
        data_dir = os.path.join(self.tmp.name, "w4-durable")
        s1 = self.start_server(data_dir=data_dir)
        self.server = s1
        self.port = s1.port
        results = self.build_populated(s1)
        doc = self.export(s1)
        state = doc["state"]
        self.assertEqual(state["highest_day"], 4)
        self.assertEqual(set(state["plans"].keys()), {"1", "2"})
        self.assertEqual(state["plans"]["1"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        self.assertEqual(state["plans"]["2"]["upgrades"], [])
        s1.kill(9)
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        # Replay plan success/refusals after restart.
        st, payload = api_call(
            s2.port, "POST", "/plans", token="ops-token", key="plan1",
            body={"day": 1, "slots": 1},
        )
        self.assertEqual(st, 201)
        self.assertEqual(payload, results["p1"])
        st, payload = api_call(
            s2.port, "POST", "/plans", token="ops-token", key="plan-dup",
            body={"day": 1, "slots": 1},
        )
        self.assert_error(st, payload, 409, "already_planned")
        self.assertEqual(payload, results["dup"])
        st, payload = api_call(
            s2.port, "POST", "/plans", token="ops-token", key="plan-stale",
            body={"day": 0, "slots": 1},
        )
        self.assert_error(st, payload, 409, "stale_time")
        self.assertEqual(payload, results["stale"])
        # Summary works after restart and import.
        st, payload = api_call(s2.port, "GET", "/summary", token="ops-token")
        self.assertEqual(st, 200)
        summary = json.loads(payload)
        self.assertEqual(summary["day"], 4)
        self.assertEqual(summary["open_exposures"], 0)
        # Import into fresh instance exact.
        fresh = self.start_server()
        st, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(fresh), doc)
        st, payload = api_call(
            fresh.port, "POST", "/plans", token="ops-token", key="plan1",
            body={"day": 1, "slots": 1},
        )
        self.assertEqual(st, 201)
        self.assertEqual(payload, results["p1"])
        st, payload = api_call(fresh.port, "GET", "/summary", token="ops-token")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(payload), summary)

    def test_same_day_exploit_after_plan_roundtrip_restart_and_context(self):
        data_dir = os.path.join(self.tmp.name, "w4-exploit-order")
        s1 = self.start_server(data_dir=data_dir)
        self.server = s1
        self.port = s1.port
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for pkg in ["a", "b"]:
            for ver in ["1.0.0", "2.0.0"]:
                self.assertEqual(self.release(pkg, ver, 0, f"r-{pkg}-{ver}")[0], 201)
        self.assertEqual(self.scan("d1", [
            {"package": "a", "version": "1.0.0"},
            {"package": "b", "version": "1.0.0"},
        ], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A", "a", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, 10, 0, "aA"
        )[0], 201)
        self.assertEqual(self.advisory(
            "B", "b", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 10, 10, 0, "aB"
        )[0], 201)
        st, payload = self.plan(5, 1, "plan-before-exploit")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "a", "version": "2.0.0"}
        ])
        # Exploit B later on the same day as the plan.
        self.assertEqual(self.exploit("B", 5, "eB")[0], 200)
        doc = self.export()
        self.assertEqual(
            doc["state"]["idempotency"]["ops"]["plan-before-exploit"]["plan_exploited_advisories"],
            [],
        )
        # Valid state must import and survive SIGKILL restart.
        fresh = self.start_server()
        st, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(fresh), doc)
        s1.kill(9)
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        # Plan created after the same-day exploit sees 10x weight and picks b.
        self.server = s2
        self.port = s2.port
        st, payload = self.plan(6, 1, "plan-after-exploit")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "b", "version": "2.0.0"}
        ])
        doc2 = self.export(s2)
        self.assertEqual(
            doc2["state"]["idempotency"]["ops"]["plan-after-exploit"]["plan_exploited_advisories"],
            ["B"],
        )
        fresh2 = self.start_server()
        st, payload = api_call(fresh2.port, "POST", "/_test/import", body=doc2)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(fresh2), doc2)
        # Forging the exploit context is rejected.
        forged_state = copy.deepcopy(doc2["state"])
        forged_state["idempotency"]["ops"]["plan-after-exploit"][
            "plan_exploited_advisories"
        ] = []
        st, payload = api_call(
            fresh2.port, "POST", "/_test/import",
            body=recompute_checksum(forged_state),
        )
        self.assert_422(st, payload)
        # Same-day exploit listed in an earlier plan's context changes its policy result.
        forged_state2 = copy.deepcopy(doc2["state"])
        forged_state2["idempotency"]["ops"]["plan-before-exploit"][
            "plan_exploited_advisories"
        ] = ["B"]
        st, payload = api_call(
            fresh2.port, "POST", "/_test/import",
            body=recompute_checksum(forged_state2),
        )
        self.assert_422(st, payload)
        # Wrong-type context entries are validation failures, never 500.
        for bad_list in [[["B"]], [{"id": "B"}], [1, "B"], [None], "B", 1, None]:
            forged_state3 = copy.deepcopy(doc2["state"])
            forged_state3["idempotency"]["ops"]["plan-before-exploit"][
                "plan_exploited_advisories"
            ] = bad_list
            st, payload = api_call(
                fresh2.port, "POST", "/_test/import",
                body=recompute_checksum(forged_state3),
            )
            self.assert_422(st, payload)

    def test_forged_plan_rule4_partial_empty_and_reversed_order(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        for pkg in ["p1", "p2", "p3"]:
            self.assertEqual(self.release(pkg, "1.0.0", 0, f"r-{pkg}-1")[0], 201)
            self.assertEqual(self.release(pkg, "2.0.0", 0, f"r-{pkg}-2")[0], 201)
        self.assertEqual(self.scan("d1", [
            {"package": "p1", "version": "1.0.0"},
            {"package": "p2", "version": "1.0.0"},
            {"package": "p3", "version": "1.0.0"},
        ], 0, "s1")[0], 200)
        for adv_id, pkg, sev, key in [("A1", "p1", 50, "a1"), ("A2", "p2", 40, "a2"),
                                       ("A3", "p3", 30, "a3")]:
            self.assertEqual(self.advisory(
                adv_id, pkg, [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev, 10, 0, key
            )[0], 201)
        st, payload = self.plan(5, 5, "plan-rule4")
        self.assertEqual(st, 201, payload)
        expected_upgrades = json.loads(payload)["plan"]["upgrades"]
        self.assertEqual([u["package"] for u in expected_upgrades], ["p1", "p2", "p3"])
        doc = self.export()
        target = self.start_server()
        st, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        baseline = self.export_raw(target)

        def forge_upgrades(new_upgrades):
            state = copy.deepcopy(doc["state"])
            state["plans"]["5"]["upgrades"] = copy.deepcopy(new_upgrades)
            state["idempotency"]["ops"]["plan-rule4"]["response_body"]["plan"]["upgrades"] = (
                copy.deepcopy(new_upgrades)
            )
            st, payload = api_call(target.port, "POST", "/_test/import",
                                   body=recompute_checksum(state))
            self.assert_422(st, payload)
            self.assertEqual(self.export_raw(target), baseline)

        forge_upgrades([])
        forge_upgrades(expected_upgrades[:1])
        forge_upgrades(expected_upgrades[:2])
        forge_upgrades(list(reversed(expected_upgrades)))

        def forge_context(**overrides):
            state = copy.deepcopy(doc["state"])
            state["plans"]["5"]["upgrades"] = []
            state["idempotency"]["ops"]["plan-rule4"]["response_body"]["plan"]["upgrades"] = []
            rec = state["idempotency"]["ops"]["plan-rule4"]
            for field, value in overrides.items():
                rec[field] = value
            st, payload = api_call(target.port, "POST", "/_test/import",
                                   body=recompute_checksum(state))
            self.assert_422(st, payload)
            self.assertEqual(self.export_raw(target), baseline)

        forge_context(plan_event_seq=0, plan_release_count=0, plan_change_count=0)
        forge_context(plan_release_count=0)
        forge_context(plan_event_seq=0)

    def test_180_plan_days_import_roundtrip(self):
        self.reset(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL_DAYS},
        ])
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 10, 0, "a1"
        )[0], 201)
        st, payload = self.plan(0, 1, "plan-0")
        self.assertEqual(st, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        for day in range(1, 180):
            st, payload = self.plan(day, 0, f"plan-{day}")
            self.assertEqual(st, 201, payload)
        doc = self.export()
        self.assertEqual(len(doc["state"]["plans"]), 180)
        self.assertEqual(doc["state"]["highest_day"], 179)
        fresh = self.start_server()
        started = time.perf_counter()
        st, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        elapsed = time.perf_counter() - started
        self.assertEqual(st, 204, payload)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(self.export(fresh), doc)

    def test_forged_plans_imports_rejected_atomically(self):
        self.build_populated()
        doc = self.export()
        target = self.start_server()
        st, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        baseline = self.export_raw(target)
        state0 = doc["state"]

        forgeries = []

        def forge(fn):
            state = copy.deepcopy(state0)
            fn(state)
            forgeries.append(recompute_checksum(state))

        # Highest day / plan collection structure.
        forge(lambda s: s.__setitem__("highest_day", 99))
        forge(lambda s: s.__setitem__("highest_day", 3))
        forge(lambda s: s["plans"]["1"].__setitem__("extra", 1))
        forge(lambda s: s["plans"]["1"].__setitem__("day", 5))
        forge(lambda s: s["plans"].__setitem__("01", s["plans"].pop("1")))
        forge(lambda s: s["plans"].__setitem__("\u2075", s["plans"].pop("1")))
        forge(lambda s: s["plans"].__setitem__("\u00b2", s["plans"].pop("1")))
        forge(lambda s: s["plans"].__setitem__("\u0661", s["plans"].pop("1")))
        forge(lambda s: s["plans"].__setitem__("9" * 5000, s["plans"].pop("1")))
        forge(lambda s: s["plans"]["1"].__setitem__("slots", 1001))
        forge(lambda s: s["plans"]["1"].__setitem__("slots", 0))
        forge(lambda s: s["plans"]["2"].__setitem__(
            "upgrades", [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}]
        ))
        forge(lambda s: s["plans"]["1"]["upgrades"].append(
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("extra", 1))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("deployment_id", "missing"))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("package", "BAD"))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].update(
            {"package": "q", "version": "2.0.0"}))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("version", "1.0.0"))
        forge(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("version", "2.5.0"))
        forge(lambda s: s["plans"]["1"]["upgrades"].__setitem__(
            0, {**s["plans"]["1"]["upgrades"][0], "version": "1.0.0"}))
        # Duplicate upgrade pair within slots.
        forge(lambda s: s["plans"]["1"].__setitem__("slots", 2))
        forge(lambda s: s["plans"]["1"].__setitem__("upgrades", [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"},
        ]))
        # Upgrade version released after the plan day (day 3 release, plan day 1).
        def forge_late_release(s):
            for release in s["releases"]:
                if release["package"] == "p" and release["version"] == "2.0.0":
                    release["day"] = 3
            rec = s["idempotency"]["feed"]["r2"]
            rec["request_body"]["day"] = 3
            rec["response_body"]["release"]["day"] = 3
        forge(forge_late_release)
        # Window eligibility: change windows so plan day1 (mod7=1) not included.
        forge(lambda s: s["deployments"]["d1"].__setitem__("windows", [2]))
        forge(lambda s: s["deployments"]["d1"].__setitem__("windows", [0]))
        # Plan removed or success response altered.
        forge(lambda s: s["plans"].pop("1"))
        forge(lambda s: s["idempotency"]["ops"]["plan1"]["response_body"]["plan"].__setitem__(
            "slots", 2))
        forge(lambda s: s["idempotency"]["ops"]["plan1"]["response_body"]["plan"].__setitem__(
            "upgrades", []))
        forge(lambda s: s["idempotency"]["ops"]["plan1"]["request_body"].__setitem__(
            "slots", 2))
        forge(lambda s: s["idempotency"]["ops"].pop("plan1"))
        forge(lambda s: s["idempotency"]["ops"].__setitem__(
            "plan1-copy", copy.deepcopy(s["idempotency"]["ops"]["plan1"])))
        forge(lambda s: s["idempotency"]["ops"]["plan-dup"].__setitem__(
            "request_body", {"day": 9, "slots": 1}))
        forge(lambda s: s["idempotency"]["ops"]["plan-stale"]["request_body"].__setitem__(
            "day", 4))
        forge(lambda s: s["idempotency"]["ops"]["plan-stale"]["unreleased_pairs"].append(
            {"package": "p", "version": "2.0.0"}))
        forge(lambda s: s["idempotency"]["feed"].__setitem__(
            "plan-moved", s["idempotency"]["ops"]["plan1"]))
        forge(lambda s: s["idempotency"]["ops"]["plan1"].__setitem__("path", "/summary"))

        for index, bad in enumerate(forgeries):
            st, payload = api_call(target.port, "POST", "/_test/import", body=bad)
            self.assert_422(st, payload)
            self.assertEqual(self.export_raw(target), baseline, f"forgery {index}")

        # Valid document still imports and behaves.
        valid = self.start_server()
        st, payload = api_call(valid.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(valid), doc)
        st, payload = api_call(
            valid.port, "POST", "/plans", token="ops-token", key="plan1",
            body={"day": 1, "slots": 1},
        )
        self.assertEqual(st, 201)
        st, payload = api_call(valid.port, "GET", "/summary", token="ops-token")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(payload)["day"], 4)


if __name__ == "__main__":
    unittest.main()
