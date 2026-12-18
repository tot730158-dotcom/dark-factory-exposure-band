"""Stage 3 W4 tests: reading the past with as_of."""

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
import time
import unittest

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.history import HistoryIndex  # noqa: E402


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


def api_call(port, method, path, *, token=None, key=None, body=None, timeout=15.0):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    return raw_call(
        port, method, path, headers=headers, body_bytes=data, timeout=timeout
    )


def reset_body():
    return {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 2,
                "windows": [0],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 4,
                "windows": [0],
            },
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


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
            cwd=STAGE,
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


def recompute_checksum(doc, state_obj):
    payload = {
        "format": doc["format"],
        "version": doc["version"],
        "schema": doc["schema"],
        "state": state_obj,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    forged = dict(payload)
    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return forged


def range_all():
    return {"introduced": None, "fixed": None}


class AsOfBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.server = self.start_server()
        self.port = self.server.port
        self.counter = 0
        self.reset(self.server)

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start_server(self, data_dir=None):
        path = data_dir or os.path.join(
            self.tmp.name, f"data-{len(self.servers)}"
        )
        server = ServerProcess(path)
        server.start()
        self.servers.append(server)
        return server

    def reset(self, server, body=None):
        status, payload = api_call(
            server.port, "POST", "/_test/reset", body=body or reset_body()
        )
        self.assertEqual(status, 204, payload)

    def key(self, prefix="k"):
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def post(self, path, token, body, key_prefix="k", status=None):
        status_code, payload = api_call(
            self.server.port,
            "POST",
            path,
            token=token,
            key=self.key(key_prefix),
            body=body,
        )
        if status is not None:
            self.assertEqual(status_code, status, payload)
        return status_code, payload

    def release(self, package, version, day, ecosystem="plain", requires=None):
        body = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
        }
        if requires is not None:
            body["requires"] = requires
        _, payload = self.post("/releases", "feed-token", body, "rel", 201)
        return json.loads(payload)["release"]

    def advisory(
        self,
        advisory_id,
        package,
        ranges,
        day,
        ecosystem="plain",
        severity=75,
    ):
        _, payload = self.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": package,
                "ranges": ranges,
                "severity": severity,
                "likelihood": 10,
                "day": day,
            },
            "adv",
            201,
        )
        return json.loads(payload)["advisory"]

    def scan(self, deployment_id, packages, day):
        body_packages = []
        for item in packages:
            if len(item) == 2:
                ecosystem, package, version = "plain", item[0], item[1]
            else:
                ecosystem, package, version = item
            body_packages.append(
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                }
            )
        _, payload = self.post(
            f"/deployments/{deployment_id}/scans",
            "scanner-token",
            {"day": day, "packages": body_packages},
            "scan",
            200,
        )
        return json.loads(payload)["deployment"]

    def change(self, deployment_id, day, criticality=None, windows=None):
        body = {"day": day}
        if criticality is not None:
            body["criticality"] = criticality
        if windows is not None:
            body["windows"] = windows
        _, payload = self.post(
            f"/deployments/{deployment_id}/changes",
            "ops-token",
            body,
            "chg",
            200,
        )
        return json.loads(payload)["deployment"]

    def exploit(self, advisory_id, day):
        _, payload = self.post(
            f"/advisories/{advisory_id}/exploited",
            "feed-token",
            {"day": day},
            "exp",
            200,
        )
        return json.loads(payload)["advisory"]

    def yank(self, package, version, day, ecosystem="plain"):
        self.post(
            "/yanks",
            "feed-token",
            {
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "day": day,
            },
            "yank",
            200,
        )

    def freeze(self, deployment_id, from_day, until_day, day):
        self.post(
            "/freezes",
            "ops-token",
            {
                "deployment_id": deployment_id,
                "from": from_day,
                "until": until_day,
                "day": day,
            },
            "freeze",
            201,
        )

    def plan(self, day, slots):
        self.post(
            "/plans",
            "ops-token",
            {"day": day, "slots": slots},
            "plan",
            201,
        )

    def get(self, path, token="ops-token", server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", path, token=token)
        return status, payload

    def get_json(self, path, token="ops-token", server=None):
        status, payload = self.get(path, token, server)
        self.assertEqual(status, 200, payload)
        return json.loads(payload)

    def export_raw(self, server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return payload


class AsOfValidationTests(AsOfBase):
    def test_bounds_defaults_and_invalid_values(self):
        self.release("p", "1.0.0", 0)
        self.advisory("A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0)
        self.scan("d1", [("p", "1.0.0")], 0)
        self.release("p", "2.0.0", 5)
        self.yank("p", "1.0.0", 7)

        for day in (0, 3, 5, 7):
            exposures = self.get_json(f"/exposures?as_of={day}")
            self.assertEqual(len(exposures["exposures"]), 1)
            self.assertEqual(exposures["exposures"][0]["opened_day"], 0)
            self.assertEqual(exposures["exposures"][0]["fix_by"], 30)
            summary = self.get_json(f"/summary?as_of={day}")
            self.assertEqual(summary["day"], day)
            self.assertEqual(summary["open_exposures"], 1)
            self.assertEqual(summary["risk"], 150)
            deployment = self.get_json(f"/deployments/d1?as_of={day}")
            self.assertEqual(deployment["deployment"]["last_scan_day"], 0)
            self.assertEqual(
                deployment["deployment"]["packages"],
                [{"ecosystem": "plain", "package": "p", "version": "1.0.0"}],
            )

        self.assertEqual(
            self.get_json("/exposures?as_of=7"),
            self.get_json("/exposures"),
        )
        self.assertEqual(
            self.get_json("/summary?as_of=7"),
            self.get_json("/summary"),
        )
        self.assertEqual(
            self.get_json("/deployments/d1?as_of=7"),
            self.get_json("/deployments/d1"),
        )
        status, payload = self.get("/exposures?as_of=0&as_of=0")
        self.assertEqual(status, 422, payload)

    def test_invalid_as_of_and_validation_order(self):
        self.release("p", "1.0.0", 0)
        self.advisory("A1", "p", [range_all()], 0)
        self.scan("d1", [("p", "1.0.0")], 0)
        self.plan(4, 1)
        bad_values = [
            "",
            "-1",
            "+0",
            "%2B0",
            "01",
            "1.5",
            "1.0",
            "abc",
            "%201",
            "1%20",
            "1e2",
            "8",
            "999999999999999999999999999999",
            "9" * 5000,
            "%FF",
        ]
        for value in bad_values:
            for path in (
                f"/exposures?as_of={value}",
                f"/exposures?limit=1&after=d1/A1&as_of={value}",
                f"/summary?as_of={value}",
                f"/deployments/d1?as_of={value}",
            ):
                status, payload = self.get(path)
                self.assertEqual(status, 422, (path, payload))
                doc = json.loads(payload)
                self.assertEqual(doc["error"]["code"], "validation_failed")

        for path in (
            "/exposures?as_of=1&as_of=2",
            "/summary?as_of=1&as_of=2",
            "/deployments/d1?as_of=1&as_of=2",
            "/exposures?as_of=%FF",
            "/summary?as_of=%FF",
            "/deployments/d1?as_of=%FF",
            "/summary?foo=1",
            "/deployments/d1?foo=1",
            "/summary?as_of=1&foo=1",
        ):
            status, payload = self.get(path)
            self.assertEqual(status, 422, (path, payload))

        cases = [
            ("limit=0&after=bad&as_of=bad", "limit"),
            ("limit=1&after=bad&as_of=bad", "after"),
            ("limit=0&as_of=1&as_of=2", "limit"),
            ("limit=1&after=d1/A1&as_of=bad", "as_of"),
        ]
        for query, needle in cases:
            status, payload = self.get(f"/exposures?{query}")
            self.assertEqual(status, 422, payload)
            self.assertIn(needle, json.loads(payload)["error"]["message"])

        status, payload = self.get(
            "/exposures?deployment_id=missing&as_of=bad"
        )
        self.assertEqual(status, 422, payload)
        status, payload = self.get(
            "/exposures?deployment_id=missing&as_of=1"
        )
        self.assertEqual(status, 404, payload)
        status, payload = self.get(
            "/exposures?deployment_id=d2&as_of=1", token="team-token-1"
        )
        self.assertEqual(status, 404, payload)
        status, payload = self.get(
            "/deployments/missing?as_of=1", token="ops-token"
        )
        self.assertEqual(status, 404, payload)
        status, payload = self.get(
            "/deployments/d1?as_of=1", token="team-token-1"
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.get(
            "/deployments/d2?as_of=1", token="team-token-1"
        )
        self.assertEqual(status, 404, payload)
        status, payload = self.get("/summary?as_of=1", token="team-token-1")
        self.assertEqual(status, 403, payload)
        status, payload = self.get("/exposures?as_of=1", token="bad-token")
        self.assertEqual(status, 401, payload)
        status, payload = self.get(
            "/exposures?as_of=1", token="team-token-1"
        )
        self.assertEqual(status, 200, payload)


class AsOfExposureHistoryTests(AsOfBase):
    def test_exposure_lifecycle_version_via_and_flags(self):
        self.release("libz", "1.0.0", 0, "wren")
        self.release("libz", "1.1.0", 0, "wren")
        self.release("libz", "2.0.0", 0, "wren")
        self.release("api", "1.0.0", 0, "wren")
        self.release(
            "api",
            "2.0.0",
            0,
            "wren",
            requires=[
                {
                    "package": "libz",
                    "range": {"introduced": "1.0.0", "fixed": None},
                }
            ],
        )
        self.release(
            "worker",
            "1.0.0",
            0,
            "wren",
            requires=[
                {
                    "package": "libz",
                    "range": {"introduced": "1.0.0", "fixed": None},
                }
            ],
        )
        self.scan(
            "d1",
            [
                ("wren", "libz", "1.0.0"),
                ("wren", "api", "1.0.0"),
                ("wren", "worker", "1.0.0"),
            ],
            0,
        )
        self.advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            1,
            "wren",
            95,
        )
        self.assertEqual(
            self.get_json("/exposures?as_of=0")["exposures"], []
        )
        exp1 = self.get_json("/exposures?as_of=1")["exposures"][0]
        self.assertEqual(exp1["version"], "1.0.0")
        self.assertEqual(exp1["via"], ["worker"])
        self.assertEqual(exp1["opened_day"], 1)
        self.assertEqual(exp1["fix_by"], 8)
        self.assertFalse(exp1["exploited"])
        self.assertFalse(exp1["overdue"])

        self.scan(
            "d1",
            [
                ("wren", "libz", "1.1.0"),
                ("wren", "api", "2.0.0"),
                ("wren", "worker", "1.0.0"),
            ],
            2,
        )
        exp2 = self.get_json("/exposures?as_of=2")["exposures"][0]
        self.assertEqual(exp2["version"], "1.1.0")
        self.assertEqual(exp2["via"], ["api", "worker"])
        self.assertEqual(exp2["opened_day"], 1)
        self.assertEqual(exp2["fix_by"], 8)
        self.assertEqual(
            self.get_json("/exposures?as_of=1")["exposures"][0]["version"],
            "1.0.0",
        )

        self.exploit("A1", 3)
        self.assertTrue(self.get_json("/exposures?as_of=3")["exposures"][0]["exploited"])
        self.assertFalse(self.get_json("/exposures?as_of=2")["exposures"][0]["exploited"])

        self.scan("d1", [("wren", "libz", "2.0.0")], 4)
        self.assertEqual(self.get_json("/exposures?as_of=4")["exposures"], [])
        self.assertEqual(
            self.get_json("/exposures?as_of=1")["exposures"][0]["opened_day"], 1
        )

        self.scan("d1", [("wren", "libz", "1.0.0")], 5)
        reopened = self.get_json("/exposures?as_of=5")["exposures"][0]
        self.assertEqual(reopened["opened_day"], 5)
        self.assertEqual(reopened["fix_by"], 12)
        self.assertEqual(reopened["version"], "1.0.0")
        self.assertEqual(reopened["via"], ["libz"])
        self.assertTrue(reopened["exploited"])

        self.scan("d1", [("wren", "libz", "1.0.0")], 6)
        rescan = self.get_json("/exposures?as_of=6")["exposures"][0]
        self.assertEqual(rescan, reopened)
        self.assertEqual(
            self.get_json("/exposures?as_of=5")["exposures"][0], reopened
        )

        self.advisory(
            "A2",
            "libz",
            [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            9,
            "wren",
            30,
        )
        self.assertEqual(
            len(self.get_json("/exposures?as_of=8")["exposures"]), 1
        )
        at_nine = self.get_json("/exposures?as_of=9")["exposures"]
        self.assertEqual([item["advisory_id"] for item in at_nine], ["A1", "A2"])
        a2 = at_nine[1]
        self.assertEqual(a2["opened_day"], 9)
        self.assertEqual(a2["fix_by"], 189)
        self.assertEqual(a2["version"], "1.0.0")
        self.assertTrue(a2["exploited"] is False)

        self.release("pad", "1.0.0", 13)
        before_overdue = self.get_json("/exposures?as_of=12")["exposures"][0]
        self.assertFalse(before_overdue["overdue"])
        at_overdue = self.get_json("/exposures?as_of=13")["exposures"][0]
        self.assertTrue(at_overdue["overdue"])
        self.assertTrue(at_overdue["exploited"])

    def test_same_day_event_order_and_close_reopen(self):
        self.release("p", "1.0.0", 0)
        self.release("p", "2.0.0", 0)
        self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, severity=90
        )
        self.scan("d1", [("p", "1.0.0")], 1)
        self.assertEqual(
            self.get_json("/exposures?as_of=1")["exposures"][0]["opened_day"], 1
        )
        self.assertEqual(
            self.get_json("/exposures?as_of=1")["exposures"][0]["fix_by"], 8
        )
        self.scan("d1", [("p", "2.0.0")], 1)
        self.assertEqual(self.get_json("/exposures?as_of=1")["exposures"], [])
        self.assertEqual(self.get_json("/exposures")["exposures"], [])

        self.scan("d1", [("p", "2.0.0")], 2)
        self.scan("d1", [("p", "1.0.0")], 2)
        at_two = self.get_json("/exposures?as_of=2")["exposures"]
        self.assertEqual(len(at_two), 1)
        self.assertEqual(at_two[0]["opened_day"], 2)
        self.assertEqual(at_two[0]["fix_by"], 9)

        self.scan("d1", [("p", "2.0.0")], 3)
        self.scan("d1", [("p", "1.0.0")], 3)
        self.scan("d1", [("p", "2.0.0")], 3)
        self.assertEqual(self.get_json("/exposures?as_of=3")["exposures"], [])
        self.assertEqual(
            self.get_json("/exposures?as_of=2")["exposures"][0]["opened_day"], 2
        )

    def test_identical_rescan_replay_and_historical_stability(self):
        self.release("p", "1.0.0", 0)
        self.advisory("A1", "p", [range_all()], 0)
        body = {"day": 1, "packages": [{"package": "p", "version": "1.0.0"}]}
        status, first = api_call(
            self.server.port,
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="same-scan",
            body=body,
        )
        self.assertEqual(status, 200, first)
        before_export = self.export_raw()
        before_as_of = self.get_json("/exposures?as_of=1")
        status, replay = api_call(
            self.server.port,
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="same-scan",
            body=body,
        )
        self.assertEqual((status, replay), (200, first))
        self.assertEqual(self.export_raw(), before_export)
        self.assertEqual(self.get_json("/exposures?as_of=1"), before_as_of)


class AsOfSummaryAndDeploymentTests(AsOfBase):
    def test_historical_summary_criticality_windows_and_risks(self):
        self.release("p", "1.0.0", 0)
        self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, severity=70
        )
        self.scan("d1", [("p", "1.0.0")], 1)
        self.scan("d2", [("p", "1.0.0")], 1)
        self.change("d1", 2, criticality=5, windows=[1])
        self.change("d2", 2, criticality=1)
        self.change("d1", 4, criticality=3, windows=[2])
        self.change("d1", 4, criticality=4, windows=[3])
        self.exploit("A1", 5)
        self.change("d1", 6, windows=[4])
        self.release("pad", "1.0.0", 32)

        expected = {
            0: (0, 0, 0, 0),
            1: (2, 0, 0, 2 * 70 + 4 * 70),
            2: (2, 0, 0, 5 * 70 + 1 * 70),
            3: (2, 0, 0, 5 * 70 + 1 * 70),
            4: (2, 0, 0, 4 * 70 + 1 * 70),
            5: (2, 0, 2, 4 * 70 * 10 + 1 * 70 * 10),
            31: (2, 0, 2, 4 * 70 * 10 + 1 * 70 * 10),
            32: (2, 2, 2, 4 * 70 * 10 * 5 + 1 * 70 * 10 * 5),
        }
        for day, (open_count, overdue, exploited, risk) in expected.items():
            summary = self.get_json(f"/summary?as_of={day}")
            self.assertEqual(
                summary,
                {
                    "day": day,
                    "open_exposures": open_count,
                    "overdue": overdue,
                    "exploited_open": exploited,
                    "risk": risk,
                },
            )
        self.assertEqual(
            self.get_json("/summary"),
            self.get_json("/summary?as_of=32"),
        )

        snapshots = {
            0: (2, [0]),
            1: (2, [0]),
            2: (5, [1]),
            3: (5, [1]),
            4: (4, [3]),
            5: (4, [3]),
            6: (4, [4]),
            31: (4, [4]),
            32: (4, [4]),
        }
        for day, (criticality, windows) in snapshots.items():
            record = self.get_json(f"/deployments/d1?as_of={day}")["deployment"]
            self.assertEqual(record["criticality"], criticality)
            self.assertEqual(record["windows"], windows)
            self.assertEqual(
                record["last_scan_day"], None if day == 0 else 1
            )
            self.assertEqual(record["team_id"], "t1")
            self.assertEqual(record["deployment_id"], "d1")

    def test_historical_deployment_scans_and_null_last_scan(self):
        self.release("p", "1.0.0", 0)
        self.release("p", "2.0.0", 0)
        self.release("q", "1.0.0", 0)
        self.scan("d1", [("q", "1.0.0")], 2)
        self.scan("d1", [("p", "1.0.0")], 2)
        self.change("d1", 4, criticality=3, windows=[1, 2])
        self.scan("d1", [("p", "2.0.0"), ("q", "1.0.0")], 5)
        self.scan("d1", [], 6)
        self.scan("d1", [("q", "1.0.0")], 7)

        self.assertEqual(
            self.get_json("/deployments/d1?as_of=0")["deployment"],
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 2,
                "windows": [0],
                "packages": [],
                "last_scan_day": None,
            },
        )
        self.assertEqual(
            self.get_json("/deployments/d1?as_of=1")["deployment"],
            self.get_json("/deployments/d1?as_of=0")["deployment"],
        )
        day2 = self.get_json("/deployments/d1?as_of=2")["deployment"]
        self.assertEqual(day2["last_scan_day"], 2)
        self.assertEqual(
            day2["packages"],
            [{"ecosystem": "plain", "package": "p", "version": "1.0.0"}],
        )
        self.assertEqual(day2["criticality"], 2)
        day4 = self.get_json("/deployments/d1?as_of=4")["deployment"]
        self.assertEqual(day4["criticality"], 3)
        self.assertEqual(day4["windows"], [1, 2])
        self.assertEqual(day4["last_scan_day"], 2)
        day5 = self.get_json("/deployments/d1?as_of=5")["deployment"]
        self.assertEqual(day5["last_scan_day"], 5)
        self.assertEqual(
            day5["packages"],
            [
                {"ecosystem": "plain", "package": "p", "version": "2.0.0"},
                {"ecosystem": "plain", "package": "q", "version": "1.0.0"},
            ],
        )
        day6 = self.get_json("/deployments/d1?as_of=6")["deployment"]
        self.assertEqual(day6["last_scan_day"], 6)
        self.assertEqual(day6["packages"], [])
        day7 = self.get_json("/deployments/d1?as_of=7")["deployment"]
        self.assertEqual(day7["last_scan_day"], 7)
        self.assertEqual(
            day7["packages"],
            [{"ecosystem": "plain", "package": "q", "version": "1.0.0"}],
        )
        self.assertEqual(
            self.get_json("/deployments/d1?as_of=7"),
            self.get_json("/deployments/d1"),
        )


class AsOfFiltersAndPaginationTests(AsOfBase):
    def test_filters_team_scoping_and_pagination(self):
        body = reset_body()
        body["teams"].append({"team_id": "t3", "token": "team-token-3"})
        body["deployments"] = [
            {
                "deployment_id": "a",
                "team_id": "t1",
                "criticality": 2,
                "windows": [0],
            },
            {
                "deployment_id": "a-",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0],
            },
            {
                "deployment_id": "a.",
                "team_id": "t2",
                "criticality": 4,
                "windows": [0],
            },
            {
                "deployment_id": "b",
                "team_id": "t3",
                "criticality": 1,
                "windows": [0],
            },
        ]
        self.reset(self.server, body)
        for eco, package in (
            ("plain", "p"),
            ("wren", "p"),
            ("crane", "p"),
        ):
            self.release(package, "1.0.0", 0, eco)
        self.advisory("A2", "p", [range_all()], 0, "plain", 40)
        self.advisory("A10", "p", [range_all()], 0, "wren", 40)
        self.advisory("Z", "p", [range_all()], 0, "crane", 40)
        for dep, eco in (
            ("a", "plain"),
            ("a-", "wren"),
            ("a.", "plain"),
            ("b", "crane"),
        ):
            self.scan(dep, [(eco, "p", "1.0.0")], 0)
        self.advisory("A1", "p", [range_all()], 1, "plain", 40)
        self.scan("b", [], 2)

        all_exposures = self.get_json("/exposures?as_of=1")["exposures"]
        pairs = [
            (item["deployment_id"], item["advisory_id"])
            for item in all_exposures
        ]
        self.assertEqual(
            pairs,
            [
                ("a", "A1"),
                ("a", "A2"),
                ("a-", "A10"),
                ("a.", "A1"),
                ("a.", "A2"),
                ("b", "Z"),
            ],
        )
        self.assertEqual(
            [
                (item["deployment_id"], item["advisory_id"])
                for item in self.get_json("/exposures?as_of=0")["exposures"]
            ],
            [("a", "A2"), ("a-", "A10"), ("a.", "A2"), ("b", "Z")],
        )
        self.assertEqual(
            [
                item["advisory_id"]
                for item in self.get_json(
                    "/exposures?as_of=0&ecosystem=wren"
                )["exposures"]
            ],
            ["A10"],
        )
        self.assertEqual(
            [
                item["advisory_id"]
                for item in self.get_json(
                    "/exposures?as_of=1&deployment_id=a"
                )["exposures"]
            ],
            ["A1", "A2"],
        )
        self.assertEqual(
            [
                item["deployment_id"]
                for item in self.get_json(
                    "/exposures?as_of=2"
                )["exposures"]
            ],
            ["a", "a", "a-", "a.", "a."],
        )
        self.assertEqual(
            len(self.get_json("/exposures?as_of=1&ecosystem=plain")["exposures"]),
            4,
        )
        team1 = self.get_json(
            "/exposures?as_of=1", token="team-token-1"
        )["exposures"]
        self.assertEqual(
            [item["deployment_id"] for item in team1],
            ["a", "a", "a-"],
        )
        status, payload = self.get(
            "/exposures?as_of=1&deployment_id=a.", token="team-token-1"
        )
        self.assertEqual(status, 404, payload)
        status, payload = self.get(
            "/exposures?as_of=1&deployment_id=a", token="team-token-1"
        )
        self.assertEqual(status, 200, payload)

        collected = []
        after = None
        pages = 0
        while True:
            query = "as_of=1&limit=2"
            if after is not None:
                query += f"&after={after}"
            doc = self.get_json(f"/exposures?{query}")
            pages += 1
            collected.extend(
                (item["deployment_id"], item["advisory_id"])
                for item in doc["exposures"]
            )
            if not doc["has_more"]:
                break
            last = doc["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        self.assertEqual(collected, pairs)
        self.assertEqual(pages, 3)
        self.assertEqual(
            self.get_json(
                "/exposures?as_of=1&after=a/A1&limit=1&ecosystem=plain"
            )["exposures"][0]["advisory_id"],
            "A2",
        )


class AsOfPersistenceAndImportTests(AsOfBase):
    def build_history(self):
        self.release("p", "1.0.0", 0)
        self.release("q", "1.0.0", 0)
        self.release("p", "2.0.0", 1)
        self.advisory("A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 1)
        self.scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], 2)
        self.change("d1", 3, criticality=5, windows=[1, 4])
        self.scan("d2", [("p", "1.0.0")], 3)
        self.exploit("A1", 4)
        self.scan("d1", [("p", "2.0.0")], 5)
        self.scan("d1", [("p", "1.0.0")], 6)
        self.yank("q", "1.0.0", 7)
        self.freeze("d1", 10, 12, 8)
        self.plan(9, 2)
        self.release("pad", "1.0.0", 13)

    def historical_samples(self, server=None):
        paths = [
            "/exposures?as_of=0",
            "/exposures?as_of=2",
            "/exposures?as_of=4",
            "/exposures?as_of=5",
            "/exposures?as_of=6",
            "/exposures?as_of=13",
            "/summary?as_of=2",
            "/summary?as_of=4",
            "/summary?as_of=6",
            "/summary?as_of=13",
            "/deployments/d1?as_of=0",
            "/deployments/d1?as_of=2",
            "/deployments/d1?as_of=4",
            "/deployments/d1?as_of=5",
            "/deployments/d1?as_of=6",
            "/deployments/d1?as_of=13",
            "/deployments/d2?as_of=2",
            "/deployments/d2?as_of=3",
        ]
        return {path: self.get_json(path, server=server) for path in paths}

    def test_yanks_freezes_plans_do_not_distort_history(self):
        self.build_history()
        samples = self.historical_samples()
        self.assertEqual(samples["/deployments/d1?as_of=5"]["deployment"]["packages"], [
            {"ecosystem": "plain", "package": "p", "version": "2.0.0"}
        ])
        self.assertEqual(samples["/deployments/d1?as_of=6"]["deployment"]["packages"], [
            {"ecosystem": "plain", "package": "p", "version": "1.0.0"}
        ])
        self.assertEqual(samples["/deployments/d1?as_of=13"]["deployment"]["last_scan_day"], 6)
        self.assertEqual(
            samples["/summary?as_of=13"],
            {
                "day": 13,
                "open_exposures": 2,
                "overdue": 0,
                "exploited_open": 2,
                "risk": 5 * 75 * 10 + 4 * 75 * 10,
            },
        )
        self.assertEqual(
            [
                (item["deployment_id"], item["advisory_id"])
                for item in samples["/exposures?as_of=13"]["exposures"]
            ],
            [("d1", "A1"), ("d2", "A1")],
        )
        self.assertEqual(
            samples["/exposures?as_of=13"]["exposures"][0]["opened_day"], 6
        )

        self.scan("d1", [("p", "2.0.0")], 14)
        self.assertEqual(self.get_json("/exposures?as_of=13"), samples["/exposures?as_of=13"])
        self.assertEqual(
            [
                item["deployment_id"]
                for item in self.get_json(
                    "/exposures?as_of=14"
                )["exposures"]
            ],
            ["d2"],
        )
        self.assertEqual(self.get_json("/summary?as_of=14")["day"], 14)
        self.assertEqual(self.get_json("/deployments/d1?as_of=14")["deployment"]["last_scan_day"], 14)
        status, payload = self.get("/summary?as_of=15")
        self.assertEqual(status, 422, payload)
        status, payload = self.get("/exposures?as_of=15")
        self.assertEqual(status, 422, payload)
        status, payload = self.get("/deployments/d1?as_of=15")
        self.assertEqual(status, 422, payload)

    def test_export_import_roundtrip_and_sigkill_restart(self):
        self.build_history()
        before = self.historical_samples()
        raw_export = self.export_raw()
        doc = json.loads(raw_export)

        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.export_raw(target), raw_export)
        self.assertEqual(self.historical_samples(target), before)

        status, payload = api_call(
            target.port,
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="after-import-scan",
            body={"day": 14, "packages": [{"package": "p", "version": "2.0.0"}]},
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            {path: self.get_json(path, server=target) for path in before},
            before,
        )
        self.assertEqual(
            [
                item["deployment_id"]
                for item in self.get_json(
                    "/exposures?as_of=14", server=target
                )["exposures"]
            ],
            ["d2"],
        )
        self.assertEqual(
            self.get_json("/deployments/d1?as_of=14", server=target)[
                "deployment"
            ]["last_scan_day"],
            14,
        )

        self.server.kill(9)
        restarted = self.start_server(data_dir=self.server.data_dir)
        self.assertEqual(self.export_raw(restarted), raw_export)
        self.assertEqual(self.historical_samples(restarted), before)

        status, payload = api_call(target.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204, payload)
        self.assertEqual(
            self.get_json("/exposures?as_of=0", server=target),
            {"exposures": [], "has_more": False},
        )
        self.assertEqual(
            self.get_json("/summary?as_of=0", server=target),
            {
                "day": 0,
                "open_exposures": 0,
                "overdue": 0,
                "exploited_open": 0,
                "risk": 0,
            },
        )
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.historical_samples(target), before)

    def test_forged_documents_rejected_atomically_and_malformed_queries(self):
        self.build_history()
        doc = json.loads(self.export_raw())
        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        baseline = self.export_raw(target)

        def forge(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            return recompute_checksum(doc, state)

        bad_docs = [
            forge(lambda s: s["scans"][0].__setitem__("day", 4)),
            forge(lambda s: s["scans"].pop()),
            forge(lambda s: s["exposures"]["d1/A1"].__setitem__("opened_day", 1)),
            forge(lambda s: s["exposures"]["d1/A1"].__setitem__("fix_by", 31)),
            forge(lambda s: s["exposures"]["d1/A1"].__setitem__("version", "2.0.0")),
            forge(lambda s: s["changes"][0].__setitem__("day", 8)),
            forge(lambda s: s["advisories"]["A1"].__setitem__("exploited_day", 14)),
            forge(lambda s: s["advisories"]["A1"].__setitem__("event_seq", 9)),
            forge(lambda s: s["deployments"]["d1"].__setitem__("criticality", 1)),
            forge(lambda s: s["deployments"]["d1"].__setitem__("last_scan_day", 2)),
            forge(lambda s: s["deployments"]["d1"].__setitem__("packages", [])),
        ]
        for index, bad in enumerate(bad_docs):
            status, payload = api_call(
                target.port, "POST", "/_test/import", body=bad
            )
            self.assertEqual(status, 422, f"{index}: {payload}")
            self.assertEqual(
                json.loads(payload)["error"]["code"], "validation_failed"
            )
            self.assertEqual(self.export_raw(target), baseline, f"{index}")

        probes = [
            "/exposures?as_of=%FF",
            "/summary?as_of=%FF",
            "/deployments/d1?as_of=%FF",
            "/exposures?as_of=" + "9" * 5000,
            "/summary?as_of=" + "9" * 5000,
            "/deployments/d1?as_of=" + "9" * 5000,
            "/exposures?limit=%FF&as_of=1",
            "/exposures?after=%FF&as_of=1",
            "/summary?as_of=1&as_of=1",
            "/deployments/d1?as_of=1&as_of=1",
        ]
        for path in probes:
            status, payload = self.get(path)
            self.assertIn(status, (200, 422), (path, status, payload))
            self.assertNotIn(b"Traceback", payload)
            self.assertNotIn(b"internal_error", payload)

        for path in ("/exposures", "/summary", "/deployments/d1"):
            response = raw_call(
                self.server.port,
                "GET",
                path,
                headers={"Authorization": "Bearer ops-token"},
            )
            self.assertEqual(response[0], 200)
        raw_status, raw_payload = api_call(
            self.server.port, "POST", "/_test/import", body=[1, 2, 3]
        )
        self.assertEqual(raw_status, 422, raw_payload)


class AsOfMaxVolumeTests(unittest.TestCase):
    def test_history_index_max_volume_snapshot_timing(self):
        deployments = {}
        releases = []
        for package_index in range(100):
            for version in ("1.0.0", "2.0.0"):
                releases.append(
                    {
                        "ecosystem": "plain",
                        "package": f"p{package_index:03d}",
                        "version": version,
                        "day": 0,
                        "requires": [],
                    }
                )
        release_seen = set()
        unique_releases = []
        for release in releases:
            key = (release["package"], release["version"])
            if key not in release_seen:
                release_seen.add(key)
                unique_releases.append(release)
        releases = unique_releases
        seq = 1
        advisories = {}
        for p in range(100):
            package = f"p{p:03d}"
            for k in range(6):
                advisory_id = f"A{p:03d}-{k}"
                advisory = {
                    "advisory_id": advisory_id,
                    "ecosystem": "plain",
                    "package": package,
                    "ranges": [
                        {"introduced": "1.0.0", "fixed": "2.0.0"}
                    ],
                    "severity": 75,
                    "likelihood": 10,
                    "published_day": 0,
                    "exploited_day": 30 if p % 10 == 0 else None,
                    "event_seq": seq,
                }
                seq += 1
                advisories[advisory_id] = advisory
        scans = []
        for dep_index in range(300):
            dep = f"d{dep_index:03d}"
            deployments[dep] = {
                "deployment_id": dep,
                "team_id": "t1",
                "criticality": (dep_index % 5) + 1,
                "windows": [0],
                "packages": [],
                "last_scan_day": None,
            }
            packages = [
                {
                    "ecosystem": "plain",
                    "package": f"p{(dep_index * 3 + i) % 100:03d}",
                    "version": "1.0.0",
                }
                for i in range(30)
            ]
            packages.sort(key=lambda item: item["package"])
            day = dep_index % 30
            scans.append(
                {
                    "deployment_id": dep,
                    "day": day,
                    "packages": packages,
                    "source": "direct",
                    "event_seq": seq,
                }
            )
            seq += 1
            if dep_index % 3 == 0:
                scans.append(
                    {
                        "deployment_id": dep,
                        "day": 60 + dep_index % 30,
                        "packages": packages,
                        "source": "direct",
                        "event_seq": seq,
                    }
                )
                seq += 1
        changes = []
        for dep_index in range(0, 300, 2):
            dep = f"d{dep_index:03d}"
            changes.append(
                {
                    "deployment_id": dep,
                    "day": 120 + dep_index // 2,
                    "criticality": 5,
                    "windows": [1],
                    "previous_criticality": (dep_index % 5) + 1,
                    "previous_windows": [0],
                }
            )
        state = {
            "deployments": deployments,
            "advisories": advisories,
            "scans": scans,
            "changes": changes,
            "releases": releases,
        }
        started = time.perf_counter()
        index = HistoryIndex(state)
        init_elapsed = time.perf_counter() - started
        self.assertLess(init_elapsed, 1.0)
        timings = []
        for day in (0, 45, 90, 135, 179):
            started = time.perf_counter()
            snapshot = index.snapshot_at(day)
            summary = index.summary(day)
            elapsed = time.perf_counter() - started
            timings.append(elapsed)
            self.assertEqual(summary["day"], day)
            self.assertEqual(summary["open_exposures"], len(snapshot.exposures))
            deployment = index.deployment_at("d000", day)
            self.assertEqual(
                deployment["last_scan_day"], 0 if day < 60 else 60
            )
        self.assertLess(max(timings), 1.0, f"snapshot timings: {timings}")
        started = time.perf_counter()
        for _ in range(50):
            self.assertIs(
                index.snapshot_at(179), index.snapshot_at(179)
            )
        repeat_elapsed = time.perf_counter() - started
        self.assertLess(repeat_elapsed, 0.5)


if __name__ == "__main__":
    unittest.main()


STAGE2 = os.path.join(os.path.dirname(STAGE), "stage-2")
STAGE1 = os.path.join(os.path.dirname(STAGE), "stage-1")


def _start_stage_server(stage_dir, data_dir):
    port = free_port()
    env = dict(os.environ)
    env["PORT"] = str(port)
    env["DATA_DIR"] = data_dir
    proc = subprocess.Popen(
        [sys.executable, "-u", "server.py"],
        cwd=stage_dir,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            _, err = proc.communicate()
            raise RuntimeError(f"server exited early: {err!r}")
        try:
            status, _ = raw_call(port, "GET", "/health", timeout=1.0)
            if status == 200:
                return proc, port
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError("server did not become healthy")


def _stop_process(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    if proc is not None:
        try:
            proc.stderr.close()
        except Exception:
            pass


class Stage2TakeoverTests(AsOfBase):
    def _build_stage2_export(self):
        data_dir = os.path.join(self.tmp.name, "stage2-data")
        proc, port = _start_stage_server(STAGE2, data_dir)
        try:
            status, payload = api_call(
                port, "POST", "/_test/reset", body=reset_body()
            )
            self.assertEqual(status, 204, payload)

            def call(path, token, key, body, expect):
                status, out = api_call(
                    port, "POST", path, token=token, key=key, body=body
                )
                self.assertEqual(status, expect, (path, out))
                return out

            release_response = call(
                "/releases",
                "feed-token",
                "r1",
                {"package": "p", "version": "1.0.0", "day": 0},
                201,
            )
            call(
                "/releases",
                "feed-token",
                "r2",
                {"ecosystem": "plain", "package": "p", "version": "2.0.0", "day": 0},
                201,
            )
            call(
                "/releases",
                "feed-token",
                "r3",
                {
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                },
                201,
            )
            call(
                "/releases",
                "feed-token",
                "r4",
                {
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "2.0.0",
                    "day": 0,
                },
                201,
            )
            call(
                "/advisories",
                "feed-token",
                "a1",
                {
                    "advisory_id": "A1",
                    "package": "p",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 70,
                    "likelihood": 10,
                    "day": 0,
                },
                201,
            )
            call(
                "/deployments/d1/scans",
                "scanner-token",
                "s1",
                {
                    "day": 0,
                    "packages": [
                        {"package": "p", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    ],
                },
                200,
            )
            call(
                "/advisories/A1/exploited",
                "feed-token",
                "e1",
                {"day": 2},
                200,
            )
            call(
                "/deployments/d1/changes",
                "ops-token",
                "c1",
                {"day": 3, "criticality": 5},
                200,
            )
            call("/plans", "ops-token", "p1", {"day": 4, "slots": 4}, 201)
            call(
                "/freezes",
                "ops-token",
                "f1",
                {"deployment_id": "d1", "from": 5, "until": 6, "day": 4},
                201,
            )
            call(
                "/yanks",
                "feed-token",
                "y1",
                {"package": "p", "version": "1.0.0", "day": 5},
                200,
            )
            call(
                "/deployments/d1/scans",
                "scanner-token",
                "s2",
                {
                    "day": 5,
                    "packages": [
                        {"package": "p", "version": "2.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    ],
                },
                200,
            )
            status, export = api_call(port, "GET", "/_test/export")
            self.assertEqual(status, 200)
            doc = json.loads(export)
            self.assertEqual(doc["format"], "exposure-stage2-export")
            self.assertEqual(doc["version"], 3)
            self.assertEqual(doc["schema"], "exposure-stage2-state-v3")
            return doc, release_response
        finally:
            _stop_process(proc)

    def test_stage2_takeover_floor_replay_roundtrip_restart_and_forgeries(self):
        doc, release_response = self._build_stage2_export()
        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        exported = json.loads(self.export_raw(target))
        self.assertEqual(exported["state"]["as_of_floor"], 5)
        self.assertTrue(
            all(
                record.get("legacy_stage2") is True
                for scope in exported["state"]["idempotency"].values()
                for record in scope.values()
            )
        )

        for path in (
            "/exposures?as_of=0",
            "/summary?as_of=4",
            "/deployments/d1?as_of=4",
        ):
            status, payload = self.get(path, server=target)
            self.assertEqual(status, 422, (path, payload))
            self.assertEqual(
                json.loads(payload)["error"]["code"], "validation_failed"
            )
        for path in (
            "/exposures?as_of=5",
            "/summary?as_of=5",
            "/deployments/d1?as_of=5",
            "/exposures",
            "/summary",
            "/deployments/d1",
        ):
            status, payload = self.get(path, server=target)
            self.assertEqual(status, 200, (path, payload))
        status, payload = self.get("/summary?as_of=6", server=target)
        self.assertEqual(status, 422, payload)

        self.assertEqual(
            self.get_json("/summary?as_of=5", server=target),
            self.get_json("/summary", server=target),
        )
        at_five = self.get_json("/exposures?as_of=5", server=target)
        self.assertEqual(at_five["exposures"], [])
        deployment_at_five = self.get_json(
            "/deployments/d1?as_of=5", server=target
        )["deployment"]
        self.assertEqual(deployment_at_five["criticality"], 5)
        self.assertEqual(deployment_at_five["last_scan_day"], 5)
        self.assertEqual(deployment_at_five["packages"][0]["version"], "2.0.0")

        original_headers = {
            "Authorization": "Bearer feed-token",
            "Idempotency-Key": "r1",
            "Content-Type": "application/json",
        }
        original_body = json.dumps(
            {"package": "p", "version": "1.0.0", "day": 0}
        ).encode()
        status, replay = raw_call(
            target.port,
            "POST",
            "/releases",
            headers=original_headers,
            body_bytes=original_body,
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay, release_response)
        self.assertNotIn(b"requires", replay)

        status, payload = api_call(
            target.port,
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="after-takeover",
            body={
                "day": 6,
                "packages": [
                    {"package": "p", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ],
            },
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            self.get_json("/exposures?as_of=5", server=target)["exposures"], []
        )
        reopened = self.get_json("/exposures?as_of=6", server=target)["exposures"]
        self.assertEqual(len(reopened), 1)
        self.assertEqual(reopened[0]["opened_day"], 6)
        status, payload = self.get("/exposures?as_of=4", server=target)
        self.assertEqual(status, 422, payload)
        status, payload = self.get("/summary?as_of=5", server=target)
        self.assertEqual(status, 200, payload)

        roundtrip_doc = json.loads(self.export_raw(target))
        self.assertEqual(roundtrip_doc["state"]["as_of_floor"], 5)
        other = self.start_server()
        status, payload = api_call(other.port, "POST", "/_test/import", body=roundtrip_doc)
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.export_raw(other), self.export_raw(target))
        self.assertEqual(
            self.get_json("/summary?as_of=5", server=other),
            self.get_json("/summary?as_of=5", server=target),
        )
        self.assertEqual(self.get("/summary?as_of=4", server=other)[0], 422)

        target.kill(9)
        restarted = self.start_server(data_dir=target.data_dir)
        self.assertEqual(self.export_raw(restarted), self.export_raw(other))
        self.assertEqual(self.get("/summary?as_of=4", server=restarted)[0], 422)
        self.assertEqual(self.get("/summary?as_of=5", server=restarted)[0], 200)

        # Forged stage-2 and taken-over stage-3 documents are rejected atomically.
        baseline = self.export_raw(restarted)

        def forge(source_doc, state_obj):
            return recompute_checksum(source_doc, state_obj)

        bad_docs = []
        for label, bad in [
            ("format", {**doc, "format": "exposure-stage9-export"}),
            ("version", {**doc, "version": 2}),
            ("schema", {**doc, "schema": "exposure-stage2-state-v2"}),
            ("checksum", {**doc, "checksum": "sha256:" + "0" * 64}),
        ]:
            bad_docs.append((label, bad))
        state = copy.deepcopy(doc["state"])
        state["scans"][-1]["packages"][0]["version"] = "9.9.9"
        bad_docs.append(("stage2 scan package", forge(doc, state)))
        state = copy.deepcopy(doc["state"])
        state["extra"] = 1
        bad_docs.append(("stage2 extra state field", forge(doc, state)))
        state = copy.deepcopy(doc["state"])
        state["highest_day"] = 6
        bad_docs.append(("stage2 highest day", forge(doc, state)))
        for label, mutated in [
            ("floor lowered", lambda s: s.__setitem__("as_of_floor", 4)),
            ("floor raised", lambda s: s.__setitem__("as_of_floor", 7)),
            ("floor removed", lambda s: s.pop("as_of_floor")),
        ]:
            state = copy.deepcopy(roundtrip_doc["state"])
            mutated(state)
            bad_docs.append((label, forge(roundtrip_doc, state)))
        state = copy.deepcopy(roundtrip_doc["state"])
        next(iter(state["idempotency"][next(iter(state["idempotency"]))].values()))[
            "legacy_stage2"
        ] = False
        bad_docs.append(("legacy marker false", forge(roundtrip_doc, state)))
        state = copy.deepcopy(roundtrip_doc["state"])
        for scope in state["idempotency"].values():
            for record in scope.values():
                record.pop("legacy_stage2", None)
        bad_docs.append(("legacy markers removed", forge(roundtrip_doc, state)))
        for label, bad in bad_docs:
            status, payload = api_call(
                restarted.port, "POST", "/_test/import", body=bad
            )
            self.assertEqual(status, 422, (label, payload))
            self.assertEqual(
                json.loads(payload)["error"]["code"], "validation_failed", label
            )
            self.assertEqual(self.export_raw(restarted), baseline, label)

        status, payload = api_call(
            restarted.port, "POST", "/_test/reset", body=reset_body()
        )
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.get("/summary?as_of=0", server=restarted)[0], 200)

    def test_stage2_max_volume_import_stays_under_ten_seconds(self):
        builder = """
import json, sys
sys.path.insert(0, '.')
from exposure.state import StateStore
from exposure.api import dispatch
store = StateStore(sys.argv[1])
def call(method, path, token=None, key=None, body=None):
    headers = {}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    if key is not None:
        headers['Idempotency-Key'] = key
    data = None if body is None else json.dumps(body).encode('utf-8')
    status, out = dispatch(store, method, path, '', headers, data)
    if status not in (200, 201, 204):
        raise AssertionError((path, status, out[:200]))
    return out
teams = [{'team_id': f't{i}', 'token': f'tt{i}'} for i in range(20)]
deployments = [{'deployment_id': f'd{i:03d}', 'team_id': f't{i % 20}', 'criticality': 1 + (i % 5), 'windows': [0,1,2,3,4,5,6]} for i in range(300)]
call('POST', '/_test/reset', body={'teams': teams, 'deployments': deployments, 'feed_token': 'feed', 'scanner_token': 'scan', 'ops_token': 'ops'})
packages = [f'pkg{i:03d}' for i in range(100)]
versions = ['1.0.0'] + [f'2.{j}.0' for j in range(29)]
for pi, package in enumerate(packages):
    for j, version in enumerate(versions):
        call('POST', '/releases', 'feed', f'r-{pi}-{j}', {'package': package, 'version': version, 'day': 0})
severities = [90, 80, 70, 60, 50, 40]
for pi, package in enumerate(packages):
    for k in range(6):
        call('POST', '/advisories', 'feed', f'a-{pi}-{k}', {'advisory_id': f'A{pi:03d}-{k}', 'package': package, 'ranges': [{'introduced': '1.0.0', 'fixed': '2.0.0'}], 'severity': severities[k], 'likelihood': 100, 'day': 0})
for i in range(300):
    chosen = list(dict.fromkeys(packages[(i * 3 + j) % 100] for j in range(30)))
    call('POST', f'/deployments/d{i:03d}/scans', 'scan', f's-{i}', {'day': 0, 'packages': [{'package': package, 'version': '1.0.0'} for package in chosen]})
for day in range(180):
    call('POST', '/plans', 'ops', f'plan-{day}', {'day': day, 'slots': 4})
with open(sys.argv[2], 'wb') as handle:
    handle.write(store.export_bytes())
"""
        build_dir = tempfile.mkdtemp(dir=self.tmp.name)
        export_path = os.path.join(build_dir, "stage2-maxvol.json")
        result = subprocess.run(
            [sys.executable, "-c", builder, os.path.join(build_dir, "data"), export_path],
            cwd=STAGE2,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode()[-2000:])
        with open(export_path, "rb") as handle:
            doc_bytes = handle.read()
        doc = json.loads(doc_bytes)
        self.assertEqual(doc["format"], "exposure-stage2-export")
        self.assertEqual(len(doc["state"]["exposures"]), 54000)
        self.assertEqual(len(doc["state"]["plans"]), 180)
        target = self.start_server()
        started = time.perf_counter()
        status, payload = raw_call(
            target.port,
            "POST",
            "/_test/import",
            headers={"Content-Type": "application/json"},
            body_bytes=doc_bytes,
            timeout=60.0,
        )
        elapsed = time.perf_counter() - started
        self.assertEqual(status, 204, payload)
        self.assertLess(elapsed, 10.0, f"stage-2 max-volume import took {elapsed:.3f}s")
        self.assertEqual(
            self.get("/summary?as_of=178", token="ops", server=target)[0], 422
        )
        status, payload = self.get("/summary?as_of=179", token="ops", server=target)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["open_exposures"], 54000)

    def test_stage2_floor_covers_all_day_bearing_fields(self):
        data_dir = os.path.join(self.tmp.name, "stage2-floor-data")
        proc, port = _start_stage_server(STAGE2, data_dir)
        try:
            status, payload = api_call(
                port, "POST", "/_test/reset", body=reset_body()
            )
            self.assertEqual(status, 204, payload)

            def call(path, token, key, body, expect):
                status, out = api_call(
                    port, "POST", path, token=token, key=key, body=body
                )
                self.assertEqual(status, expect, (path, out))
                return out

            call(
                "/releases",
                "feed-token",
                "r1",
                {"package": "p", "version": "1.0.0", "day": 0},
                201,
            )
            call(
                "/releases",
                "feed-token",
                "r2",
                {"package": "p", "version": "2.0.0", "day": 0},
                201,
            )
            call(
                "/advisories",
                "feed-token",
                "a1",
                {
                    "advisory_id": "A1",
                    "package": "p",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 70,
                    "likelihood": 10,
                    "day": 0,
                },
                201,
            )
            call(
                "/deployments/d1/scans",
                "scanner-token",
                "s1",
                {"day": 3, "packages": [{"package": "p", "version": "1.0.0"}]},
                200,
            )
            call(
                "/releases",
                "feed-token",
                "r-future-refusal",
                {"package": "p", "version": "1.0.0", "day": 10},
                409,
            )
            status, export = api_call(port, "GET", "/_test/export")
            self.assertEqual(status, 200)
            doc = json.loads(export)
            self.assertEqual(doc["state"]["highest_day"], 3)
        finally:
            _stop_process(proc)

        target = self.start_server()
        status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, payload)
        exported = json.loads(self.export_raw(target))
        self.assertEqual(exported["state"]["as_of_floor"], 10)
        self.assertEqual(self.get("/summary?as_of=0", server=target)[0], 422)
        self.assertEqual(self.get("/summary?as_of=3", server=target)[0], 422)
        status, payload = self.get("/summary", server=target)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["day"], 3)
        status, payload = api_call(
            target.port,
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="day-ten",
            body={"day": 10, "packages": [{"package": "p", "version": "2.0.0"}]},
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(self.get("/summary?as_of=9", server=target)[0], 422)
        status, payload = self.get("/summary?as_of=10", server=target)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["day"], 10)

    def test_stage2_export_from_stage1_takeover_imports(self):
        data_dir = os.path.join(self.tmp.name, "stage1-data")
        proc, port = _start_stage_server(STAGE1, data_dir)
        try:
            status, payload = api_call(
                port, "POST", "/_test/reset", body=reset_body()
            )
            self.assertEqual(status, 204, payload)

            def legacy_call(path, token, key, body, expect):
                status, out = api_call(
                    port, "POST", path, token=token, key=key, body=body
                )
                self.assertEqual(status, expect, (path, out))

            legacy_call(
                "/releases",
                "feed-token",
                "r1",
                {"package": "p", "version": "1.0.0", "day": 0},
                201,
            )
            legacy_call(
                "/advisories",
                "feed-token",
                "a1",
                {
                    "advisory_id": "A1",
                    "package": "p",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "severity": 70,
                    "likelihood": 10,
                    "day": 0,
                },
                201,
            )
            legacy_call(
                "/deployments/d1/scans",
                "scanner-token",
                "s1",
                {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
                200,
            )
            legacy_call(
                "/plans", "ops-token", "p1", {"day": 1, "slots": 1}, 201
            )
            status, export = api_call(port, "GET", "/_test/export")
            self.assertEqual(status, 200)
            legacy_doc = json.loads(export)
        finally:
            _stop_process(proc)
        stage2_dir = os.path.join(self.tmp.name, "stage2-data")
        proc, port = _start_stage_server(STAGE2, stage2_dir)
        try:
            status, payload = api_call(
                port, "POST", "/_test/import", body=legacy_doc
            )
            self.assertEqual(status, 204, payload)
            status, export = api_call(port, "GET", "/_test/export")
            self.assertEqual(status, 200)
            stage2_doc = json.loads(export)
            self.assertIn("legacy_stage1_keys", stage2_doc["state"])
        finally:
            _stop_process(proc)

        target = self.start_server()
        status, payload = api_call(
            target.port, "POST", "/_test/import", body=stage2_doc
        )
        self.assertEqual(status, 204, payload)
        self.assertEqual(self.get("/summary?as_of=0", server=target)[0], 422)
        self.assertEqual(self.get("/summary?as_of=1", server=target)[0], 200)
        status, payload = api_call(
            target.port,
            "POST",
            "/releases",
            token="feed-token",
            key="r1",
            body={"package": "p", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            payload,
            b'{"release":{"day":0,"package":"p","version":"1.0.0"}}',
        )
