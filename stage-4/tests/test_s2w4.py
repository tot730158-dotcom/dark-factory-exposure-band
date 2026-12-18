"""Stage 2 W4 tests: deployment freezes."""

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

from exposure.state import FORMAT, SCHEMA, VERSION, StateStore  # noqa: E402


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
        return resp.status, payload
    finally:
        conn.close()


def api_call(port, method, path, *, token=None, key=None, body=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    return raw_call(port, method, path, headers=headers, body_bytes=data)


def reset_body(deployments=None, teams=None):
    if teams is None:
        teams = [{"team_id": "t1", "token": "team-token-1"}]
    if deployments is None:
        deployments = [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
        ]
    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


def all_days(*ids, team="t1", criticalities=None):
    result = []
    for index, deployment_id in enumerate(ids):
        crit = criticalities[index] if criticalities else 3
        result.append(
            {
                "deployment_id": deployment_id,
                "team_id": team,
                "criticality": crit,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
        )
    return result


class Server:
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


class BaseCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = Server(cls.temp.name).start()
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp.cleanup()

    def reset(self, deployments=None, teams=None):
        status, payload = api_call(
            self.port,
            "POST",
            "/_test/reset",
            body=reset_body(deployments, teams),
        )
        self.assertEqual(status, 204, payload)

    def call(self, method, path, **kwargs):
        return api_call(self.port, method, path, **kwargs)

    def assert_error(self, status, payload, expected_status, code):
        self.assertEqual(status, expected_status, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], code)

    def release(self, package, version, day, key, ecosystem="plain", token="feed-token"):
        body = {"package": package, "version": version, "day": day}
        if ecosystem != "plain":
            body["ecosystem"] = ecosystem
        return self.call("POST", "/releases", token=token, key=key, body=body)

    def scan(self, deployment_id, packages, day, key, token="scanner-token"):
        return self.call(
            "POST",
            f"/deployments/{deployment_id}/scans",
            token=token,
            key=key,
            body={"day": day, "packages": packages},
        )

    def advisory(
        self,
        advisory_id,
        package,
        ranges,
        severity,
        likelihood,
        key,
        ecosystem="plain",
        day=0,
        token="feed-token",
    ):
        body = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }
        if ecosystem != "plain":
            body["ecosystem"] = ecosystem
        return self.call("POST", "/advisories", token=token, key=key, body=body)

    def freeze(self, deployment_id, from_day, until_day, day, key, token="team-token-1"):
        return self.call(
            "POST",
            "/freezes",
            token=token,
            key=key,
            body={
                "deployment_id": deployment_id,
                "from": from_day,
                "until": until_day,
                "day": day,
            },
        )

    def yank(self, package, version, day, key, ecosystem="plain"):
        body = {"package": package, "version": version, "day": day}
        if ecosystem != "plain":
            body["ecosystem"] = ecosystem
        return self.call("POST", "/yanks", token="feed-token", key=key, body=body)

    def plan(self, day, slots, key, token="ops-token"):
        return self.call(
            "POST", "/plans", token=token, key=key, body={"day": day, "slots": slots}
        )

    def export(self):
        status, payload = self.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def plan_upgrades(self, status, payload):
        self.assertEqual(status, 201, payload)
        return json.loads(payload)["plan"]["upgrades"]


class FreezePermissionsAndValidationTests(BaseCase):
    def setUp(self):
        self.reset(
            all_days("d1", "d2")
            + [
                {
                    "deployment_id": "d3",
                    "team_id": "t2",
                    "criticality": 2,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                }
            ],
            teams=[
                {"team_id": "t1", "token": "team-token-1"},
                {"team_id": "t2", "token": "team-token-2"},
            ],
        )

    def test_authentication_permissions_and_deployment_scope(self):
        # missing/unknown token
        status, payload = self.call(
            "POST",
            "/freezes",
            key="k0",
            body={"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
        )
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = self.call(
            "POST",
            "/freezes",
            token="nope",
            key="k0",
            body={"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
        )
        self.assert_error(status, payload, 401, "unauthenticated")
        # feed and scanner are forbidden before body validation
        for role in ("feed-token", "scanner-token"):
            status, payload = self.call(
                "POST",
                "/freezes",
                token=role,
                key="k-bad",
                body={"deployment_id": "BAD!", "from": -1, "until": -1, "day": -1},
            )
            self.assert_error(status, payload, 403, "forbidden")

        # invalid bodies on team and ops
        invalid_bodies = [
            {},
            {"deployment_id": "d1", "from": 0, "until": 0},
            {"deployment_id": "d1", "from": 0, "day": 0},
            {"deployment_id": "d1", "until": 0, "day": 0},
            {"from": 0, "until": 0, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": 0, "day": 0, "extra": 1},
            {"deployment_id": "BAD!", "from": 0, "until": 0, "day": 0},
            {"deployment_id": 1, "from": 0, "until": 0, "day": 0},
            {"deployment_id": "d1", "from": True, "until": 1, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": True, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": 1, "day": True},
            {"deployment_id": "d1", "from": "0", "until": 1, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": "1", "day": 0},
            {"deployment_id": "d1", "from": 0, "until": 1, "day": "0"},
            {"deployment_id": "d1", "from": -1, "until": 1, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": -1, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": 1, "day": -1},
            {"deployment_id": "d1", "from": 4, "until": 5, "day": 5},
            {"deployment_id": "d1", "from": 5, "until": 4, "day": 5},
            {"deployment_id": "d1", "from": 2, "until": 6, "day": 5},
        ]
        for index, body in enumerate(invalid_bodies):
            status, payload = self.call(
                "POST", "/freezes", token="team-token-1", key=f"bad-{index}", body=body
            )
            self.assert_error(status, payload, 422, "validation_failed")
            status, payload = self.call(
                "POST", "/freezes", token="ops-token", key=f"ops-bad-{index}", body=body
            )
            self.assert_error(status, payload, 422, "validation_failed")

        # missing/empty/too-long idempotency key
        for bad_key in (None, "", "x" * 201):
            status, payload = self.freeze(
                "d1", 0, 1, 0, bad_key
            )
            self.assert_error(status, payload, 422, "validation_failed")

        # unknown deployment and another team's deployment are 404 to team
        status, payload = self.freeze("unknown", 0, 1, 0, "u1")
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.freeze("d3", 0, 1, 0, "other-team")
        self.assert_error(status, payload, 404, "not_found")
        # ops may freeze any existing deployment, not unknown
        status, payload = self.freeze("d1", 0, 1, 0, "own-team")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload),
            {"freeze": {"deployment_id": "d1", "from": 0, "until": 1, "day": 0}},
        )
        status, payload = self.freeze("d3", 0, 1, 0, "ops-any", token="ops-token")
        self.assertEqual(status, 201, payload)
        status, payload = self.freeze(
            "unknown", 0, 1, 0, "ops-unknown", token="ops-token"
        )
        self.assert_error(status, payload, 404, "not_found")
        # team 2 may freeze its own d3
        status, payload = self.freeze(
            "d3", 0, 1, 0, "team2-own", token="team-token-2"
        )
        self.assertEqual(status, 201, payload)
        # error check order: body before repeated key and stale_time
        status, payload = self.freeze("d1", 4, 5, 4, "order-key")
        self.assertEqual(status, 201, payload)
        status, payload = self.call(
            "POST",
            "/freezes",
            token="team-token-1",
            key="order-key",
            body={"deployment_id": "d1", "from": 9, "until": 2, "day": 1},
        )
        self.assert_error(status, payload, 422, "validation_failed")
        # body before stale_time
        status, payload = self.freeze("d1", 1, 0, 1, "stale-invalid")
        self.assert_error(status, payload, 422, "validation_failed")

    def test_201_shape_days_future_overlap_and_identical_keys(self):
        status, payload = self.freeze("d1", 5, 9, 3, "f1")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload),
            {"freeze": {"deployment_id": "d1", "from": 5, "until": 9, "day": 3}},
        )
        # highest day rose to 3
        status, payload = self.freeze("d1", 2, 3, 2, "stale")
        self.assert_error(status, payload, 409, "stale_time")
        # 404 does not raise the highest day
        status, payload = self.freeze("missing", 20, 22, 20, "nf-high")
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.freeze("d1", 10, 12, 5, "day5")
        self.assertEqual(status, 201, payload)
        # future interval, overlap, and identical body with a new key
        status, payload = self.freeze("d1", 30, 40, 5, "future")
        self.assertEqual(status, 201, payload)
        status, payload = self.freeze("d1", 8, 12, 5, "overlap")
        self.assertEqual(status, 201, payload)
        status, payload = self.freeze("d1", 10, 12, 5, "identical-new-key")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["freeze"],
            {"deployment_id": "d1", "from": 10, "until": 12, "day": 5},
        )
        # same key repeats the first 201 and adds nothing
        before_count = len(self.export()["state"]["freezes"])
        status, payload = self.freeze("d1", 10, 12, 5, "identical-new-key")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["freeze"],
            {"deployment_id": "d1", "from": 10, "until": 12, "day": 5},
        )
        self.assertEqual(len(self.export()["state"]["freezes"]), before_count)
        # same key different body is reuse even with an earlier stale day
        status, payload = self.freeze("d1", 10, 12, 4, "identical-new-key")
        self.assert_error(status, payload, 409, "idempotency_key_reuse")
        # stored freezes are ordered and complete
        freezes = self.export()["state"]["freezes"]
        self.assertEqual(len(freezes), 5)
        self.assertEqual([f["day"] for f in freezes], [3, 5, 5, 5, 5])
        self.assertIn(
            {"deployment_id": "d1", "from": 5, "until": 9, "day": 3}, freezes
        )

    def test_idempotency_stale_refusal_persistence_and_token_scoping(self):
        status, payload = self.freeze("d1", 5, 9, 3, "k-team")
        self.assertEqual(status, 201, payload)
        first_body = payload
        # same key reused with a different body
        status, payload = self.freeze("d1", 5, 10, 3, "k-team")
        self.assert_error(status, payload, 409, "idempotency_key_reuse")
        # ops and team scopes are independent for the same key (different body)
        status, payload = self.freeze(
            "d1", 6, 8, 3, "k-team", token="ops-token"
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["freeze"],
            {"deployment_id": "d1", "from": 6, "until": 8, "day": 3},
        )
        # refusal stored, repeat recognized even after day rises
        status, payload = self.freeze("unknown", 6, 6, 4, "k-refuse")
        self.assert_error(status, payload, 404, "not_found")
        refusal_body = payload
        status, payload = self.freeze("d1", 6, 6, 5, "k-day5")
        self.assertEqual(status, 201, payload)
        status, payload = self.freeze("unknown", 6, 6, 4, "k-refuse")
        self.assertEqual(status, 404, payload)
        self.assertEqual(payload, refusal_body)
        # stale refusal stored; repeat after day rises returns the same 409
        status, payload = self.freeze("d1", 4, 4, 1, "k-stale")
        self.assert_error(status, payload, 409, "stale_time")
        stale_body = payload
        status, payload = self.freeze("d1", 7, 7, 6, "k-day6")
        self.assertEqual(status, 201, payload)
        status, payload = self.freeze("d1", 4, 4, 1, "k-stale")
        self.assertEqual(status, 409, payload)
        self.assertEqual(payload, stale_body)
        # token rotation keeps team-scoped keys
        status, payload = self.call(
            "POST",
            "/tokens",
            token="ops-token",
            key="rot-t1",
            body={"team_id": "t1", "token": "new-team-token-1", "day": 7},
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.freeze(
            "d1", 5, 9, 3, "k-team", token="new-team-token-1"
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(payload, first_body)
        # old token is unknown
        status, payload = self.freeze("d1", 8, 8, 7, "k-new", token="team-token-1")
        self.assert_error(status, payload, 401, "unauthenticated")
        status, payload = self.freeze(
            "d1", 8, 8, 7, "k-new", token="new-team-token-1"
        )
        self.assertEqual(status, 201, payload)
        # persistence across SIGKILL
        with tempfile.TemporaryDirectory() as directory:
            server = Server(directory).start()
            try:
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/_test/reset",
                    body=reset_body(),
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/freezes",
                    token="team-token-1",
                    key="persist",
                    body={"deployment_id": "d1", "from": 1, "until": 3, "day": 1},
                )
                self.assertEqual(status, 201, payload)
                original = payload
                status, payload = api_call(
                    server.port,
                    "GET",
                    "/_test/export",
                )
                expected_export = payload
                server.kill(9)
                server2 = Server(directory).start()
                try:
                    status, payload = api_call(
                        server2.port,
                        "POST",
                        "/freezes",
                        token="team-token-1",
                        key="persist",
                        body={"deployment_id": "d1", "from": 1, "until": 3, "day": 1},
                    )
                    self.assertEqual(status, 201, payload)
                    self.assertEqual(payload, original)
                    status, payload = api_call(server2.port, "GET", "/_test/export")
                    self.assertEqual(payload, expected_export)
                finally:
                    server2.stop()
            finally:
                server.stop()


class FreezePlanPolicyTests(BaseCase):
    def setup_basic(self, deployments=None, releases=None, scans=None, advisories=None):
        self.reset(deployments or all_days("d1"))
        for key, package, version, day, eco in releases or []:
            status, payload = self.release(package, version, day, key, eco)
            self.assertEqual(status, 201, payload)
        for key, deployment_id, packages, day in scans or []:
            status, payload = self.scan(deployment_id, packages, day, key)
            self.assertEqual(status, 200, payload)
        for item in advisories or []:
            key, advisory_id, package, ranges, severity, eco, day = item
            status, payload = self.advisory(
                advisory_id, package, ranges, severity, 100, key, eco, day
            )
            self.assertEqual(status, 201, payload)

    def basic_plain(self, deployments=None):
        self.setup_basic(
            deployments or all_days("d1"),
            releases=[
                ("r1", "p", "1.0.0", 1, "plain"),
                ("r2", "p", "2.0.0", 1, "plain"),
            ],
            scans=[("s1", "d1", [{"package": "p", "version": "1.0.0"}], 1)],
            advisories=[
                ("a1", "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, "plain", 2)
            ],
        )

    def test_freeze_kind_plan_interval_boundaries(self):
        self.basic_plain()
        status, payload = self.freeze("d1", 5, 7, 3, "f1")
        self.assertEqual(status, 201, payload)
        # day before from: unaffected
        self.assertEqual(
            self.plan_upgrades(*self.plan(4, 1, "p4")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        # inclusive from, middle, until: all frozen
        for day in (5, 6, 7):
            self.assertEqual(self.plan_upgrades(*self.plan(day, 1, f"p{day}")), [])
        # day after until: unaffected
        self.assertEqual(
            self.plan_upgrades(*self.plan(8, 1, "p8")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )

    def test_future_freeze_does_not_exclude_earlier_day(self):
        self.basic_plain()
        status, payload = self.freeze("d1", 5, 7, 3, "f-future")
        self.assertEqual(status, 201, payload)
        self.assertEqual(len(self.plan_upgrades(*self.plan(4, 1, "p4"))), 1)

    def test_same_day_freeze_before_plan_excludes(self):
        self.basic_plain()
        self.assertEqual(self.freeze("d1", 2, 2, 2, "f-same")[0], 201)
        self.assertEqual(self.plan_upgrades(*self.plan(2, 1, "p2")), [])

    def test_same_day_freeze_before_plan_excludes_even_when_windows_match(self):
        self.basic_plain(
            all_days("d1")
        )
        # windows all days; freeze accepted first same day with short interval
        self.assertEqual(self.freeze("d1", 2, 2, 2, "f-same")[0], 201)
        self.assertEqual(self.plan_upgrades(*self.plan(2, 1, "p2")), [])

    def test_same_day_plan_before_freeze_remains_valid(self):
        self.basic_plain()
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        status, payload = self.freeze("d1", 2, 3, 2, "f-after")
        self.assertEqual(status, 201, payload)
        doc = self.export()
        # the pre-freeze plan context records zero freezes
        self.assertEqual(doc["state"]["idempotency"]["ops"]["p2"]["request_freeze_count"], 0)
        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(json.loads(payload), doc)
            finally:
                target.stop()

    def test_frozen_high_weight_does_not_block_lower_and_all_frozen_empty(self):
        self.setup_basic(
            all_days("d1", "d2", criticalities=[5, 1]),
            releases=[
                ("r1", "p", "1.0.0", 1, "plain"),
                ("r2", "p", "2.0.0", 1, "plain"),
            ],
            scans=[
                ("s1", "d1", [{"package": "p", "version": "1.0.0"}], 1),
                ("s2", "d2", [{"package": "p", "version": "1.0.0"}], 1),
            ],
            advisories=[
                ("a1", "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, "plain", 2),
                ("a2", "A2", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, "plain", 2),
            ],
        )
        self.assertEqual(self.freeze("d1", 2, 10, 2, "f-high")[0], 201)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )

        # all exposures frozen -> empty upgrades allowed even with slots
        self.reset(all_days("d1"))
        self.setup_basic(
            all_days("d1"),
            releases=[
                ("r1", "p", "1.0.0", 1, "plain"),
                ("r2", "p", "2.0.0", 1, "plain"),
            ],
            scans=[("s1", "d1", [{"package": "p", "version": "1.0.0"}], 1)],
            advisories=[
                ("a1", "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, "plain", 2)
            ],
        )
        self.assertEqual(self.freeze("d1", 2, 2, 2, "f-all")[0], 201)
        self.assertEqual(self.plan_upgrades(*self.plan(2, 5, "p2")), [])

    def test_frozen_deployment_does_not_consume_shared_slot(self):
        self.setup_basic(
            all_days("d1", "d2", "d3"),
            releases=[
                ("r1", "h", "1.0.0", 1, "heron"),
                ("r2", "h", "2.0", 1, "heron"),
            ],
            scans=[
                ("s1", "d1", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 1),
                ("s2", "d2", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 1),
                ("s3", "d3", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 1),
            ],
            advisories=[
                ("a1", "A1", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90, "heron", 2),
                ("a2", "A2", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90, "heron", 2),
                ("a3", "A3", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90, "heron", 2),
            ],
        )
        self.assertEqual(self.freeze("d1", 2, 2, 2, "f-d1")[0], 201)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [
                {"deployment_id": "d2", "ecosystem": "heron", "package": "h", "version": "2.0"},
                {"deployment_id": "d3", "ecosystem": "heron", "package": "h", "version": "2.0"},
            ],
        )

    def test_windows_and_freeze_interaction(self):
        deployments = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [2]},
        ]
        self.setup_basic(
            deployments,
            releases=[
                ("r1", "p", "1.0.0", 1, "plain"),
                ("r2", "p", "2.0.0", 1, "plain"),
            ],
            scans=[
                ("s1", "d1", [{"package": "p", "version": "1.0.0"}], 1),
                ("s2", "d2", [{"package": "p", "version": "1.0.0"}], 1),
            ],
            advisories=[
                ("a1", "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, "plain", 2),
                ("a2", "A2", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, "plain", 2),
            ],
        )
        # d1 frozen on plan day; d2 freeze starts later (plan day unaffected)
        self.assertEqual(self.freeze("d1", 2, 3, 2, "f1")[0], 201)
        self.assertEqual(self.freeze("d2", 3, 4, 2, "f2")[0], 201)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 2, "p2")),
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )

    def test_multi_freeze_multi_ecosystem_yank_interaction(self):
        self.setup_basic(
            all_days("d1", "d2"),
            releases=[
                ("r1", "p", "1.0.0", 1, "plain"),
                ("r2", "p", "2.0.0", 1, "plain"),
                ("rh1", "h", "1.0.0", 1, "heron"),
                ("rh2", "h", "2.0", 1, "heron"),
                ("rh3", "h", "2.1", 1, "heron"),
                ("rh4", "h", "2.2", 1, "heron"),
            ],
            scans=[
                (
                    "s1",
                    "d1",
                    [
                        {"package": "p", "version": "1.0.0"},
                        {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                    ],
                    1,
                ),
                (
                    "s2",
                    "d2",
                    [
                        {"package": "p", "version": "1.0.0"},
                        {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                    ],
                    1,
                ),
            ],
            advisories=[
                ("ap", "A-p", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, "plain", 1),
                ("ah1", "A-h1", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90, "heron", 1),
                ("ah2", "A-h2", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 70, "heron", 1),
                ("ah3", "A-h3", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 60, "heron", 1),
                ("ah4", "A-h4", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 50, "heron", 1),
            ],
        )
        # yank 2.0 and 2.1; d1 frozen by two overlapping freezes; d2 gets yanked skip + both packages
        self.assertEqual(self.yank("h", "2.0", 1, "y1", "heron")[0], 200)
        self.assertEqual(self.yank("h", "2.1", 1, "y2", "heron")[0], 200)
        self.assertEqual(self.freeze("d1", 2, 3, 2, "fd1a")[0], 201)
        self.assertEqual(self.freeze("d1", 3, 5, 2, "fd1b")[0], 201)
        # d2 frozen only on day 4, not day 2
        self.assertEqual(self.freeze("d2", 4, 4, 2, "fd2")[0], 201)
        upgrades = self.plan_upgrades(*self.plan(2, 3, "p2"))
        self.assertEqual(
            upgrades,
            [
                {"deployment_id": "d2", "ecosystem": "heron", "package": "h", "version": "2.2"},
                {"deployment_id": "d2", "ecosystem": "plain", "package": "p", "version": "2.0.0"},
            ],
        )
        # on day 4 both deployments frozen; day 5 d1 still frozen, d2 not
        self.assertEqual(self.plan_upgrades(*self.plan(4, 3, "p4")), [])
        day5 = self.plan_upgrades(*self.plan(5, 2, "p5"))
        self.assertTrue(all(u["deployment_id"] == "d2" for u in day5))
        self.assertEqual({(u["ecosystem"], u["package"]) for u in day5}, {("heron", "h"), ("plain", "p")})

    def test_frozen_deployment_kept_out_even_for_yanked_alternative(self):
        self.setup_basic(
            all_days("d1", "d2"),
            releases=[
                ("r1", "h", "1.0.0", 1, "heron"),
                ("r2", "h", "2.0", 1, "heron"),
                ("r3", "h", "2.1", 1, "heron"),
            ],
            scans=[
                ("s1", "d1", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 1),
                ("s2", "d2", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 1),
            ],
            advisories=[
                ("a1", "A1", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90, "heron", 1),
                ("a2", "A2", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 70, "heron", 1),
            ],
        )
        self.assertEqual(self.freeze("d1", 2, 2, 2, "f-d1")[0], 201)
        self.assertEqual(self.yank("h", "2.0", 2, "y1", "heron")[0], 200)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 2, "p2")),
            [{"deployment_id": "d2", "ecosystem": "heron", "package": "h", "version": "2.1"}],
        )


class FreezeStateImportTests(BaseCase):
    def build_doc(self):
        self.reset(
            all_days("d1", "d2")
            + [
                {
                    "deployment_id": "d3",
                    "team_id": "t2",
                    "criticality": 2,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                }
            ],
            teams=[
                {"team_id": "t1", "token": "team-token-1"},
                {"team_id": "t2", "token": "team-token-2"},
            ],
        )
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200
        )
        self.assertEqual(
            self.scan("d2", [{"package": "p", "version": "1.0.0"}], 0, "s2")[0], 200
        )
        self.assertEqual(
            self.advisory(
                "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, "a1", day=0
            )[0],
            201,
        )
        self.assertEqual(self.freeze("d1", 1, 5, 1, "f1")[0], 201)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 2, "pl2")),
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        self.assertEqual(
            self.freeze("d2", 4, 6, 3, "ops-f2", token="ops-token")[0], 201
        )
        status, payload = self.freeze("d3", 3, 3, 3, "team404")
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.freeze(
            "missing", 3, 3, 3, "ops404", token="ops-token"
        )
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.freeze("d1", 1, 2, 1, "stale")
        self.assert_error(status, payload, 409, "stale_time")
        return self.export()

    def test_forged_freeze_and_plan_context_import_rejections(self):
        doc = self.build_doc()
        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)

                def assert_forged(mutator, label):
                    state_obj = copy.deepcopy(doc["state"])
                    mutator(state_obj)
                    payload_doc = {
                        "format": FORMAT,
                        "version": VERSION,
                        "schema": SCHEMA,
                        "state": state_obj,
                    }
                    canonical = json.dumps(
                        payload_doc,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                    forged = dict(payload_doc)
                    forged["checksum"] = (
                        "sha256:" + hashlib.sha256(canonical).hexdigest()
                    )
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged
                    )
                    self.assertEqual(status, 422, (label, out))
                    status, out = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(out, baseline, label)

                assert_forged(lambda st: st.pop("freezes"), "missing freezes")
                assert_forged(lambda st: st.__setitem__("freezes", {}), "freezes not list")
                assert_forged(
                    lambda st: st["freezes"][0].pop("deployment_id"),
                    "freeze missing deployment_id",
                )
                assert_forged(
                    lambda st: st["freezes"][0].pop("from"),
                    "freeze missing from",
                )
                assert_forged(
                    lambda st: st["freezes"][0].pop("until"),
                    "freeze missing until",
                )
                assert_forged(
                    lambda st: st["freezes"][0].pop("day"),
                    "freeze missing day",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("extra", 1),
                    "freeze extra field",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("deployment_id", "BAD!"),
                    "freeze bad deployment id",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("deployment_id", "unknown"),
                    "freeze unknown deployment",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("day", True),
                    "freeze bool day",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("day", 6),
                    "freeze day above highest",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("from", 0),
                    "freeze from before request day",
                )
                assert_forged(
                    lambda st: st["freezes"][0].__setitem__("until", 0),
                    "freeze until before from",
                )
                assert_forged(
                    lambda st: st["freezes"].reverse(),
                    "freeze day ordering reversed",
                )

                # response/request tampering
                def bad_response(st):
                    st["idempotency"]["team:t1"]["f1"]["response_body"]["freeze"][
                        "from"
                    ] = 2

                assert_forged(bad_response, "freeze response mismatch")
                def bad_response_extra(st):
                    st["idempotency"]["team:t1"]["f1"]["response_body"]["freeze"][
                        "extra"
                    ] = 1
                assert_forged(bad_response_extra, "freeze response extra")
                def bad_request(st):
                    st["idempotency"]["team:t1"]["f1"]["request_body"]["until"] = 9
                assert_forged(bad_request, "freeze request/response mismatch")
                def bad_freeze_count(st):
                    st["idempotency"]["team:t1"]["f1"]["request_freeze_count"] = 2
                assert_forged(bad_freeze_count, "freeze success count mismatch")
                def bad_request_freeze_count(st):
                    st["idempotency"]["team:t1"]["f1"]["request_freeze_count"] = 9
                assert_forged(bad_request_freeze_count, "freeze count beyond history")
                def team_other_target(st):
                    rec = st["idempotency"]["team:t1"]["f1"]
                    rec["request_body"]["deployment_id"] = "d2"
                    rec["response_body"]["freeze"]["deployment_id"] = "d2"
                assert_forged(team_other_target, "team freeze other team deployment")
                def missing_freeze_record(st):
                    st["freezes"].pop()
                assert_forged(missing_freeze_record, "freeze record missing success")
                def duplicate_freeze_index(st):
                    st["idempotency"]["team:t1"]["team404"] = copy.deepcopy(
                        st["idempotency"]["team:t1"]["f1"]
                    )
                # duplicate index/key shape is caught as response/history mismatch
                assert_forged(duplicate_freeze_index, "duplicate freeze success index")

                # 404 and stale refusal validation
                def ops404_existing(st):
                    rec = st["idempotency"]["ops"]["ops404"]
                    rec["request_body"]["deployment_id"] = "d1"
                assert_forged(ops404_existing, "ops 404 targets existing deployment")
                def team404_own(st):
                    rec = st["idempotency"]["team:t1"]["team404"]
                    rec["request_body"]["deployment_id"] = "d1"
                assert_forged(team404_own, "team 404 targets own deployment")
                def bad404_code(st):
                    st["idempotency"]["team:t1"]["team404"]["response_body"]["error"][
                        "code"
                    ] = "stale_time"
                assert_forged(bad404_code, "404 bad code")
                def stale_not_stale(st):
                    rec = st["idempotency"]["team:t1"]["stale"]
                    rec["request_body"]["day"] = 3
                    rec["response_body"] = {"error": {"code": "stale_time", "message": "x"}}
                assert_forged(stale_not_stale, "stale refusal day not below highest")
                def stale_body(st):
                    st["idempotency"]["team:t1"]["stale"]["request_body"]["from"] = 0
                assert_forged(stale_body, "stale request body invalid")

                # plan freeze context and frozen-upgrade forgery
                def add_frozen_upgrade(st):
                    upgrades = [
                        {
                            "deployment_id": "d1",
                            "ecosystem": "plain",
                            "package": "p",
                            "version": "2.0.0",
                        }
                    ]
                    st["plans"]["2"]["upgrades"] = copy.deepcopy(upgrades)
                    st["idempotency"]["ops"]["pl2"]["response_body"]["plan"][
                        "upgrades"
                    ] = copy.deepcopy(upgrades)
                assert_forged(add_frozen_upgrade, "plan upgrades frozen deployment")
                def hide_freeze_count(st):
                    add_frozen_upgrade(st)
                    st["idempotency"]["ops"]["pl2"]["request_freeze_count"] = 0
                assert_forged(hide_freeze_count, "plan hides earlier freeze in context")
                def plan_freeze_count_future(st):
                    st["idempotency"]["ops"]["pl2"]["request_freeze_count"] = 2
                assert_forged(plan_freeze_count_future, "plan context selects future freeze")
                def plan_freeze_count_beyond(st):
                    st["idempotency"]["ops"]["pl2"]["request_freeze_count"] = 9
                assert_forged(plan_freeze_count_beyond, "plan freeze context beyond history")
                def remove_plan_frozen_d2_upgrade(st):
                    def set_upgrades(upgrades):
                        st["plans"]["2"]["upgrades"] = copy.deepcopy(upgrades)
                        st["idempotency"]["ops"]["pl2"]["response_body"]["plan"][
                            "upgrades"
                        ] = copy.deepcopy(upgrades)
                    set_upgrades([])
                assert_forged(remove_plan_frozen_d2_upgrade, "plan dropped required upgrade")
            finally:
                target.stop()

    def test_valid_multiple_overlap_identical_freezes_import(self):
        self.reset(all_days("d1"))
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200
        )
        self.assertEqual(
            self.advisory(
                "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, "a1", day=0
            )[0],
            201,
        )
        self.assertEqual(self.freeze("d1", 2, 5, 1, "m1")[0], 201)
        self.assertEqual(self.freeze("d1", 3, 6, 1, "m2")[0], 201)
        self.assertEqual(self.freeze("d1", 2, 5, 1, "m3")[0], 201)
        self.assertEqual(self.plan_upgrades(*self.plan(2, 1, "p2")), [])
        doc = self.export()
        self.assertEqual(
            doc["state"]["freezes"],
            [
                {"deployment_id": "d1", "from": 2, "until": 5, "day": 1},
                {"deployment_id": "d1", "from": 3, "until": 6, "day": 1},
                {"deployment_id": "d1", "from": 2, "until": 5, "day": 1},
            ],
        )
        self.assertEqual(
            doc["state"]["idempotency"]["ops"]["p2"]["request_freeze_count"], 3
        )
        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(json.loads(payload), doc)
            finally:
                target.stop()

    def test_valid_plan_after_freeze_outside_interval_and_plan_before_freeze(self):
        self.reset(all_days("d1"))
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200
        )
        self.assertEqual(
            self.advisory(
                "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, "a1", day=0
            )[0],
            201,
        )
        # freeze interval does not cover plan day 2
        self.assertEqual(self.freeze("d1", 5, 6, 1, "outside")[0], 201)
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        doc = self.export()
        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                self.assertEqual(
                    api_call(target.port, "POST", "/_test/import", body=doc)[0], 204
                )
                self.assertEqual(
                    json.loads(api_call(target.port, "GET", "/_test/export")[1]), doc
                )
            finally:
                target.stop()

        # plan accepted before a same-day freeze that covers the plan day
        self.reset(all_days("d1"))
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200
        )
        self.assertEqual(
            self.advisory(
                "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, "a1", day=0
            )[0],
            201,
        )
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        self.assertEqual(self.freeze("d1", 2, 3, 2, "after")[0], 201)
        doc = self.export()
        self.assertEqual(
            doc["state"]["idempotency"]["ops"]["p2"]["request_freeze_count"], 0
        )
        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                self.assertEqual(
                    api_call(target.port, "POST", "/_test/import", body=doc)[0], 204
                )
                self.assertEqual(
                    json.loads(api_call(target.port, "GET", "/_test/export")[1]), doc
                )
            finally:
                target.stop()


class FreezeDurabilityTests(BaseCase):
    def test_export_sigkill_restart_and_import_exact(self):
        self.reset(all_days("d1"))
        self.assertEqual(self.release("p", "1.0.0", 0, "r1")[0], 201)
        self.assertEqual(self.release("p", "2.0.0", 0, "r2")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")[0], 200
        )
        self.assertEqual(
            self.advisory(
                "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 100, "a1", day=0
            )[0],
            201,
        )
        status, payload = self.freeze("d1", 3, 4, 1, "f1")
        self.assertEqual(status, 201, payload)
        first_body = payload
        self.assertEqual(status, 201)
        # plan day 2 is before the freeze interval: upgraded
        self.assertEqual(
            self.plan_upgrades(*self.plan(2, 1, "p2")),
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}],
        )
        # freeze covering later plan day
        status, payload = self.freeze(
            "d1", 5, 6, 3, "f2", token="ops-token"
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(self.plan_upgrades(*self.plan(5, 1, "p5")), [])
        # refusal and token rotation persist too
        status, payload = self.freeze("unknown", 6, 6, 6, "nf")
        self.assert_error(status, payload, 404, "not_found")
        status, payload = self.call(
            "POST",
            "/tokens",
            token="ops-token",
            key="rot",
            body={"team_id": "t1", "token": "rotated-t1", "day": 6},
        )
        self.assertEqual(status, 200, payload)

        with tempfile.TemporaryDirectory() as directory:
            server = Server(directory).start()
            try:
                # use a fresh reset and reproduce the same sequence in this server's own dir
                status, payload = api_call(
                    server.port, "POST", "/_test/reset", body=reset_body(all_days("d1"))
                )
                self.assertEqual(status, 204, payload)
                for path, kwargs in [
                    ("/releases", {"token": "feed-token", "key": "r1", "body": {"package": "p", "version": "1.0.0", "day": 0}}),
                    ("/releases", {"token": "feed-token", "key": "r2", "body": {"package": "p", "version": "2.0.0", "day": 0}}),
                    ("/deployments/d1/scans", {"token": "scanner-token", "key": "s1", "body": {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}}),
                    ("/advisories", {"token": "feed-token", "key": "a1", "body": {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0}}),
                    ("/freezes", {"token": "team-token-1", "key": "f1", "body": {"deployment_id": "d1", "from": 3, "until": 4, "day": 1}}),
                ]:
                    status, payload = api_call(server.port, "POST", path, **kwargs)
                    self.assertIn(status, (200, 201), payload)
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/plans",
                    token="ops-token",
                    key="p2",
                    body={"day": 2, "slots": 1},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/freezes",
                    token="ops-token",
                    key="f2",
                    body={"deployment_id": "d1", "from": 5, "until": 6, "day": 3},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    server.port,
                    "POST",
                    "/plans",
                    token="ops-token",
                    key="p5",
                    body={"day": 5, "slots": 1},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    server.port,
                    "GET",
                    "/_test/export",
                )
                self.assertEqual(status, 200)
                expected_export = payload
                server.kill(9)
                server2 = Server(directory).start()
                try:
                    status, payload = api_call(server2.port, "GET", "/_test/export")
                    self.assertEqual(payload, expected_export)
                    # repeated key still replays after restart
                    status, payload = api_call(
                        server2.port,
                        "POST",
                        "/freezes",
                        token="team-token-1",
                        key="f1",
                        body={"deployment_id": "d1", "from": 3, "until": 4, "day": 1},
                    )
                    self.assertEqual(status, 201, payload)
                    self.assertEqual(
                        json.loads(payload)["freeze"],
                        {"deployment_id": "d1", "from": 3, "until": 4, "day": 1},
                    )
                finally:
                    server2.stop()
            finally:
                server.stop()


class FreezeMaxVolumeTests(unittest.TestCase):
    def test_import_and_restart_under_budget(self):
        from exposure.api import dispatch

        store = StateStore(tempfile.mkdtemp())

        def call(method, path, *, token=None, key=None, body=None):
            headers = {}
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            if key is not None:
                headers["Idempotency-Key"] = key
            body_bytes = None if body is None else json.dumps(body).encode("utf-8")
            status, out = dispatch(store, method, path, "", headers, body_bytes)
            if status not in (200, 201, 204):
                raise AssertionError((status, out[:300]))
            return out

        reset_headers = {"Content-Type": "application/json"}

        teams = [{"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20}",
                "criticality": 1 + (i % 5),
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
            for i in range(300)
        ]
        dispatch(
            store,
            "POST",
            "/_test/reset",
            "",
            {},
            json.dumps(
                {
                    "teams": teams,
                    "deployments": deployments,
                    "feed_token": "feed",
                    "scanner_token": "scan",
                    "ops_token": "ops",
                }
            ).encode("utf-8"),
        )
        ecosystems = ["wren", "heron", "crane", "plain"]
        packages = [f"pkg{i:03d}" for i in range(100)]
        versions = ["1.0.0"] + [f"2.{j}.0" for j in range(29)]
        for pi, package in enumerate(packages):
            ecosystem = ecosystems[pi % 4]
            for j, version in enumerate(versions):
                call(
                    "POST",
                    "/releases",
                    token="feed",
                    key=f"r-{pi}-{j}",
                    body={
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": version,
                        "day": 0,
                    },
                )
        severities = [90, 80, 70, 60, 50, 40]
        for pi, package in enumerate(packages):
            ecosystem = ecosystems[pi % 4]
            for k in range(6):
                call(
                    "POST",
                    "/advisories",
                    token="feed",
                    key=f"a-{pi}-{k}",
                    body={
                        "advisory_id": f"A{pi:03d}-{k}",
                        "ecosystem": ecosystem,
                        "package": package,
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": severities[k],
                        "likelihood": 100,
                        "day": 0,
                    },
                )
        for i in range(300):
            chosen = list(dict.fromkeys(packages[(i * 3 + j) % 100] for j in range(30)))
            scan_packages = [
                {
                    "ecosystem": ecosystems[packages.index(package) % 4],
                    "package": package,
                    "version": "1.0.0",
                }
                for package in chosen
            ]
            call(
                "POST",
                f"/deployments/d{i:03d}/scans",
                token="scan",
                key=f"s-{i}",
                body={"day": 0, "packages": scan_packages},
            )
        for pi, package in enumerate(packages):
            ecosystem = ecosystems[pi % 4]
            for j in range(23, 29):
                call(
                    "POST",
                    "/yanks",
                    token="feed",
                    key=f"y-{pi}-{j}",
                    body={
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": f"2.{j}.0",
                        "day": 0,
                    },
                )
        freeze_count = 0
        for i in range(300):
            for slot in range(2):
                deployment_id = f"d{i:03d}"
                start_day = (i + slot * 7) % 60
                call(
                    "POST",
                    "/freezes",
                    token=f"tt{i % 20}",
                    key=f"f-{i}-{slot}",
                    body={
                        "deployment_id": deployment_id,
                        "from": start_day,
                        "until": start_day + 30,
                        "day": 0,
                    },
                )
                freeze_count += 1
        call(
            "POST",
            "/plans",
            token="ops",
            key="plan-3",
            body={"day": 3, "slots": 1000},
        )
        for day in range(4, 183):
            call(
                "POST",
                "/plans",
                token="ops",
                key=f"plan-{day}",
                body={"day": day, "slots": 0},
            )
        doc_bytes = store.export_bytes()
        self.assertEqual(len(store.state["exposures"]), 54000)
        self.assertEqual(len(store.state["yanks"]), 600)
        self.assertEqual(len(store.state["freezes"]), freeze_count)
        self.assertEqual(len(store.state["plans"]), 180)

        with tempfile.TemporaryDirectory() as directory:
            target = Server(directory).start()
            try:
                started = time.perf_counter()
                status, payload = raw_call(
                    target.port,
                    "POST",
                    "/_test/import",
                    headers={"Content-Type": "application/json"},
                    body_bytes=doc_bytes,
                    timeout=30.0,
                )
                import_elapsed = time.perf_counter() - started
                self.assertEqual(status, 204, payload)
                self.assertLess(import_elapsed, 10.0, f"import took {import_elapsed:.3f}s")
                status, exported = raw_call(
                    target.port, "GET", "/_test/export", timeout=30.0
                )
                self.assertEqual(status, 200)
                self.assertEqual(exported, doc_bytes)
                target.kill(9)
                started = time.perf_counter()
                # restart on the same directory
                target2 = Server(directory).start()
                restart_elapsed = time.perf_counter() - started
                try:
                    self.assertLess(
                        restart_elapsed, 60.0, f"restart took {restart_elapsed:.3f}s"
                    )
                    status, exported2 = raw_call(
                        target2.port, "GET", "/_test/export", timeout=30.0
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(exported2, doc_bytes)
                finally:
                    target2.stop()
            finally:
                target.stop()


if __name__ == "__main__":
    unittest.main()
