"""Stage 4 W4 tests: accepted risk (POST /acceptances, accepted_until, plans, history)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.api import dispatch  # noqa: E402
from exposure.errors import ApiError  # noqa: E402
from exposure.jsonio import json_bytes  # noqa: E402
from exposure.state import StateStore  # noqa: E402


def reset_body(teams=None, deployments=None):
    return {
        "teams": teams or [{"team_id": "t1", "token": "team-token"}],
        "deployments": deployments
        or [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


def store_call(store, method, path, headers=None, body=b"", query=""):
    try:
        return dispatch(store, method, path, query, headers or {}, body)
    except ApiError as exc:
        return exc.status, json_bytes(exc.envelope())


class Client:
    def __init__(self, store):
        self.store = store
        self.counter = 0

    def call(self, method, path, token=None, key=None, body=None, query=""):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None if body is None else json.dumps(body).encode("utf-8")
        return store_call(self.store, method, path, headers, data, query)

    def post(self, path, token, body, expect, key=None):
        self.counter += 1
        status, payload = self.call(
            "POST",
            path,
            token=token,
            key=f"k-{self.counter}" if key is None else key,
            body=body,
        )
        if status != expect:
            raise AssertionError((path, status, payload))
        return json.loads(payload) if payload else None

    def get(self, path, token="ops-token", query=""):
        status, payload = self.call("GET", path, token=token, query=query)
        if status != 200:
            raise AssertionError((path, status, payload))
        return json.loads(payload)

    def get_raw(self, path, token="ops-token", query=""):
        return self.call("GET", path, token=token, query=query)

    def assert_error(self, status, payload, expected_status, expected_code):
        if status != expected_status:
            raise AssertionError((status, payload))
        body = json.loads(payload)
        if body["error"]["code"] != expected_code:
            raise AssertionError((expected_code, body))


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = StateStore(self._tmp.name)
        self.client = Client(self.store)
        self.assertEqual(
            self.client.call("POST", "/_test/reset", body=reset_body())[0], 204
        )
        for version in ("1.0.0", "2.0.0"):
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "libz", "version": version, "day": 0},
                201,
            )

    def setup_exposed(self, advisory_day=2, scan_day=2, severity=75):
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": severity,
                "likelihood": 10,
                "day": advisory_day,
            },
            201,
        )
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": scan_day, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        return self.client.get("/exposures")["exposures"][0]

    def accept(self, day, until, dep="d1", adv="A1", token="team-token", key=None,
               expect=201):
        return self.client.post(
            "/acceptances",
            token,
            {
                "deployment_id": dep,
                "advisory_id": adv,
                "until": until,
                "day": day,
            },
            expect,
            key=key,
        )

    def assert_roundtrip(self):
        raw = self.store.export_bytes()
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(target, "POST", "/_test/import", {}, raw)
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.export_bytes(), raw)
            return target


class AcceptanceEndpointTests(Base):
    def test_auth_permissions_and_body_validation_order(self):
        self.setup_exposed()
        body = {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "until": 20,
            "day": 5,
        }
        status, payload = self.client.call(
            "POST", "/acceptances", key="x", body=body
        )
        self.client.assert_error(status, payload, 401, "unauthenticated")
        for token in ("feed-token", "scanner-token"):
            # Permission before body/key/stale.
            status, payload = self.client.call(
                "POST", "/acceptances", token=token, key="x", body={}
            )
            self.client.assert_error(status, payload, 403, "forbidden")
        bad_bodies = [
            {},
            {"deployment_id": "d1", "advisory_id": "A1", "day": 5},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5, "x": 1},
            {"deployment_id": "bad id", "advisory_id": "A1", "until": 20, "day": 5},
            {"deployment_id": "d1", "advisory_id": "", "until": 20, "day": 5},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 4, "day": 5},
            {"deployment_id": "d1", "advisory_id": "A1", "until": -1, "day": 0},
            {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 0},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": -1},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": True},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20.0, "day": 5},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5.0},
            [],
            None,
        ]
        for index, bad in enumerate(bad_bodies):
            status, payload = self.client.call(
                "POST",
                "/acceptances",
                token="team-token",
                key=f"bad-{index}",
                body=bad,
            )
            self.client.assert_error(status, payload, 422, "validation_failed")
        # Body validation before the Idempotency-Key header.
        status, payload = self.client.call(
            "POST", "/acceptances", token="team-token", body={"day": 5}
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        # Missing key after valid body.
        status, payload = self.client.call(
            "POST", "/acceptances", token="team-token", body=body
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        # Stale refusal: raise highest day to 20 first.
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 20},
            201,
        )
        # Missing key before stale_time.
        status, payload = self.client.call(
            "POST", "/acceptances", token="team-token", body=body
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="stale",
            body=body,
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        # Same day as highest is allowed; until == day is valid.
        accepted = self.accept(day=20, until=20, key="equal")
        self.assertEqual(
            accepted,
            {"acceptance": {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "from": 20,
                "until": 20,
            }},
        )

    def test_state_checks_and_refusal_replay(self):
        self.setup_exposed()
        # Unknown advisory and unknown deployment.
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="unk-adv",
            body={"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 5},
        )
        self.client.assert_error(status, payload, 409, "not_exposed")
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="unk-dep",
            body={"deployment_id": "NOPE", "advisory_id": "A1", "until": 20, "day": 5},
        )
        self.client.assert_error(status, payload, 404, "not_found")
        # Stale_time precedes state checks (unknown deployment with stale day).
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 10},
            201,
        )
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="stale-unk",
            body={"deployment_id": "NOPE", "advisory_id": "A1", "until": 20, "day": 5},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        # Withdraw A1 so acceptance fails not_exposed.
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 11}, 200
        )
        status, refused = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="refuse-replay",
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12},
        )
        self.client.assert_error(status, refused, 409, "not_exposed")
        status, replay = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="refuse-replay",
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12},
        )
        self.assertEqual((status, replay), (409, refused))
        # Reuse same key with different body -> idempotency_key_reuse.
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="refuse-replay",
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 21, "day": 12},
        )
        self.client.assert_error(status, payload, 409, "idempotency_key_reuse")
        # Late-scan closed exposure -> not_exposed in a fresh state.
        with tempfile.TemporaryDirectory() as dir_late:
            store = StateStore(dir_late)
            c = Client(store)
            c.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
                c.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            c.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 2,
                },
                201,
            )
            c.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            # Late scan accepted later closes the exposure historically and now.
            c.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 1, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            # Wait: day1 before scan2 nonvuln then day2 vuln -> still open currently.
            # Instead close with a scan after day2.
            c.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            status, payload = c.call(
                "POST",
                "/acceptances",
                token="team-token",
                key="closed",
                body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 4},
            )
            c.assert_error(status, payload, 409, "not_exposed")

    def test_team_scoping_token_rotation_and_idempotency_replay(self):
        teams = [
            {"team_id": "t1", "token": "team-token"},
            {"team_id": "t2", "token": "team2-token"},
        ]
        deployments = [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d3",
                "team_id": "t2",
                "criticality": 2,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
        ]
        self.assertEqual(
            self.client.call(
                "POST",
                "/_test/reset",
                body=reset_body(teams=teams, deployments=deployments),
            )[0],
            204,
        )
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "libz", "version": "1.0.0", "day": 0},
            201,
        )
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 10,
                "day": 2,
            },
            201,
        )
        for dep in ("d1", "d3"):
            self.client.post(
                f"/deployments/{dep}/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
        # Team1 cannot accept team2's deployment.
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="other",
            body={"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5},
        )
        self.client.assert_error(status, payload, 404, "not_found")
        # Team2 can accept its own; ops can accept any.
        self.accept(day=5, until=20, dep="d3", token="team2-token", key="ok2")
        self.accept(day=6, until=25, dep="d1", token="ops-token", key="okops")
        # Tokens rotation keeps team idempotency keys scoped to caller.
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 7}
        first = self.accept(day=7, until=30, token="team-token", key="rotate")
        self.client.post(
            "/tokens",
            "ops-token",
            {"team_id": "t1", "token": "team-new", "day": 8},
            200,
        )
        status, old = self.client.call(
            "POST", "/acceptances", token="team-token", key="rotate", body=body
        )
        self.client.assert_error(status, old, 401, "unauthenticated")
        status, replay = self.client.call(
            "POST", "/acceptances", token="team-new", key="rotate", body=body
        )
        self.assertEqual(status, 201, replay)
        self.assertEqual(json.loads(replay), first)
        # Same key different body is reuse before stale_time.
        status, payload = self.client.call(
            "POST",
            "/acceptances",
            token="team-new",
            key="rotate",
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 31, "day": 7},
        )
        self.client.assert_error(status, payload, 409, "idempotency_key_reuse")
        # Success replay after expiry still returns the original response.
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 50},
            201,
        )
        status, replay_expired = self.client.call(
            "POST", "/acceptances", token="team-new", key="rotate", body=body
        )
        self.assertEqual(status, 201, replay_expired)
        self.assertEqual(json.loads(replay_expired), first)
        self.assert_roundtrip()


class AcceptedRiskHistoryTests(Base):
    def test_accepted_until_overlap_expiry_and_summary(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=75)
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 8, "since": 2},
            200,
        )
        # Accept day 10 until 20, day 15 until 30, day 25 until 40.
        self.accept(day=10, until=20)
        self.accept(day=15, until=30)
        self.accept(day=25, until=40)
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 41},
            201,
        )
        expectations = {
            9: None,
            10: 20,
            14: 20,
            15: 30,
            20: 30,
            21: 30,
            24: 30,
            25: 40,
            30: 40,
            40: 40,
            41: None,
        }
        for day, expected_until in expectations.items():
            exposure = self.client.get(
                "/exposures", query=f"as_of={day}"
            )["exposures"][0]
            self.assertEqual(exposure["accepted_until"], expected_until, day)
            summary = self.client.get("/summary", query=f"as_of={day}")
            self.assertEqual(summary["open_exposures"], 1)
            self.assertEqual(summary["exploited_open"], 1)
            if expected_until is None:
                overdue = day > 32
                self.assertEqual(exposure["overdue"], overdue, day)
                self.assertEqual(summary["overdue"], 1 if overdue else 0)
                expected_risk = 3 * 75 * 10 * (5 if overdue else 1)
                self.assertEqual(summary["risk"], expected_risk, day)
            else:
                self.assertFalse(exposure["overdue"], day)
                self.assertEqual(summary["overdue"], 0)
                self.assertEqual(summary["risk"], 0)
                self.assertEqual(exposure["accepted_until"], expected_until)
        current = self.client.get("/exposures")["exposures"][0]
        self.assertIsNone(current["accepted_until"])
        # At highest 41 fix_by 32 -> overdue true, exploited true.
        self.assertTrue(current["overdue"])
        self.assertTrue(current["exploited"])
        self.assertEqual(self.client.get("/summary")["overdue"], 1)
        self.assertEqual(self.client.get("/summary")["risk"], 3 * 75 * 10 * 5)
        self.assert_roundtrip()

    def test_acceptance_does_not_change_exposure_record_fields(self):
        before = self.setup_exposed()
        accepted = self.accept(day=12, until=40)
        self.assertEqual(
            accepted["acceptance"],
            {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40},
        )
        after = self.client.get("/exposures")["exposures"][0]
        for field in ("opened_day", "fix_by", "version", "via", "ecosystem", "package"):
            self.assertEqual(after[field], before[field], field)
        self.assertEqual(after["accepted_until"], 40)
        self.assertFalse(after["overdue"])

    def test_acceptances_with_amendments_withdrawals_late_scans_and_known(self):
        self.setup_exposed(advisory_day=2, scan_day=2)
        self.accept(day=10, until=20)
        # Late scan accepted after the day-10 acceptance closes exposure from day 3.
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
            200,
        )
        # Current and as_of at 4 (known now) see the closing scan -> no exposure.
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        self.assertEqual(
            self.client.get("/exposures", query="as_of=4")["exposures"], []
        )
        # known=5 cutoff at acceptance day10 excludes both acceptance and late scan.
        known5 = self.client.get("/exposures", query="as_of=4&known=5")
        self.assertEqual(len(known5["exposures"]), 1)
        self.assertIsNone(known5["exposures"][0]["accepted_until"])
        self.assertFalse(known5["exposures"][0]["overdue"])
        # known=10 includes both the acceptance and late scan (no request day > 10).
        known10 = self.client.get("/exposures", query="as_of=4&known=10")
        self.assertEqual(known10["exposures"], [])
        # Another store: acceptance to exposure later withdrawn; as_of before withdrawal applies.
        with tempfile.TemporaryDirectory() as dir_w:
            store_w = StateStore(dir_w)
            w = Client(store_w)
            w.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
                w.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            w.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 2,
                },
                201,
            )
            w.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            w.post(
                "/acceptances",
                "team-token",
                {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5},
                201,
            )
            w.post(
                "/advisories/A1/withdrawal", "feed-token", {"day": 10}, 200
            )
            self.assertEqual(w.get("/exposures")["exposures"], [])
            as_of6 = w.get("/exposures", query="as_of=6")["exposures"][0]
            self.assertEqual(as_of6["accepted_until"], 20)
            self.assertFalse(as_of6["overdue"])
            self.assertEqual(w.get("/summary", query="as_of=6")["risk"], 0)
            self.assertEqual(w.get("/exposures", query="as_of=10")["exposures"], [])
            raw = store_w.export_bytes()
            with tempfile.TemporaryDirectory() as target_dir:
                target = StateStore(target_dir)
                self.assertEqual(
                    store_call(target, "POST", "/_test/import", {}, raw)[0], 204
                )
                self.assertEqual(target.export_bytes(), raw)
        # Known with acceptance at day boundary includes acceptance when known == day.
        with tempfile.TemporaryDirectory() as dir_k:
            store_k = StateStore(dir_k)
            k = Client(store_k)
            k.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
                k.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            k.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 2,
                },
                201,
            )
            k.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            k.post(
                "/acceptances",
                "team-token",
                {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 10},
                201,
            )
            k.post(
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 20},
                201,
            )
            exp10 = k.get("/exposures", query="as_of=10&known=10")["exposures"][0]
            self.assertEqual(exp10["accepted_until"], 30)
            status, payload = k.call(
                "GET",
                "/exposures",
                token="ops-token",
                query="as_of=10&known=9",
            )
            k.assert_error(status, payload, 422, "validation_failed")
            self.assertEqual(
                k.get("/exposures", query="as_of=9&known=9")["exposures"][0][
                    "accepted_until"
                ],
                None,
            )


class PlanAcceptanceTests(Base):
    def clone_store(self, base_store):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        raw = base_store.export_bytes()
        store = StateStore(tmp.name)
        status, payload = store_call(store, "POST", "/_test/import", {}, raw)
        self.assertEqual(status, 204, payload)
        return store, Client(store)

    def test_plan_rule4_and_starting_policy_leave_accepted_exposures_off(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        # Accepted on plan day 10: plan takes no upgrades despite available one.
        self.accept(day=10, until=40)
        plan = self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan["upgrades"], [])
        # On day 11 acceptance still covers -> left off.
        plan11 = self.client.post(
            "/plans", "ops-token", {"day": 11, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan11["upgrades"], [])
        # Expired plan day 41: normal upgrade selected.
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 41},
            201,
        )
        plan41 = self.client.post(
            "/plans", "ops-token", {"day": 41, "slots": 1}, 201
        )["plan"]
        self.assertEqual(
            [(u["deployment_id"], u["package"], u["version"]) for u in plan41["upgrades"]],
            [("d1", "libz", "2.0.0")],
        )
        self.assert_roundtrip()

    def test_accepted_plan_day_cache_not_reused_for_expired_plan_day(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        self.accept(day=10, until=15)
        plan10 = self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan10["upgrades"], [])
        # Acceptance expired on day 20; cache from day 10 must not hide the upgrade.
        plan20 = self.client.post(
            "/plans", "ops-token", {"day": 20, "slots": 1}, 201
        )["plan"]
        self.assertEqual(
            [(u["deployment_id"], u["package"], u["version"]) for u in plan20["upgrades"]],
            [("d1", "libz", "2.0.0")],
        )
        self.assert_roundtrip()

    def test_same_day_plan_and_acceptance_ordering(self):
        # Acceptance first, then plan on the same day: left off ranked list.
        self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        self.accept(day=10, until=20)
        plan_after = self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan_after["upgrades"], [])
        self.assert_roundtrip()
        # Plan first, then acceptance on the same day: plan keeps its upgrade.
        with tempfile.TemporaryDirectory() as dir_a:
            store_p = StateStore(dir_a)
            p = Client(store_p)
            p.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
                p.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            p.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 90,
                    "likelihood": 10,
                    "day": 2,
                },
                201,
            )
            p.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            plan_before = p.post(
                "/plans", "ops-token", {"day": 10, "slots": 1}, 201
            )["plan"]
            self.assertEqual(
                [(u["deployment_id"], u["package"], u["version"]) for u in plan_before["upgrades"]],
                [("d1", "libz", "2.0.0")],
            )
            p.post(
                "/acceptances",
                "team-token",
                {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
                201,
            )
            raw = store_p.export_bytes()
            with tempfile.TemporaryDirectory() as target_dir:
                target = StateStore(target_dir)
                self.assertEqual(
                    store_call(target, "POST", "/_test/import", {}, raw)[0], 204
                )
                self.assertEqual(target.export_bytes(), raw)

    def test_plan_leaves_accepted_exposure_off_but_upgrades_other_exposure(self):
        teams = [{"team_id": "t1", "token": "team-token"}]
        deployments = [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 5,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d2",
                "team_id": "t1",
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
        ]
        self.assertEqual(
            self.client.call(
                "POST",
                "/_test/reset",
                body=reset_body(teams=teams, deployments=deployments),
            )[0],
            204,
        )
        for version in ("1.0.0", "2.0.0"):
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "libz", "version": version, "day": 0},
                201,
            )
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 10,
                "day": 2,
            },
            201,
        )
        for dep in ("d1", "d2"):
            self.client.post(
                f"/deployments/{dep}/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
        # Accept the higher-weight d1 exposure on plan day 10.
        self.accept(day=10, until=20, dep="d1")
        plan = self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )["plan"]
        self.assertEqual(
            [(u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"]],
            [("d2", "libz", "2.0.0")],
        )
        self.assert_roundtrip()

    def test_acceptance_with_freeze_and_yank_interactions(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        # Freeze d1 on day 10 -> no upgrade even though not accepted on plan day.
        self.client.post(
            "/freezes",
            "team-token",
            {"deployment_id": "d1", "from": 10, "until": 10, "day": 5},
            201,
        )
        plan10 = self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan10["upgrades"], [])
        # Yank 2.0.0 day 11, accept expired? acceptance day 11 until 10 impossible;
        # just verify nonaccepted plan excludes yanked release.
        self.client.post(
            "/yanks",
            "feed-token",
            {"package": "libz", "version": "2.0.0", "day": 11},
            200,
        )
        plan11 = self.client.post(
            "/plans", "ops-token", {"day": 11, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan11["upgrades"], [])
        self.assert_roundtrip()


class AcceptanceForgeryAndPersistenceTests(Base):
    def test_restart_and_roundtrip_with_acceptances_plans_history(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        self.accept(day=5, until=20)
        self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 12, "severity": 95},
            200,
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 13, "since": 3},
            200,
        )
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 15}, 200
        )
        expected_exp = self.client.get_raw("/exposures", query="as_of=11&known=12")
        expected_sum = self.client.get_raw("/summary", query="as_of=11&known=12")
        raw = self.store.export_bytes()
        restarted = StateStore(self._tmp.name)
        self.assertEqual(restarted.export_bytes(), raw)
        c = Client(restarted)
        self.assertEqual(
            c.get_raw("/exposures", query="as_of=11&known=12"), expected_exp
        )
        self.assertEqual(
            c.get_raw("/summary", query="as_of=11&known=12"), expected_sum
        )
        self.assert_roundtrip()

    def _recompute(self, doc, state_obj):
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

    def test_forged_acceptances_rejected_atomically(self):
        self.setup_exposed(advisory_day=2, scan_day=2, severity=75)
        self.accept(day=5, until=20, token="team-token", key="acc-ok")
        self.client.post(
            "/plans", "ops-token", {"day": 10, "slots": 1}, 201
        )
        doc = json.loads(self.store.export_bytes())
        self.assertEqual(doc["state"]["acceptances"][0]["from"], 5)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            before = target.export_bytes()

            def reject(mutator, label):
                state_obj = copy.deepcopy(doc["state"])
                mutator(state_obj)
                forged = self._recompute(doc, state_obj)
                status, payload = store_call(
                    target, "POST", "/_test/import", {}, json.dumps(forged).encode()
                )
                self.assertEqual(status, 422, f"{label}: {status} {payload!r}")
                self.assertEqual(
                    json.loads(payload)["error"]["code"], "validation_failed"
                )
                self.assertEqual(target.export_bytes(), before, label)

            reject(
                lambda s: s.pop("acceptances"),
                "missing acceptances",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__("from", 4),
                "from mismatch",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__("until", 4),
                "until before from",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__("deployment_id", "NOPE"),
                "unknown deployment",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__("advisory_id", "NOPE"),
                "unknown advisory",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__(
                    "accept_seq", s["acceptances"][0]["accept_seq"] + 1
                ),
                "accept_seq mismatch",
            )
            reject(
                lambda s: s["acceptances"][0].pop("accept_seq"),
                "accept_seq missing",
            )
            reject(
                lambda s: s["acceptances"][0].__setitem__("extra", 1),
                "acceptance extra key",
            )
            # Inject a second acceptance without matching idempotency record.
            reject(
                lambda s: s["acceptances"].append(
                    {
                        "deployment_id": "d1",
                        "advisory_id": "A1",
                        "from": 6,
                        "until": 20,
                        "accept_seq": 999,
                    }
                ),
                "injected acceptance",
            )
            # Remove state acceptance while keeping idempotency success record.
            reject(
                lambda s: s.__setitem__("acceptances", []),
                "missing acceptance record",
            )
            # Tamper acceptance success idempotency response.
            def tamper_success_response(state_obj, field, value):
                for scope in state_obj["idempotency"].values():
                    for record in scope.values():
                        if record["path"] == "/acceptances" and record["status"] == 201:
                            record["response_body"]["acceptance"][field] = value
                            return

            reject(
                lambda s: tamper_success_response(s, "until", 21),
                "acceptance success response until",
            )
            reject(
                lambda s: tamper_success_response(s, "from", 6),
                "acceptance success response from",
            )
            # Team acceptance success targeting another team's deployment.
            def tamper_team_scope(state_obj):
                for caller, scope in state_obj["idempotency"].items():
                    for record in scope.values():
                        if record["path"] == "/acceptances" and record["status"] == 201:
                            record["request_body"]["deployment_id"] = "d3"
                            record["response_body"]["acceptance"]["deployment_id"] = "d3"
                            return

            # d3 unknown in this state -> either unknown deployment or ownership reject.
            reject(tamper_team_scope, "team acceptance other deployment")
            # Acceptance referencing an advisory with no open exposure at its moment.
            def forge_closed_acceptance(state_obj):
                state_obj["acceptances"][0]["advisory_id"] = "A9"
                for scope in state_obj["idempotency"].values():
                    for record in scope.values():
                        if record["path"] == "/acceptances" and record["status"] == 201:
                            record["request_body"]["advisory_id"] = "A9"
                            record["response_body"]["acceptance"]["advisory_id"] = "A9"
                            return

            reject(forge_closed_acceptance, "acceptance unknown advisory injected")

    def test_forged_acceptance_with_other_existing_advisory_not_exposed(self):
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 10,
                "day": 2,
            },
            201,
        )
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A2",
                "package": "other-pkg",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 10,
                "day": 2,
            },
            201,
        )
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        self.accept(day=5, until=20, adv="A1", token="team-token", key="ok")
        doc = json.loads(self.store.export_bytes())
        state_obj = copy.deepcopy(doc["state"])
        state_obj["acceptances"][0]["advisory_id"] = "A2"
        for scope in state_obj["idempotency"].values():
            for record in scope.values():
                if record["path"] == "/acceptances" and record["status"] == 201:
                    record["request_body"]["advisory_id"] = "A2"
                    record["response_body"]["acceptance"]["advisory_id"] = "A2"
        forged = self._recompute(doc, state_obj)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            before = target.export_bytes()
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(forged).encode()
            )
            self.assertEqual(status, 422, payload)
            self.assertEqual(target.export_bytes(), before)


if __name__ == "__main__":
    unittest.main()
