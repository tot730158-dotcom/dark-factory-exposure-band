"""Stage 4 W2 tests: moment-based exposures over time and late scans."""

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


def reset_body():
    return {
        "teams": [{"team_id": "t1", "token": "team-token"}],
        "deployments": [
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
        for version in ("1.0.0", "1.5.0", "2.0.0", "2.5.0", "3.0.0"):
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "libz", "version": version, "day": 0},
                201,
            )

    def advisory(self, day=0, severity=75, ranges=None):
        if ranges is None:
            ranges = [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        return self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": ranges,
                "severity": severity,
                "likelihood": 10,
                "day": day,
            },
            201,
        )["advisory"]

    def scan(self, day, version="1.0.0", key=None, expect=200):
        return self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": day, "packages": [{"package": "libz", "version": version}]},
            expect,
            key=key,
        )

    def amend(self, day, severity=None, ranges=None, expect=200):
        body = {"day": day}
        if severity is not None:
            body["severity"] = severity
        if ranges is not None:
            body["ranges"] = ranges
        return self.client.post(
            "/advisories/A1/amendments", "feed-token", body, expect
        )

    def withdraw(self, day, expect=200):
        return self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": day}, expect
        )

    def run_scenario(self, operations):
        results = []
        for method, args, kwargs in operations:
            if method == "call":
                results.append(self.client.call(*args, **kwargs))
            else:
                status, payload = self.client.call(
                    method,
                    args[0],
                    token=kwargs.get("token"),
                    key=kwargs.get("key"),
                    body=kwargs.get("body"),
                    query=kwargs.get("query", ""),
                )
                results.append((status, json.loads(payload) if payload else None))
        return results

    def assert_roundtrip(self):
        raw = self.store.export_bytes()
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(target, "POST", "/_test/import", {}, raw)
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.export_bytes(), raw)
            return target


class AmendmentOverTimeTests(Base):
    def test_amendment_ranges_close_reopen_and_severity_fix_by(self):
        self.advisory(day=2, severity=75)
        self.scan(day=3, version="1.0.0")
        current = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(current["opened_day"], 3)
        self.assertEqual(current["fix_by"], 33)
        self.assertEqual(self.client.get("/exposures", query="as_of=3")["exposures"][0]["fix_by"], 33)
        # Narrow ranges to exclude running 1.0.0.
        self.amend(day=8, ranges=[{"introduced": "1.5.0", "fixed": "3.0.0"}])
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        self.assertEqual(
            self.client.get("/exposures", query="as_of=7")["exposures"][0]["opened_day"], 3
        )
        self.assertEqual(self.client.get("/exposures", query="as_of=8")["exposures"], [])
        self.assertEqual(self.client.get("/summary", query="as_of=8")["open_exposures"], 0)
        # Widen again: a new exposure opens on day 9 (not day 3).
        self.amend(day=9, ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}])
        reopened = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(reopened["opened_day"], 9)
        self.assertEqual(reopened["fix_by"], 39)
        self.assertEqual(
            self.client.get("/exposures", query="as_of=8")["exposures"], []
        )
        self.assertEqual(
            self.client.get("/exposures", query="as_of=9")["exposures"][0]["opened_day"],
            9,
        )
        # Severity change moves fix_by for the current read day, not as_of earlier days.
        self.amend(day=10, severity=95)
        self.assertEqual(self.client.get("/exposures")["exposures"][0]["fix_by"], 16)
        self.assertEqual(
            self.client.get("/exposures", query="as_of=9")["exposures"][0]["fix_by"],
            39,
        )
        self.assertEqual(
            self.client.get("/exposures", query="as_of=10")["exposures"][0]["fix_by"],
            16,
        )
        self.assertEqual(self.client.get("/summary", query="as_of=9")["risk"], 3 * 75)
        self.assertEqual(self.client.get("/summary", query="as_of=10")["risk"], 3 * 95)
        self.assert_roundtrip()

    def test_withdrawal_closes_from_its_day_and_as_of_before_withdrawal(self):
        self.advisory(day=2)
        self.scan(day=3, version="1.0.0")
        self.withdraw(day=8)
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        before = self.client.get("/exposures", query="as_of=7")["exposures"]
        self.assertEqual(len(before), 1)
        self.assertEqual(before[0]["opened_day"], 3)
        self.assertEqual(self.client.get("/exposures", query="as_of=8")["exposures"], [])
        self.assertEqual(self.client.get("/summary", query="as_of=7")["open_exposures"], 1)
        self.assertEqual(self.client.get("/summary", query="as_of=8")["open_exposures"], 0)
        # Scans after withdrawal expose nothing, also in historical views.
        self.scan(day=9, version="1.0.0")
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        self.assertEqual(self.client.get("/exposures", query="as_of=9")["exposures"], [])
        self.assertEqual(
            self.client.get("/exposures", query="as_of=4")["exposures"][0]["opened_day"],
            3,
        )
        self.assert_roundtrip()

    def test_same_day_acceptance_order_between_scan_and_amendment(self):
        # Order A: scan changes version before the range-widening amendment.
        with tempfile.TemporaryDirectory() as dir_a:
            store_a = StateStore(dir_a)
            a = Client(store_a)
            a.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.5.0"):
                a.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            a.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 0,
                },
                201,
            )
            a.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            a.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 5, "packages": [{"package": "libz", "version": "2.5.0"}]},
                200,
            )
            a.post(
                "/advisories/A1/amendments",
                "feed-token",
                {
                    "day": 5,
                    "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}],
                },
                200,
            )
            current_a = a.get("/exposures")["exposures"][0]
            self.assertEqual(current_a["opened_day"], 5)
            self.assertEqual(current_a["version"], "2.5.0")
            self.assertEqual(a.get("/exposures", query="as_of=4")["exposures"][0]["opened_day"], 1)
            # Roundtrip export/import for this order.
            raw_a = store_a.export_bytes()
            with tempfile.TemporaryDirectory() as target_dir:
                target = StateStore(target_dir)
                self.assertEqual(
                    store_call(target, "POST", "/_test/import", {}, raw_a)[0], 204
                )
                self.assertEqual(target.export_bytes(), raw_a)
        # Order B: amendment accepted first, then scan at the same day.
        with tempfile.TemporaryDirectory() as dir_b:
            store_b = StateStore(dir_b)
            b = Client(store_b)
            b.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.5.0"):
                b.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            b.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 0,
                },
                201,
            )
            b.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            b.post(
                "/advisories/A1/amendments",
                "feed-token",
                {
                    "day": 5,
                    "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}],
                },
                200,
            )
            b.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 5, "packages": [{"package": "libz", "version": "2.5.0"}]},
                200,
            )
            current_b = b.get("/exposures")["exposures"][0]
            self.assertEqual(current_b["opened_day"], 1)
            self.assertEqual(current_b["version"], "2.5.0")
            self.assertEqual(b.get("/exposures", query="as_of=5")["exposures"][0]["opened_day"], 1)
            raw_b = store_b.export_bytes()
            with tempfile.TemporaryDirectory() as target_dir:
                target = StateStore(target_dir)
                self.assertEqual(
                    store_call(target, "POST", "/_test/import", {}, raw_b)[0], 204
                )
                self.assertEqual(target.export_bytes(), raw_b)


    def test_same_day_nullable_bound_amendments_roundtrip(self):
        self.advisory(
            day=2,
            ranges=[{"introduced": None, "fixed": "2.0.0"}],
        )
        self.amend(
            day=3, ranges=[{"introduced": None, "fixed": "2.0.0"}]
        )
        self.amend(
            day=3, ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        self.assert_roundtrip()


class LateScanTests(Base):
    def test_14_day_boundary_stale_rejection_and_replay(self):
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 20},
            201,
        )
        self.assertEqual(self.store.state["highest_day"], 20)
        # 20 - 14 = 6 is allowed.
        response = self.scan(day=6, version="1.0.0", key="boundary")
        self.assertEqual(response["deployment"]["last_scan_day"], 6)
        self.assertEqual(response["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(self.store.state["highest_day"], 20)
        # 5 is below the window: stale_time and no state change.
        before = self.store.export_bytes()
        status, payload = self.client.call(
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="below",
            body={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        after = self.store.export_bytes()
        self.assertNotEqual(before, after)  # refusal idempotency record stored
        self.assertEqual(self.store.state["highest_day"], 20)
        # Repeat replays the same refusal even at a now-higher day.
        status2, payload2 = self.client.call(
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="below",
            body={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual((status2, payload2), (status, payload))
        # Other endpoints keep the strict stale rule at day 6.
        bodies = [
            (
                "/advisories",
                "feed-token",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 10,
                    "day": 6,
                },
            ),
            ("/deployments/d1/changes", "ops-token", {"day": 6, "criticality": 4}),
            ("/plans", "ops-token", {"day": 6, "slots": 1}),
            (
                "/releases",
                "feed-token",
                {"package": "z", "version": "1.0.0", "day": 6},
            ),
        ]
        for index, (path, token, body) in enumerate(bodies):
            status, payload = self.client.call(
                "POST", path, token=token, key=f"other-{index}", body=body
            )
            self.client.assert_error(status, payload, 409, "stale_time")
        # A later scan above highest raises it; the old boundary shifts.
        self.scan(day=21, version="1.0.0", key="raise")
        self.assertEqual(self.store.state["highest_day"], 21)
        status, payload = self.client.call(
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="boundary-now-stale",
            body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        self.assert_roundtrip()

    def test_late_scan_does_not_displace_later_scan_now_but_changes_as_of(self):
        self.advisory(day=2)
        self.scan(day=10, version="2.0.0")
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        late = self.scan(day=5, version="1.0.0", key="late-5")
        self.assertEqual(late["deployment"]["last_scan_day"], 10)
        self.assertEqual(late["deployment"]["packages"][0]["version"], "2.0.0")
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        current_dep = self.client.get("/deployments/d1")["deployment"]
        self.assertEqual(current_dep["last_scan_day"], 10)
        self.assertEqual(current_dep["packages"][0]["version"], "2.0.0")
        self.assertEqual(self.client.get("/exposures", query="as_of=4")["exposures"], [])
        exposure5 = self.client.get("/exposures", query="as_of=5")["exposures"][0]
        self.assertEqual(exposure5["opened_day"], 5)
        self.assertEqual(exposure5["version"], "1.0.0")
        self.assertEqual(exposure5["fix_by"], 35)
        self.assertEqual(
            self.client.get("/exposures", query="as_of=9")["exposures"][0]["opened_day"], 5
        )
        self.assertEqual(self.client.get("/exposures", query="as_of=10")["exposures"], [])
        dep5 = self.client.get("/deployments/d1", query="as_of=5")["deployment"]
        self.assertEqual(dep5["last_scan_day"], 5)
        self.assertEqual(dep5["packages"][0]["version"], "1.0.0")
        dep10 = self.client.get("/deployments/d1", query="as_of=10")["deployment"]
        self.assertEqual(dep10["last_scan_day"], 10)
        self.assertEqual(dep10["packages"][0]["version"], "2.0.0")
        summary = self.client.get("/summary", query="as_of=5")
        self.assertEqual(summary["day"], 5)
        self.assertEqual(summary["open_exposures"], 1)
        self.assertEqual(self.client.get("/summary", query="as_of=10")["open_exposures"], 0)
        self.assert_roundtrip()

    def test_late_scan_can_become_latest_for_deployment(self):
        self.advisory(day=2)
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 20},
            201,
        )
        self.scan(day=10, version="2.0.0")
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        # Day 15 is within 14 of 20 and later than the deployment's day-10 scan.
        late = self.scan(day=15, version="1.0.0", key="late-15")
        self.assertEqual(late["deployment"]["last_scan_day"], 15)
        self.assertEqual(late["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(self.store.state["highest_day"], 20)
        current = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(current["opened_day"], 15)
        self.assertEqual(current["version"], "1.0.0")
        self.assertEqual(current["fix_by"], 45)
        self.assertEqual(self.client.get("/exposures", query="as_of=14")["exposures"], [])
        as_of_15 = self.client.get("/exposures", query="as_of=15")["exposures"][0]
        self.assertEqual(as_of_15["opened_day"], 15)
        self.assertEqual(
            self.client.get("/deployments/d1", query="as_of=10")["deployment"]["packages"][0]["version"],
            "2.0.0",
        )
        self.assertEqual(
            self.client.get("/deployments/d1", query="as_of=15")["deployment"]["last_scan_day"],
            15,
        )
        self.assert_roundtrip()

    def test_late_scans_change_opened_day_and_reopen_as_new_exposure(self):
        self.advisory(day=0)
        self.scan(day=10, version="1.0.0")
        self.assertEqual(self.client.get("/exposures")["exposures"][0]["opened_day"], 10)
        # A late non-vulnerable scan at day 5 closes history before day 10.
        self.scan(day=5, version="2.0.0", key="late-5")
        self.assertEqual(self.client.get("/exposures")["exposures"][0]["opened_day"], 10)
        self.assertEqual(self.client.get("/exposures", query="as_of=5")["exposures"], [])
        # A late vulnerable scan at day 7 opens a fresh exposure on day 7 that
        # continues through the day-10 scan.
        self.scan(day=7, version="1.0.0", key="late-7")
        current = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(current["opened_day"], 7)
        self.assertEqual(self.client.get("/exposures", query="as_of=6")["exposures"], [])
        exposure7 = self.client.get("/exposures", query="as_of=7")["exposures"][0]
        self.assertEqual(exposure7["opened_day"], 7)
        self.assertEqual(self.client.get("/exposures", query="as_of=9")["exposures"][0]["opened_day"], 7)
        self.assert_roundtrip()

    def test_late_scan_changes_via_and_version_in_as_of(self):
        self.client.post(
            "/releases",
            "feed-token",
            {
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                    }
                ],
            },
            201,
        )
        self.advisory(day=2)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {
                "day": 10,
                "packages": [
                    {"package": "app", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                ],
            },
            200,
        )
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {
                "day": 4,
                "packages": [{"package": "libz", "version": "1.0.0"}],
            },
            200,
        )
        current = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(current["opened_day"], 4)
        self.assertEqual(current["via"], ["app"])
        as_of5 = self.client.get("/exposures", query="as_of=5")["exposures"][0]
        self.assertEqual(as_of5["opened_day"], 4)
        self.assertEqual(as_of5["via"], ["libz"])
        as_of10 = self.client.get("/exposures", query="as_of=10")["exposures"][0]
        self.assertEqual(as_of10["via"], ["app"])
        self.assert_roundtrip()

    def test_exploit_since_and_severity_in_current_and_as_of_summary(self):
        self.advisory(day=2, severity=75)
        self.scan(day=3, version="1.0.0")
        self.amend(day=10, severity=95)
        self.assertEqual(self.client.get("/exposures")["exposures"][0]["fix_by"], 10)
        self.assertEqual(
            self.client.get("/exposures", query="as_of=3")["exposures"][0]["fix_by"],
            33,
        )
        self.assertEqual(self.client.get("/summary", query="as_of=3")["risk"], 3 * 75)
        self.assertEqual(self.client.get("/summary", query="as_of=10")["risk"], 3 * 95)
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 30, "since": 24},
            200,
        )
        for day, exploited, risk in (
            (23, False, 3 * 95 * 5),
            (24, True, 3 * 95 * 10 * 5),
            (30, True, 3 * 95 * 10 * 5),
        ):
            summary = self.client.get("/summary", query=f"as_of={day}")
            exposure = self.client.get("/exposures", query=f"as_of={day}")["exposures"][0]
            self.assertEqual(exposure["exploited"], exploited)
            self.assertEqual(exposure["overdue"], True)
            self.assertEqual(summary["exploited_open"], 1 if exploited else 0)
            self.assertEqual(summary["risk"], risk)
        current = self.client.get("/exposures")["exposures"][0]
        self.assertTrue(current["exploited"])
        self.assertTrue(current["overdue"])
        self.assertEqual(self.client.get("/summary")["risk"], 3 * 95 * 10 * 5)
        self.assert_roundtrip()

    def test_plan_before_and_after_late_scan_export_validation(self):
        self.advisory(day=2)
        self.scan(day=10, version="1.0.0")
        plan11 = self.client.post(
            "/plans", "ops-token", {"day": 11, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan11["upgrades"][0]["version"], "2.0.0")
        # Late scan accepted after the plan changes current opened_day only.
        self.scan(day=3, version="1.0.0", key="late-3")
        current = self.client.get("/exposures")["exposures"][0]
        self.assertEqual(current["opened_day"], 3)
        self.assertEqual(current["fix_by"], 33)
        plan12 = self.client.post(
            "/plans", "ops-token", {"day": 12, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan12["upgrades"][0]["version"], "2.0.0")
        self.assert_roundtrip()
        self.amend(day=13, severity=95)
        self.withdraw(day=14)
        self.assertEqual(self.client.get("/exposures")["exposures"], [])
        self.assertEqual(
            self.client.get("/exposures", query="as_of=12")["exposures"][0]["fix_by"],
            33,
        )
        self.assertEqual(
            self.client.get("/exposures", query="as_of=13")["exposures"][0]["fix_by"],
            10,
        )
        self.assert_roundtrip()


    def test_late_scan_future_release_unknown_release_roundtrip(self):
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "pkgz", "version": "1.0.0", "day": 8},
            201,
        )
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": 10},
            201,
        )
        status, payload = self.client.call(
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="future",
            body={"day": 5, "packages": [{"package": "pkgz", "version": "1.0.0"}]},
        )
        self.client.assert_error(status, payload, 409, "unknown_release")
        self.assert_roundtrip()


class ValidationAndPersistenceTests(Base):
    def test_persistence_reload_and_history_after_late_scans(self):
        self.advisory(day=2)
        self.scan(day=10, version="1.0.0")
        self.scan(day=4, version="1.0.0", key="late")
        self.amend(day=11, severity=95)
        raw = self.store.export_bytes()
        restarted = StateStore(self._tmp.name)
        self.assertEqual(restarted.export_bytes(), raw)
        client = Client(restarted)
        self.assertEqual(client.get("/exposures")["exposures"][0]["opened_day"], 4)
        self.assertEqual(client.get("/exposures")["exposures"][0]["fix_by"], 11)
        as_of5 = client.get("/exposures", query="as_of=5")["exposures"][0]
        self.assertEqual(as_of5["opened_day"], 4)
        self.assertEqual(as_of5["fix_by"], 34)
        self.assertEqual(
            client.get("/deployments/d1", query="as_of=5")["deployment"]["last_scan_day"],
            4,
        )
        self.assertEqual(client.get("/deployments/d1")["deployment"]["last_scan_day"], 10)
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

    def test_forged_late_scan_and_moment_state_rejected_atomically(self):
        self.advisory(day=2)
        self.scan(day=10, version="1.0.0", key="orig-10")
        self.scan(day=4, version="1.0.0", key="late-4")
        self.scan(day=3, version="2.0.0", key="late-3")
        self.amend(day=11, severity=95)
        doc = json.loads(self.store.export_bytes())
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

            def scan_record(state_obj):
                return next(
                    record
                    for scope in state_obj["idempotency"].values()
                    for record in scope.values()
                    if record["path"].startswith("/deployments/d1/scans")
                    and record["status"] == 200
                )

            reject(
                lambda s: s.__setitem__("accept_seq", s["accept_seq"] + 1),
                "accept_seq counter mismatch",
            )
            reject(
                lambda s: next(
                    record
                    for scope in s["idempotency"].values()
                    for record in scope.values()
                    if record.get("accept_seq") == 2
                ).__setitem__("accept_seq", 3),
                "duplicate accept_seq",
            )
            reject(
                lambda s: s["scans"][1].__setitem__("day", 3),
                "scan record day mismatch",
            )
            reject(
                lambda s: s["scans"][1].pop("event_seq"),
                "scan missing event_seq",
            )

            def remove_scan_event_seq(s):
                for scope in s["idempotency"].values():
                    for record in scope.values():
                        if record["path"].startswith("/deployments/d1/scans") and record["status"] == 200:
                            record.pop("scan_event_seq")
                            return

            reject(remove_scan_event_seq, "missing scan_event_seq")
            reject(
                lambda s: scan_record(s).__setitem__(
                    "request_highest_day",
                    scan_record(s)["request_body"]["day"] + 15,
                ),
                "late scan beyond 14 day window",
            )
            reject(
                lambda s: scan_record(s)["response_body"]["deployment"].__setitem__(
                    "packages", []
                ),
                "scan response packages mismatch",
            )
            reject(
                lambda s: s["exposures"]["d1/A1"].__setitem__("opened_day", 10),
                "exposure opened_day mismatch",
            )
            reject(
                lambda s: s["exposures"]["d1/A1"].__setitem__("fix_by", 99),
                "exposure fix_by mismatch",
            )
            reject(
                lambda s: s["exposures"]["d1/A1"].__setitem__("version", "2.0.0"),
                "exposure version mismatch",
            )
            reject(
                lambda s: s["deployments"]["d1"].__setitem__("last_scan_day", 4),
                "deployment last_scan_day mismatch",
            )
            reject(
                lambda s: s["scans"].pop(),
                "missing scan record",
            )
            # A scan refusal recorded within the late window (not stale) must be rejected.
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 40},
                201,
            )
            status, payload = self.client.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="stale-now",
                body={"day": 20, "packages": []},
            )
            self.client.assert_error(status, payload, 409, "stale_time")
            stale_doc = json.loads(self.store.export_bytes())

            def mutate_stale_day(s):
                for scope in s["idempotency"].values():
                    for record in scope.values():
                        if (
                            record["path"] == "/deployments/d1/scans"
                            and record["status"] == 409
                            and record["request_body"]["day"] == 20
                        ):
                            record["request_body"]["day"] = 30
                            return

            state_obj = copy.deepcopy(stale_doc["state"])
            mutate_stale_day(state_obj)
            forged = self._recompute(stale_doc, state_obj)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(forged).encode()
            )
            self.assertEqual(status, 422, payload)

    def test_stage3_takeover_continues_with_late_scan_and_history(self):
        self.advisory(day=2)
        self.scan(day=10, version="1.0.0")
        doc = json.loads(self.store.export_bytes())
        old_state = copy.deepcopy(doc["state"])
        old_state.pop("accept_seq")
        old_state.pop("amendments")
        old_state.pop("withdrawals")
        old_state.pop("acceptances")
        for advisory in old_state["advisories"].values():
            advisory.pop("published_ranges")
            advisory.pop("published_severity")
            advisory.pop("amended_day")
            advisory.pop("withdrawn_day")
            advisory.pop("exploited_flag_day")
            advisory.pop("accept_seq")
            advisory.pop("exploited_accept_seq")
        for scan in old_state["scans"]:
            scan.pop("accept_seq", None)
        for change in old_state["changes"]:
            change.pop("accept_seq", None)
        for scope in old_state["idempotency"].values():
            for record in scope.values():
                record.pop("legacy_stage3", None)
                record.pop("accept_seq", None)
                record.pop("scan_event_seq", None)
                record.pop("request_acceptance_count", None)
                if record["path"] == "/advisories" and record["status"] == 201:
                    record["response_body"]["advisory"].pop("amended_day")
                    record["response_body"]["advisory"].pop("withdrawn_day")
        stage3_doc = {
            "format": "exposure-stage3-export",
            "version": 4,
            "schema": "exposure-stage3-state-v4",
            "state": old_state,
        }
        stage3_doc = self._recompute(stage3_doc, old_state)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(stage3_doc).encode()
            )
            self.assertEqual(status, 204, payload)
            client = Client(target)
            # Stage 4 W5 floor: scans before the document's highest day are stale.
            status, payload = client.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="below-floor",
                body={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            client.assert_error(status, payload, 409, "stale_time")
            client.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
                key="at-floor",
            )
            self.assertEqual(client.get("/exposures")["exposures"][0]["opened_day"], 10)
            self.assertEqual(
                client.get("/exposures", query="as_of=10")["exposures"][0]["opened_day"],
                10,
            )
            raw = target.export_bytes()
            with tempfile.TemporaryDirectory() as again_dir:
                again = StateStore(again_dir)
                self.assertEqual(
                    store_call(again, "POST", "/_test/import", {}, raw)[0], 204
                )
                self.assertEqual(again.export_bytes(), raw)


if __name__ == "__main__":
    unittest.main()
