"""Stage 4 W3 tests: reading what was known (`known` with `as_of`)."""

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
        for version in ("1.0.0", "1.5.0", "2.0.0"):
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "libz", "version": version, "day": 0},
                201,
            )

    def advisory(self, aid="A1", package="libz", day=2, severity=75, ranges=None):
        if ranges is None:
            ranges = [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        return self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": aid,
                "package": package,
                "ranges": ranges,
                "severity": severity,
                "likelihood": 10,
                "day": day,
            },
            201,
        )["advisory"]

    def scan(self, day, version="1.0.0", dep="d1", token="scanner-token", key=None):
        return self.client.post(
            f"/deployments/{dep}/scans",
            token,
            {"day": day, "packages": [{"package": "libz", "version": version}]},
            200,
            key=key,
        )

    def raise_highest(self, day):
        self.client.post(
            "/releases",
            "feed-token",
            {"package": "other", "version": "1.0.0", "day": day},
            201,
        )

    def assert_roundtrip(self):
        raw = self.store.export_bytes()
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(target, "POST", "/_test/import", {}, raw)
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.export_bytes(), raw)
            return target


class KnownValidationTests(Base):
    def test_known_validation_bounds_duplicates_and_order(self):
        self.raise_highest(10)
        bad = [
            "known=5",
            "as_of=5&known=4",
            "as_of=5&known=11",
            "as_of=5&known=x",
            "as_of=5&known=-1",
            "as_of=5&known=1.0",
            "as_of=5&known=",
            "as_of=5&known=05",
            "as_of=5&known=5&known=6",
            "as_of=5&as_of=5&known=6",
        ]
        for q in bad:
            for path in ("/exposures", "/summary"):
                status, payload = self.client.call(
                    "GET", path, token="ops-token", query=q
                )
                self.client.assert_error(status, payload, 422, "validation_failed")
        for q in (
            "as_of=0&known=0",
            "as_of=5&known=5",
            "as_of=5&known=10",
            "as_of=10&known=10",
        ):
            for path in ("/exposures", "/summary"):
                status, payload = self.client.call(
                    "GET", path, token="ops-token", query=q
                )
                self.assertEqual(status, 200, (path, q, payload))
        # Validation ordering: limit/after before as_of before known.
        cases = [
            ("limit=0&as_of=5&known=99", "limit"),
            ("after=bad&as_of=5&known=99", "after"),
            ("as_of=x&known=99", "as_of"),
            ("known=99", "known requires as_of"),
        ]
        for query, needle in cases:
            status, payload = self.client.call(
                "GET", "/exposures", token="ops-token", query=query
            )
            self.client.assert_error(status, payload, 422, "validation_failed")
            self.assertIn(needle, json.loads(payload)["error"]["message"])
        status, payload = self.client.call(
            "GET", "/summary", token="ops-token", query="known=5"
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        self.assertIn(
            "known requires as_of", json.loads(payload)["error"]["message"]
        )
        status, payload = self.client.call(
            "GET",
            "/deployments/d1",
            token="ops-token",
            query="as_of=5&known=5",
        )
        self.client.assert_error(status, payload, 422, "validation_failed")


class KnownCutoffTests(Base):
    def test_late_scan_excluded_by_higher_day_request(self):
        self.advisory(day=2)
        self.scan(day=2, version="1.0.0")
        self.raise_highest(10)
        # Late scan day 3 accepted after the day-10 request, even though 3 <= known.
        self.scan(day=3, version="2.0.0", key="late-3")
        self.assertEqual(self.client.get("/exposures", query="as_of=4")["exposures"], [])
        known5 = self.client.get("/exposures", query="as_of=4&known=5")
        self.assertEqual(len(known5["exposures"]), 1)
        exposure = known5["exposures"][0]
        self.assertEqual(exposure["opened_day"], 2)
        self.assertEqual(exposure["version"], "1.0.0")
        self.assertEqual(exposure["fix_by"], 32)
        self.assertEqual(
            self.client.get("/summary", query="as_of=4&known=5")["open_exposures"], 1
        )
        self.assertEqual(
            self.client.get("/summary", query="as_of=4&known=5")["risk"], 225
        )
        # known 10 includes the late scan because no accepted request has day > 10.
        self.assertEqual(
            self.client.get("/exposures", query="as_of=4&known=10")["exposures"], []
        )
        self.assertEqual(
            self.client.get("/summary", query="as_of=4&known=10")["open_exposures"], 0
        )
        self.assert_roundtrip()

    def test_late_scan_accepted_before_cutoff_is_known(self):
        # Store A: the closing scan was accepted before the high-day request.
        with tempfile.TemporaryDirectory() as dir_a:
            store_a = StateStore(dir_a)
            a = Client(store_a)
            a.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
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
                {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            a.post(
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 10},
                201,
            )
            # Accepted before the day-10 release, so the day-3 closing scan is known.
            self.assertEqual(a.get("/exposures", query="as_of=4&known=5")["exposures"], [])
        # Store B: same scan accepted after the day-10 request is not known at 5.
        with tempfile.TemporaryDirectory() as dir_b:
            store_b = StateStore(dir_b)
            b = Client(store_b)
            b.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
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
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 10},
                201,
            )
            b.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            known5 = b.get("/exposures", query="as_of=4&known=5")["exposures"]
            self.assertEqual(len(known5), 1)
            self.assertEqual(known5[0]["version"], "1.0.0")
            self.assertEqual(b.get("/exposures", query="as_of=4&known=10")["exposures"], [])

    def test_cutoff_counts_plan_change_and_exploit_requests(self):
        # Plan request on day 10 is the first accepted request with day > 5.
        self.advisory(day=2)
        self.scan(day=2, version="1.0.0")
        self.client.post("/plans", "ops-token", {"day": 10, "slots": 0}, 201)
        self.scan(day=3, version="2.0.0", key="late-after-plan")
        self.assertEqual(
            len(self.client.get("/exposures", query="as_of=4&known=5")["exposures"]),
            1,
        )
        self.assertEqual(
            self.client.get("/exposures", query="as_of=4&known=10")["exposures"], []
        )
        # Change request on day 10 also counts as the cutoff.
        with tempfile.TemporaryDirectory() as dir_c:
            store_c = StateStore(dir_c)
            c = Client(store_c)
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
            c.post(
                "/deployments/d1/changes",
                "ops-token",
                {"day": 10, "criticality": 5},
                200,
            )
            c.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            known5 = c.get("/exposures", query="as_of=4&known=5")["exposures"]
            self.assertEqual(len(known5), 1)
            self.assertEqual(
                c.get("/summary", query="as_of=4&known=5")["risk"], 3 * 75
            )
            self.assertEqual(
                c.get("/exposures", query="as_of=4&known=10")["exposures"], []
            )
        # Exploit flag request on day 10 is the cutoff.
        with tempfile.TemporaryDirectory() as dir_e:
            store_e = StateStore(dir_e)
            e = Client(store_e)
            e.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
                e.post(
                    "/releases",
                    "feed-token",
                    {"package": "libz", "version": version, "day": 0},
                    201,
                )
            e.post(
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
            e.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
            e.post(
                "/advisories/A1/exploited",
                "feed-token",
                {"day": 10, "since": 2},
                200,
            )
            e.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 3, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            known5 = e.get("/exposures", query="as_of=4&known=5")["exposures"]
            self.assertEqual(len(known5), 1)
            self.assertFalse(known5[0]["exploited"])
            self.assertEqual(
                e.get("/summary", query="as_of=4&known=5")["risk"], 3 * 75
            )
            self.assertEqual(
                e.get("/exposures", query="as_of=4&known=10")["exposures"], []
            )

    def test_same_day_requests_after_higher_day_cutoff_and_boundary(self):
        # Scenario A: day-5 closing scan accepted BEFORE the day-10 release.
        with tempfile.TemporaryDirectory() as dir_a:
            store_a = StateStore(dir_a)
            a = Client(store_a)
            a.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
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
                {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            a.post(
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 10},
                201,
            )
            self.assertEqual(
                a.get("/exposures", query="as_of=5&known=5")["exposures"], []
            )
            self.assertEqual(
                a.get("/summary", query="as_of=5&known=5")["open_exposures"], 0
            )
        # Scenario B: same day-5 closing scan accepted AFTER the day-10 release.
        with tempfile.TemporaryDirectory() as dir_b:
            store_b = StateStore(dir_b)
            b = Client(store_b)
            b.call("POST", "/_test/reset", body=reset_body())
            for version in ("1.0.0", "2.0.0"):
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
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 10},
                201,
            )
            b.post(
                "/deployments/d1/scans",
                "scanner-token",
                {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]},
                200,
            )
            # Late scan day 5 was accepted after a day-10 request: unknown at known=5.
            known5 = b.get("/exposures", query="as_of=5&known=5")["exposures"]
            self.assertEqual(len(known5), 1)
            self.assertEqual(known5[0]["version"], "1.0.0")
            known10 = b.get("/exposures", query="as_of=5&known=10")["exposures"]
            self.assertEqual(known10, [])


class KnownHistoryFeatureTests(Base):
    def test_amendments_severity_and_withdrawal_under_known(self):
        self.advisory(day=2, severity=75)
        self.scan(day=2, version="1.0.0")
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 4, "severity": 95},
            200,
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 8,
                "ranges": [{"introduced": "1.5.0", "fixed": "3.0.0"}],
            },
            200,
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 9,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            },
            200,
        )
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 10}, 200
        )
        # known=3 excludes the day-4 amendment -> published severity.
        exp3 = self.client.get("/exposures", query="as_of=3&known=3")["exposures"][0]
        self.assertEqual(exp3["fix_by"], 32)
        self.assertEqual(self.client.get("/summary", query="as_of=3&known=3")["risk"], 3 * 75)
        # known=4 includes day-4 amendment, read day 3 still uses severity at day 3.
        exp3b = self.client.get("/exposures", query="as_of=3&known=4")["exposures"][0]
        self.assertEqual(exp3b["fix_by"], 32)
        # as_of=4 uses the amended severity: opened 2 + offset(95)=7 -> 9.
        exp4 = self.client.get("/exposures", query="as_of=4&known=4")["exposures"][0]
        self.assertEqual(exp4["fix_by"], 9)
        self.assertEqual(self.client.get("/summary", query="as_of=4&known=4")["risk"], 3 * 95)
        # known=7 excludes the day-8 range-narrowing amendment.
        exp6 = self.client.get("/exposures", query="as_of=6&known=7")["exposures"][0]
        self.assertEqual(exp6["fix_by"], 9)
        # as_of=8 with known=8 includes the narrowing amendment -> exposure closed.
        self.assertEqual(
            self.client.get("/exposures", query="as_of=8&known=8")["exposures"], []
        )
        # Day-9 widening opens a new exposure; withdrawal on day 10 closes it.
        exp9 = self.client.get("/exposures", query="as_of=9&known=9")["exposures"][0]
        self.assertEqual(exp9["opened_day"], 9)
        self.assertEqual(
            self.client.get("/exposures", query="as_of=9&known=9")["exposures"][0]["opened_day"],
            9,
        )
        self.assertEqual(
            self.client.get("/exposures", query="as_of=10&known=10")["exposures"], []
        )
        self.assert_roundtrip()

    def test_exploit_since_acceptance_cutoff_and_read_day(self):
        self.advisory(day=2, severity=75)
        self.scan(day=2, version="1.0.0")
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 6, "since": 5},
            200,
        )
        # known=5 excludes the flag accepted at day 6; as_of=5 still unexploited.
        exp_known5 = self.client.get(
            "/exposures", query="as_of=5&known=5"
        )["exposures"][0]
        self.assertFalse(exp_known5["exploited"])
        self.assertEqual(
            self.client.get("/summary", query="as_of=5&known=5")["exploited_open"], 0
        )
        # known=6 includes the flag, but read day 4 precedes since=5.
        exp4 = self.client.get("/exposures", query="as_of=4&known=6")["exposures"][0]
        self.assertFalse(exp4["exploited"])
        # read day 5 equals since -> exploited.
        exp5 = self.client.get("/exposures", query="as_of=5&known=6")["exposures"][0]
        self.assertTrue(exp5["exploited"])
        summary = self.client.get("/summary", query="as_of=5&known=6")
        self.assertEqual(summary["exploited_open"], 1)
        self.assertEqual(summary["risk"], 3 * 75 * 10)
        self.assert_roundtrip()

    def test_known_equals_highest_matches_plain_as_of(self):
        self.advisory(day=2, severity=75)
        self.scan(day=3, version="1.0.0")
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 95},
            200,
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 8, "since": 4},
            200,
        )
        self.scan(day=5, version="1.5.0", key="late-5")
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 9}, 200
        )
        highest = self.store.state["highest_day"]
        self.assertEqual(highest, 9)
        for as_of in range(0, highest + 1):
            plain_exp = self.client.get_raw(
                "/exposures", query=f"as_of={as_of}"
            )
            known_exp = self.client.get_raw(
                "/exposures", query=f"as_of={as_of}&known={highest}"
            )
            self.assertEqual(plain_exp, known_exp, f"exposures as_of={as_of}")
            plain_sum = self.client.get_raw("/summary", query=f"as_of={as_of}")
            known_sum = self.client.get_raw(
                "/summary", query=f"as_of={as_of}&known={highest}"
            )
            self.assertEqual(plain_sum, known_sum, f"summary as_of={as_of}")
        self.assert_roundtrip()

    def test_known_filters_pagination_and_team_scoping(self):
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
                "deployment_id": "d2",
                "team_id": "t1",
                "criticality": 2,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d3",
                "team_id": "t2",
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
        for aid in ("A1", "A2"):
            self.advisory(aid=aid, day=2)
        for dep in ("d1", "d2", "d3"):
            self.scan(day=2, version="1.0.0", dep=dep)
        self.raise_highest(10)
        self.scan(day=3, version="2.0.0", dep="d1", key="late-d1")
        query = "as_of=4&known=5"
        ops_all = self.client.get("/exposures", query=query)
        self.assertEqual(len(ops_all["exposures"]), 6)
        self.assertFalse(ops_all["has_more"])
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in ops_all["exposures"]],
            [
                ("d1", "A1"),
                ("d1", "A2"),
                ("d2", "A1"),
                ("d2", "A2"),
                ("d3", "A1"),
                ("d3", "A2"),
            ],
        )
        # Plain as_of=4 has late scan accepted after day-10, closing d1 exposures.
        plain = self.client.get("/exposures", query="as_of=4")
        self.assertEqual(
            {(e["deployment_id"], e["advisory_id"]) for e in plain["exposures"]},
            {("d2", "A1"), ("d2", "A2"), ("d3", "A1"), ("d3", "A2")},
        )
        # Team scope and pending filters apply to known.
        team1 = self.client.get(
            "/exposures", token="team-token", query=query
        )
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in team1["exposures"]],
            [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")],
        )
        team1_page = self.client.get(
            "/exposures", token="team-token", query=query + "&limit=2"
        )
        self.assertEqual(len(team1_page["exposures"]), 2)
        self.assertTrue(team1_page["has_more"])
        team1_next = self.client.get(
            "/exposures",
            token="team-token",
            query=query + "&limit=2&after=d1/A2",
        )
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in team1_next["exposures"]],
            [("d2", "A1"), ("d2", "A2")],
        )
        self.assertFalse(team1_next["has_more"])
        dep2 = self.client.get("/exposures", query=query + "&deployment_id=d2")
        self.assertEqual(len(dep2["exposures"]), 2)
        self.assertTrue(all(e["deployment_id"] == "d2" for e in dep2["exposures"]))
        heron = self.client.get("/exposures", query=query + "&ecosystem=heron")
        self.assertEqual(heron["exposures"], [])
        status, payload = self.client.call(
            "GET", "/exposures", token="team-token", query=query + "&deployment_id=d3"
        )
        self.client.assert_error(status, payload, 404, "not_found")
        summary = self.client.get("/summary", query=query)
        self.assertEqual(summary["day"], 4)
        self.assertEqual(summary["open_exposures"], 6)
        expected_risk = 0
        for exposure in ops_all["exposures"]:
            criticality = {"d1": 3, "d2": 2, "d3": 1}[exposure["deployment_id"]]
            expected_risk += criticality * 75
        self.assertEqual(summary["risk"], expected_risk)
        status, payload = self.client.call(
            "GET", "/summary", token="team-token", query=query
        )
        self.client.assert_error(status, payload, 403, "forbidden")


class KnownPersistenceAndForgeryTests(Base):
    def test_persistence_restart_and_export_roundtrip_with_known(self):
        self.advisory(day=2, severity=75)
        self.scan(day=3, version="1.0.0")
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 95},
            200,
        )
        self.raise_highest(10)
        self.scan(day=4, version="1.5.0", key="late-4")
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 11, "since": 3},
            200,
        )
        expected = self.client.get_raw("/exposures", query="as_of=6&known=9")
        expected_summary = self.client.get_raw("/summary", query="as_of=6&known=9")
        raw = self.store.export_bytes()
        restarted = StateStore(self._tmp.name)
        self.assertEqual(restarted.export_bytes(), raw)
        client = Client(restarted)
        self.assertEqual(
            client.get_raw("/exposures", query="as_of=6&known=9"), expected
        )
        self.assertEqual(
            client.get_raw("/summary", query="as_of=6&known=9"), expected_summary
        )
        target = self.assert_roundtrip()
        target_client = Client(target)
        self.assertEqual(
            target_client.get_raw("/exposures", query="as_of=6&known=9"), expected
        )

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

    def test_forged_acceptance_context_rejected_atomically(self):
        self.advisory(day=2, severity=75)
        self.scan(day=3, version="1.0.0")
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 4, "severity": 95},
            200,
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 5, "since": 3},
            200,
        )
        self.client.post(
            "/deployments/d1/changes",
            "ops-token",
            {"day": 6, "criticality": 5},
            200,
        )
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 7}, 200
        )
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

            reject(
                lambda s: s["scans"][0].__setitem__(
                    "accept_seq", s["scans"][0]["accept_seq"] + 1
                ),
                "scan accept_seq mismatch",
            )
            reject(
                lambda s: s["scans"][0].pop("accept_seq"),
                "scan accept_seq missing",
            )
            reject(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "accept_seq", s["advisories"]["A1"]["accept_seq"] + 1
                ),
                "advisory publication accept_seq mismatch",
            )
            reject(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "exploited_accept_seq",
                    s["advisories"]["A1"]["exploited_accept_seq"] + 1,
                ),
                "exploited accept_seq mismatch",
            )
            reject(
                lambda s: s["amendments"][0].__setitem__(
                    "accept_seq", s["amendments"][0]["accept_seq"] + 1
                ),
                "amendment accept_seq mismatch",
            )
            reject(
                lambda s: s["amendments"][0].pop("accept_seq"),
                "amendment accept_seq missing",
            )
            reject(
                lambda s: s["withdrawals"][0].__setitem__(
                    "accept_seq", s["withdrawals"][0]["accept_seq"] + 1
                ),
                "withdrawal accept_seq mismatch",
            )
            reject(
                lambda s: s["changes"][0].__setitem__(
                    "accept_seq", s["changes"][0]["accept_seq"] + 1
                ),
                "change accept_seq mismatch",
            )
            reject(
                lambda s: s["changes"][0].pop("accept_seq"),
                "change accept_seq missing",
            )
            # Uninitialized/missing fields on a forged record.
            reject(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "exploited_accept_seq", None
                ),
                "exploited accept_seq null with exploited day",
            )


if __name__ == "__main__":
    unittest.main()
