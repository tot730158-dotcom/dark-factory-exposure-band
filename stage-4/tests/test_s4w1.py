"""Stage 4 W1 tests: advisory amendments, withdrawals and late exploit since."""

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
from exposure.state import StateStore, validate_export_document  # noqa: E402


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


class Client:
    def __init__(self, store, data_dir=None):
        self.store = store
        self.counter = 0
        self.data_dir = data_dir

    def call(self, method, path, token=None, key=None, body=None, query=""):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        data = None if body is None else json.dumps(body).encode("utf-8")
        try:
            return dispatch(self.store, method, path, query, headers, data)
        except ApiError as exc:
            return exc.status, json_bytes(exc.envelope())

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

    def assert_error(self, status, payload, expected_status, expected_code):
        if status != expected_status:
            raise AssertionError((status, payload))
        body = json.loads(payload)
        if body["error"]["code"] != expected_code:
            raise AssertionError((expected_code, body))


def store_call(store, method, path, headers=None, body=b""):
    try:
        return dispatch(store, method, path, "", headers or {}, body)
    except ApiError as exc:
        return exc.status, json_bytes(exc.envelope())


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = StateStore(self._tmp.name)
        self.client = Client(self.store, self._tmp.name)
        self.assertEqual(
            self.client.call("POST", "/_test/reset", body=reset_body())[0], 204
        )

    def setup_advisory(self, published_day=3, severity=75, ranges=None, exploit=False):
        c = self.client
        c.post(
            "/releases",
            "feed-token",
            {"package": "libz", "version": "1.0.0", "day": 0},
            201,
        )
        c.post(
            "/releases",
            "feed-token",
            {"package": "libz", "version": "2.0.0", "day": 0},
            201,
        )
        c.post(
            "/releases",
            "feed-token",
            {"package": "libz", "version": "3.0.0", "day": 0},
            201,
        )
        if ranges is None:
            ranges = [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        advisory = c.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": ranges,
                "severity": severity,
                "likelihood": 100,
                "day": published_day,
            },
            201,
        )["advisory"]
        if exploit:
            advisory = c.post(
                "/advisories/A1/exploited",
                "feed-token",
                {"day": published_day},
                200,
            )["advisory"]
        return advisory


class AmendmentTests(Base):
    def test_valid_amendments_ranges_severity_both_and_response_shape(self):
        advisory = self.setup_advisory()
        self.assertIsNone(advisory["amended_day"])
        self.assertIsNone(advisory["withdrawn_day"])
        response = self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 12,
                "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}],
            },
            200,
        )["advisory"]
        self.assertEqual(response["amended_day"], 12)
        self.assertIsNone(response["withdrawn_day"])
        self.assertEqual(response["severity"], 75)
        self.assertEqual(
            response["ranges"], [{"introduced": "1.0.0", "fixed": "3.0.0"}]
        )
        response = self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 13, "severity": 90},
            200,
        )["advisory"]
        self.assertEqual(response["amended_day"], 13)
        self.assertEqual(response["severity"], 90)
        self.assertEqual(
            response["ranges"], [{"introduced": "1.0.0", "fixed": "3.0.0"}]
        )
        response = self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 14,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 40,
            },
            200,
        )["advisory"]
        self.assertEqual(response["amended_day"], 14)
        self.assertEqual(response["severity"], 40)
        self.assertEqual(
            response["ranges"], [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        status, payload = self.client.call(
            "GET", "/advisories/A1", token="ops-token"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["advisory"], response)

    def test_invalid_amendment_bodies_and_atomicity(self):
        self.setup_advisory()
        before = self.store.export_bytes()
        bad_bodies = [
            {},
            {"ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}]},
            {"severity": 50},
            {"day": 12},
            {"day": 12, "ranges": []},
            {"day": 12, "ranges": [{"introduced": "2.0.0", "fixed": "2.0.0"}]},
            {"day": 12, "ranges": [{"introduced": "3.0.0", "fixed": "2.0.0"}]},
            {"day": 12, "ranges": [{"introduced": "1.0.0"}]},
            {"day": 12, "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0", "x": 1}]},
            {"day": 12, "ranges": "bad"},
            {"day": 12, "severity": -1},
            {"day": 12, "severity": 101},
            {"day": 12, "severity": True},
            {"day": 12, "severity": 75.0},
            {"day": 12, "severity": None},
            {"day": -1, "severity": 50},
            {"day": True, "severity": 50},
            {"day": 12, "severity": 50, "extra": 1},
            {"day": 12, "ranges": [{"introduced": "01.0.0", "fixed": None}]},
        ]
        for index, body in enumerate(bad_bodies):
            status, payload = self.client.call(
                "POST",
                "/advisories/A1/amendments",
                token="feed-token",
                key=f"bad-{index}",
                body=body,
            )
            self.client.assert_error(status, payload, 422, "validation_failed")
        self.assertEqual(self.store.export_bytes(), before)

    def test_amendment_validates_in_advisory_ecosystem(self):
        self.client.post(
            "/releases",
            "feed-token",
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            201,
        )
        self.client.post(
            "/releases",
            "feed-token",
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0},
            201,
        )
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "W1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 1,
                "day": 1,
            },
            201,
        )
        status, payload = self.client.call(
            "POST",
            "/advisories/W1/amendments",
            token="feed-token",
            key="ok",
            body={
                "day": 2,
                "ranges": [{"introduced": "1.0.0-rc.1", "fixed": "2.0.0+build.1"}],
            },
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.client.call(
            "POST",
            "/advisories/W1/amendments",
            token="feed-token",
            key="bad",
            body={"day": 2, "ranges": [{"introduced": "1!0.1", "fixed": None}]},
        )
        self.client.assert_error(status, payload, 422, "validation_failed")

    def test_check_order_token_permission_path_body_key_stale_state(self):
        self.setup_advisory(published_day=10)
        valid_body = {"day": 12, "severity": 50}
        # token before everything
        status, payload = self.client.call(
            "POST", "/advisories/NOPE/amendments", key="x", body={}
        )
        self.client.assert_error(status, payload, 401, "unauthenticated")
        # permission before path/body/key
        status, payload = self.client.call(
            "POST",
            "/advisories/NOPE/amendments",
            token="scanner-token",
            key="x",
            body={},
        )
        self.client.assert_error(status, payload, 403, "forbidden")
        # path before body/key
        status, payload = self.client.call(
            "POST",
            "/advisories/NOPE/amendments",
            token="feed-token",
            key="x",
            body={},
        )
        self.client.assert_error(status, payload, 404, "not_found")
        # invalid path id before body
        status, payload = self.client.call(
            "POST",
            "/advisories/bad%20id/amendments",
            token="feed-token",
            key="x",
            body={},
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        # body before key header
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            body={"day": 12},
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        # key header checked even when body valid
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            body=valid_body,
        )
        self.client.assert_error(status, payload, 422, "validation_failed")
        # stale_time before withdrawn
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 20}, 200
        )
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="stale",
            body={"day": 19, "severity": 50},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="withdrawn",
            body={"day": 21, "severity": 50},
        )
        self.client.assert_error(status, payload, 409, "withdrawn")

    def test_amendments_update_current_exposure_state(self):
        self.setup_advisory()
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        exposure = json.loads(payload)["exposures"][0]
        self.assertEqual(exposure["opened_day"], 4)
        self.assertEqual(exposure["fix_by"], 34)
        # Severity changes move fix_by for the open exposure.
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 95},
            200,
        )
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        self.assertEqual(json.loads(payload)["exposures"][0]["fix_by"], 11)
        # Narrowing ranges closes the exposure.
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 6,
                "ranges": [{"introduced": "1.5.0", "fixed": "3.0.0"}],
            },
            200,
        )
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        self.assertEqual(json.loads(payload)["exposures"], [])
        # Expanding ranges reopens it on the amendment day with new severity offset.
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {
                "day": 7,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            },
            200,
        )
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        exposure = json.loads(payload)["exposures"][0]
        self.assertEqual(exposure["opened_day"], 7)
        self.assertEqual(exposure["fix_by"], 14)


class WithdrawalTests(Base):
    def test_withdrawal_shape_validation_conflicts_and_no_exposure(self):
        self.setup_advisory()
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        status, _ = self.client.call("GET", "/exposures", token="ops-token")
        self.assertNotEqual(json.loads(_)["exposures"], [])
        before = self.store.export_bytes()
        for index, body in enumerate(
            [{}, {"day": 8, "extra": 1}, {"day": -1}, {"day": True}, [], None]
        ):
            status, payload = self.client.call(
                "POST",
                "/advisories/A1/withdrawal",
                token="feed-token",
                key=f"bad-w-{index}",
                body=body,
            )
            self.client.assert_error(status, payload, 422, "validation_failed")
        self.assertEqual(self.store.export_bytes(), before)
        response = self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 8}, 200
        )["advisory"]
        self.assertEqual(response["withdrawn_day"], 8)
        self.assertIsNone(response["amended_day"])
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        self.assertEqual(json.loads(payload)["exposures"], [])
        # New scans expose nothing from the withdrawn advisory.
        status, payload = self.client.call(
            "POST",
            "/deployments/d1/scans",
            token="scanner-token",
            key="after-w",
            body={"day": 9, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        self.assertEqual(json.loads(payload)["exposures"], [])
        # Withdrawing again, amending or flagging a withdrawn advisory conflicts.
        for path, body in (
            ("/advisories/A1/withdrawal", {"day": 10}),
            ("/advisories/A1/amendments", {"day": 10, "severity": 10}),
            ("/advisories/A1/exploited", {"day": 10}),
        ):
            status, payload = self.client.call(
                "POST", path, token="feed-token", key="conflict-" + path, body=body
            )
            self.client.assert_error(status, payload, 409, "withdrawn")
        # Stale time wins over the withdrawn conflict when checked first.
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/withdrawal",
            token="feed-token",
            key="stale-w",
            body={"day": 1},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        # Withdrawal after amendment keeps both fields.
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 1,
                "day": 9,
            },
            201,
        )
        self.client.post(
            "/advisories/A2/amendments", "feed-token", {"day": 10, "severity": 70}, 200
        )
        response = self.client.post(
            "/advisories/A2/withdrawal", "feed-token", {"day": 11}, 200
        )["advisory"]
        self.assertEqual(response["amended_day"], 10)
        self.assertEqual(response["withdrawn_day"], 11)
        self.assertEqual(response["severity"], 70)

    def test_non_feed_and_unknown_paths(self):
        self.setup_advisory()
        for token in ("scanner-token", "team-token", "ops-token"):
            status, payload = self.client.call(
                "POST",
                "/advisories/A1/withdrawal",
                token=token,
                key="w",
                body={"day": 5},
            )
            self.client.assert_error(status, payload, 403, "forbidden")
            status, payload = self.client.call(
                "POST",
                "/advisories/A1/amendments",
                token=token,
                key="a",
                body={"day": 5, "severity": 50},
            )
            self.client.assert_error(status, payload, 403, "forbidden")
        status, payload = self.client.call(
            "POST",
            "/advisories/NOPE/withdrawal",
            token="feed-token",
            key="w",
            body={"day": 5},
        )
        self.client.assert_error(status, payload, 404, "not_found")


class ExploitSinceTests(Base):
    def test_since_boundaries_and_exploited_day(self):
        self.setup_advisory(published_day=0, exploit=False)
        # since may equal day and may be 0.
        response = self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 10, "since": 0},
            200,
        )["advisory"]
        self.assertEqual(response["exploited_day"], 0)
        self.assertEqual(self.store.state["highest_day"], 10)
        # A second advisory tests default exposed day and since=day.
        for index, body in enumerate((
            {"day": 6, "since": 11},
            {"day": 6, "since": -1},
            {"day": 6, "since": True},
            {"day": 6, "since": "2"},
            {"day": 6, "since": 2.0},
            {"day": 6, "since": None},
            {"day": -1, "since": 0},
            {"day": True, "since": 0},
            {"day": 6, "since": 2, "extra": 1},
        )):
            status, payload = self.client.call(
                "POST",
                "/advisories/A1/exploited",
                token="feed-token",
                key=f"bad-since-{index}",
                body=body,
            )
            self.client.assert_error(status, payload, 422, "validation_failed")
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="already",
            body={"day": 11, "since": 1},
        )
        self.client.assert_error(status, payload, 409, "already_exploited")

    def test_since_before_publication_and_since_equals_day(self):
        self.setup_advisory(published_day=5)
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="before",
            body={"day": 10, "since": 4},
        )
        self.client.assert_error(status, payload, 409, "before_publication")
        # stale_time is checked before before_publication.
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="stale-before",
            body={"day": 4, "since": 1},
        )
        self.client.assert_error(status, payload, 409, "stale_time")
        response = self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 10, "since": 10},
            200,
        )["advisory"]
        self.assertEqual(response["exploited_day"], 10)

    def test_since_default_and_exploited_used_by_exposures_and_plan(self):
        self.setup_advisory(published_day=0)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        response = self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 20, "since": 5},
            200,
        )["advisory"]
        self.assertEqual(response["exploited_day"], 5)
        status, payload = self.client.call("GET", "/exposures", token="ops-token")
        self.assertTrue(json.loads(payload)["exposures"][0]["exploited"])
        # Plan for day 20 sees the exploit flag accepted that day.
        plan = self.client.post(
            "/plans", "ops-token", {"day": 20, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan["upgrades"][0]["version"], "2.0.0")
        # Planning before the late exploitation knowledge (day 15 in an earlier state)
        # is covered by export validation below.

    def test_withdrawn_flag_conflict_and_order(self):
        self.setup_advisory(published_day=5)
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 8}, 200
        )
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="w",
            body={"day": 9, "since": 5},
        )
        self.client.assert_error(status, payload, 409, "withdrawn")
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="stale",
            body={"day": 7, "since": 5},
        )
        self.client.assert_error(status, payload, 409, "stale_time")


class IdempotencyAndReplayTests(Base):
    def test_repeat_replay_reuse_and_stale_ordering(self):
        self.setup_advisory(published_day=3)
        body = {
            "day": 12,
            "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}],
            "severity": 85,
        }
        status, first = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="am-1",
            body=body,
        )
        self.assertEqual(status, 200, first)
        # Same key and body returns the recorded response, even after a later state change.
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 14}, 200
        )
        status, replay = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="am-1",
            body=body,
        )
        self.assertEqual((status, replay), (200, first))
        # Same key different body or path is reuse, checked before stale_time.
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="am-1",
            body={"day": 12, "severity": 10},
        )
        self.client.assert_error(status, payload, 409, "idempotency_key_reuse")
        status, payload = self.client.call(
            "POST",
            "/advisories/A1/withdrawal",
            token="feed-token",
            key="am-1",
            body={"day": 12},
        )
        self.client.assert_error(status, payload, 409, "idempotency_key_reuse")
        # A refused request is replayed with its refusal even after stale_time would apply.
        status, refused = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="am-refused",
            body={"day": 20, "severity": 10},
        )
        self.client.assert_error(status, refused, 409, "withdrawn")
        status, replay_refused = self.client.call(
            "POST",
            "/advisories/A1/amendments",
            token="feed-token",
            key="am-refused",
            body={"day": 20, "severity": 10},
        )
        self.assertEqual((status, replay_refused), (409, refused))
        # Stale_time refusal is stored and replayed too.
        status, stale = self.client.call(
            "POST",
            "/advisories/A1/withdrawal",
            token="feed-token",
            key="w-stale",
            body={"day": 1},
        )
        self.client.assert_error(status, stale, 409, "stale_time")
        self.client.post(
            "/tokens",
            "ops-token",
            {"role": "feed", "token": "feed-2", "day": 21},
            200,
        )
        status, replay_stale = self.client.call(
            "POST",
            "/advisories/A1/withdrawal",
            token="feed-2",
            key="w-stale",
            body={"day": 1},
        )
        self.assertEqual((status, replay_stale), (409, stale))
        # Different (existing) advisory path with same key is reuse.
        self.client.post(
            "/advisories",
            "feed-2",
            {
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 1,
                "day": 22,
            },
            201,
        )
        status, payload = self.client.call(
            "POST",
            "/advisories/A2/amendments",
            token="feed-2",
            key="am-1",
            body={"day": 22, "severity": 60},
        )
        self.client.assert_error(status, payload, 409, "idempotency_key_reuse")

    def test_withdrawal_and_exploit_idempotency_replay(self):
        self.setup_advisory(published_day=3)
        exp_body = {"day": 10, "since": 4}
        status, first = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="exp-1",
            body=exp_body,
        )
        self.assertEqual(status, 200, first)
        status, replay = self.client.call(
            "POST",
            "/advisories/A1/exploited",
            token="feed-token",
            key="exp-1",
            body=exp_body,
        )
        self.assertEqual((status, replay), (200, first))
        # Refusal replay for before_publication.
        self.client.post(
            "/advisories",
            "feed-token",
            {
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 1,
                "day": 15,
            },
            201,
        )
        bad = {"day": 16, "since": 14}
        status, refused = self.client.call(
            "POST",
            "/advisories/A2/exploited",
            token="feed-token",
            key="exp-2",
            body=bad,
        )
        self.client.assert_error(status, refused, 409, "before_publication")
        status, replay = self.client.call(
            "POST",
            "/advisories/A2/exploited",
            token="feed-token",
            key="exp-2",
            body=bad,
        )
        self.assertEqual((status, replay), (409, refused))
        status, first_w = self.client.call(
            "POST",
            "/advisories/A2/withdrawal",
            token="feed-token",
            key="w-1",
            body={"day": 17},
        )
        self.assertEqual(status, 200, first_w)
        status, replay_w = self.client.call(
            "POST",
            "/advisories/A2/withdrawal",
            token="feed-token",
            key="w-1",
            body={"day": 17},
        )
        self.assertEqual((status, replay_w), (200, first_w))


    def test_publication_and_amendment_historical_responses_preserved(self):
        self.setup_advisory(published_day=3)
        pub_body = {
            "advisory_id": "A2",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 60,
            "likelihood": 5,
            "day": 4,
        }
        status, pub_response = self.client.call(
            "POST",
            "/advisories",
            token="feed-token",
            key="pub-hist",
            body=pub_body,
        )
        self.assertEqual(status, 201, pub_response)
        self.client.post(
            "/advisories/A2/amendments",
            "feed-token",
            {"day": 5, "severity": 95, "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}]},
            200,
            key="am-hist",
        )
        # Replaying the publication returns its exact original shape/content.
        status, replay = self.client.call(
            "POST",
            "/advisories",
            token="feed-token",
            key="pub-hist",
            body=pub_body,
        )
        self.assertEqual((status, replay), (201, pub_response))
        original = json.loads(pub_response)["advisory"]
        self.assertIsNone(original["amended_day"])
        self.assertEqual(original["severity"], 60)
        # Live advisory shows the amended values.
        status, live = self.client.call(
            "GET", "/advisories/A2", token="ops-token"
        )
        self.assertEqual(status, 200)
        live_advisory = json.loads(live)["advisory"]
        self.assertEqual(live_advisory["severity"], 95)
        self.assertEqual(live_advisory["amended_day"], 5)


class PersistenceAndExportTests(Base):
    def test_persistence_restart_roundtrip_and_event_sequence(self):
        self.setup_advisory(published_day=3)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 90},
            200,
            key="am-persist",
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 7, "since": 4},
            200,
        )
        self.client.post(
            "/plans", "ops-token", {"day": 7, "slots": 1}, 201
        )
        state = self.store.state
        seqs = sorted(
            [scan["event_seq"] for scan in state["scans"]]
            + [adv["event_seq"] for adv in state["advisories"].values()]
            + [am["event_seq"] for am in state["amendments"]]
            + [wd["event_seq"] for wd in state["withdrawals"]]
        )
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 8}, 200
        )
        document = json.loads(self.store.export_bytes())
        self.assertEqual(document["format"], "exposure-stage4-export")
        self.assertEqual(document["version"], 5)
        self.assertEqual(document["schema"], "exposure-stage4-state-v5")
        self.assertEqual(self.client.call("POST", "/_test/reset", body=reset_body())[0], 204)
        # Rebuild the original state, export, and reload from the same directory.
        self.setup_advisory(published_day=3)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 90},
            200,
            key="am-persist",
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 7, "since": 4},
            200,
        )
        self.client.post(
            "/plans", "ops-token", {"day": 7, "slots": 1}, 201
        )
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 8}, 200
        )
        raw = self.store.export_bytes()
        restarted = StateStore(self._tmp.name)
        self.assertEqual(restarted.export_bytes(), raw)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, raw
            )
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.export_bytes(), raw)
            # Replay from the imported store returns the recorded response body.
            status, payload = store_call(
                target,
                "POST",
                "/advisories/A1/amendments",
                {"Authorization": "Bearer feed-token", "Idempotency-Key": "am-persist"},
                json.dumps({"day": 5, "severity": 90}).encode(),
            )
            self.assertEqual(status, 200, payload)
            self.assertEqual(
                json.loads(payload)["advisory"]["withdrawn_day"], None
            )
            self.assertEqual(
                json.loads(payload)["advisory"]["amended_day"], 5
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

    def test_forged_documents_rejected_422_atomically(self):
        self.setup_advisory(published_day=3)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 90},
            200,
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 7, "since": 4},
            200,
        )
        self.client.post(
            "/advisories/A1/withdrawal", "feed-token", {"day": 8}, 200
        )
        doc = json.loads(self.store.export_bytes())
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            before = target.export_bytes()

            def mutate(mutator, label):
                state_obj = copy.deepcopy(doc["state"])
                mutator(state_obj)
                forged = self._recompute(doc, state_obj)
                status, payload = store_call(
                    target,
                    "POST",
                    "/_test/import",
                    {},
                    json.dumps(forged).encode(),
                )
                self.assertEqual(
                    status, 422, f"{label}: {status} {payload!r}"
                )
                self.assertEqual(
                    json.loads(payload)["error"]["code"], "validation_failed"
                )
                self.assertEqual(target.export_bytes(), before, label)

            mutate(lambda s: s.pop("amendments"), "missing amendments")
            mutate(lambda s: s.pop("withdrawals"), "missing withdrawals")
            mutate(lambda s: s.__setitem__("amendments", {}), "amendments type")
            mutate(lambda s: s.__setitem__("withdrawals", {}), "withdrawals type")
            mutate(
                lambda s: s["amendments"][0].__setitem__("day", 99),
                "amendment day",
            )
            mutate(
                lambda s: s["amendments"][0].__setitem__("severity", 10),
                "amendment severity mismatch",
            )
            mutate(
                lambda s: s["amendments"][0].__setitem__(
                    "ranges", [{"introduced": "1.0.0", "fixed": "3.0.0"}]
                ),
                "amendment ranges mismatch",
            )
            mutate(
                lambda s: s["amendments"][0].__setitem__("event_seq", 99),
                "amendment event seq",
            )
            mutate(
                lambda s: s["amendments"][0].__setitem__("extra", 1),
                "amendment extra key",
            )
            mutate(
                lambda s: s["amendments"][0].__setitem__(
                    "advisory_id", "NOPE"
                ),
                "amendment unknown advisory",
            )
            mutate(
                lambda s: s["withdrawals"][0].__setitem__("day", 3),
                "withdrawal before amendment",
            )
            mutate(
                lambda s: s["withdrawals"][0].__setitem__("event_seq", 99),
                "withdrawal event seq",
            )
            mutate(
                lambda s: s["withdrawals"][0].__setitem__("extra", 1),
                "withdrawal extra key",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__("amended_day", 4),
                "advisory amended_day mismatch",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__("withdrawn_day", 7),
                "advisory withdrawn_day mismatch",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "published_severity", 10
                ),
                "advisory published severity mismatch",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "published_ranges",
                    [{"introduced": "1.0.0", "fixed": "3.0.0"}],
                ),
                "advisory published ranges mismatch",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__(
                    "exploited_flag_day", 6
                ),
                "advisory exploit flag day",
            )
            mutate(
                lambda s: s["advisories"]["A1"].__setitem__("exploited_day", 2),
                "advisory exploited since before publication",
            )
            def forge_record(path, mutator, label):
                state_obj = copy.deepcopy(doc["state"])
                for scope in state_obj["idempotency"].values():
                    for key, record in scope.items():
                        if record["path"] == path:
                            mutator(record)
                            forged = self._recompute(doc, state_obj)
                            status, payload = store_call(
                                target,
                                "POST",
                                "/_test/import",
                                {},
                                json.dumps(forged).encode(),
                            )
                            self.assertEqual(
                                status, 422, f"{label}: {status} {payload!r}"
                            )
                            return
                raise AssertionError(path)

            forge_record(
                "/advisories/A1/amendments",
                lambda r: r["response_body"]["advisory"].__setitem__(
                    "amended_day", 6
                ),
                "amendment response amended_day",
            )
            forge_record(
                "/advisories/A1/withdrawal",
                lambda r: r["response_body"]["advisory"].__setitem__(
                    "withdrawn_day", 7
                ),
                "withdrawal response withdrawn_day",
            )
            forge_record(
                "/advisories/A1/exploited",
                lambda r: r["response_body"]["advisory"].__setitem__(
                    "exploited_day", 5
                ),
                "exploit response exploited_day",
            )
            forge_record(
                "/advisories/A1/exploited",
                lambda r: r["response_body"]["advisory"].__setitem__(
                    "amended_day", None
                ),
                "exploit response amended_day mismatch",
            )
            forge_record(
                "/advisories/A1/amendments",
                lambda r: r.__setitem__("legacy_stage3", True),
                "legacy marker on amendments",
            )
            forge_record(
                "/advisories/A1/withdrawal",
                lambda r: r.__setitem__("status", 201),
                "withdrawal wrong status",
            )
            forge_record(
                "/advisories/A1/amendments",
                lambda r: r.__setitem__("path", "/advisories/A1/withdrawal"),
                "amendment path mismatch",
            )


    def test_forged_legacy_stage3_document_and_new_fields(self):
        self.setup_advisory(published_day=3)
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 90},
            200,
        )
        doc = json.loads(self.store.export_bytes())
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            # Native stage-4 document presented under the stage-3 envelope.
            forged = dict(doc)
            forged["format"] = "exposure-stage3-export"
            forged["version"] = 4
            forged["schema"] = "exposure-stage3-state-v4"
            forged = self._recompute(forged, forged["state"])
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(forged).encode()
            )
            self.assertEqual(status, 422, payload)
            self.assertEqual(
                json.loads(payload)["error"]["code"], "validation_failed"
            )


    def test_stage3_legacy_export_takeover_and_replay(self):
        self.setup_advisory(published_day=3)
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        doc = json.loads(self.store.export_bytes())
        # Downgrade the native state to a stage-3 export document.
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
            # Old completion replays with the exact old (stage-3) response shape.
            status, payload = store_call(
                target,
                "POST",
                "/advisories",
                {"Authorization": "Bearer feed-token", "Idempotency-Key": "k-4"},
                json.dumps(
                    {
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 75,
                        "likelihood": 100,
                        "day": 3,
                    }
                ).encode(),
            )
            self.assertEqual(status, 201, payload)
            replayed = json.loads(payload)["advisory"]
            self.assertNotIn("amended_day", replayed)
            self.assertNotIn("withdrawn_day", replayed)
            self.assertEqual(replayed["severity"], 75)
            # The quarter continues: amendments work after takeover.
            status, payload = store_call(
                target,
                "POST",
                "/advisories/A1/amendments",
                {"Authorization": "Bearer feed-token", "Idempotency-Key": "new-am"},
                json.dumps({"day": 5, "severity": 90}).encode(),
            )
            self.assertEqual(status, 200, payload)
            self.assertEqual(json.loads(payload)["advisory"]["amended_day"], 5)
            taken = target.export_bytes()
            with tempfile.TemporaryDirectory() as again_dir:
                again = StateStore(again_dir)
                status, payload = store_call(
                    again, "POST", "/_test/import", {}, taken
                )
                self.assertEqual(status, 204, payload)
                self.assertEqual(again.export_bytes(), taken)
        # A stage-3 envelope with a forged extra advisory field is rejected.
        forged_state = copy.deepcopy(old_state)
        forged_state["advisories"]["A1"]["amended_day"] = None
        forged_doc = {
            "format": "exposure-stage3-export",
            "version": 4,
            "schema": "exposure-stage3-state-v4",
            "state": forged_state,
        }
        forged_doc = self._recompute(forged_doc, forged_state)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            before = target.export_bytes()
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(forged_doc).encode()
            )
            self.assertEqual(status, 422, payload)
            self.assertEqual(target.export_bytes(), before)




if __name__ == "__main__":
    unittest.main()
