"""Stage 4 W5 tests: failed upgrades, stage-3 takeover, full state transfer."""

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

    def assert_roundtrip(self, store=None):
        store = store or self.store
        raw = store.export_bytes()
        target_dir = tempfile.mkdtemp(dir=self._tmp.name)
        target = StateStore(target_dir)
        status, payload = store_call(target, "POST", "/_test/import", {}, raw)
        self.assertEqual(status, 204, payload)
        self.assertEqual(target.export_bytes(), raw)
        return target

    def _recompute(self, doc, state_obj, fmt=None, version=None, schema=None):
        f = fmt or doc["format"]
        v = version or doc["version"]
        sc = schema or doc["schema"]
        payload = {"format": f, "version": v, "schema": sc, "state": state_obj}
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        forged = dict(payload)
        forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
        return forged


class FailedUpgradeTests(Base):
    def test_failed_upgrade_rescan_and_replan_keep_exposure_stable(self):
        initial = self.setup_exposed(advisory_day=2, scan_day=2, severity=90)
        self.assertEqual(initial["opened_day"], 2)
        self.assertEqual(initial["fix_by"], 9)
        plan5 = self.client.post(
            "/plans", "ops-token", {"day": 5, "slots": 1}, 201
        )["plan"]
        self.assertEqual(
            [(u["deployment_id"], u["package"], u["version"]) for u in plan5["upgrades"]],
            [("d1", "libz", "2.0.0")],
        )
        # Plan changes nothing deployment runs.
        deployment = self.client.get("/deployments/d1")["deployment"]
        self.assertEqual(deployment["packages"][0]["version"], "1.0.0")
        self.assertEqual(deployment["last_scan_day"], 2)
        after_plan = self.client.get("/exposures")["exposures"][0]
        for field in ("opened_day", "fix_by", "version", "via", "overdue", "accepted_until"):
            self.assertEqual(after_plan[field], initial[field], field)
        # Team fails: no scan; exposure remains unchanged and replan works.
        plan6 = self.client.post(
            "/plans", "ops-token", {"day": 6, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan6["upgrades"][0]["version"], "2.0.0")
        # An unchanged rescan reporting the old packages on day 7 changes no exposures.
        rescan = self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 7, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
        )
        self.assertEqual(rescan["deployment"]["last_scan_day"], 7)
        self.assertEqual(rescan["deployment"]["packages"][0]["version"], "1.0.0")
        current_exposures = self.client.get("/exposures")
        self.assertEqual(len(current_exposures["exposures"]), 1)
        exposure = current_exposures["exposures"][0]
        self.assertEqual(exposure["opened_day"], 2)
        self.assertEqual(exposure["fix_by"], 9)
        self.assertEqual(exposure["version"], "1.0.0")
        self.assertEqual(exposure["via"], ["libz"])
        # Historical views do not gain spurious exposures or shifted opened_day/fix_by.
        for day in (1, 2, 4, 6, 7):
            historical = self.client.get("/exposures", query=f"as_of={day}")
            if day < 2:
                self.assertEqual(historical["exposures"], [])
            else:
                self.assertEqual(len(historical["exposures"]), 1)
                item = historical["exposures"][0]
                self.assertEqual(item["opened_day"], 2)
                self.assertEqual(item["fix_by"], 9)
                self.assertEqual(item["version"], "1.0.0")
        known7 = self.client.get(
            "/exposures", query="as_of=7&known=7"
        )
        self.assertEqual(len(known7["exposures"]), 1)
        self.assertEqual(known7["exposures"][0]["opened_day"], 2)
        summary = self.client.get("/summary")
        self.assertEqual(summary["open_exposures"], 1)
        self.assertEqual(summary["overdue"], 0)
        self.assertEqual(self.client.get("/summary", query="as_of=7")["open_exposures"], 1)
        # Still vulnerable -> can be planned again on a later day.
        plan8 = self.client.post(
            "/plans", "ops-token", {"day": 8, "slots": 1}, 201
        )["plan"]
        self.assertEqual(plan8["upgrades"][0]["version"], "2.0.0")
        self.assert_roundtrip()

    def test_partial_failed_upgrade_leaves_only_failed_deployment_open(self):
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
        ]
        self.assertEqual(
            self.client.call(
                "POST",
                "/_test/reset",
                body=reset_body(
                    teams=[{"team_id": "t1", "token": "team-token"}],
                    deployments=deployments,
                ),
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
        plan5 = self.client.post(
            "/plans", "ops-token", {"day": 5, "slots": 2}, 201
        )["plan"]
        self.assertEqual(
            {(u["deployment_id"], u["version"]) for u in plan5["upgrades"]},
            {("d1", "2.0.0"), ("d2", "2.0.0")},
        )
        # d1 carries out the upgrade; d2 fails and keeps running 1.0.0.
        self.client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 6, "packages": [{"package": "libz", "version": "2.0.0"}]},
            200,
        )
        # d2 failed: no scan change; deployment still old, exposure open.
        d2 = self.client.get("/deployments/d2")["deployment"]
        self.assertEqual(d2["packages"][0]["version"], "1.0.0")
        self.assertEqual(d2["last_scan_day"], 2)
        current = {
            (e["deployment_id"], e["advisory_id"]): e
            for e in self.client.get("/exposures")["exposures"]
        }
        self.assertNotIn(("d1", "A1"), current)
        self.assertIn(("d2", "A1"), current)
        self.assertEqual(current[("d2", "A1")]["opened_day"], 2)
        self.assertEqual(current[("d2", "A1")]["fix_by"], 32)
        at_day5 = {
            (e["deployment_id"], e["advisory_id"]): e
            for e in self.client.get("/exposures", query="as_of=5")["exposures"]
        }
        self.assertEqual(set(at_day5.keys()), {("d1", "A1"), ("d2", "A1")})
        at_day6 = {
            (e["deployment_id"], e["advisory_id"]): e
            for e in self.client.get("/exposures", query="as_of=6")["exposures"]
        }
        self.assertEqual(set(at_day6.keys()), {("d2", "A1")})
        # Replan day 7 selects only the still-open failed deployment d2.
        plan7 = self.client.post(
            "/plans", "ops-token", {"day": 7, "slots": 1}, 201
        )["plan"]
        self.assertEqual(
            [(u["deployment_id"], u["version"]) for u in plan7["upgrades"]],
            [("d2", "2.0.0")],
        )
        self.assert_roundtrip()


class Stage3TakeoverTests(Base):
    def build_stage3_document(self):
        client = self.client
        client.post(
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
            key="pub-adv",
        )
        client.post(
            "/deployments/d1/scans",
            "scanner-token",
            {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
            200,
            key="scan-1",
        )
        client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 4},
            200,
            key="exp-1",
        )
        client.post(
            "/plans", "ops-token", {"day": 5, "slots": 1}, 201, key="plan-1"
        )
        doc = json.loads(self.store.export_bytes())
        old_state = copy.deepcopy(doc["state"])
        old_state.pop("accept_seq")
        old_state.pop("amendments")
        old_state.pop("withdrawals")
        old_state.pop("acceptances")
        old_state.pop("takeover_floor", None)
        old_state.pop("as_of_floor", None)
        for advisory in old_state["advisories"].values():
            for key in (
                "published_ranges",
                "published_severity",
                "amended_day",
                "withdrawn_day",
                "exploited_flag_day",
                "accept_seq",
                "exploited_accept_seq",
            ):
                advisory.pop(key)
        for scan in old_state["scans"]:
            scan.pop("accept_seq")
        for change in old_state["changes"]:
            change.pop("accept_seq")
        for scope in old_state["idempotency"].values():
            for record in scope.values():
                record.pop("legacy_stage3", None)
                record.pop("accept_seq", None)
                record.pop("scan_event_seq", None)
                record.pop("request_acceptance_count", None)
                if record["path"].startswith("/advisories"):
                    if "advisory" in record["response_body"]:
                        record["response_body"]["advisory"].pop("amended_day", None)
                        record["response_body"]["advisory"].pop("withdrawn_day", None)
        stage3_doc = {
            "format": "exposure-stage3-export",
            "version": 4,
            "schema": "exposure-stage3-state-v4",
            "state": old_state,
        }
        return self._recompute(stage3_doc, old_state)

    def test_stage3_takeover_replay_floors_continuation_and_roundtrip(self):
        doc = self.build_stage3_document()
        self.assertEqual(doc["state"]["highest_day"], 5)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(doc).encode()
            )
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.state["takeover_floor"], 5)
            c = Client(target)
            # Old completion responses replay with legacy shapes/statuses.
            status, replay = c.call(
                "POST",
                "/advisories",
                token="feed-token",
                key="pub-adv",
                body={
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 2,
                },
            )
            self.assertEqual(status, 201, replay)
            self.assertNotIn("amended_day", json.loads(replay)["advisory"])
            self.assertNotIn("withdrawn_day", json.loads(replay)["advisory"])
            status, replay_exp = c.call(
                "POST",
                "/advisories/A1/exploited",
                token="feed-token",
                key="exp-1",
                body={"day": 4},
            )
            self.assertEqual(status, 200, replay_exp)
            self.assertNotIn("amended_day", json.loads(replay_exp)["advisory"])
            status, replay_plan = c.call(
                "POST", "/plans", token="ops-token", key="plan-1",
                body={"day": 5, "slots": 1},
            )
            self.assertEqual(status, 201, replay_plan)
            # Scan floor: any day before 5 is stale even within the 14-day window.
            for day in (0, 3, 4):
                status, payload = c.call(
                    "POST",
                    "/deployments/d1/scans",
                    token="scanner-token",
                    key=f"floor-{day}",
                    body={"day": day, "packages": [{"package": "libz", "version": "1.0.0"}]},
                )
                c.assert_error(status, payload, 409, "stale_time")
            status, payload = c.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="floor-ok",
                body={"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            self.assertEqual(status, 200, payload)
            # Known floor: known >= 5 even if as_of is lower; as_of itself is not floored.
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=2&known=4"
            )
            c.assert_error(status, payload, 422, "validation_failed")
            status, payload = c.call(
                "GET", "/summary", token="ops-token", query="as_of=2&known=4"
            )
            c.assert_error(status, payload, 422, "validation_failed")
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=2"
            )
            self.assertEqual(status, 200, payload)
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=2&known=5"
            )
            self.assertEqual(status, 200, payload)
            # Later requests can raise highest while the floor remains 5.
            c.post(
                "/advisories/A1/amendments",
                "feed-token",
                {"day": 8, "severity": 95},
                200,
                key="am-8",
            )
            self.assertEqual(target.state["highest_day"], 8)
            status, payload = c.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="floor-4-later",
                body={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            c.assert_error(status, payload, 409, "stale_time")
            # scan day 6 now accepted (>=floor) and within 14 of highest 8.
            status, payload = c.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="scan-6",
                body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            self.assertEqual(status, 200, payload)
            # known floor remains 5 after post-takeover requests.
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=4&known=4"
            )
            c.assert_error(status, payload, 422, "validation_failed")
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=4&known=5"
            )
            self.assertEqual(status, 200, payload)
            raw = target.export_bytes()
            with tempfile.TemporaryDirectory() as again_dir:
                again = StateStore(again_dir)
                status, payload = store_call(
                    again, "POST", "/_test/import", {}, raw
                )
                self.assertEqual(status, 204, payload)
                self.assertEqual(again.export_bytes(), raw)
                self.assertEqual(again.state["takeover_floor"], 5)

    def test_stage3_takeover_floor_includes_future_day_refusals(self):
        doc = self.build_stage3_document()
        old_state = copy.deepcopy(doc["state"])
        # Add a stage-3 refusal recorded on a future day (higher than highest_day).
        old_state["idempotency"]["feed"]["future-refusal"] = {
            "path": "/releases",
            "request_body": {"package": "libz", "version": "1.0.0", "day": 10},
            "status": 409,
            "response_body": {
                "error": {
                    "code": "already_released",
                    "message": "package version is already released",
                }
            },
            "request_highest_day": 5,
            "unreleased_pairs": [],
            "plan_event_seq": 0,
            "plan_release_count": 0,
            "plan_change_count": 0,
            "plan_exploited_advisories": [],
            "request_yank_count": 0,
            "request_freeze_count": 0,
        }
        doc2 = self._recompute(doc, old_state)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(doc2).encode()
            )
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.state["takeover_floor"], 10)
            c = Client(target)
            # Floor uses the recorded future-day refusal (10), beyond highest_day 5.
            for day in (5, 9):
                status, payload = c.call(
                    "POST",
                    "/deployments/d1/scans",
                    token="scanner-token",
                    key=f"floor-{day}",
                    body={"day": day, "packages": [{"package": "libz", "version": "1.0.0"}]},
                )
                c.assert_error(status, payload, 409, "stale_time")
            # Raise highest day to 10 with a new accepted request so known=10 is in range.
            c.post(
                "/releases",
                "feed-token",
                {"package": "other", "version": "1.0.0", "day": 10},
                201,
                key="raise-10",
            )
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=3&known=9"
            )
            c.assert_error(status, payload, 422, "validation_failed")
            status, payload = c.call(
                "GET", "/exposures", token="ops-token", query="as_of=3&known=10"
            )
            self.assertEqual(status, 200, payload)
            raw = target.export_bytes()
            with tempfile.TemporaryDirectory() as again_dir:
                again = StateStore(again_dir)
                self.assertEqual(
                    store_call(again, "POST", "/_test/import", {}, raw)[0], 204
                )
                self.assertEqual(again.export_bytes(), raw)
                self.assertEqual(again.state["takeover_floor"], 10)

    def test_forged_stage3_documents_rejected_strictly(self):
        doc = self.build_stage3_document()
        target_dir = tempfile.mkdtemp(dir=self._tmp.name)
        target = StateStore(target_dir)
        before = target.export_bytes()

        def reject(doc_obj, label):
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(doc_obj).encode()
            )
            self.assertEqual(status, 422, f"{label}: {status} {payload!r}")
            self.assertEqual(
                json.loads(payload)["error"]["code"], "validation_failed"
            )
            self.assertEqual(target.export_bytes(), before, label)

        def mutate_state(mutator, label):
            state_obj = copy.deepcopy(doc["state"])
            mutator(state_obj)
            reject(self._recompute(doc, state_obj), label)

        mutate_state(lambda s: s.__setitem__("amendments", []), "stage3 amendments key")
        mutate_state(lambda s: s.__setitem__("withdrawals", []), "stage3 withdrawals key")
        mutate_state(lambda s: s.__setitem__("acceptances", []), "stage3 acceptances key")
        mutate_state(
            lambda s: s["scans"][0].__setitem__("accept_seq", 1),
            "stage3 scan accept_seq",
        )
        mutate_state(
            lambda s: s["changes"].append(
                {
                    "deployment_id": "d1",
                    "day": 5,
                    "criticality": 4,
                    "windows": [0],
                    "previous_criticality": 3,
                    "previous_windows": [0, 1, 2, 3, 4, 5, 6],
                    "accept_seq": 1,
                }
            ),
            "stage3 change accept_seq",
        )
        mutate_state(
            lambda s: s["advisories"]["A1"].__setitem__("amended_day", None),
            "stage3 advisory amended_day",
        )
        mutate_state(
            lambda s: next(
                record
                for scope in s["idempotency"].values()
                for record in scope.values()
                if record["path"] == "/deployments/d1/scans"
            ).__setitem__("accept_seq", 1),
            "stage3 scan idempotency accept_seq",
        )
        mutate_state(
            lambda s: next(
                record
                for scope in s["idempotency"].values()
                for record in scope.values()
                if record["path"] == "/deployments/d1/scans"
            ).__setitem__("request_acceptance_count", 0),
            "stage3 acceptance context count",
        )
        # Stage-4 acceptance endpoint record under stage-3 envelope.
        def add_acceptance_record(s):
            scope = s["idempotency"].setdefault("team:t1", {})
            scope["acc-x"] = {
                "path": "/acceptances",
                "request_body": {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "until": 20,
                    "day": 5,
                },
                "status": 201,
                "response_body": {
                    "acceptance": {
                        "deployment_id": "d1",
                        "advisory_id": "A1",
                        "from": 5,
                        "until": 20,
                    }
                },
                "request_highest_day": 5,
                "unreleased_pairs": [],
                "plan_event_seq": 0,
                "plan_release_count": 0,
                "plan_change_count": 0,
                "plan_exploited_advisories": [],
                "request_yank_count": 0,
                "request_freeze_count": 0,
            }

        mutate_state(add_acceptance_record, "stage3 acceptance record path")
        # Legacy response carrying a stage-4 advisory field.
        mutate_state(
            lambda s: next(
                record
                for scope in s["idempotency"].values()
                for record in scope.values()
                if record["path"] == "/advisories" and record["status"] == 201
            )["response_body"]["advisory"].__setitem__("amended_day", None),
            "stage3 advisory response stage4 field",
        )
        # Once imported, takeover_floor cannot be stripped or altered.
        status, payload = store_call(
            target, "POST", "/_test/import", {}, json.dumps(doc).encode()
        )
        self.assertEqual(status, 204, payload)
        imported = json.loads(target.export_bytes())
        baseline = target.export_bytes()

        def reject_after(mutator, label):
            state_obj = copy.deepcopy(imported["state"])
            mutator(state_obj)
            forged = self._recompute(imported, state_obj)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(forged).encode()
            )
            self.assertEqual(status, 422, f"{label}: {status} {payload!r}")
            self.assertEqual(target.export_bytes(), baseline, label)

        reject_after(lambda s: s.pop("takeover_floor"), "strip takeover_floor")
        reject_after(
            lambda s: s.__setitem__("takeover_floor", 4), "lower takeover_floor"
        )
        reject_after(
            lambda s: s.__setitem__("takeover_floor", 6), "raise takeover_floor"
        )


class FullStateTransferTests(Base):
    def test_full_stage4_roundtrip_restart_replay_and_continuation(self):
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
        for version in ("1.0.0", "1.5.0", "2.0.0", "3.0.0"):
            self.client.post(
                "/releases",
                "feed-token",
                {"package": "libz", "version": version, "day": 0},
                201,
            )
        self.client.post(
            "/releases",
            "feed-token",
            {
                "package": "app",
                "version": "2.0.0",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.0.0", "fixed": "3.0.0"},
                    }
                ],
            },
            201,
        )
        for aid, ranges, sev in (
            ("A1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90),
            ("A2", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 60),
        ):
            self.client.post(
                "/advisories",
                "feed-token",
                {
                    "advisory_id": aid,
                    "package": "libz",
                    "ranges": ranges,
                    "severity": sev,
                    "likelihood": 10,
                    "day": 2,
                },
                201,
            )
        for dep, token in (("d1", "scanner-token"), ("d2", "scanner-token")):
            self.client.post(
                f"/deployments/{dep}/scans",
                token,
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                200,
            )
        # Amendments, withdrawal, late exploit since, acceptances, changes, plans, yanks, freezes.
        self.client.post(
            "/advisories/A1/amendments",
            "feed-token",
            {"day": 5, "severity": 95},
            200,
        )
        self.client.post(
            "/advisories/A1/exploited",
            "feed-token",
            {"day": 8, "since": 3},
            200,
        )
        self.client.post(
            "/advisories/A2/withdrawal",
            "feed-token",
            {"day": 9},
            200,
        )
        self.client.post(
            "/acceptances",
            "team-token",
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
            201,
        )
        self.client.post(
            "/deployments/d1/changes",
            "ops-token",
            {"day": 11, "criticality": 5},
            200,
        )
        self.client.post(
            "/plans", "ops-token", {"day": 12, "slots": 1}, 201
        )
        self.client.post(
            "/yanks",
            "feed-token",
            {"package": "libz", "version": "3.0.0", "day": 12},
            200,
        )
        self.client.post(
            "/freezes",
            "team-token",
            {"deployment_id": "d1", "from": 13, "until": 14, "day": 12},
            201,
        )
        self.client.post(
            "/acceptances",
            "team-token",
            {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 15},
            201,
        )
        # A late scan accepted at day 3 changes history.
        self.client.post(
            "/deployments/d2/scans",
            "scanner-token",
            {"day": 3, "packages": [{"package": "libz", "version": "1.5.0"}]},
            200,
        )
        # A refusal key for replay across export.
        self.client.call(
            "POST",
            "/acceptances",
            token="team-token",
            key="refuse",
            body={"deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 16},
        )
        expected_queries = [
            "/exposures",
            "/exposures?as_of=4",
            "/exposures?as_of=6&known=8",
            "/summary",
            "/summary?as_of=15&known=15",
            "/deployments/d1?as_of=11",
        ]
        before = {}
        for query in expected_queries:
            path, _, q = query.partition("?")
            status, payload = self.client.call(
                "GET", path, token="ops-token", query=q
            )
            self.assertEqual(status, 200, (query, payload))
            before[query] = payload
        raw = self.store.export_bytes()
        restarted = StateStore(self._tmp.name)
        self.assertEqual(restarted.export_bytes(), raw)
        target = self.assert_roundtrip()
        for store in (restarted, target):
            c = Client(store)
            for query in expected_queries:
                path, _, q = query.partition("?")
                status, payload = c.call(
                    "GET", path, token="ops-token", query=q
                )
                self.assertEqual(status, 200, (query, payload))
                self.assertEqual(payload, before[query], query)
            # Refusal replay exact after roundtrip.
            status1, p1 = c.call(
                "POST",
                "/acceptances",
                token="team-token",
                key="refuse",
                body={"deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 16},
            )
            self.assertEqual(status1, 409, p1)
            # Continuation works after roundtrip.
            status2, p2 = c.call(
                "POST",
                "/plans",
                token="ops-token",
                key="post-plan-16",
                body={"day": 16, "slots": 1},
            )
            self.assertEqual(status2, 201, p2)

    def test_failed_upgrade_and_stage3_takeover_interaction(self):
        doc = Stage3TakeoverTests.build_stage3_document(self)
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            status, payload = store_call(
                target, "POST", "/_test/import", {}, json.dumps(doc).encode()
            )
            self.assertEqual(status, 204, payload)
            c = Client(target)
            # Failed upgrade scan stays old; acceptance after takeover works.
            status, payload = c.call(
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="post-fail",
                body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            self.assertEqual(status, 200, payload)
            exposure = c.get("/exposures")["exposures"][0]
            self.assertEqual(exposure["opened_day"], 3)
            c.post(
                "/acceptances",
                "team-token",
                {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 7},
                201,
                key="take-acc",
            )
            self.assertEqual(
                c.get("/exposures")["exposures"][0]["accepted_until"], 20
            )
            raw = target.export_bytes()
            with tempfile.TemporaryDirectory() as target2:
                again = StateStore(target2)
                status, payload = store_call(again, "POST", "/_test/import", {}, raw)
                self.assertEqual(status, 204, payload)
                self.assertEqual(again.export_bytes(), raw)


if __name__ == "__main__":
    unittest.main()
