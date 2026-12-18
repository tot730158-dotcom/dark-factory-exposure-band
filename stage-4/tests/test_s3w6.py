"""Stage 3 W6 regression tests for hardening fixes."""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
import hashlib

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.api import dispatch  # noqa: E402
from exposure.errors import ApiError  # noqa: E402
from exposure.state import StateStore, validate_export_document  # noqa: E402


def reset_body():
    return {
        "teams": [{"team_id": "t1", "token": "team-token"}],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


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


class DirectCaller:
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
        return dispatch(self.store, method, path, query, headers, data)

    def post(self, path, token, body, expect):
        self.counter += 1
        status, payload = self.call(
            "POST", path, token=token, key=f"k-{self.counter}", body=body
        )
        if status != expect:
            raise AssertionError((path, status, payload))
        return json.loads(payload) if payload else None


class WalkRestartRegressionTests(unittest.TestCase):
    def test_walk_restarts_after_single_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            client = DirectCaller(store)
            self.assertEqual(
                client.call("POST", "/_test/reset", body=reset_body())[0], 204
            )
            client.post(
                "/releases",
                "feed-token",
                {"package": "a", "version": "1.0.0", "day": 0},
                201,
            )
            client.post(
                "/releases",
                "feed-token",
                {
                    "package": "a",
                    "version": "2.0.0",
                    "day": 0,
                    "requires": [
                        {
                            "package": "b",
                            "range": {"introduced": "2.0.0", "fixed": None},
                        }
                    ],
                },
                201,
            )
            for package in ("b", "c"):
                client.post(
                    "/releases",
                    "feed-token",
                    {"package": package, "version": "1.0.0", "day": 0},
                    201,
                )
                client.post(
                    "/releases",
                    "feed-token",
                    {"package": package, "version": "2.0.0", "day": 0},
                    201,
                )
            for advisory_id, package, severity in (
                ("A", "a", 90),
                ("B", "b", 80),
                ("C", "c", 70),
            ):
                client.post(
                    "/advisories",
                    "feed-token",
                    {
                        "advisory_id": advisory_id,
                        "package": package,
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": severity,
                        "likelihood": 10,
                        "day": 0,
                    },
                    201,
                )
            client.post(
                "/deployments/d1/scans",
                "scanner-token",
                {
                    "day": 0,
                    "packages": [
                        {"package": "a", "version": "1.0.0"},
                        {"package": "b", "version": "1.0.0"},
                        {"package": "c", "version": "1.0.0"},
                    ],
                },
                200,
            )
            plan = client.post(
                "/plans", "ops-token", {"day": 0, "slots": 2}, 201
            )["plan"]
            selected = {
                item["package"]: item["version"] for item in plan["upgrades"]
            }
            self.assertEqual(selected, {"a": "2.0.0", "b": "2.0.0"})
            self.assertNotIn("c", selected)


class TakeoverMarkerForgeryTests(unittest.TestCase):
    def test_native_release_record_cannot_be_marked_legacy_stage2(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            client = DirectCaller(store)
            self.assertEqual(
                client.call("POST", "/_test/reset", body=reset_body())[0], 204
            )
            client.post(
                "/releases",
                "feed-token",
                {
                    "package": "a",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [
                        {
                            "package": "b",
                            "range": {"introduced": "1.0.0", "fixed": None},
                        }
                    ],
                },
                201,
            )
            doc = json.loads(store.export_bytes())
            self.assertIn("requires", doc["state"]["idempotency"]["feed"]["k-1"]["response_body"]["release"])
            forged_state = copy.deepcopy(doc["state"])
            forged_state["idempotency"]["feed"]["k-1"]["legacy_stage2"] = True
            forged_state["as_of_floor"] = 0
            forged = recompute_checksum(doc, forged_state)
            with self.assertRaises(ApiError) as context:
                validate_export_document(forged)
            self.assertEqual(context.exception.status, 422)
            self.assertEqual(context.exception.code, "validation_failed")


if __name__ == "__main__":
    unittest.main()
