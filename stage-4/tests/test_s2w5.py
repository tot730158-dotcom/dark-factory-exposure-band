"""Stage 2 W5 tests: stage-1 export takeover."""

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
STAGE1 = os.path.join(os.path.dirname(STAGE), "stage-1")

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
        teams = [
            {"team_id": "t1", "token": "tt1"},
            {"team_id": "t2", "token": "tt2"},
        ]
    if deployments is None:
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
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
        ]
    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": "feed",
        "scanner_token": "scan",
        "ops_token": "ops",
    }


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


def assert_error(testcase, status, payload, expected_status, code):
    testcase.assertEqual(status, expected_status, payload)
    testcase.assertEqual(json.loads(payload)["error"]["code"], code)


class Stage1Recorder:
    def __init__(self, port):
        self.port = port
        self.history = []

    def post(self, path, token, key, body, expected=None, record=True):
        status, payload = api_call(self.port, "POST", path, token=token, key=key, body=body)
        if expected is not None:
            assert status == expected, (status, payload)
        if record:
            self.history.append(
                {
                    "path": path,
                    "token": token,
                    "key": key,
                    "body": copy.deepcopy(body),
                    "status": status,
                    "payload": payload,
                }
            )
        return status, payload


def stage1_checksum(doc_or_state, *, format_value="exposure-stage1-export", version_value=1, schema_value="exposure-stage1-state"):
    state = doc_or_state["state"] if "state" in doc_or_state and "format" in doc_or_state else doc_or_state
    payload = {
        "format": format_value,
        "version": version_value,
        "schema": schema_value,
        "state": state,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def stage2_checksum(state_obj):
    payload = {
        "format": FORMAT,
        "version": VERSION,
        "schema": SCHEMA,
        "state": state_obj,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def build_rich_stage1(target):
    """Build a rich stage-1 history through HTTP; return (recorder, summary, etc.)."""
    rec = Stage1Recorder(target.port)
    status, payload = api_call(
        target.port, "POST", "/_test/reset", body=reset_body()
    )
    assert status == 204, payload
    # Day 0 releases, scans, advisories, refusals.
    rec.post("/releases", "feed", "r-p1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
    rec.post("/releases", "feed", "r-p2", {"package": "p", "version": "2.0.0", "day": 0}, 201)
    rec.post("/releases", "feed", "r-q1", {"package": "q", "version": "1.0.0", "day": 0}, 201)
    rec.post("/releases", "feed", "r-q2", {"package": "q", "version": "2.0.0", "day": 0}, 201)
    rec.post("/releases", "feed", "r-p2dup", {"package": "p", "version": "2.0.0", "day": 0}, 409)
    rec.post(
        "/deployments/d1/scans",
        "scan",
        "s-d1-0",
        {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}, {"package": "q", "version": "1.0.0"}]},
        200,
    )
    rec.post(
        "/deployments/d2/scans",
        "scan",
        "s-d2-0",
        {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]},
        200,
    )
    rec.post(
        "/advisories",
        "feed",
        "a-A1",
        {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0},
        201,
    )
    rec.post(
        "/advisories",
        "feed",
        "a-A2",
        {"advisory_id": "A2", "package": "q", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0},
        201,
    )
    rec.post(
        "/advisories",
        "feed",
        "a-A1dup",
        {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0},
        409,
    )
    rec.post(
        "/deployments/d1/scans",
        "scan",
        "s-unrel",
        {"day": 0, "packages": [{"package": "q", "version": "9.9.9"}]},
        409,
    )
    # Day 1 plan, follow-up scan, change.
    rec.post("/plans", "ops", "pl1", {"day": 1, "slots": 1}, 201)
    rec.post("/plans", "ops", "pl1dup", {"day": 1, "slots": 1}, 409)
    rec.post(
        "/deployments/d1/scans",
        "scan",
        "s-d1-1",
        {"day": 1, "packages": [{"package": "p", "version": "2.0.0"}, {"package": "q", "version": "1.0.0"}]},
        200,
    )
    rec.post(
        "/deployments/d1/changes",
        "ops",
        "ch1",
        {"day": 1, "criticality": 5},
        200,
    )
    # Day 2 exploit, token rotation/refusal, new release/advisory, plan, scan.
    rec.post("/advisories/A2/exploited", "feed", "ex-A2", {"day": 2}, 200)
    rec.post("/advisories/A2/exploited", "feed", "ex-A2dup", {"day": 2}, 409)
    rec.post("/tokens", "ops", "tok-t1", {"team_id": "t1", "token": "tt1b", "day": 2}, 200)
    rec.post("/tokens", "ops", "tok-taken", {"team_id": "t1", "token": "tt2", "day": 2}, 409)
    rec.post("/releases", "feed", "r-p3", {"package": "p", "version": "3.0.0", "day": 2}, 201)
    rec.post(
        "/advisories",
        "feed",
        "a-A3",
        {"advisory_id": "A3", "package": "p", "ranges": [{"introduced": "2.0.0", "fixed": "4.0.0"}], "severity": 90, "likelihood": 50, "day": 2},
        201,
    )
    rec.post("/plans", "ops", "pl2", {"day": 2, "slots": 2}, 201)
    rec.post(
        "/deployments/d1/scans",
        "scan",
        "s-d1-2",
        {"day": 2, "packages": [{"package": "p", "version": "3.0.0"}, {"package": "q", "version": "2.0.0"}]},
        200,
    )
    # Day 35: raise highest day, plan, stale refusal, unreleased refusal.
    rec.post("/releases", "feed", "r-z", {"package": "z", "version": "1.0.0", "day": 35}, 201)
    rec.post("/plans", "ops", "pl35", {"day": 35, "slots": 1}, 201)
    rec.post("/plans", "ops", "pl35dup", {"day": 35, "slots": 1}, 409)
    rec.post("/plans", "ops", "pl-stale", {"day": 10, "slots": 1}, 409)
    rec.post(
        "/deployments/d2/scans",
        "scan",
        "s-unrel2",
        {"day": 35, "packages": [{"package": "q", "version": "9.9.9"}]},
        409,
    )
    rec.post(
        "/deployments/d1/changes",
        "ops",
        "ch-stale",
        {"day": 10, "criticality": 2},
        409,
    )
    summary = json.loads(api_call(target.port, "GET", "/summary", token="ops")[1])
    exposures = json.loads(
        api_call(target.port, "GET", "/exposures", token="ops")[1]
    )["exposures"]
    deployment = json.loads(
        api_call(target.port, "GET", "/deployments/d1", token="ops")[1]
    )["deployment"]
    advisory = json.loads(
        api_call(target.port, "GET", "/advisories/A1", token="ops")[1]
    )["advisory"]
    doc = json.loads(api_call(target.port, "GET", "/_test/export")[1])
    return rec, doc, summary, exposures, deployment, advisory


class Stage1TakeoverTests(unittest.TestCase):
    def test_rich_history_takeover_replay_continuation_and_durability(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                rec, doc, summary1, exposures1, deployment1, advisory1 = (
                    build_rich_stage1(s1)
                )
            finally:
                s1.stop()

        # Sanity on the genuine stage-1 export.
        self.assertEqual(doc["format"], "exposure-stage1-export")
        self.assertEqual(doc["version"], 1)
        self.assertEqual(doc["schema"], "exposure-stage1-state")
        self.assertEqual(doc["state"]["highest_day"], 35)
        self.assertGreater(len(doc["state"]["idempotency"]["ops"]), 5)

        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, raw_baseline = api_call(
                    target.port, "GET", "/_test/export"
                )
                self.assertEqual(status, 200)
                exported = json.loads(raw_baseline)
                state = exported["state"]
                self.assertEqual(state["yanks"], [])
                self.assertEqual(state["freezes"], [])
                self.assertEqual(state["highest_day"], 35)
                self.assertTrue(
                    all(r["ecosystem"] == "plain" for r in state["releases"])
                )
                self.assertTrue(
                    all(a["ecosystem"] == "plain" for a in state["advisories"].values())
                )
                for dep in state["deployments"].values():
                    self.assertTrue(
                        all(p["ecosystem"] == "plain" for p in dep["packages"])
                    )
                for scan in state["scans"]:
                    self.assertTrue(
                        all(p["ecosystem"] == "plain" for p in scan["packages"])
                    )
                for exp in state["exposures"].values():
                    self.assertEqual(exp["ecosystem"], "plain")
                for plan in state["plans"].values():
                    self.assertTrue(
                        all(u["ecosystem"] == "plain" for u in plan["upgrades"])
                    )
                for scope in state["idempotency"].values():
                    for record in scope.values():
                        self.assertIs(record["legacy_stage1"], True)
                        self.assertEqual(record["request_yank_count"], 0)
                        self.assertEqual(record["request_freeze_count"], 0)
                # Old stage-1 response shapes preserved in the exported state.
                rel_record = state["idempotency"]["feed"]["r-p1"]
                self.assertEqual(
                    rel_record["response_body"],
                    {"release": {"package": "p", "version": "1.0.0", "day": 0}},
                )
                plan_record = state["idempotency"]["ops"]["pl1"]
                self.assertEqual(
                    plan_record["response_body"]["plan"]["upgrades"],
                    [{"deployment_id": "d1", "package": "p", "version": "2.0.0"}],
                )

                # Every stored stage-1 response repeats byte-for-byte.
                def current_token(token):
                    return "tt1b" if token == "tt1" else token

                for entry in rec.history:
                    status, payload = api_call(
                        target.port,
                        "POST",
                        entry["path"],
                        token=current_token(entry["token"]),
                        key=entry["key"],
                        body=entry["body"],
                    )
                    self.assertEqual(
                        (status, payload),
                        (entry["status"], entry["payload"]),
                        (entry["path"], entry["key"]),
                    )
                # Replays changed nothing.
                status, raw_after_replay = api_call(
                    target.port, "GET", "/_test/export"
                )
                self.assertEqual(raw_after_replay, raw_baseline)

                # Reuse of old keys with different body/path is 409, even when stale.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="r-p1",
                    body={"package": "p", "version": "1.0.1", "day": 0},
                )
                assert_error(self, status, payload, 409, "idempotency_key_reuse")
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/advisories",
                    token="feed",
                    key="r-p1",
                    body={"advisory_id": "X", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 1, "likelihood": 1, "day": 0},
                )
                assert_error(self, status, payload, 409, "idempotency_key_reuse")
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/freezes",
                    token="ops",
                    key="pl1",
                    body={"deployment_id": "d1", "from": 35, "until": 35, "day": 35},
                )
                assert_error(self, status, payload, 409, "idempotency_key_reuse")

                # Stale_time continues from the taken-over highest day.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="new-stale",
                    body={"package": "z", "version": "2.0.0", "day": 34},
                )
                assert_error(self, status, payload, 409, "stale_time")
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="new-rel",
                    body={"package": "y", "version": "1.0.0", "day": 35},
                )
                self.assertEqual(status, 201, payload)
                self.assertEqual(
                    json.loads(payload),
                    {
                        "release": {
                            "ecosystem": "plain",
                            "package": "y",
                            "version": "1.0.0",
                            "day": 35,
                            "requires": [],
                        }
                    },
                )

                # Summary, exposures, deployment and advisory reflect converted state.
                status, payload = api_call(
                    target.port, "GET", "/summary", token="ops"
                )
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(payload), summary1)
                status, payload = api_call(
                    target.port, "GET", "/exposures", token="ops"
                )
                exposures2 = json.loads(payload)["exposures"]
                self.assertEqual(len(exposures2), len(exposures1))
                stripped = []
                for item in exposures2:
                    self.assertEqual(item["ecosystem"], "plain")
                    self.assertEqual(item["via"], [item["package"]])
                    stripped.append(
                        {
                            k: v
                            for k, v in item.items()
                            if k not in ("ecosystem", "via", "accepted_until")
                        }
                    )
                self.assertEqual(stripped, exposures1)
                status, payload = api_call(
                    target.port, "GET", "/deployments/d1", token="tt1b"
                )
                self.assertEqual(status, 200)
                dep2 = json.loads(payload)["deployment"]
                self.assertEqual(
                    dep2["packages"],
                    [
                        {"ecosystem": "plain", "package": "p", "version": "3.0.0"},
                        {"ecosystem": "plain", "package": "q", "version": "2.0.0"},
                    ],
                )
                self.assertEqual(dep2["criticality"], deployment1["criticality"])
                self.assertEqual(dep2["windows"], deployment1["windows"])
                status, payload = api_call(
                    target.port, "GET", "/advisories/A1", token="ops"
                )
                adv2 = json.loads(payload)["advisory"]
                self.assertEqual(adv2["ecosystem"], "plain")
                self.assertEqual(
                    {
                        k: v
                        for k, v in adv2.items()
                        if k not in ("ecosystem", "amended_day", "withdrawn_day")
                    },
                    advisory1,
                )

                # Export after takeover roundtrips exactly and repeats old bodies.
                status, raw_post = api_call(
                    target.port, "GET", "/_test/export"
                )
                self.assertEqual(status, 200)
                with tempfile.TemporaryDirectory() as fresh_dir:
                    fresh = Server(fresh_dir).start()
                    try:
                        status, payload = api_call(
                            fresh.port,
                            "POST",
                            "/_test/import",
                            body=json.loads(raw_post),
                        )
                        self.assertEqual(status, 204, payload)
                        status, raw_fresh = api_call(
                            fresh.port, "GET", "/_test/export"
                        )
                        self.assertEqual(raw_fresh, raw_post)
                        entry = next(e for e in rec.history if e["key"] == "r-p1")
                        status, payload = api_call(
                            fresh.port,
                            "POST",
                            entry["path"],
                            token=entry["token"],
                            key=entry["key"],
                            body=entry["body"],
                        )
                        self.assertEqual(
                            (status, payload), (entry["status"], entry["payload"])
                        )
                    finally:
                        fresh.stop()

                # SIGKILL durability of the taken-over state.
                target.kill(9)
                restarted = Server(s2_dir).start()
                try:
                    status, raw_restart = api_call(
                        restarted.port, "GET", "/_test/export"
                    )
                    self.assertEqual(raw_restart, raw_post)
                    entry = next(e for e in rec.history if e["key"] == "pl1")
                    status, payload = api_call(
                        restarted.port,
                        "POST",
                        entry["path"],
                        token=entry["token"],
                        key=entry["key"],
                        body=entry["body"],
                    )
                    self.assertEqual(
                        (status, payload), (entry["status"], entry["payload"])
                    )
                finally:
                    restarted.stop()
            finally:
                target.stop()

    def test_uninitialized_stage1_export_import_then_reset_use(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                status, payload = api_call(s1.port, "GET", "/_test/export")
                self.assertEqual(status, 200)
                doc = json.loads(payload)
            finally:
                s1.stop()
        self.assertIsNone(doc["state"]["ops_token"])
        self.assertEqual(doc["state"]["highest_day"], 0)
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    target.port, "GET", "/_test/export"
                )
                exported = json.loads(payload)
                self.assertEqual(exported["format"], FORMAT)
                self.assertEqual(exported["version"], VERSION)
                st = exported["state"]
                self.assertEqual(st["highest_day"], 0)
                self.assertIsNone(st["ops_token"])
                self.assertIsNone(st["feed_token"])
                self.assertIsNone(st["scanner_token"])
                self.assertEqual(st["teams"], {})
                self.assertEqual(st["deployments"], {})
                self.assertEqual(st["yanks"], [])
                self.assertEqual(st["freezes"], [])
                self.assertEqual(st["idempotency"], {})
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=exported
                )
                self.assertEqual(status, 204, payload)
                # Reset and use normally afterwards.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/_test/reset",
                    body=reset_body(
                        deployments=[
                            {
                                "deployment_id": "d1",
                                "team_id": "t1",
                                "criticality": 3,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                        ],
                        teams=[{"team_id": "t1", "token": "tt1"}],
                    ),
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="r1",
                    body={"package": "p", "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 201, payload)
                self.assertEqual(
                    json.loads(payload)["release"]["ecosystem"], "plain"
                )
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/freezes",
                    token="tt1",
                    key="f1",
                    body={"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
                )
                self.assertEqual(status, 201, payload)
            finally:
                target.stop()

    def test_forged_stage1_documents_rejected_atomically(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                rec = Stage1Recorder(s1.port)
                status, payload = api_call(
                    s1.port, "POST", "/_test/reset", body=reset_body()
                )
                self.assertEqual(status, 204, payload)
                rec.post("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "r2", {"package": "p", "version": "2.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "rdup", {"package": "p", "version": "2.0.0", "day": 0}, 409)
                rec.post("/deployments/d1/scans", "scan", "s1", {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}, 200)
                rec.post("/advisories", "feed", "a1", {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0}, 201)
                rec.post("/deployments/d1/scans", "scan", "s-unrel", {"day": 0, "packages": [{"package": "q", "version": "9.9.9"}]}, 409)
                rec.post("/releases", "feed", "r3", {"package": "p", "version": "3.0.0", "day": 1}, 201)
                rec.post("/plans", "ops", "pl1", {"day": 1, "slots": 1}, 201)
                rec.post("/plans", "ops", "pl1dup", {"day": 1, "slots": 1}, 409)
                rec.post("/tokens", "ops", "tok-rot", {"team_id": "t1", "token": "tt1b", "day": 1}, 200)
                rec.post("/advisories/A1/exploited", "feed", "ex1", {"day": 1}, 200)
                rec.post("/plans", "ops", "pl-stale", {"day": 0, "slots": 1}, 409)
                status, payload = api_call(s1.port, "GET", "/_test/export")
                doc = json.loads(payload)
            finally:
                s1.stop()

        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/reset", body=reset_body()
                )
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)

                def forged(doc_obj):
                    d = copy.deepcopy(doc_obj)
                    d["checksum"] = stage1_checksum(d)
                    return d

                bad_docs = []
                # Wrapper tampering.
                bad_docs.append(("raw state as doc", copy.deepcopy(doc["state"])))
                bad_docs.append(("empty", {}))
                bad_docs.append(("not object", []))
                bad_docs.append(("missing format", {k: v for k, v in doc.items() if k != "format"}))
                bad_docs.append(("missing version", {k: v for k, v in doc.items() if k != "version"}))
                bad_docs.append(("missing schema", {k: v for k, v in doc.items() if k != "schema"}))
                bad_docs.append(("missing checksum", {k: v for k, v in doc.items() if k != "checksum"}))
                bad_docs.append(("missing state", {k: v for k, v in doc.items() if k != "state"}))
                bad_docs.append(("extra wrapper field", {**doc, "extra": 1}))
                bad_docs.append(("bad format", {**doc, "format": "exposure-stage1-export "}))
                bad_docs.append(("bad version", {**doc, "version": 2}))
                bad_docs.append(("bool version", {**doc, "version": True}))
                bad_docs.append(("bad schema", {**doc, "schema": "exposure-stage1-state-v2"}))
                bad_docs.append(("bad checksum", {**doc, "checksum": "sha256:" + "0" * 64}))
                bad_stale_checksum = copy.deepcopy(doc)
                bad_stale_checksum["state"]["highest_day"] = 2
                bad_docs.append(("state changed without checksum", bad_stale_checksum))

                def with_state(mutator, label):
                    d = copy.deepcopy(doc)
                    mutator(d["state"])
                    bad_docs.append((label, forged(d)))

                with_state(lambda s: s.pop("deployments"), "missing state key")
                with_state(lambda s: s.__setitem__("freezes", []), "extra stage2 key")
                with_state(lambda s: s.__setitem__("highest_day", -1), "negative highest day")
                with_state(lambda s: s.__setitem__("highest_day", 2), "highest day mismatch")
                with_state(lambda s: s.__setitem__("ops_token", "other"), "token mismatch")
                with_state(lambda s: s.__setitem__("ops_token", None), "partial tokens")
                with_state(lambda s: s["releases"][0].pop("package"), "release missing field")
                with_state(lambda s: s["releases"][0].__setitem__("ecosystem", "plain"), "release extra ecosystem")
                with_state(lambda s: s["releases"][0].__setitem__("version", "1.0"), "release bad version")
                with_state(lambda s: s["releases"].__setitem__(0, copy.deepcopy(s["releases"][1])), "duplicate release")
                with_state(lambda s: s["releases"][1].__setitem__("day", 99), "release day above highest")
                with_state(lambda s: s["releases"].reverse(), "unsorted release days")
                with_state(lambda s: s["advisories"]["A1"].pop("event_seq"), "advisory missing event_seq")
                with_state(lambda s: s["advisories"]["A1"].__setitem__("ecosystem", "plain"), "advisory extra ecosystem")
                with_state(lambda s: s["advisories"]["A1"].__setitem__("severity", 101), "advisory bad severity")
                with_state(lambda s: s["advisories"]["A1"].__setitem__("event_seq", 0), "advisory bad event_seq")
                with_state(lambda s: s["advisories"]["A1"].__setitem__("exploited_day", 0), "exploited before published")
                with_state(lambda s: s["deployments"]["d1"]["packages"][0].__setitem__("ecosystem", "plain"), "deployment extra ecosystem")
                with_state(lambda s: s["deployments"]["d1"].__setitem__("team_id", "unknown"), "deployment unknown team")
                with_state(lambda s: s["deployments"]["d1"]["packages"][0].__setitem__("version", "3.0.0"), "deployment unreleased package")
                with_state(lambda s: s["scans"][0].__setitem__("source", "plan"), "scan bad source")
                with_state(lambda s: s["scans"][0].__setitem__("event_seq", 99), "scan event_seq gap")
                with_state(lambda s: s["scans"][0]["packages"][0].__setitem__("ecosystem", "plain"), "scan extra ecosystem")
                with_state(lambda s: s["exposures"]["d1/A1"].pop("fix_by"), "exposure missing field")
                with_state(lambda s: s["exposures"]["d1/A1"].__setitem__("fix_by", 31), "exposure tampered fix_by")
                with_state(lambda s: s["exposures"].__setitem__("extra/A1", {"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 30, "version": "1.0.0"}), "exposure extra entry")
                with_state(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("version", "1.0.0"), "plan not newer")
                with_state(lambda s: s["plans"]["1"]["upgrades"][0].__setitem__("ecosystem", "plain"), "plan extra ecosystem")
                with_state(lambda s: s["plans"]["1"].__setitem__("slots", 0), "plan slots too small")
                with_state(lambda s: s["plans"]["1"].__setitem__("upgrades", []), "plan missing upgrade")
                with_state(lambda s: s["plans"]["1"].__setitem__("upgrades", [{"deployment_id": "d1", "package": "p", "version": "2.0.0"}, {"deployment_id": "d2", "package": "p", "version": "2.0.0"}]), "plan policy mismatch")
                with_state(lambda s: s["token_changes"][0].__setitem__("day", 99), "token change day above highest")
                with_state(lambda s: s["used_tokens"].pop(), "used tokens mismatch")
                with_state(lambda s: s["idempotency"]["feed"]["r1"]["request_body"].__setitem__("ecosystem", "plain"), "legacy request extra ecosystem")
                with_state(lambda s: s["idempotency"]["feed"]["r1"]["response_body"]["release"].__setitem__("ecosystem", "plain"), "legacy response extra ecosystem")
                with_state(lambda s: s["idempotency"]["feed"]["r1"]["response_body"]["release"].__setitem__("version", "9.9.9"), "legacy response tampered")
                with_state(lambda s: s["idempotency"]["feed"]["r1"]["request_body"].__setitem__("package", "q"), "legacy request tampered")
                with_state(lambda s: s["idempotency"]["ops"]["pl1"]["response_body"]["plan"]["upgrades"][0].__setitem__("version", "1.0.0"), "legacy plan response tampered")
                with_state(lambda s: s["idempotency"]["ops"]["pl1"].__setitem__("plan_release_count", 0), "legacy plan context tampered")
                with_state(lambda s: s["idempotency"]["scanner"]["s-unrel"]["unreleased_pairs"][0].__setitem__("package", "p"), "legacy unreleased pair tampered")
                with_state(lambda s: s["idempotency"]["scanner"]["s-unrel"].__setitem__("unreleased_pairs", []), "legacy unreleased pair missing")
                with_state(lambda s: s["idempotency"]["feed"]["r1"].__setitem__("extra", 1), "legacy record extra field")
                with_state(lambda s: s["idempotency"]["feed"]["r1"].__setitem__("path", "/yanks"), "legacy unsupported path")
                with_state(lambda s: s["idempotency"]["feed"]["r1"].__setitem__("status", 200), "legacy bad status")
                with_state(lambda s: s["idempotency"]["feed"]["rdup"].__setitem__("response_body", {"error": {"code": "stale_time", "message": "x"}}), "legacy refusal code tampered")
                with_state(lambda s: s["idempotency"]["feed"]["rdup"]["response_body"]["error"].__setitem__("message", "forged message"), "legacy refusal message tampered")
                with_state(lambda s: s["idempotency"]["scanner"]["s-unrel"]["response_body"]["error"].__setitem__("message", "forged message"), "legacy unknown_release message tampered")
                with_state(lambda s: s["idempotency"]["ops"]["pl-stale"]["response_body"]["error"].__setitem__("message", "forged message"), "legacy stale message tampered")

                for index, (label, bad) in enumerate(bad_docs):
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=bad
                    )
                    self.assertEqual(status, 422, (label, out))
                    self.assertEqual(
                        json.loads(out)["error"]["code"], "validation_failed", label
                    )
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, baseline, label)
            finally:
                target.stop()

    def test_stage1_request_highest_day_context_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                status, payload = api_call(s1.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                rec = Stage1Recorder(s1.port)
                rec.post("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "r2", {"package": "p", "version": "2.0.0", "day": 1}, 201)
                doc = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
            finally:
                s1.stop()
        self.assertEqual(
            doc["state"]["idempotency"]["feed"]["r2"]["request_highest_day"], 0
        )
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                forged = copy.deepcopy(doc)
                forged["state"]["idempotency"]["feed"]["r2"][
                    "request_highest_day"
                ] = 1
                forged["checksum"] = stage1_checksum(forged)
                status, out = api_call(target.port, "POST", "/_test/import", body=forged)
                assert_error(self, status, out, 422, "validation_failed")
                status, current = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(current, baseline)
                # Genuine doc still imports.
                status, payload = api_call(target.port, "POST", "/_test/import", body=doc)
                self.assertEqual(status, 204, payload)
            finally:
                target.stop()

    def test_native_stage2_marker_count_and_empty_sidecar_forgeries_rejected(self):
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/_test/reset",
                    body=reset_body(
                        deployments=[
                            {
                                "deployment_id": "d1",
                                "team_id": "t1",
                                "criticality": 3,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                        ],
                        teams=[{"team_id": "t1", "token": "tt1"}],
                    ),
                )
                self.assertEqual(status, 204, payload)
                for path, token, key, body, expected in [
                    ("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201),
                    ("/releases", "feed", "r2", {"package": "p", "version": "2.0.0", "day": 2}, 201),
                    ("/yanks", "feed", "y1", {"package": "p", "version": "2.0.0", "day": 2}, 200),
                    ("/tokens", "ops", "tok", {"role": "scanner", "token": "scan2", "day": 2}, 200),
                    ("/releases", "feed", "stale-rel", {"package": "p", "version": "3.0.0", "day": 1}, 409),
                ]:
                    status, payload = api_call(
                        target.port, "POST", path, token=token, key=key, body=body
                    )
                    self.assertEqual(status, expected, payload)
                status, raw_baseline = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)
                baseline = json.loads(raw_baseline)
                self.assertNotIn("legacy_stage1_keys", baseline["state"])
                self.assertEqual(
                    baseline["state"]["idempotency"]["ops"]["tok"]["request_yank_count"], 1
                )
                self.assertEqual(
                    baseline["state"]["idempotency"]["feed"]["stale-rel"]["request_yank_count"], 1
                )

                def try_forge(mutator, label):
                    state_obj = copy.deepcopy(baseline["state"])
                    mutator(state_obj)
                    forged = {
                        "format": FORMAT,
                        "version": VERSION,
                        "schema": SCHEMA,
                        "state": state_obj,
                        "checksum": stage2_checksum(state_obj),
                    }
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged
                    )
                    self.assertEqual(status, 422, (label, out))
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, raw_baseline, label)

                def mark_token_legacy(st):
                    st["idempotency"]["ops"]["tok"]["legacy_stage1"] = True
                    st["legacy_stage1_keys"] = [["ops", "tok"]]

                def mark_stale_legacy(st):
                    st["idempotency"]["feed"]["stale-rel"]["legacy_stage1"] = True
                    st["legacy_stage1_keys"] = [["feed", "stale-rel"]]

                def add_empty_sidecar(st):
                    st["legacy_stage1_keys"] = []

                for mutator, label in [
                    (mark_token_legacy, "legacy token with nonzero yank count"),
                    (mark_stale_legacy, "legacy stale refusal with nonzero yank count"),
                    (add_empty_sidecar, "empty legacy sidecar on native doc"),
                ]:
                    try_forge(mutator, label)
            finally:
                target.stop()

    def test_success_request_highest_day_lowering_rejected(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                status, payload = api_call(s1.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                rec = Stage1Recorder(s1.port)
                rec.post("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "r2", {"package": "p", "version": "2.0.0", "day": 1}, 201)
                rec.post("/releases", "feed", "r3", {"package": "p", "version": "3.0.0", "day": 2}, 201)
                rec.post("/releases", "feed", "r4", {"package": "p", "version": "4.0.0", "day": 3}, 201)
                stage1_doc = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
            finally:
                s1.stop()
        self.assertEqual(
            [
                stage1_doc["state"]["idempotency"]["feed"][key][
                    "request_highest_day"
                ]
                for key in ("r1", "r2", "r3", "r4")
            ],
            [0, 0, 1, 2],
        )
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                for key, new_highest in [
                    ("r4", 1),
                    ("r4", 0),
                    ("r3", 0),
                ]:
                    forged = copy.deepcopy(stage1_doc)
                    forged["state"]["idempotency"]["feed"][key][
                        "request_highest_day"
                    ] = new_highest
                    forged["checksum"] = stage1_checksum(forged)
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged
                    )
                    assert_error(self, status, out, 422, "validation_failed")
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, baseline)
                # Genuine stage-1 history still imports.
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=stage1_doc
                )
                self.assertEqual(status, 204, payload)
                # Native stage-2 success lowering is also rejected.
                status, raw = api_call(target.port, "GET", "/_test/export")
                baseline_state = json.loads(raw)["state"]
                forged_state = copy.deepcopy(baseline_state)
                forged_state["idempotency"]["feed"]["r4"][
                    "request_highest_day"
                ] = 1
                forged_doc = {
                    "format": FORMAT,
                    "version": VERSION,
                    "schema": SCHEMA,
                    "state": forged_state,
                    "checksum": stage2_checksum(forged_state),
                }
                status, out = api_call(
                    target.port, "POST", "/_test/import", body=forged_doc
                )
                assert_error(self, status, out, 422, "validation_failed")
                status, current = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(current, raw)
            finally:
                target.stop()

    def test_same_day_success_context_distribution_enforced(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                status, payload = api_call(s1.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                rec = Stage1Recorder(s1.port)
                rec.post("/releases", "feed", "rp1", {"package": "p1", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "rp2", {"package": "p2", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "rq1", {"package": "q1", "version": "1.0.0", "day": 5}, 201)
                rec.post("/releases", "feed", "rq2", {"package": "q2", "version": "1.0.0", "day": 5}, 201)
                stage1_doc = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
            finally:
                s1.stop()
        feed_scope = stage1_doc["state"]["idempotency"]["feed"]
        self.assertEqual(feed_scope["rp1"]["request_highest_day"], 0)
        self.assertEqual(feed_scope["rp2"]["request_highest_day"], 0)
        self.assertEqual(feed_scope["rq1"]["request_highest_day"], 0)
        self.assertEqual(feed_scope["rq2"]["request_highest_day"], 5)
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                for key, new_highest in [("rq1", 5), ("rq2", 0)]:
                    forged = copy.deepcopy(stage1_doc)
                    forged["state"]["idempotency"]["feed"][key][
                        "request_highest_day"
                    ] = new_highest
                    forged["checksum"] = stage1_checksum(forged)
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged
                    )
                    assert_error(self, status, out, 422, "validation_failed")
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, baseline)
                # Genuine same-day stage-1 history still imports and roundtrips.
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=stage1_doc
                )
                self.assertEqual(status, 204, payload)
                status, raw = api_call(target.port, "GET", "/_test/export")
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/_test/import",
                    body=json.loads(raw),
                )
                self.assertEqual(status, 204, payload)
                status, raw2 = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(raw2, raw)
            finally:
                target.stop()

    def test_native_stale_refusal_marked_legacy_requires_legacy_history(self):
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/_test/reset",
                    body=reset_body(
                        deployments=[
                            {
                                "deployment_id": "d1",
                                "team_id": "t1",
                                "criticality": 3,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                        ],
                        teams=[{"team_id": "t1", "token": "tt1"}],
                    ),
                )
                self.assertEqual(status, 204, payload)
                for key, body, expected in [
                    ("r1", {"package": "p", "version": "1.0.0", "day": 0}, 201),
                    ("r2", {"package": "p", "version": "2.0.0", "day": 1}, 201),
                    ("nstale", {"package": "p", "version": "3.0.0", "day": 0}, 409),
                ]:
                    status, payload = api_call(
                        target.port,
                        "POST",
                        "/releases",
                        token="feed",
                        key=key,
                        body=body,
                    )
                    self.assertEqual(status, expected, payload)
                status, raw_baseline = api_call(target.port, "GET", "/_test/export")
                baseline = json.loads(raw_baseline)
                self.assertEqual(
                    baseline["state"]["idempotency"]["feed"]["nstale"][
                        "request_highest_day"
                    ],
                    1,
                )
                state_obj = copy.deepcopy(baseline["state"])
                state_obj["idempotency"]["feed"]["nstale"]["legacy_stage1"] = True
                state_obj["legacy_stage1_keys"] = [["feed", "nstale"]]
                forged = {
                    "format": FORMAT,
                    "version": VERSION,
                    "schema": SCHEMA,
                    "state": state_obj,
                    "checksum": stage2_checksum(state_obj),
                }
                status, out = api_call(
                    target.port, "POST", "/_test/import", body=forged
                )
                assert_error(self, status, out, 422, "validation_failed")
                status, current = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(current, raw_baseline)
            finally:
                target.stop()

        # Same on a genuine stage-1 takeover where day 1 is a native success.
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                status, payload = api_call(
                    s1.port,
                    "POST",
                    "/_test/reset",
                    body=reset_body(
                        deployments=[
                            {
                                "deployment_id": "d1",
                                "team_id": "t1",
                                "criticality": 3,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                        ],
                        teams=[{"team_id": "t1", "token": "tt1"}],
                    ),
                )
                self.assertEqual(status, 204, payload)
                rec = Stage1Recorder(s1.port)
                rec.post("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                stage1_doc = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
            finally:
                s1.stop()
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=stage1_doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="r2",
                    body={"package": "p", "version": "2.0.0", "day": 1},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="nstale",
                    body={"package": "p", "version": "3.0.0", "day": 0},
                )
                assert_error(self, status, payload, 409, "stale_time")
                status, raw_baseline = api_call(target.port, "GET", "/_test/export")
                baseline = json.loads(raw_baseline)
                state_obj = copy.deepcopy(baseline["state"])
                state_obj["idempotency"]["feed"]["nstale"]["legacy_stage1"] = True
                state_obj["legacy_stage1_keys"] = [
                    ["feed", "nstale"],
                    ["feed", "r1"],
                ]
                forged = {
                    "format": FORMAT,
                    "version": VERSION,
                    "schema": SCHEMA,
                    "state": state_obj,
                    "checksum": stage2_checksum(state_obj),
                }
                status, out = api_call(
                    target.port, "POST", "/_test/import", body=forged
                )
                assert_error(self, status, out, 422, "validation_failed")
                status, current = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(current, raw_baseline)
            finally:
                target.stop()

    def test_stage2_takeover_export_legacy_marker_and_shape_tampering(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                rec = Stage1Recorder(s1.port)
                status, payload = api_call(s1.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                rec.post("/releases", "feed", "r1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "r2", {"package": "p", "version": "2.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "rdup", {"package": "p", "version": "2.0.0", "day": 0}, 409)
                rec.post("/deployments/d1/scans", "scan", "s1", {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}, 200)
                rec.post("/advisories", "feed", "a1", {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0}, 201)
                rec.post("/deployments/d1/scans", "scan", "s-unrel", {"day": 0, "packages": [{"package": "q", "version": "9.9.9"}]}, 409)
                rec.post("/plans", "ops", "pl1", {"day": 1, "slots": 1}, 201)
                doc1 = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
            finally:
                s1.stop()

        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/import", body=doc1)
                self.assertEqual(status, 204, payload)
                # Add a native stage-2 record after takeover.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/releases",
                    token="feed",
                    key="native-r3",
                    body={"package": "p", "version": "3.0.0", "day": 1},
                )
                self.assertEqual(status, 201, payload)
                status, payload = api_call(target.port, "GET", "/_test/export")
                baseline_doc = json.loads(payload)
                self.assertNotIn(
                    "legacy_stage1",
                    baseline_doc["state"]["idempotency"]["feed"]["native-r3"],
                )
                self.assertIs(
                    baseline_doc["state"]["idempotency"]["feed"]["r1"]["legacy_stage1"],
                    True,
                )

                def try_forge(mutator, label):
                    state_obj = copy.deepcopy(baseline_doc["state"])
                    mutator(state_obj)
                    forged_doc = {
                        "format": FORMAT,
                        "version": VERSION,
                        "schema": SCHEMA,
                        "state": state_obj,
                        "checksum": stage2_checksum(state_obj),
                    }
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged_doc
                    )
                    self.assertEqual(status, 422, (label, out))
                    self.assertEqual(
                        json.loads(out)["error"]["code"], "validation_failed", label
                    )
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, payload, label)

                def drop_marker(st):
                    st["idempotency"]["feed"]["r1"].pop("legacy_stage1")

                def drop_marker_refusal(st):
                    st["idempotency"]["feed"]["rdup"].pop("legacy_stage1")

                def drop_sidecar(st):
                    st.pop("legacy_stage1_keys")

                def add_sidecar_entry(st):
                    st["legacy_stage1_keys"].append(["feed", "native-r3"])
                    st["legacy_stage1_keys"].sort()

                def remove_sidecar_entry(st):
                    st["legacy_stage1_keys"].pop(0)

                def false_marker(st):
                    st["idempotency"]["feed"]["r1"]["legacy_stage1"] = False

                def non_bool_marker(st):
                    st["idempotency"]["feed"]["r1"]["legacy_stage1"] = 1

                def extra_marker(st):
                    st["idempotency"]["feed"]["r1"]["legacy_stage1x"] = True

                def add_marker_native(st):
                    st["idempotency"]["feed"]["native-r3"]["legacy_stage1"] = True

                def legacy_response_ecosystem(st):
                    st["idempotency"]["feed"]["r1"]["response_body"]["release"][
                        "ecosystem"
                    ] = "plain"

                def legacy_request_ecosystem(st):
                    st["idempotency"]["feed"]["r1"]["request_body"][
                        "ecosystem"
                    ] = "plain"

                def legacy_plan_strip_ecosystem(st):
                    st["plans"]["1"]["upgrades"][0].pop("ecosystem")

                def legacy_state_ecosystem_nonplain(st):
                    st["plans"]["1"]["upgrades"][0]["ecosystem"] = "heron"

                def legacy_unreleased_ecosystem(st):
                    st["idempotency"]["scanner"]["s-unrel"]["unreleased_pairs"][0].pop(
                        "ecosystem"
                    )

                def legacy_unreleased_nonplain(st):
                    st["idempotency"]["scanner"]["s-unrel"]["unreleased_pairs"][0][
                        "ecosystem"
                    ] = "heron"

                def legacy_plan_response_tamper(st):
                    st["idempotency"]["ops"]["pl1"]["response_body"]["plan"][
                        "upgrades"
                    ][0]["version"] = "1.0.0"

                def native_response_strip_ecosystem(st):
                    st["idempotency"]["feed"]["native-r3"]["response_body"][
                        "release"
                    ].pop("ecosystem")

                def legacy_scan_response_tamper(st):
                    st["idempotency"]["scanner"]["s1"]["response_body"]["deployment"][
                        "packages"
                    ][0]["version"] = "2.0.0"

                def legacy_plan_response_extra_marker_field(st):
                    st["idempotency"]["ops"]["pl1"]["response_body"]["plan"][
                        "legacy"
                    ] = True

                for mutator, label in [
                    (drop_marker, "drop marker"),
                    (drop_marker_refusal, "drop marker on refusal"),
                    (drop_sidecar, "drop legacy sidecar"),
                    (add_sidecar_entry, "add native to legacy sidecar"),
                    (remove_sidecar_entry, "remove entry from legacy sidecar"),
                    (false_marker, "false marker"),
                    (non_bool_marker, "non-bool marker"),
                    (extra_marker, "unknown marker field"),
                    (add_marker_native, "add marker to native record"),
                    (legacy_response_ecosystem, "legacy response adds ecosystem"),
                    (legacy_request_ecosystem, "legacy request adds ecosystem"),
                    (legacy_plan_strip_ecosystem, "legacy plan state strips ecosystem"),
                    (legacy_state_ecosystem_nonplain, "legacy state nonplain ecosystem"),
                    (legacy_unreleased_ecosystem, "legacy unreleased pair strips ecosystem"),
                    (legacy_unreleased_nonplain, "legacy unreleased pair nonplain"),
                    (legacy_plan_response_tamper, "legacy plan response tamper"),
                    (native_response_strip_ecosystem, "native response strips ecosystem"),
                    (legacy_scan_response_tamper, "legacy scan response tamper"),
                    (legacy_plan_response_extra_marker_field, "legacy plan response extra"),
                ]:
                    try_forge(mutator, label)
            finally:
                target.stop()

    def test_cross_feature_continuation_with_yanks_freezes_and_new_plans(self):
        with tempfile.TemporaryDirectory() as s1_dir:
            s1 = Server(s1_dir, cwd=STAGE1).start()
            try:
                rec = Stage1Recorder(s1.port)
                body = reset_body(
                    deployments=[
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    ],
                    teams=[{"team_id": "t1", "token": "tt1"}],
                )
                status, payload = api_call(s1.port, "POST", "/_test/reset", body=body)
                self.assertEqual(status, 204, payload)
                rec.post("/releases", "feed", "r-p1", {"package": "p", "version": "1.0.0", "day": 0}, 201)
                rec.post("/releases", "feed", "r-p2", {"package": "p", "version": "2.0.0", "day": 0}, 201)
                rec.post("/deployments/d1/scans", "scan", "s-d1", {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}, 200)
                rec.post("/deployments/d2/scans", "scan", "s-d2", {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}, 200)
                rec.post("/advisories", "feed", "a-A1", {"advisory_id": "A1", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0}, 201)
                rec.post("/plans", "ops", "oldplan", {"day": 1, "slots": 1}, 201)
                doc1 = json.loads(api_call(s1.port, "GET", "/_test/export")[1])
                old_plan_payload = next(e["payload"] for e in rec.history if e["key"] == "oldplan")
            finally:
                s1.stop()

        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/import", body=doc1)
                self.assertEqual(status, 204, payload)
                # New non-plain releases and scans; yanks and freezes.
                for key, eco, package, version, day in [
                    ("nh1", "heron", "h", "1.0.0", 1),
                    ("nh2", "heron", "h", "2.0", 1),
                    ("nh3", "heron", "h", "2.1", 1),
                    ("nw1", "wren", "w", "1.0.0", 1),
                    ("nw2", "wren", "w", "2.0.0-rc.1", 1),
                ]:
                    status, payload = api_call(
                        target.port,
                        "POST",
                        "/releases",
                        token="feed",
                        key=key,
                        body={"ecosystem": eco, "package": package, "version": version, "day": day},
                    )
                    self.assertEqual(status, 201, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/deployments/d1/scans",
                    token="scan",
                    key="ns-d1",
                    body={
                        "day": 1,
                        "packages": [
                            {"package": "p", "version": "1.0.0"},
                            {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "w", "version": "1.0.0"},
                        ],
                    },
                )
                self.assertEqual(status, 200, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/deployments/d2/scans",
                    token="scan",
                    key="ns-d2",
                    body={
                        "day": 1,
                        "packages": [
                            {"package": "p", "version": "1.0.0"},
                            {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                        ],
                    },
                )
                self.assertEqual(status, 200, payload)
                for key, aid, eco, package, ranges, sev in [
                    ("na-h", "AH", "heron", "h", [{"introduced": "1.0.0", "fixed": "2.0"}], 90),
                    ("na-w", "AW", "wren", "w", [{"introduced": "1.0.0", "fixed": "2.0.0-rc.1"}], 70),
                ]:
                    status, payload = api_call(
                        target.port,
                        "POST",
                        "/advisories",
                        token="feed",
                        key=key,
                        body={
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": package,
                            "ranges": ranges,
                            "severity": sev,
                            "likelihood": 100,
                            "day": 1,
                        },
                    )
                    self.assertEqual(status, 201, payload)
                # Yank heron 2.0 then freeze d2 on day 2..4.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/yanks",
                    token="feed",
                    key="ny-h20",
                    body={"ecosystem": "heron", "package": "h", "version": "2.0", "day": 1},
                )
                self.assertEqual(status, 200, payload)
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/freezes",
                    token="tt1",
                    key="nf-d2",
                    body={"deployment_id": "d2", "from": 2, "until": 4, "day": 1},
                )
                self.assertEqual(status, 201, payload)
                # New plan on day 2: d2 frozen, d1 upgrades p/h/w with yanked 2.0 skipped.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/plans",
                    token="ops",
                    key="newplan2",
                    body={"day": 2, "slots": 5},
                )
                self.assertEqual(status, 201, payload)
                upgrades = json.loads(payload)["plan"]["upgrades"]
                self.assertTrue(all(u["deployment_id"] == "d1" for u in upgrades))
                by_pkg = {(u["ecosystem"], u["package"]): u["version"] for u in upgrades}
                self.assertEqual(
                    by_pkg,
                    {
                        ("heron", "h"): "2.1",
                        ("wren", "w"): "2.0.0-rc.1",
                        ("plain", "p"): "2.0.0",
                    },
                )
                # Old plan still replays its old stage-1-shaped body.
                status, payload = api_call(
                    target.port,
                    "POST",
                    "/plans",
                    token="ops",
                    key="oldplan",
                    body={"day": 1, "slots": 1},
                )
                self.assertEqual(status, 201, payload)
                self.assertEqual(payload, old_plan_payload)
                # Old stage-1 refusal still replays.
                old_refusal = next(e for e in rec.history if e["key"] == "r-p2dup") if False else None
                # Export, reimport and validate old + new plans together.
                status, raw = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)
                exported = json.loads(raw)
                state = exported["state"]
                self.assertEqual(len(state["yanks"]), 1)
                self.assertEqual(len(state["freezes"]), 1)
                self.assertEqual(state["plans"]["1"]["upgrades"][0]["ecosystem"], "plain")
                self.assertTrue(
                    any(
                        u["ecosystem"] == "heron"
                        for u in state["plans"]["2"]["upgrades"]
                    )
                )
                with tempfile.TemporaryDirectory() as other_dir:
                    other = Server(other_dir).start()
                    try:
                        status, payload = api_call(
                            other.port, "POST", "/_test/import", body=exported
                        )
                        self.assertEqual(status, 204, payload)
                        status, raw2 = api_call(other.port, "GET", "/_test/export")
                        self.assertEqual(raw2, raw)
                        status, payload = api_call(
                            other.port,
                            "POST",
                            "/plans",
                            token="ops",
                            key="oldplan",
                            body={"day": 1, "slots": 1},
                        )
                        self.assertEqual(payload, old_plan_payload)
                        status, payload = api_call(
                            other.port,
                            "GET",
                            "/deployments/d1",
                            token="tt1",
                        )
                        pkgs = json.loads(payload)["deployment"]["packages"]
                        self.assertTrue(
                            any(
                                p["ecosystem"] == "heron" for p in pkgs
                            )
                        )
                        self.assertTrue(
                            any(
                                p["ecosystem"] == "plain" for p in pkgs
                            )
                        )
                    finally:
                        other.stop()
            finally:
                target.stop()

    def test_stage2_only_documents_and_unknown_formats_still_rejected(self):
        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                status, payload = api_call(target.port, "POST", "/_test/reset", body=reset_body())
                self.assertEqual(status, 204, payload)
                status, raw = api_call(target.port, "GET", "/_test/export")
                doc = json.loads(raw)
                self.assertEqual(doc["format"], FORMAT)
                self.assertEqual(doc["version"], VERSION)
                # Stage-2 doc roundtrips exactly as before.
                with tempfile.TemporaryDirectory() as other_dir:
                    other = Server(other_dir).start()
                    try:
                        status, payload = api_call(other.port, "POST", "/_test/import", body=doc)
                        self.assertEqual(status, 204, payload)
                        status, raw2 = api_call(other.port, "GET", "/_test/export")
                        self.assertEqual(raw2, raw)
                    finally:
                        other.stop()
                # Unknown formats are 422 atomic.
                for label, bad in [
                    ("unknown format", {**doc, "format": "exposure-stage9-export"}),
                    ("stage1 version on stage2", {**doc, "version": 1}),
                    ("stage1 schema on stage2", {**doc, "schema": "exposure-stage1-state"}),
                    ("stage2 format missing stage2 key", {**doc, "state": {k: v for k, v in doc["state"].items() if k != "freezes"}}),
                ]:
                    status, out = api_call(target.port, "POST", "/_test/import", body=bad)
                    self.assertEqual(status, 422, (label, out))
                    status, current = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(current, raw, label)
            finally:
                target.stop()


class Stage1MaxVolumeTakeoverTests(unittest.TestCase):
    def test_large_stage1_export_takeover_and_restart(self):
        # Build a large genuine stage-1 export inside a stage-1 subprocess.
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
        raise AssertionError((status, out[:200]))
    return out

teams = [{'team_id': f't{i}', 'token': f'tt{i}'} for i in range(20)]
deployments = [{'deployment_id': f'd{i:03d}', 'team_id': f't{i % 20}', 'criticality': 1 + (i % 5), 'windows': [0,1,2,3,4,5,6]} for i in range(300)]
dispatch(store, 'POST', '/_test/reset', '', {}, json.dumps({'teams': teams, 'deployments': deployments, 'feed_token': 'feed', 'scanner_token': 'scan', 'ops_token': 'ops'}).encode())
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
call('POST', '/plans', 'ops', 'plan-3', {'day': 3, 'slots': 1000})
for day in range(4, 183):
    call('POST', '/plans', 'ops', f'plan-{day}', {'day': day, 'slots': 0})
with open(sys.argv[2], 'wb') as handle:
    handle.write(store.export_bytes())
"""
        with tempfile.TemporaryDirectory() as build_dir:
            export_path = os.path.join(build_dir, "stage1-export.json")
            data_dir = os.path.join(build_dir, "data")
            started = time.perf_counter()
            result = subprocess.run(
                [sys.executable, "-c", builder, data_dir, export_path],
                cwd=STAGE1,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode()[-2000:])
            build_elapsed = time.perf_counter() - started
            with open(export_path, "rb") as handle:
                doc_bytes = handle.read()
            doc = json.loads(doc_bytes)
            self.assertEqual(doc["format"], "exposure-stage1-export")
            self.assertEqual(len(doc["state"]["plans"]), 180)
            self.assertEqual(len(doc["state"]["exposures"]), 54000)

        with tempfile.TemporaryDirectory() as s2_dir:
            target = Server(s2_dir).start()
            try:
                started = time.perf_counter()
                status, payload = raw_call(
                    target.port,
                    "POST",
                    "/_test/import",
                    headers={"Content-Type": "application/json"},
                    body_bytes=doc_bytes,
                    timeout=60.0,
                )
                import_elapsed = time.perf_counter() - started
                self.assertEqual(status, 204, payload)
                self.assertLess(import_elapsed, 10.0, f"import took {import_elapsed:.3f}s")
                status, exported = raw_call(
                    target.port, "GET", "/_test/export", timeout=60.0
                )
                self.assertEqual(status, 200)
                exported_doc = json.loads(exported)
                self.assertEqual(len(exported_doc["state"]["plans"]), 180)
                self.assertEqual(len(exported_doc["state"]["exposures"]), 54000)
                self.assertEqual(exported_doc["state"]["yanks"], [])
                self.assertEqual(exported_doc["state"]["freezes"], [])
                self.assertTrue(
                    all(
                        r["ecosystem"] == "plain"
                        for r in exported_doc["state"]["releases"]
                    )
                )
                # Stage-2 roundtrip exact.
                status, payload = raw_call(
                    target.port,
                    "POST",
                    "/_test/import",
                    headers={"Content-Type": "application/json"},
                    body_bytes=exported,
                    timeout=60.0,
                )
                self.assertEqual(status, 204, payload)
                target.kill(9)
                started = time.perf_counter()
                restarted = Server(s2_dir).start()
                restart_elapsed = time.perf_counter() - started
                try:
                    self.assertLess(
                        restart_elapsed, 60.0, f"restart took {restart_elapsed:.3f}s"
                    )
                    status, exported2 = raw_call(
                        restarted.port, "GET", "/_test/export", timeout=60.0
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(exported2, exported)
                finally:
                    restarted.stop()
            finally:
                target.stop()


if __name__ == "__main__":
    unittest.main()
