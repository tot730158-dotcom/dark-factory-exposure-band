"""Stage 2 W3 tests: yanked releases."""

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

from exposure.state import FORMAT, SCHEMA, VERSION  # noqa: E402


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


def reset_body(deployments=None):
    if deployments is None:
        deployments = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        ]
    return {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
        ],
        "deployments": deployments,
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


def all_days(*ids):
    return [
        {
            "deployment_id": deployment_id,
            "team_id": "t1",
            "criticality": 3,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        }
        for deployment_id in ids
    ]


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


class YankApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = Server(cls.temp.name).start()
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp.cleanup()

    def reset(self, deployments=None):
        status, payload = api_call(
            self.port, "POST", "/_test/reset", body=reset_body(deployments)
        )
        self.assertEqual(status, 204, payload)

    def call(self, method, path, **kwargs):
        return api_call(self.port, method, path, **kwargs)

    def assert_error(self, status, payload, expected_status, code):
        self.assertEqual(status, expected_status, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], code)

    def release(self, package, version, day, key, ecosystem=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call(
            "POST", "/releases", token="feed-token", key=key, body=body
        )

    def yank(self, package, version, day, key, ecosystem=None, token="feed-token"):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call("POST", "/yanks", token=token, key=key, body=body)

    def advisory(self, advisory_id, package, ranges, severity, day, key, ecosystem=None):
        body = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": 100,
            "day": day,
        }
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call(
            "POST", "/advisories", token="feed-token", key=key, body=body
        )

    def scan(self, deployment_id, packages, day, key):
        return self.call(
            "POST",
            f"/deployments/{deployment_id}/scans",
            token="scanner-token",
            key=key,
            body={"day": day, "packages": packages},
        )

    def plan(self, day, slots, key):
        return self.call(
            "POST",
            "/plans",
            token="ops-token",
            key=key,
            body={"day": day, "slots": slots},
        )

    def export(self):
        status, payload = self.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def test_basic_validation_auth_and_exact_release_text(self):
        self.reset()
        for eco, pkg, ver, key in [
            (None, "libz", "1.0.0", "r-plain"),
            ("heron", "libz", "2.0", "r-heron"),
            ("wren", "libz", "1.4.0+exp.7", "r-wren"),
            ("crane", "libz", "1.2", "r-crane"),
        ]:
            status, payload = self.release(pkg, ver, 0, key, eco)
            self.assertEqual(status, 201, payload)
        status, payload = self.yank("libz", "1.0.0", 0, "y-plain")
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload),
            {
                "yank": {
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                }
            },
        )
        status, payload = self.yank("libz", "2.0.0", 0, "y-heron", "heron")
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload)["yank"],
            {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
        )
        status, payload = self.yank("libz", "1.4.0", 0, "y-wren", "wren")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["yank"]["version"], "1.4.0+exp.7")
        status, payload = self.yank("libz", "1.2-0", 0, "y-crane", "crane")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["yank"]["version"], "1.2")

        # Auth order.
        status, payload = self.call(
            "POST", "/yanks", key="auth1",
            body={"package": "libz", "version": "9.0.0", "day": 0},
        )
        self.assertEqual(status, 401, payload)
        status, payload = self.call(
            "POST", "/yanks", token="bogus", key="auth2",
            body={"package": "libz", "version": "9.0.0", "day": 0},
        )
        self.assertEqual(status, 401, payload)
        for token in ["scanner-token", "ops-token", "team-token-1"]:
            status, payload = self.yank(
                "libz", "9.0.0", 0, f"forbid-{token}", token=token
            )
            self.assertEqual(status, 403, (token, payload))

        # Body validation 422.
        bad_bodies = [
            {"package": "libz", "version": "1.0.0"},
            {"package": "Bad", "version": "1.0.0", "day": 0},
            {"ecosystem": "rust", "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": None, "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": "", "package": "libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.0.0-rc.1", "day": 0},
            {"ecosystem": "heron", "package": "libz", "version": "2.0rc", "day": 0},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "libz", "version": "1.0.0", "day": "0"},
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "libz", "version": "1" + "a" * 64, "day": 0, "ecosystem": "crane"},
        ]
        for index, body in enumerate(bad_bodies):
            status, payload = self.call(
                "POST", "/yanks", token="feed-token", key=f"bad-{index}", body=body
            )
            self.assertEqual(status, 422, (index, payload))
            self.assertEqual(json.loads(payload)["error"]["code"], "validation_failed")
        status, payload = self.call(
            "POST", "/yanks", token="feed-token",
            body={"package": "libz", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(status, 422, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "validation_failed")
        status, payload = self.call(
            "POST", "/yanks", token="feed-token", key="k" * 201,
            body={"package": "libz", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(status, 422, payload)

    def test_refusals_stale_and_idempotency_ordering(self):
        self.reset()
        self.assertEqual(self.release("libz", "2.0", 2, "r1", "heron")[0], 201)
        status, first_unknown = self.yank("libz", "2.1", 2, "y-unk", "heron")
        self.assert_error(status, first_unknown, 409, "unknown_release")
        status, replay = self.yank("libz", "2.1", 2, "y-unk", "heron")
        self.assertEqual(status, 409)
        self.assertEqual(replay, first_unknown)
        # Same key different body/path is idempotency_key_reuse.
        status, payload = api_call(
            self.port,
            "POST",
            "/yanks",
            token="feed-token",
            key="y-unk",
            body={"ecosystem": "heron", "package": "libz", "version": "2.2", "day": 2},
        )
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "idempotency_key_reuse")
        status, payload = api_call(
            self.port,
            "POST",
            "/releases",
            token="feed-token",
            key="y-unk",
            body={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 2},
        )
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "idempotency_key_reuse")
        # Stale_time precedes state checks; refusal persisted.
        status, first_stale = self.yank("libz", "9.9", 0, "y-stale", "heron")
        self.assertEqual(status, 409, first_stale)
        self.assertEqual(json.loads(first_stale)["error"]["code"], "stale_time")
        status, replay_stale = self.yank("libz", "9.9", 0, "y-stale", "heron")
        self.assertEqual(replay_stale, first_stale)
        # Accept yank day2, then raise highest day to 5.
        status, first_yank = self.yank("libz", "2.0.0", 2, "y-ok", "heron")
        self.assertEqual(status, 200, first_yank)
        self.assertEqual(json.loads(first_yank)["yank"]["version"], "2.0")
        self.assertEqual(self.release("q", "1.0.0", 5, "r-day5")[0], 201)
        # Repeat recognized before stale_time, including old refusal and old success.
        status, replay = self.yank("libz", "9.9", 0, "y-stale", "heron")
        self.assertEqual(replay, first_stale)
        status, replay = self.yank("libz", "2.0.0", 2, "y-ok", "heron")
        self.assertEqual(status, 200)
        self.assertEqual(replay, first_yank)
        status, replay = self.yank("libz", "2.1", 2, "y-unk", "heron")
        self.assertEqual(status, 409)
        self.assertEqual(replay, first_unknown)
        # New key old day now stale before already_yanked/unknown state.
        status, payload = self.yank("libz", "2.0", 2, "y-stale2", "heron")
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "stale_time")
        # Already yanked by equivalence, new day/key.
        for index, variant in enumerate(["2.0", "2.0.0"]):
            status, payload = self.yank(
                "libz", variant, 5, f"y-dup-{index}", "heron"
            )
            self.assertEqual(status, 409, payload)
            self.assertEqual(json.loads(payload)["error"]["code"], "already_yanked")
        doc = self.export()
        self.assertEqual(
            doc["state"]["yanks"],
            [
                {
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                    "day": 2,
                }
            ],
        )
        self.assertEqual(doc["state"]["highest_day"], 5)

    def test_scan_reports_yanked_release_and_exposure_unchanged(self):
        self.reset()
        self.assertEqual(self.release("libz", "1.0.0", 0, "r1", "heron")[0], 201)
        self.assertEqual(self.release("libz", "2.0", 0, "r2", "heron")[0], 201)
        status, payload = self.yank("libz", "2.0.0", 0, "y1", "heron")
        self.assertEqual(status, 200, payload)
        # Duplicate release still conflicts.
        status, payload = self.release("libz", "2.0", 0, "r2-dup", "heron")
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "already_released")
        status, payload = self.scan(
            "d1",
            [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
            0,
            "s1",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload)["deployment"]["packages"],
            [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
        )
        status, payload = self.advisory(
            "A1", "libz",
            [{"introduced": "1.0", "fixed": "3.0"}], 90, 0, "a1", "heron"
        )
        self.assertEqual(status, 201, payload)
        status, payload = self.call("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200, payload)
        exposures = json.loads(payload)["exposures"]
        self.assertEqual(len(exposures), 1)
        self.assertEqual(exposures[0]["version"], "2.0")
        self.assertEqual(exposures[0]["ecosystem"], "heron")
        # Scan may also report equivalent variant text and store scan text.
        status, payload = self.scan(
            "d1",
            [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}],
            0,
            "s2",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload)["deployment"]["packages"][0]["version"], "2.0.0"
        )
        status, payload = self.call("GET", "/exposures", token="ops-token")
        self.assertEqual(json.loads(payload)["exposures"][0]["version"], "2.0.0")

    def test_plan_excludes_yanked_versions_and_slots(self):
        self.reset(all_days("d1", "d2", "d3"))
        for eco, package, version, key in [
            ("heron", "libz", "1.0.0", "r10"),
            ("heron", "libz", "2.0", "r20"),
            ("heron", "libz", "2.1", "r21"),
            ("heron", "libz", "2.2", "r22"),
            ("plain", "p", "1.0.0", "p10"),
            ("plain", "p", "2.0.0", "p20"),
            ("plain", "q", "1.0.0", "q10"),
            ("plain", "q", "2.0.0", "q20"),
        ]:
            self.assertEqual(self.release(package, version, 0, key, eco)[0], 201)
        self.assertEqual(
            self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}], 0, "s1")[0],
            200,
        )
        self.assertEqual(
            self.scan("d2", [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}], 0, "s2")[0],
            200,
        )
        self.assertEqual(
            self.scan(
                "d3",
                [
                    {"package": "p", "version": "1.0.0"},
                    {"package": "q", "version": "1.0.0"},
                ],
                0,
                "s3",
            )[0],
            200,
        )
        self.assertEqual(
            self.advisory(
                "A-libz", "libz",
                [{"introduced": "1.0", "fixed": "2.1"}], 90, 0, "al", "heron"
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory(
                "A-p", "p",
                [{"introduced": "1.0.0", "fixed": "2.0.0"}], 85, 0, "ap"
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory(
                "A-q", "q",
                [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 0, "aq"
            )[0],
            201,
        )
        # Yank the oldest closing libz version, all closing p versions.
        self.assertEqual(self.yank("libz", "2.1", 0, "y-libz", "heron")[0], 200)
        self.assertEqual(self.yank("p", "2.0.0", 0, "y-p")[0], 200)
        status, payload = self.plan(0, 1, "plan-1")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.2",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.2",
                },
            ],
        )
        status, payload = self.plan(7, 10, "plan-10")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.2",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.2",
                },
                {
                    "deployment_id": "d3",
                    "ecosystem": "plain",
                    "package": "q",
                    "version": "2.0.0",
                },
            ],
        )

    def test_pre_yank_plan_valid_post_yank_excludes_and_forgeries(self):
        self.reset(all_days("d1"))
        self.assertEqual(self.release("p", "1.0.0", 0, "r1", "heron")[0], 201)
        self.assertEqual(self.release("p", "2.0", 0, "r2", "heron")[0], 201)
        self.assertEqual(
            self.scan("d1", [{"ecosystem": "heron", "package": "p", "version": "1.0.0"}], 0, "s1")[0],
            200,
        )
        self.assertEqual(
            self.advisory(
                "A1", "p",
                [{"introduced": "1.0", "fixed": "2.0"}], 90, 0, "a1", "heron"
            )[0],
            201,
        )
        status, payload = self.plan(0, 1, "plan-before")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "p",
                    "version": "2.0",
                }
            ],
        )
        # Same-day yank after plan acceptance.
        status, payload = self.yank("p", "2.0", 0, "yank-after", "heron")
        self.assertEqual(status, 200, payload)
        status, payload = self.plan(7, 1, "plan-after-yank")
        self.assertEqual(status, 201, payload)
        self.assertEqual(json.loads(payload)["plan"]["upgrades"], [])
        doc = self.export()
        with tempfile.TemporaryDirectory() as other_dir:
            target = Server(other_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(json.loads(payload), doc)
                baseline = payload

                def try_forge(mutator):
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
                    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
                    return api_call(target.port, "POST", "/_test/import", body=forged)

                def set_plan_upgrades(state_obj, day_key, key_id, upgrades):
                    state_obj["plans"][day_key]["upgrades"] = copy.deepcopy(upgrades)
                    state_obj["idempotency"]["ops"][key_id]["response_body"]["plan"][
                        "upgrades"
                    ] = copy.deepcopy(upgrades)

                # Pre-yank plan may not lose its valid upgrade.
                status, out = try_forge(
                    lambda st: set_plan_upgrades(st, "0", "plan-before", [])
                )
                self.assertEqual(status, 422, out)
                # Same pre-yank plan with yank context including the later yank is invalid.
                def include_yank_in_plan(st):
                    set_plan_upgrades(st, "0", "plan-before", [
                        {
                            "deployment_id": "d1",
                            "ecosystem": "heron",
                            "package": "p",
                            "version": "2.0",
                        }
                    ])
                    st["idempotency"]["ops"]["plan-before"]["request_yank_count"] = 1
                status, out = try_forge(include_yank_in_plan)
                self.assertEqual(status, 422, out)
                # Post-yank plan may not add the yanked version.
                status, out = try_forge(
                    lambda st: set_plan_upgrades(
                        st,
                        "7",
                        "plan-after-yank",
                        [
                            {
                                "deployment_id": "d1",
                                "ecosystem": "heron",
                                "package": "p",
                                "version": "2.0",
                            }
                        ],
                    )
                )
                self.assertEqual(status, 422, out)
                # Yank count beyond history.
                def bad_yank_count(st):
                    st["idempotency"]["ops"]["plan-before"]["request_yank_count"] = 2
                status, out = try_forge(bad_yank_count)
                self.assertEqual(status, 422, out)
                # State untouched after all rejections.
                status, out = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(out, baseline)
            finally:
                target.stop()

    def test_state_import_yank_validation_and_forgeries(self):
        self.reset(all_days("d1"))
        for eco, package, version, key in [
            ("plain", "p", "1.0.0", "r-p10"),
            ("plain", "p", "2.0.0", "r-p20"),
            ("plain", "p", "2.1.0", "r-p21"),
            ("heron", "h", "1.0.0", "r-h10"),
            ("heron", "h", "2.0", "r-h20"),
            ("heron", "h", "2.1", "r-h21"),
        ]:
            self.assertEqual(self.release(package, version, 1, key, eco)[0], 201)
        self.assertEqual(
            self.scan(
                "d1",
                [
                    {"package": "p", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "h", "version": "1.0.0"},
                ],
                1,
                "s1",
            )[0],
            200,
        )
        self.assertEqual(
            self.advisory(
                "A-p", "p",
                [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 1, "ap"
            )[0],
            201,
        )
        self.assertEqual(
            self.advisory(
                "A-h", "h",
                [{"introduced": "1.0", "fixed": "2.0"}], 90, 1, "ah", "heron"
            )[0],
            201,
        )
        self.assertEqual(self.yank("p", "2.0.0", 2, "y1")[0], 200)
        self.assertEqual(self.yank("h", "2.0.0", 2, "y2", "heron")[0], 200)
        status, yk_unk = self.yank("h", "9.9", 2, "yk-unk", "heron")
        self.assert_error(status, yk_unk, 409, "unknown_release")
        status, payload = self.plan(2, 5, "plan2")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "h",
                    "version": "2.1",
                },
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "p",
                    "version": "2.1.0",
                },
            ],
        )
        self.assertEqual(self.yank("h", "2.1", 3, "y3", "heron")[0], 200)
        status, yk_dup = self.yank("h", "2.0.0", 3, "yk-dup", "heron")
        self.assert_error(status, yk_dup, 409, "already_yanked")
        doc = self.export()
        self.assertEqual(
            [y["day"] for y in doc["state"]["yanks"]], [2, 2, 3]
        )
        with tempfile.TemporaryDirectory() as other_dir:
            target = Server(other_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(json.loads(baseline), doc)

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
                    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
                    status, out = api_call(
                        target.port, "POST", "/_test/import", body=forged
                    )
                    self.assertEqual(status, 422, (label, out))
                    status, out = api_call(target.port, "GET", "/_test/export")
                    self.assertEqual(out, baseline, label)

                assert_forged(lambda st: st.pop("yanks"), "missing yanks key")
                assert_forged(lambda st: st.__setitem__("yanks", {}), "yanks not list")
                assert_forged(
                    lambda st: st["yanks"][0].pop("ecosystem"),
                    "yank missing ecosystem",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("extra", 1),
                    "yank extra field",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("ecosystem", "rust"),
                    "yank invalid ecosystem",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("package", "BAD"),
                    "yank invalid package",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("version", "2.0.1"),
                    "yank unknown release",
                )
                assert_forged(
                    lambda st: st["yanks"][1].__setitem__("version", "2.0.0"),
                    "yank variant not exact release text",
                )
                assert_forged(
                    lambda st: st["yanks"][1].__setitem__("version", "2.0-1"),
                    "yank invalid version",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("day", 0),
                    "yank day precedes release day",
                )
                assert_forged(
                    lambda st: st["yanks"][0].__setitem__("day", 99),
                    "yank day exceeds highest day",
                )
                assert_forged(
                    lambda st: st["yanks"].append(copy.deepcopy(st["yanks"][1])),
                    "duplicate yank",
                )
                assert_forged(
                    lambda st: (
                        st["yanks"].append(
                            {**st["yanks"][1], "version": "2.0.0", "day": 3}
                        )
                    ),
                    "duplicate equivalence yank",
                )
                assert_forged(
                    lambda st: st["yanks"].__setitem__(
                        1, copy.deepcopy(st["yanks"][2])
                    ),
                    "yanks days nondecreasing",
                )

                # Idempotency response/history tampering on /yanks.
                def feed_record(st, key):
                    return st["idempotency"]["feed"][key]

                assert_forged(
                    lambda st: feed_record(st, "y1")["response_body"]["yank"].__setitem__(
                        "version", "2.0.1"
                    ),
                    "tampered yank response version",
                )
                assert_forged(
                    lambda st: feed_record(st, "y1")["response_body"]["yank"].__setitem__(
                        "day", 3
                    ),
                    "tampered yank response day",
                )
                assert_forged(
                    lambda st: feed_record(st, "y1")["response_body"]["yank"].__setitem__(
                        "ecosystem", "wren"
                    ),
                    "tampered yank response ecosystem",
                )
                assert_forged(
                    lambda st: feed_record(st, "y1")["request_body"].__setitem__(
                        "day", 3
                    ),
                    "tampered yank request day",
                )
                assert_forged(
                    lambda st: feed_record(st, "y1").__setitem__("status", 409),
                    "tampered yank success status",
                )
                assert_forged(
                    lambda st: st["idempotency"]["feed"].pop("y1"),
                    "missing yank success idempotency",
                )
                assert_forged(
                    lambda st: st["idempotency"]["feed"].__setitem__(
                        "y1-copy", copy.deepcopy(st["idempotency"]["feed"]["y1"])
                    ),
                    "duplicate yank success idempotency",
                )
                assert_forged(
                    lambda st: feed_record(st, "y1").__setitem__(
                        "request_yank_count", 3
                    ),
                    "yank request yank_count context conflict",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-unk")[
                        "unreleased_pairs"
                    ][0].__setitem__("version", "9.8"),
                    "tampered unknown rejection pair",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-unk").__setitem__(
                        "unreleased_pairs", []
                    ),
                    "missing unknown rejection pair",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-unk")["response_body"]["error"].__setitem__(
                        "code", "already_yanked"
                    ),
                    "tampered unknown refusal code",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-dup")["request_body"].update(
                        {
                            "ecosystem": "plain",
                            "package": "p",
                            "version": "1.0.0",
                        }
                    ),
                    "already_yanked refusal on non-yanked release",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-dup").__setitem__(
                        "request_yank_count", 0
                    ),
                    "already_yanked refusal without prior yank prefix",
                )
                assert_forged(
                    lambda st: feed_record(st, "yk-unk")["request_body"].update(
                        {
                            "ecosystem": "plain",
                            "package": "p",
                            "version": "2.1.0",
                        }
                    )
                    or feed_record(st, "yk-unk")["unreleased_pairs"][0].update(
                        {
                            "ecosystem": "plain",
                            "package": "p",
                            "version": "2.1.0",
                        }
                    ),
                    "unknown_release refusal for released version family",
                )
                # Plan context/response forged to yanked-at-acceptance release.
                def plan_to_yanked(st):
                    bad_upgrades = [
                        {
                            "deployment_id": "d1",
                            "ecosystem": "heron",
                            "package": "h",
                            "version": "2.0",
                        }
                    ]
                    st["plans"]["2"]["slots"] = 1
                    st["plans"]["2"]["upgrades"] = copy.deepcopy(bad_upgrades)
                    rec = st["idempotency"]["ops"]["plan2"]
                    rec["request_body"]["slots"] = 1
                    rec["response_body"]["plan"]["slots"] = 1
                    rec["response_body"]["plan"]["upgrades"] = copy.deepcopy(bad_upgrades)

                state_obj = copy.deepcopy(doc["state"])
                plan_to_yanked(state_obj)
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
                forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
                status, out = api_call(
                    target.port, "POST", "/_test/import", body=forged
                )
                self.assertEqual(status, 422, out)
                status, out = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(out, baseline)
            finally:
                target.stop()

    def test_new_token_restart_persistence(self):
        with tempfile.TemporaryDirectory() as data_dir:
            server = Server(data_dir).start()
            try:
                status, payload = api_call(
                    server.port, "POST", "/_test/reset", body=reset_body()
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(
                    server.port, "POST", "/releases", token="feed-token",
                    key="rel", body={"ecosystem": "wren", "package": "libz",
                                     "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 201, payload)
                status, first = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 200, first)
                status, first_unk = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk-unk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "9.9.9", "day": 0},
                )
                self.assertEqual(status, 409, first_unk)
                status, before = api_call(server.port, "GET", "/_test/export")
                self.assertEqual(status, 200)
                server.kill(9)
                server.start()
                status, after = api_call(server.port, "GET", "/_test/export")
                self.assertEqual(after, before)
                # Replays survive restart; new key already_yanked.
                status, replay = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 200)
                self.assertEqual(replay, first)
                status, replay_unk = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk-unk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "9.9.9", "day": 0},
                )
                self.assertEqual(status, 409)
                self.assertEqual(replay_unk, first_unk)
                status, payload = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk2",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 409, payload)
                self.assertEqual(json.loads(payload)["error"]["code"], "already_yanked")
                # Rotate feed token; old token unknown, new token keeps keys.
                status, payload = api_call(
                    server.port, "POST", "/tokens", token="ops-token", key="tok",
                    body={"role": "feed", "token": "feed-new", "day": 0},
                )
                self.assertEqual(status, 200, payload)
                status, payload = api_call(
                    server.port, "POST", "/yanks", token="feed-token", key="yk-old",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 401, payload)
                status, replay = api_call(
                    server.port, "POST", "/yanks", token="feed-new", key="yk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 200)
                self.assertEqual(replay, first)
                status, replay_unk = api_call(
                    server.port, "POST", "/yanks", token="feed-new", key="yk-unk",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "9.9.9", "day": 0},
                )
                self.assertEqual(status, 409)
                self.assertEqual(replay_unk, first_unk)
                status, payload = api_call(
                    server.port, "POST", "/yanks", token="feed-new", key="yk3",
                    body={"ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "day": 0},
                )
                self.assertEqual(status, 409, payload)
                self.assertEqual(json.loads(payload)["error"]["code"], "already_yanked")
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
