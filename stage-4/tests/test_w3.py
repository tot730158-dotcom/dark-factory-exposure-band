"""Stage 1 W3 tests: scans, deployments, changes, exposures, journal, import."""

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
import threading
import time
import unittest

STAGE1 = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE1 not in sys.path:
    sys.path.insert(0, STAGE1)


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


def api_call(port, method, path, *, token=None, key=None, body=None, raw_body=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if raw_body is not None:
        data = raw_body
        headers.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    status, payload = raw_call(port, method, path, headers=headers, body_bytes=data)
    return status, payload


def reset_body(**overrides):
    body = {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [6]},
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }
    body.update(overrides)
    return body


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
            cwd=STAGE1,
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


def recompute_checksum(state_obj):
    payload = {
        "format": "exposure-stage1-export",
        "version": 1,
        "schema": "exposure-stage1-state",
        "state": state_obj,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    forged = dict(payload)
    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return forged


class W3Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.server = self.start_server()
        self.port = self.server.port
        status, _ = api_call(self.port, "POST", "/_test/reset", body=reset_body())
        self.assertEqual(status, 204)

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start_server(self, data_dir=None, port=None):
        path = data_dir or os.path.join(self.tmp.name, f"data-{len(self.servers)}")
        server = ServerProcess(path, port)
        server.start()
        self.servers.append(server)
        return server

    def export(self, server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def export_raw(self, server=None):
        server = server or self.server
        status, payload = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return payload

    def assert_error(self, status, payload, expected_status, code):
        self.assertEqual(status, expected_status, payload)
        doc = json.loads(payload)
        self.assertEqual(set(doc.keys()), {"error"})
        self.assertEqual(set(doc["error"].keys()), {"code", "message"})
        self.assertEqual(doc["error"]["code"], code)
        return doc

    def assert_422(self, status, payload):
        return self.assert_error(status, payload, 422, "validation_failed")

    # Convenience wrappers
    def release(self, package, version, day, key):
        return api_call(
            self.port, "POST", "/releases", token="feed-token", key=key,
            body={"package": package, "version": version, "day": day},
        )

    def advisory(self, advisory_id, package, ranges, severity, likelihood, day, key):
        return api_call(
            self.port, "POST", "/advisories", token="feed-token", key=key,
            body={
                "advisory_id": advisory_id, "package": package, "ranges": ranges,
                "severity": severity, "likelihood": likelihood, "day": day,
            },
        )

    def scan(self, deployment_id, packages, day, key, token="scanner-token"):
        return api_call(
            self.port, "POST", f"/deployments/{deployment_id}/scans",
            token=token, key=key,
            body={"day": day, "packages": packages},
        )

    def change(self, deployment_id, day, key, token="ops-token", **fields):
        body = {"day": day}
        body.update(fields)
        return api_call(
            self.port, "POST", f"/deployments/{deployment_id}/changes",
            token=token, key=key, body=body,
        )

    def exploit(self, advisory_id, day, key):
        return api_call(
            self.port, "POST", f"/advisories/{advisory_id}/exploited",
            token="feed-token", key=key, body={"day": day},
        )

    def get_deployment(self, deployment_id, token):
        return api_call(self.port, "GET", f"/deployments/{deployment_id}", token=token)

    def get_exposures(self, token="ops-token", query=""):
        suffix = f"?{query}" if query else ""
        return api_call(self.port, "GET", f"/exposures{suffix}", token=token)

    def exposure_pairs(self, token="ops-token", query=""):
        status, payload = self.get_exposures(token, query)
        self.assertEqual(status, 200, payload)
        doc = json.loads(payload)
        return [(e["deployment_id"], e["advisory_id"]) for e in doc["exposures"]]

    def setup_release_scan(self, deployment_id, package="p", version="1.0.0", day=0, key_prefix="s"):
        st, payload = self.release(package, version, day, f"rel-{key_prefix}-{package}-{version}")
        self.assertEqual(st, 201, payload)
        st, payload = self.scan(
            deployment_id, [{"package": package, "version": version}], day, f"scan-{key_prefix}-{deployment_id}"
        )
        self.assertEqual(st, 200, payload)


class ExposureLifecycleTests(W3Base):
    def test_fix_by_thresholds_overdue_and_exploited(self):
        self.assertEqual(self.release("p", "1.0.0", 0, "rel-p")[0], 201)
        st, payload = self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "scan-d1")
        self.assertEqual(st, 200, payload)
        severities = [("A90", 90, 7), ("A89", 89, 30), ("A70", 70, 30),
                      ("A69", 69, 90), ("A40", 40, 90), ("A39", 39, 180)]
        for adv_id, sev, offset in severities:
            st, payload = self.advisory(
                adv_id, "p", [{"introduced": "1.0.0", "fixed": None}], sev, 100, 0, f"adv-{adv_id}"
            )
            self.assertEqual(st, 201, payload)
        st, payload = self.get_exposures()
        self.assertEqual(st, 200, payload)
        doc = json.loads(payload)
        self.assertFalse(doc["has_more"])
        self.assertEqual(len(doc["exposures"]), 6)
        by_adv = {e["advisory_id"]: e for e in doc["exposures"]}
        for adv_id, sev, offset in severities:
            view = by_adv[adv_id]
            self.assertEqual(set(view.keys()), {
                "deployment_id", "advisory_id", "ecosystem", "package", "version",
                "via", "opened_day", "fix_by", "exploited", "overdue",
                "accepted_until",
            })
            self.assertEqual(view["deployment_id"], "d1")
            self.assertEqual(view["package"], "p")
            self.assertEqual(view["version"], "1.0.0")
            self.assertEqual(view["opened_day"], 0)
            self.assertEqual(view["fix_by"], offset)
            self.assertIs(view["exploited"], False)
            self.assertIs(view["overdue"], False)
        # Overdue is strict: highest_day == fix_by is not overdue.
        st, payload = self.exploit("A90", 7, "exp-A90")
        self.assertEqual(st, 200, payload)
        doc = json.loads(self.get_exposures()[1])
        by_adv = {e["advisory_id"]: e for e in doc["exposures"]}
        self.assertIs(by_adv["A90"]["exploited"], True)
        self.assertIs(by_adv["A90"]["overdue"], False)
        self.assertIs(by_adv["A89"]["exploited"], False)
        # Raise highest day above 7 without touching exposures.
        self.assertEqual(self.release("z", "1.0.0", 8, "rel-z")[0], 201)
        doc = json.loads(self.get_exposures()[1])
        by_adv = {e["advisory_id"]: e for e in doc["exposures"]}
        self.assertIs(by_adv["A90"]["overdue"], True)
        self.assertIs(by_adv["A89"]["overdue"], False)
        # Exploited flag doesn't open/close exposures.
        self.assertEqual(self.exploit("A39", 9, "exp-A39")[0], 200)
        doc = json.loads(self.get_exposures()[1])
        self.assertEqual(len(doc["exposures"]), 6)
        by_adv = {e["advisory_id"]: e for e in doc["exposures"]}
        self.assertIs(by_adv["A39"]["exploited"], True)
        self.assertEqual(by_adv["A39"]["fix_by"], 180)

    def test_range_boundaries_null_bounds_and_numeric_versions(self):
        for ver, day in [("1.9.0", 0), ("1.10.0", 0), ("1.0.0", 0), ("2.0.0", 0)]:
            self.assertEqual(self.release("p", ver, day, f"rel-{ver}")[0], 201)
        self.assertEqual(self.scan(
            "d1", [{"package": "p", "version": "1.9.0"}], 0, "scan-d1"
        )[0], 200)
        self.assertEqual(self.scan(
            "d2", [{"package": "p", "version": "1.10.0"}], 0, "scan-d2"
        )[0], 200)
        # Numeric compare: 1.9.0 is inside [1.9.0, 1.10.0); 1.10.0 is outside.
        self.assertEqual(self.advisory(
            "Anum", "p", [{"introduced": "1.9.0", "fixed": "1.10.0"}], 50, 1, 0, "adv-num"
        )[0], 201)
        self.assertEqual(self.exposure_pairs(), [("d1", "Anum")])
        # introduced null, fixed exclusive.
        self.assertEqual(self.advisory(
            "Anull", "p", [{"introduced": None, "fixed": "1.10.0"}], 50, 1, 0, "adv-anull"
        )[0], 201)
        self.assertEqual(self.exposure_pairs(), [("d1", "Anull"), ("d1", "Anum")])
        # introduced inclusive, fixed null.
        self.assertEqual(self.advisory(
            "Afixednull", "p", [{"introduced": "1.10.0", "fixed": None}], 50, 1, 0, "adv-afixednull"
        )[0], 201)
        self.assertEqual(
            self.exposure_pairs(),
            [("d1", "Anull"), ("d1", "Anum"), ("d2", "Afixednull")],
        )
        # both null matches all.
        self.assertEqual(self.advisory(
            "Aall", "p", [{"introduced": None, "fixed": None}], 50, 1, 0, "adv-aall"
        )[0], 201)
        self.assertEqual(
            self.exposure_pairs(),
            [
                ("d1", "Aall"), ("d1", "Anull"), ("d1", "Anum"),
                ("d2", "Aall"), ("d2", "Afixednull"),
            ],
        )
        # Package without releases/publication before scans opens nothing.
        self.assertEqual(self.advisory(
            "Anopkg", "nopkg", [{"introduced": None, "fixed": None}], 99, 1, 0, "adv-nopkg"
        )[0], 201)
        self.assertEqual(self.exposure_pairs(), [
            ("d1", "Aall"), ("d1", "Anull"), ("d1", "Anum"),
            ("d2", "Aall"), ("d2", "Afixednull"),
        ])

    def test_publication_opens_for_all_matching_deployments_at_publish_day(self):
        self.release("p", "1.0.0", 0, "rel-p")
        self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "scan-d1")
        self.scan("d2", [{"package": "p", "version": "1.0.0"}], 0, "scan-d2")
        # Publish at day 5: both d1 and d2 open with opened_day 5.
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 10, 5, "adv-A1"
        )[0], 201)
        status, payload = self.get_exposures()
        self.assertEqual(status, 200)
        doc = json.loads(payload)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in doc["exposures"]],
            [("d1", "A1", 5, 35), ("d2", "A1", 5, 35)],
        )
        # Publishing before scans opens nothing; later scan opens at scan day.
        st, payload = api_call(
            self.port, "POST", "/_test/reset", token=None, body=reset_body(
                deployments=[
                    {"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [0]},
                ]
            )
        )
        # reset is unauthenticated; direct call above included token None but reset needs no token
        self.assertEqual(st, 204, payload)
        self.release("q", "1.0.0", 0, "rel-q")
        self.advisory("Q1", "q", [{"introduced": None, "fixed": None}], 90, 1, 5, "adv-q1")
        self.assertEqual(self.exposure_pairs(), [])
        self.scan("d3", [{"package": "q", "version": "1.0.0"}], 6, "scan-d3")
        status, payload = self.get_exposures()
        doc = json.loads(payload)
        self.assertEqual(len(doc["exposures"]), 1)
        self.assertEqual(doc["exposures"][0]["opened_day"], 6)
        self.assertEqual(doc["exposures"][0]["fix_by"], 13)

    def test_scan_replacement_close_reopen_and_version_update(self):
        for ver in ["1.0.0", "1.1.0", "1.2.0"]:
            self.assertEqual(self.release("p", ver, 0, f"rel-{ver}")[0], 201)
        self.assertEqual(self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 50, 10, 0, "adv-A1"
        )[0], 201)
        # Open on first scan.
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 1, "s1")[0], 200)
        status, payload = self.get_exposures()
        exp = json.loads(payload)["exposures"][0]
        self.assertEqual((exp["opened_day"], exp["fix_by"], exp["version"]), (1, 91, "1.0.0"))
        # Still holding with a different version: keep opened_day/fix_by, update version.
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.1.0"}], 2, "s2")[0], 200)
        exp = json.loads(self.get_exposures()[1])["exposures"][0]
        self.assertEqual((exp["opened_day"], exp["fix_by"], exp["version"]), (1, 91, "1.1.0"))
        # Fixed version closes exposure.
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.2.0"}], 3, "s3")[0], 200)
        self.assertEqual(self.exposure_pairs(), [])
        # Re-add old vulnerable version: new exposure with new opened_day/fix_by.
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.1.0"}], 4, "s4")[0], 200)
        exp = json.loads(self.get_exposures()[1])["exposures"][0]
        self.assertEqual((exp["opened_day"], exp["fix_by"], exp["version"]), (4, 94, "1.1.0"))
        # Empty scan closes all and records last_scan_day with empty packages.
        status, payload = self.scan("d1", [], 5, "s5")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["deployment"]["packages"], [])
        self.assertEqual(json.loads(payload)["deployment"]["last_scan_day"], 5)
        self.assertEqual(self.exposure_pairs(), [])
        # Multiple advisories on same package open/close together.
        self.assertEqual(self.advisory(
            "A2", "p", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80, 10, 5, "adv-A2"
        )[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.0.0"}], 6, "s6")[0], 200)
        self.assertEqual(self.exposure_pairs(), [("d1", "A1"), ("d1", "A2")])
        self.assertEqual(self.scan("d1", [{"package": "p", "version": "1.2.0"}], 7, "s7")[0], 200)
        self.assertEqual(self.exposure_pairs(), [])


class ScanEndpointTests(W3Base):
    def test_scan_auth_path_and_body_validation(self):
        # Auth errors.
        for token in [None, "unknown", "feed-token", "ops-token", "team-token-1"]:
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/scans", token=token, key="k",
                body={"day": 0, "packages": []},
            )
            if token is None or token == "unknown":
                self.assert_error(st, payload, 401, "unauthenticated")
            else:
                self.assert_error(st, payload, 403, "forbidden")
        # Path id invalid / unknown; path checked before body/key/stale.
        st, payload = api_call(
            self.port, "POST", "/deployments/bad%20id/scans", token="scanner-token",
            key="k", raw_body=b"{bad",
        )
        self.assert_422(st, payload)
        st, payload = api_call(
            self.port, "POST", "/deployments/" + "x" * 65 + "/scans",
            token="scanner-token", body={"day": 0, "packages": []},
        )
        self.assert_422(st, payload)
        st, payload = api_call(
            self.port, "POST", "/deployments/missing/scans", token="scanner-token",
            key="k", raw_body=b"{bad",
        )
        self.assert_error(st, payload, 404, "not_found")
        # Advance highest day to 5 so missing key vs stale ordering is meaningful.
        self.assertEqual(self.release("p", "1.0.0", 5, "rel-p")[0], 201)
        baseline = self.export_raw()
        bad_bodies = [
            {}, [], {"day": 5}, {"packages": []},
            {"day": 5, "packages": [], "extra": 1},
            {"day": -1, "packages": []},
            {"day": True, "packages": []},
            {"day": 5.0, "packages": []},
            {"day": "5", "packages": []},
            {"day": 5, "packages": "x"},
            {"day": 5, "packages": [{"package": "p"}]},
            {"day": 5, "packages": [{"package": "p", "version": "1.0.0", "x": 1}]},
            {"day": 5, "packages": [{"package": "Bad", "version": "1.0.0"}]},
            {"day": 5, "packages": [{"package": "p", "version": "1.0"}]},
            {"day": 5, "packages": [{"package": "p", "version": "1.0.0"},
                                     {"package": "p", "version": "1.0.1"}]},
        ]
        for index, body in enumerate(bad_bodies):
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/scans", token="scanner-token",
                key=f"bad-{index}", body=body,
            )
            self.assert_422(st, payload)
        for raw in [b"", b"{", b"[]", b"null"]:
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/scans", token="scanner-token",
                key="raw-bad", raw_body=raw,
            )
            self.assert_422(st, payload)
        # Missing/invalid keys 422 before stale (body day 0 < highest 5).
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            body={"day": 0, "packages": []},
        )
        self.assert_422(st, payload)
        for key in ["", "k" * 201]:
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/scans", token="scanner-token",
                key=key, body={"day": 0, "packages": []},
            )
            self.assert_422(st, payload)
        self.assertEqual(self.export_raw(), baseline)
        # Non-scanner tokens are 403 before path validation.
        st, payload = api_call(
            self.port, "POST", "/deployments/bad%20id/scans", token="ops-token",
            body={"day": 0, "packages": []},
        )
        self.assert_error(st, payload, 403, "forbidden")

    def test_scan_unknown_release_and_idempotency_rotation(self):
        # Unreleased scan at day 5 -> 409 unknown_release, stored refusal.
        body = {"day": 5, "packages": [{"package": "x", "version": "1.0.0"}]}
        st, first = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="unk-key", body=body,
        )
        self.assert_error(st, first, 409, "unknown_release")
        self.assertEqual(self.export()["state"]["highest_day"], 0)
        # Release x later; retry same key/body replays original refusal before stale.
        self.assertEqual(self.release("x", "1.0.0", 6, "rel-x")[0], 201)
        st, replay = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="unk-key", body=body,
        )
        self.assertEqual(st, 409)
        self.assertEqual(replay, first)
        self.assertEqual(self.export()["state"]["scans"], [])
        # Stage 4: day 5 is within the 14-day late window, but x 1.0.0 was not
        # released yet on day 5, so the scan is still unknown_release.
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="unk-key2", body={"day": 5, "packages": [{"package": "x", "version": "1.0.0"}]},
        )
        self.assert_error(st, payload, 409, "unknown_release")
        # Same body at day 6 succeeds.
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="unk-key3", body={"day": 6, "packages": [{"package": "x", "version": "1.0.0"}]},
        )
        self.assertEqual(st, 200, payload)
        # Success packages sorted and scan history recorded.
        for pkg in ["z", "a0", "m-1", "a"]:
            self.assertEqual(self.release(pkg, "1.0.0", 6, f"rel-multi-{pkg}")[0], 201)
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="multi", body={"day": 6, "packages": [
                {"package": "z", "version": "1.0.0"},
                {"package": "a0", "version": "1.0.0"},
                {"package": "m-1", "version": "1.0.0"},
                {"package": "a", "version": "1.0.0"},
            ]},
        )
        self.assertEqual(st, 200, payload)
        self.assertEqual(
            [p["package"] for p in json.loads(payload)["deployment"]["packages"]],
            ["a", "a0", "m-1", "z"],
        )
        doc = self.export()
        self.assertEqual(doc["state"]["deployments"]["d1"]["packages"], [
            {"ecosystem": "plain", "package": "a", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "a0", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "m-1", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "z", "version": "1.0.0"},
        ])
        self.assertEqual(doc["state"]["scans"][-1]["source"], "direct")
        # Idempotency: replay exact bytes, semantic equal body, reuse.
        scan_body = {"day": 6, "packages": [{"package": "x", "version": "1.0.0"}]}
        st, first = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="idem", body=scan_body,
        )
        self.assertEqual(st, 200, first)
        st, replay = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="idem", raw_body=b'{ "packages": [ { "version": "1.0.0" , "package": "x" } ] , "day": 6 }',
        )
        self.assertEqual(st, 200)
        self.assertEqual(replay, first)
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="idem", body={"day": 6, "packages": [{"package": "x", "version": "2.0.0"}]},
        )
        self.assert_error(st, payload, 409, "idempotency_key_reuse")
        # Scanner token rotation keeps scanner idempotency keys.
        st, payload = api_call(
            self.port, "POST", "/tokens", token="ops-token", key="rot-scanner",
            body={"role": "scanner", "token": "scanner-new", "day": 7},
        )
        self.assertEqual(st, 200, payload)
        st, old = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-token",
            key="idem", body=scan_body,
        )
        self.assert_error(st, old, 401, "unauthenticated")
        st, replay = api_call(
            self.port, "POST", "/deployments/d1/scans", token="scanner-new",
            key="idem", body=scan_body,
        )
        self.assertEqual(st, 200, replay)
        self.assertEqual(replay, first)
        # Same key on a different deployment path is reuse.
        st, payload = api_call(
            self.port, "POST", "/deployments/d2/scans", token="scanner-new",
            key="idem", body=scan_body,
        )
        self.assert_error(st, payload, 409, "idempotency_key_reuse")
        # Valid export containing a refusal that later became released/older-than-highest
        # must still roundtrip and replay.
        doc = self.export()
        fresh = self.start_server()
        st, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(fresh), doc)
        st, payload = api_call(
            fresh.port, "POST", "/deployments/d1/scans", token="scanner-new",
            key="unk-key", body={"day": 5, "packages": [{"package": "x", "version": "1.0.0"}]},
        )
        self.assert_error(st, payload, 409, "unknown_release")
        st, payload = api_call(
            fresh.port, "GET", "/deployments/d1", token="team-token-1"
        )
        self.assertEqual(st, 200)


class DeploymentAndChangeTests(W3Base):
    def test_get_deployment_auth_scoping_and_values(self):
        st, payload = self.get_deployment("d1", None)
        self.assert_error(st, payload, 401, "unauthenticated")
        st, payload = self.get_deployment("d1", "feed-token")
        self.assert_error(st, payload, 403, "forbidden")
        st, payload = self.get_deployment("d1", "scanner-token")
        self.assert_error(st, payload, 403, "forbidden")
        st, payload = self.get_deployment("d1", "team-token-1")
        self.assertEqual(st, 200, payload)
        self.assertEqual(json.loads(payload), {"deployment": {
            "deployment_id": "d1", "team_id": "t1", "criticality": 3,
            "windows": [0, 3], "packages": [], "last_scan_day": None,
        }})
        st, payload = self.get_deployment("d1", "ops-token")
        self.assertEqual(st, 200, payload)
        st, payload = self.get_deployment("d1", "team-token-2")
        self.assert_error(st, payload, 404, "not_found")
        st, payload = self.get_deployment("bad%20id", "ops-token")
        self.assert_422(st, payload)
        st, payload = self.get_deployment("missing", "ops-token")
        self.assert_error(st, payload, 404, "not_found")
        st, payload = self.get_deployment("bad%20id", "team-token-1")
        self.assert_422(st, payload)
        st, payload = self.get_deployment("bad%20id", "feed-token")
        self.assert_error(st, payload, 403, "forbidden")
        # Change then GET reflects values, with windows order preserved.
        self.assertEqual(self.change("d1", 2, "c1", criticality=5, windows=[6, 1, 3])[0], 200)
        st, payload = self.get_deployment("d1", "team-token-1")
        view = json.loads(payload)["deployment"]
        self.assertEqual(view["criticality"], 5)
        self.assertEqual(view["windows"], [6, 1, 3])
        # GET does not change highest day or journal.
        self.assertEqual(self.export()["state"]["highest_day"], 2)

    def test_change_validation_order_idempotency_and_exposure_stability(self):
        # Auth/403.
        for token, expected in [(None, 401), ("feed-token", 403), ("scanner-token", 403),
                                ("team-token-1", 403)]:
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/changes", token=token, key="k",
                body={"day": 0, "criticality": 4},
            )
            if expected == 401:
                self.assert_error(st, payload, 401, "unauthenticated")
            else:
                self.assert_error(st, payload, 403, "forbidden")
        st, payload = api_call(
            self.port, "POST", "/deployments/bad%20id/changes", token="ops-token",
            key="k", raw_body=b"{bad",
        )
        self.assert_422(st, payload)
        st, payload = api_call(
            self.port, "POST", "/deployments/missing/changes", token="ops-token",
            key="k", raw_body=b"{bad",
        )
        self.assert_error(st, payload, 404, "not_found")
        self.assertEqual(self.release("p", "1.0.0", 5, "rel-p")[0], 201)
        baseline = self.export_raw()
        bad_bodies = [
            {}, [], {"day": 5}, {"criticality": 4},
            {"day": 5, "criticality": 4, "extra": 1},
            {"day": -1, "criticality": 4},
            {"day": True, "criticality": 4},
            {"day": 5, "criticality": 0},
            {"day": 5, "criticality": 6},
            {"day": 5, "criticality": True},
            {"day": 5, "criticality": 4.0},
            {"day": 5, "criticality": "4"},
            {"day": 5, "windows": []},
            {"day": 5, "windows": [1, 1]},
            {"day": 5, "windows": [-1]},
            {"day": 5, "windows": [7]},
            {"day": 5, "windows": [True]},
            {"day": 5, "windows": "0"},
        ]
        for index, body in enumerate(bad_bodies):
            st, payload = api_call(
                self.port, "POST", "/deployments/d1/changes", token="ops-token",
                key=f"bad-{index}", body=body,
            )
            self.assert_422(st, payload)
        # Missing key with stale day -> 422 before stale.
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            body={"day": 0, "criticality": 4},
        )
        self.assert_422(st, payload)
        self.assertEqual(self.export_raw(), baseline)

        # Create an exposure to prove a change does not move opened_day/fix_by.
        st, payload = self.scan("d1", [{"package": "p", "version": "1.0.0"}], 5, "scan-d1")
        self.assertEqual(st, 200, payload)
        st, payload = self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 1, 5, "adv-A1"
        )
        self.assertEqual(st, 201, payload)
        exp_before = json.loads(self.get_exposures()[1])["exposures"][0]
        # Two changes update fields; opened_day/fix_by unchanged.
        st, payload = self.change("d1", 6, "c1", criticality=5)
        self.assertEqual(st, 200, payload)
        view = json.loads(payload)["deployment"]
        self.assertEqual(view["criticality"], 5)
        self.assertEqual(view["windows"], [0, 3])
        st, payload = self.change("d1", 7, "c2", windows=[4, 2])
        self.assertEqual(st, 200, payload)
        view = json.loads(payload)["deployment"]
        self.assertEqual(view["criticality"], 5)
        self.assertEqual(view["windows"], [4, 2])
        st, payload = self.change("d1", 8, "c3", criticality=2, windows=[0])
        self.assertEqual(st, 200, payload)
        exp_after = json.loads(self.get_exposures()[1])["exposures"][0]
        for field in ["opened_day", "fix_by", "version", "package"]:
            self.assertEqual(exp_before[field], exp_after[field])
        # Idempotency replay exact, reuse, stale refusal replay.
        change_body = {"day": 9, "criticality": 4}
        st, first = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            key="idem-c", body=change_body,
        )
        self.assertEqual(st, 200, first)
        st, replay = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            key="idem-c", body={"criticality": 4, "day": 9},
        )
        self.assertEqual(st, 200)
        self.assertEqual(replay, first)
        st, payload = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            key="idem-c", body={"day": 9, "criticality": 3},
        )
        self.assert_error(st, payload, 409, "idempotency_key_reuse")
        st, stale = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            key="stale-c", body={"day": 1, "criticality": 1},
        )
        self.assert_error(st, stale, 409, "stale_time")
        st, replay = api_call(
            self.port, "POST", "/deployments/d1/changes", token="ops-token",
            key="stale-c", body={"day": 1, "criticality": 1},
        )
        self.assertEqual(st, 409)
        self.assertEqual(replay, stale)
        # History records resulting values; days nondecreasing.
        doc = self.export()
        changes = doc["state"]["changes"]
        self.assertIsInstance(changes[-1].get("accept_seq"), int)
        self.assertEqual(
            {k: v for k, v in changes[-1].items() if k != "accept_seq"},
            {
                "deployment_id": "d1", "day": 9, "criticality": 4, "windows": [0],
                "previous_criticality": 2, "previous_windows": [0],
            },
        )
        self.assertEqual(doc["state"]["deployments"]["d1"]["criticality"], 4)
        self.assertEqual(doc["state"]["deployments"]["d1"]["windows"], [0])


class ExposuresQueryTests(W3Base):
    def setUp(self):
        super().setUp()
        # Custom layout for sorting/pagination: d1,d10,d2; A1,A10,A2.
        st, payload = api_call(
            self.port, "POST", "/_test/reset",
            body={
                "teams": [
                    {"team_id": "t1", "token": "team-token-1"},
                    {"team_id": "t2", "token": "team-token-2"},
                ],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                    {"deployment_id": "d10", "team_id": "t2", "criticality": 4, "windows": [1]},
                    {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [2]},
                    {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [3]},
                ],
                "feed_token": "feed-token", "scanner_token": "scanner-token",
                "ops_token": "ops-token",
            },
        )
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.release("p", "1.0.0", 0, "rel-p")[0], 201)
        for index, dep in enumerate(["d1", "d10", "d2"]):
            self.assertEqual(self.scan(
                dep, [{"package": "p", "version": "1.0.0"}], 0, f"scan-{dep}"
            )[0], 200)
        for index, adv_id in enumerate(["A1", "A10", "A2"]):
            self.assertEqual(self.advisory(
                adv_id, "p", [{"introduced": "1.0.0", "fixed": None}],
                50, 10, 0, f"adv-{adv_id}"
            )[0], 201)
        self.all_pairs = [
            (dep, adv)
            for dep in ["d1", "d10", "d2"]
            for adv in ["A1", "A10", "A2"]
        ]

    def test_auth_sorting_team_scoping_and_view_shape(self):
        st, payload = self.get_exposures(token=None)
        self.assert_error(st, payload, 401, "unauthenticated")
        for token in ["feed-token", "scanner-token"]:
            st, payload = self.get_exposures(token=token)
            self.assert_error(st, payload, 403, "forbidden")
        st, payload = self.get_exposures("ops-token")
        self.assertEqual(st, 200, payload)
        doc = json.loads(payload)
        self.assertFalse(doc["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in doc["exposures"]], self.all_pairs)
        view = doc["exposures"][0]
        self.assertEqual(set(view.keys()), {
            "deployment_id", "advisory_id", "ecosystem", "package", "version",
            "via", "opened_day", "fix_by", "exploited", "overdue",
            "accepted_until",
        })
        self.assertEqual(view["package"], "p")
        self.assertEqual(view["version"], "1.0.0")
        self.assertEqual(view["opened_day"], 0)
        self.assertEqual(view["fix_by"], 90)
        self.assertIs(view["exploited"], False)
        self.assertIs(view["overdue"], False)
        # Team scoping.
        self.assertEqual(
            self.exposure_pairs("team-token-1"),
            [(d, a) for d, a in self.all_pairs if d in ("d1", "d2")],
        )
        self.assertEqual(
            self.exposure_pairs("team-token-2"),
            [(d, a) for d, a in self.all_pairs if d == "d10"],
        )
        # Team with no exposures.
        st, payload = api_call(
            self.port, "POST", "/_test/reset",
            body=reset_body(
                deployments=[
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]},
                ],
            ),
        )
        self.assertEqual(st, 204)
        st, payload = self.get_exposures("team-token-2")
        self.assertEqual(json.loads(payload), {"exposures": [], "has_more": False})

    def test_pagination_cursor_and_limit(self):
        # Walk all pairs with limit 2.
        collected = []
        after = None
        seen_pages = 0
        while True:
            query = "limit=2"
            if after is not None:
                query += f"&after={after[0]}/{after[1]}"
            st, payload = self.get_exposures("ops-token", query)
            self.assertEqual(st, 200, payload)
            doc = json.loads(payload)
            collected.extend((e["deployment_id"], e["advisory_id"]) for e in doc["exposures"])
            seen_pages += 1
            if not doc["has_more"]:
                break
            last = doc["exposures"][-1]
            after = (last["deployment_id"], last["advisory_id"])
        self.assertEqual(collected, self.all_pairs)
        self.assertEqual(seen_pages, 5)
        # Exact cursor is exclusive.
        self.assertEqual(
            self.exposure_pairs("ops-token", "limit=2&after=d1/A10"),
            [("d1", "A2"), ("d10", "A1")],
        )
        # Nonexistent cursor pair works by grid order.
        self.assertEqual(
            self.exposure_pairs("ops-token", "after=d1/A15"),
            [("d1", "A2"), ("d10", "A1"), ("d10", "A10"), ("d10", "A2"),
             ("d2", "A1"), ("d2", "A10"), ("d2", "A2")],
        )
        self.assertEqual(self.exposure_pairs("ops-token", "after=zzz/zzz"), [])
        self.assertEqual(self.exposure_pairs("ops-token", "after=aaa/aaa"), self.all_pairs)
        # Team cursor ignores other-team visibility in ordering.
        self.assertEqual(
            self.exposure_pairs("team-token-1", "after=d10/A2"),
            [("d2", "A1"), ("d2", "A10"), ("d2", "A2")],
        )
        # Limit boundaries and default behavior.
        st, payload = self.get_exposures("ops-token", "limit=1")
        doc = json.loads(payload)
        self.assertEqual(len(doc["exposures"]), 1)
        self.assertTrue(doc["has_more"])
        st, payload = self.get_exposures("ops-token", "limit=500")
        doc = json.loads(payload)
        self.assertEqual(len(doc["exposures"]), 9)
        self.assertFalse(doc["has_more"])
        # Filtering and has_more.
        st, payload = self.get_exposures("ops-token", "deployment_id=d1&limit=2")
        doc = json.loads(payload)
        self.assertEqual([e["advisory_id"] for e in doc["exposures"]], ["A1", "A10"])
        self.assertTrue(doc["has_more"])
        self.assertEqual(
            self.exposure_pairs("team-token-1", "deployment_id=d1"),
            [("d1", "A1"), ("d1", "A10"), ("d1", "A2")],
        )
        self.assertEqual(
            self.exposure_pairs("team-token-2", "deployment_id=d10&after=d10/A1"),
            [("d10", "A10"), ("d10", "A2")],
        )
        # Filtering deployment_id for owner with no exposures.
        st, payload = self.get_exposures("team-token-1", "deployment_id=d3")
        self.assertEqual(json.loads(payload), {"exposures": [], "has_more": False})

    def test_query_validation_and_deployment_filter_404(self):
        bad_queries = [
            "unknown=1",
            "deployment_id=d1&deployment_id=d2",
            "limit=1&limit=2",
            "after=d1/A1&after=d1/A2",
            "deployment_id=bad%20id",
            "deployment_id=",
            "limit=0",
            "limit=501",
            "limit=-1",
            "limit=%2B1",
            "limit=1.5",
            "limit=abc",
            "limit=",
            "limit=01",
            "limit=" + "9" * 5000,
            "after=",
            "after=d1",
            "after=d1/",
            "after=/A1",
            "after=d1/A1/x",
            "after=bad%20id/A1",
            "after=d1/bad%20id",
        ]
        for query in bad_queries:
            st, payload = self.get_exposures("ops-token", query)
            self.assert_422(st, payload)
        # State checks for deployment_id filter after query validation.
        for token in ["ops-token", "team-token-1", "team-token-2"]:
            st, payload = self.get_exposures(token, "deployment_id=missing")
            self.assert_error(st, payload, 404, "not_found")
        st, payload = self.get_exposures("team-token-1", "deployment_id=d10")
        self.assert_error(st, payload, 404, "not_found")
        st, payload = self.get_exposures("team-token-2", "deployment_id=d1")
        self.assert_error(st, payload, 404, "not_found")
        # Invalid syntax is 422 before ownership/existence.
        st, payload = self.get_exposures("team-token-1", "deployment_id=bad%20id")
        self.assert_422(st, payload)
        # Filter map param keys in any order; blank query -> default.
        st, payload = self.get_exposures("ops-token", "after=d1/A1&limit=1&deployment_id=d1")
        self.assertEqual(st, 200)
        doc = json.loads(payload)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in doc["exposures"]],
                         [("d1", "A10")])
        st, payload = api_call(self.port, "GET", "/exposures?", token="ops-token")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(payload)["exposures"]), 9)


class PersistenceAndImportTests(W3Base):
    def build_populated(self, server=None):
        server = server or self.server
        port = server.port
        calls = []

        def c(method, path, token, key, body):
            st, payload = api_call(port, method, path, token=token, key=key, body=body)
            calls.append((method, path, token, key, body, st, payload))
            return st, payload

        assert api_call(port, "POST", "/_test/reset", body=reset_body())[0] == 204
        assert c("POST", "/tokens", "ops-token", "t1",
                 {"role": "scanner", "token": "scanner-new", "day": 1})[0] == 200
        assert c("POST", "/releases", "feed-token", "r1",
                 {"package": "p", "version": "1.0.0", "day": 2})[0] == 201
        assert c("POST", "/releases", "feed-token", "r2",
                 {"package": "p", "version": "1.1.0", "day": 2})[0] == 201
        assert c("POST", "/releases", "feed-token", "r3",
                 {"package": "q", "version": "1.0.0", "day": 2})[0] == 201
        assert c("POST", "/deployments/d1/scans", "scanner-new", "s1",
                 {"day": 3, "packages": [{"package": "p", "version": "1.0.0"},
                                          {"package": "q", "version": "1.0.0"}]})[0] == 200
        assert c("POST", "/advisories", "feed-token", "a1",
                 {"advisory_id": "A1", "package": "p",
                  "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                  "severity": 90, "likelihood": 100, "day": 4})[0] == 201
        assert c("POST", "/advisories", "feed-token", "a2",
                 {"advisory_id": "A2", "package": "q",
                  "ranges": [{"introduced": None, "fixed": None}],
                  "severity": 39, "likelihood": 0, "day": 4})[0] == 201
        assert c("POST", "/advisories/A1/exploited", "feed-token", "e1",
                 {"day": 5})[0] == 200
        assert c("POST", "/deployments/d1/changes", "ops-token", "c1",
                 {"day": 6, "criticality": 5, "windows": [1, 4]})[0] == 200
        assert c("POST", "/deployments/d1/scans", "scanner-new", "s2",
                 {"day": 7, "packages": [{"package": "p", "version": "1.1.0"}]})[0] == 200
        # Refusal records for scan and change.
        assert c("POST", "/deployments/d1/scans", "scanner-new", "s-unk",
                 {"day": 8, "packages": [{"package": "p", "version": "9.9.9"}]})[0] == 409
        assert c("POST", "/deployments/d1/changes", "ops-token", "c-stale",
                 {"day": 3, "criticality": 1})[0] == 409
        return calls

    def test_populated_roundtrip_restart_journal_and_replay(self):
        data_dir = os.path.join(self.tmp.name, "journal-durable")
        s1 = self.start_server(data_dir=data_dir)
        self.server = s1
        self.port = s1.port
        self.build_populated(s1)
        doc = self.export(s1)
        state = doc["state"]
        self.assertEqual(state["highest_day"], 7)
        self.assertEqual(len(state["scans"]), 2)
        self.assertEqual(set(state["exposures"].keys()), {"d1/A1"})
        self.assertEqual(state["exposures"]["d1/A1"]["version"], "1.1.0")
        self.assertEqual(state["exposures"]["d1/A1"]["opened_day"], 4)
        self.assertEqual(state["exposures"]["d1/A1"]["fix_by"], 11)
        # No full snapshot rewritten per mutation: snapshot still initial reset state,
        # while journal holds subsequent mutations.
        with open(os.path.join(data_dir, "journal.log"), "rb") as handle:
            journal_before = handle.read()
        self.assertGreater(len(journal_before), 0)
        # SIGKILL and restart: journal replay restores exact export.
        s1.kill(9)
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        st, payload = api_call(s2.port, "GET", "/exposures", token="ops-token")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(payload)["exposures"]), 1)
        # Replay success scan key after restart (old day 7, now stale but replay first).
        st, payload = api_call(
            s2.port, "POST", "/deployments/d1/scans", token="scanner-new", key="s2",
            body={"day": 7, "packages": [{"package": "p", "version": "1.1.0"}]},
        )
        self.assertEqual(st, 200, payload)
        self.assertEqual(self.export(s2), doc)
        # Replay refusal after restart.
        st, payload = api_call(
            s2.port, "POST", "/deployments/d1/changes", token="ops-token", key="c-stale",
            body={"day": 3, "criticality": 1},
        )
        self.assert_error(st, payload, 409, "stale_time")
        # Old scanner token unknown; rotated token works.
        st, payload = api_call(
            s2.port, "POST", "/deployments/d1/scans", token="scanner-token", key="after-old",
            body={"day": 9, "packages": []},
        )
        self.assert_error(st, payload, 401, "unauthenticated")
        st, payload = api_call(
            s2.port, "POST", "/deployments/d1/scans", token="scanner-new", key="after-new",
            body={"day": 9, "packages": []},
        )
        self.assertEqual(st, 200, payload)
        # Historical scanner token remains taken.
        st, payload = api_call(
            s2.port, "POST", "/tokens", token="ops-token", key="taken-hist",
            body={"role": "scanner", "token": "scanner-token", "day": 10},
        )
        self.assert_error(st, payload, 409, "token_taken")

    def test_partial_trailing_journal_and_reset_truncation(self):
        data_dir = os.path.join(self.tmp.name, "partial-journal")
        s1 = self.start_server(data_dir=data_dir)
        self.server = s1
        self.port = s1.port
        self.build_populated(s1)
        doc = self.export(s1)
        s1.kill(9)
        journal_path = os.path.join(data_dir, "journal.log")
        with open(journal_path, "ab") as handle:
            handle.write(b'{"seq":9999,"generation":"torn","ops":[{"op":"set"')
        s2 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s2), doc)
        # Journal cleanup left only complete records; a new mutation + restart works.
        st, payload = api_call(
            s2.port, "POST", "/deployments/d1/scans", token="scanner-new", key="post-torn",
            body={"day": 9, "packages": [{"package": "q", "version": "1.0.0"}]},
        )
        self.assertEqual(st, 200, payload)
        doc2 = self.export(s2)
        s2.kill(9)
        # Also append a complete newline-terminated corrupt trailing line.
        with open(journal_path, "ab") as handle:
            handle.write(b"not-json\n")
        s3 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s3), doc2)
        # Reset replaces snapshot and truncates journal.
        st, payload = api_call(
            s3.port, "POST", "/_test/reset",
            body=reset_body(teams=[{"team_id": "t9", "token": "team-reset"}],
                            deployments=[{"deployment_id": "d9", "team_id": "t9",
                                          "criticality": 1, "windows": [0]}],
                            feed_token="feed-reset", scanner_token="scanner-reset",
                            ops_token="ops-reset"),
        )
        self.assertEqual(st, 204, payload)
        state = self.export(s3)["state"]
        self.assertEqual(state["highest_day"], 0)
        self.assertEqual(state["scans"], [])
        self.assertEqual(state["changes"], [])
        self.assertEqual(state["exposures"], {})
        self.assertEqual(state["deployments"]["d9"]["packages"], [])
        self.assertEqual(state["deployments"]["d9"]["last_scan_day"], None)
        s3.kill(9)
        s4 = self.start_server(data_dir=data_dir)
        self.assertEqual(self.export(s4)["state"]["ops_token"], "ops-reset")
        self.assertEqual(self.export(s4)["state"]["exposures"], {})
        # Old tokens and old keys are gone after reset.
        st, payload = api_call(
            s4.port, "POST", "/deployments/d9/scans", token="scanner-new", key="s2",
            body={"day": 0, "packages": []},
        )
        self.assert_error(st, payload, 401, "unauthenticated")

    def test_populated_import_and_replays(self):
        self.build_populated()
        doc = self.export()
        fresh = self.start_server()
        st, payload = api_call(fresh.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(fresh), doc)
        st, payload = api_call(fresh.port, "GET", "/exposures", token="ops-token")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(payload)["exposures"]), 1)
        st, payload = api_call(
            fresh.port, "POST", "/deployments/d1/scans", token="scanner-new", key="s2",
            body={"day": 7, "packages": [{"package": "p", "version": "1.1.0"}]},
        )
        self.assertEqual(st, 200, payload)
        st, payload = api_call(
            fresh.port, "POST", "/deployments/d1/changes", token="ops-token", key="c1",
            body={"day": 6, "criticality": 5, "windows": [1, 4]},
        )
        self.assertEqual(st, 200, payload)
        st, payload = api_call(
            fresh.port, "GET", "/deployments/d1", token="team-token-1"
        )
        self.assertEqual(st, 200)
        view = json.loads(payload)["deployment"]
        self.assertEqual(view["packages"], [{"ecosystem": "plain", "package": "p", "version": "1.1.0"}])
        self.assertEqual(view["last_scan_day"], 7)
        self.assertEqual(view["criticality"], 5)
        self.assertEqual(view["windows"], [1, 4])
        # Stage 4: a day-6 scan is within the 14-day late window after import;
        # it is accepted late without displacing the later day-7 scan.
        st, payload = api_call(
            fresh.port, "POST", "/deployments/d1/scans", token="scanner-new", key="stale-post-import",
            body={"day": 6, "packages": []},
        )
        self.assertEqual(st, 200, payload)
        late_view = json.loads(payload)["deployment"]
        self.assertEqual(late_view["last_scan_day"], 7)
        self.assertEqual(
            late_view["packages"],
            [{"ecosystem": "plain", "package": "p", "version": "1.1.0"}],
        )

    def test_forged_imports_rejected_atomically(self):
        self.build_populated()
        doc = self.export()
        target = self.start_server()
        st, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        baseline = self.export_raw(target)
        state0 = doc["state"]

        forgeries = []

        def forge(fn):
            state = copy.deepcopy(state0)
            fn(state)
            forgeries.append(recompute_checksum(state))

        # Highest day not tied to recorded scan/change days.
        forge(lambda s: s.__setitem__("highest_day", s["highest_day"] + 1))
        forge(lambda s: s.__setitem__("highest_day", s["highest_day"] - 1))
        # Deployments / scans invariants.
        forge(lambda s: s["deployments"]["d1"].__setitem__(
            "packages", [{"package": "q", "version": "1.0.0"},
                         {"package": "p", "version": "1.1.0"}]))
        forge(lambda s: s["deployments"]["d1"].__setitem__("last_scan_day", 8))
        forge(lambda s: s["deployments"]["d1"].__setitem__("last_scan_day", None))
        forge(lambda s: s["deployments"]["d1"]["packages"][0].__setitem__("version", "9.9.9"))
        forge(lambda s: s["deployments"]["d1"].__setitem__(
            "packages", [{"package": "p", "version": "1.1.0"},
                         {"package": "p", "version": "1.0.0"}]))
        forge(lambda s: s["deployments"]["d1"]["packages"].append(
            {"package": "p", "version": "1.1.0"}))
        forge(lambda s: s["scans"].pop())
        forge(lambda s: s["scans"].append({
            "deployment_id": "missing", "day": 8, "packages": [], "source": "direct"}))
        forge(lambda s: s["scans"].append({
            "deployment_id": "d1", "day": 7, "packages": [], "source": "other"}))
        forge(lambda s: s["scans"][0]["packages"].reverse())
        forge(lambda s: s["scans"][0].__setitem__("day", 9))
        forge(lambda s: s["scans"][0].__setitem__("source", "plan"))
        forge(lambda s: s["scans"].insert(0, {
            "deployment_id": "d2", "day": 9, "packages": [], "source": "direct"}))
        forge(lambda s: [
            item.__setitem__("event_seq", item["event_seq"] + 10)
            for item in s["scans"] + list(s["advisories"].values())
        ])
        forge(lambda s: s["advisories"]["A2"].__setitem__(
            "event_seq", s["advisories"]["A1"]["event_seq"]))
        # Changes invariants.
        forge(lambda s: s["changes"].append({
            "deployment_id": "d1", "day": 6, "criticality": 1, "windows": [0],
            "previous_criticality": 5, "previous_windows": [1, 4]}))
        forge(lambda s: s["changes"][0].__setitem__("criticality", 2))
        forge(lambda s: s["changes"][0].__setitem__("deployment_id", "missing"))
        forge(lambda s: s["changes"].append({
            "deployment_id": "d2", "day": 5, "criticality": 2, "windows": [0],
            "previous_criticality": 5, "previous_windows": [6]}))
        forge(lambda s: s["changes"].append({
            "deployment_id": "d2", "day": 8, "criticality": 2, "windows": [0],
            "previous_criticality": 5, "previous_windows": [6]}))
        # Exposures invariants.
        forge(lambda s: s["exposures"].pop("d1/A1"))
        forge(lambda s: s["exposures"].__setitem__(
            "d2/A1", {"deployment_id": "d2", "advisory_id": "A1",
                      "opened_day": 4, "fix_by": 11, "version": "1.0.0"}))
        forge(lambda s: s["exposures"]["d1/A1"].__setitem__("fix_by", 12))
        forge(lambda s: s["exposures"]["d1/A1"].__setitem__("opened_day", 3))
        # In-bounds and offset-consistent, but wrong relative to publication/scan history.
        forge(lambda s: s["exposures"]["d1/A1"].update({"opened_day": 5, "fix_by": 12}))
        forge(lambda s: s["exposures"]["d1/A1"].update({"opened_day": 4, "fix_by": 11, "version": "1.0.0"}))
        forge(lambda s: s["exposures"]["d1/A1"].__setitem__("version", "1.0.0"))
        forge(lambda s: s["exposures"]["d1/A1"].__setitem__("deployment_id", "d2"))
        forge(lambda s: s["exposures"]["d1/A1"].__setitem__("extra", 1))
        forge(lambda s: s["exposures"].__setitem__(
            "d1/A2", {"deployment_id": "d1", "advisory_id": "A2",
                      "opened_day": 9, "fix_by": 189, "version": "1.0.0"}))
        # Idempotency scan/change invariants.
        forge(lambda s: s["idempotency"]["scanner"]["s1"]["response_body"]["deployment"].__setitem__(
            "packages", []))
        forge(lambda s: s["idempotency"]["scanner"]["s1"]["response_body"]["deployment"].__setitem__(
            "criticality", 4))
        forge(lambda s: s["idempotency"]["scanner"].pop("s1"))
        forge(lambda s: s["idempotency"]["scanner"].__setitem__(
            "s1-copy", copy.deepcopy(s["idempotency"]["scanner"]["s1"])))
        forge(lambda s: s["idempotency"]["ops"]["c1"]["response_body"]["deployment"].__setitem__(
            "criticality", 1))
        forge(lambda s: s["idempotency"]["scanner"]["s2"]["response_body"]["deployment"].__setitem__(
            "criticality", 4))
        forge(lambda s: s["idempotency"]["ops"]["c1"]["response_body"]["deployment"].__setitem__(
            "packages", [{"package": "p", "version": "1.0.0"}]))
        forge(lambda s: s["idempotency"]["ops"].pop("c1"))
        forge(lambda s: s["idempotency"]["scanner"]["s-unk"]["response_body"]["error"].__setitem__(
            "code", "already_released"))
        # unknown_release refusal must name an unreleased (at refusal) pair and satisfy day >= highest_before.
        forge(lambda s: s["idempotency"]["scanner"]["s-unk"]["request_body"].__setitem__(
            "packages", [{"package": "p", "version": "1.1.0"}]))
        forge(lambda s: s["idempotency"]["scanner"]["s-unk"]["request_body"].__setitem__("day", 1))
        forge(lambda s: s["idempotency"]["scanner"]["s-unk"]["unreleased_pairs"][0].__setitem__(
            "version", "1.1.0"))
        # Change success request must reflect provided/omitted fields against the response/history.
        forge(lambda s: s["idempotency"]["ops"]["c1"]["request_body"].__setitem__(
            "criticality", 4))
        forge(lambda s: s["idempotency"]["ops"]["c1"]["request_body"].pop("criticality"))
        forge(lambda s: s["idempotency"]["ops"]["c1"]["request_body"].__setitem__(
            "windows", [4, 1]))
        forge(lambda s: s["idempotency"]["ops"]["c-stale"]["request_body"].__setitem__("day", 8))
        forge(lambda s: s["idempotency"]["scanner"]["s2"].__setitem__("path", "/bad"))
        # Move a scanner success record under feed scope is invalid.
        forge(lambda s: s["idempotency"].setdefault("feed", {}).__setitem__(
            "moved", s["idempotency"]["scanner"]["s2"]))

        for index, bad in enumerate(forgeries):
            st, payload = api_call(target.port, "POST", "/_test/import", body=bad)
            self.assert_422(st, payload)
            self.assertEqual(self.export_raw(target), baseline, f"forgery {index}")

        # Valid document still imports and behaves.
        valid = self.start_server()
        st, payload = api_call(valid.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(valid), doc)

    def test_exposure_opened_day_tied_to_publication_scan_and_reopen_history(self):
        # Exact checker repro: published/scan day 2, change day 3 must not move opened_day.
        self.assertEqual(self.release("a", "1.0.0", 0, "rel-a")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "a", "version": "1.0.0"}], 2, "scan-a")[0], 200)
        self.assertEqual(self.advisory(
            "A", "a", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 75, 10, 2, "adv-A"
        )[0], 201)
        self.assertEqual(self.change("d1", 3, "chg-d1", criticality=4)[0], 200)
        doc = self.export()
        self.assertEqual(doc["state"]["exposures"]["d1/A"], {
            "deployment_id": "d1", "advisory_id": "A", "ecosystem": "plain",
            "opened_day": 2, "fix_by": 32, "version": "1.0.0",
            "via": ["a"],
        })
        target = self.start_server()
        baseline = self.export_raw(target)
        forged_state = copy.deepcopy(doc["state"])
        forged_state["exposures"]["d1/A"]["opened_day"] = 3
        forged_state["exposures"]["d1/A"]["fix_by"] = 33
        st, payload = api_call(target.port, "POST", "/_test/import",
                               body=recompute_checksum(forged_state))
        self.assert_422(st, payload)
        self.assertEqual(self.export_raw(target), baseline)

        # Close/reopen: current exposure opened at reopen scan day 3, not earlier day 1.
        self.assertEqual(self.release("a", "2.0.0", 4, "rel-a-fixed")[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "a", "version": "2.0.0"}], 4, "scan-close")[0], 200)
        self.assertEqual(self.exposure_pairs(), [])
        self.assertEqual(self.scan("d1", [{"package": "a", "version": "1.0.0"}], 5, "scan-reopen")[0], 200)
        doc2 = self.export()
        self.assertEqual(doc2["state"]["exposures"]["d1/A"]["opened_day"], 5)
        self.assertEqual(doc2["state"]["exposures"]["d1/A"]["fix_by"], 35)
        self.assertEqual(api_call(self.port, "POST", "/_test/import", body=doc2)[0], 204)
        target2 = self.start_server()
        st, payload = api_call(target2.port, "POST", "/_test/import", body=doc2)
        self.assertEqual(st, 204, payload)
        baseline2 = self.export_raw(target2)
        for opened, fix_by in [(2, 32), (4, 34), (6, 36)]:
            forged = copy.deepcopy(doc2["state"])
            forged["exposures"]["d1/A"]["opened_day"] = opened
            forged["exposures"]["d1/A"]["fix_by"] = fix_by
            st, payload = api_call(target2.port, "POST", "/_test/import",
                                   body=recompute_checksum(forged))
            self.assert_422(st, payload)
            self.assertEqual(self.export_raw(target2), baseline2)

    def test_50_concurrent_reads_and_mutations_smoke(self):
        self.release("p", "1.0.0", 0, "rel-p")
        self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "scan-d1")
        self.advisory("A1", "p", [{"introduced": "1.0.0", "fixed": None}], 50, 1, 0, "adv-A1")
        errors = []
        lock = threading.Lock()
        barrier = threading.Barrier(50)

        def worker(i):
            barrier.wait()
            try:
                if i % 5 == 0:
                    st, payload = self.change("d1", 0, f"cc-{i}", criticality=(i % 5) + 1)
                    if st != 200:
                        with lock:
                            errors.append(("change", i, st, payload))
                elif i % 5 == 1:
                    st, payload = self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, f"ss-{i}")
                    if st != 200:
                        with lock:
                            errors.append(("scan", i, st, payload))
                elif i % 5 == 2:
                    st, payload = self.get_exposures("ops-token")
                    if st != 200 or len(json.loads(payload)["exposures"]) != 1:
                        with lock:
                            errors.append(("exposures", i, st, payload))
                elif i % 5 == 3:
                    st, payload = self.get_deployment("d1", "team-token-1")
                    if st != 200:
                        with lock:
                            errors.append(("deployment", i, st, payload))
                else:
                    st, payload = raw_call(self.port, "GET", "/health")
                    if st != 200:
                        with lock:
                            errors.append(("health", i, st, payload))
            except Exception as exc:
                with lock:
                    errors.append(("exc", i, repr(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        doc = self.export()
        self.assertEqual(len(doc["state"]["exposures"]), 1)
        self.assertEqual(len(doc["state"]["deployments"]), 2)
        # State still validates and roundtrips.
        self.assertEqual(doc["state"]["highest_day"], 0)
        target = self.start_server()
        st, payload = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(st, 204, payload)
        self.assertEqual(self.export(target), doc)


if __name__ == "__main__":
    unittest.main()
