"""Stage 4 W6 tests: hardening, concurrency, durability, performance, delivery."""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.api import dispatch  # noqa: E402
from exposure.errors import ApiError  # noqa: E402
from exposure.jsonio import json_bytes  # noqa: E402
from exposure.state import StateStore  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def raw_http(port, method, path, body=None, token=None, key=None, headers=None, timeout=15):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = dict(headers or {})
    if token is not None:
        hdrs["Authorization"] = "Bearer " + token
    if key is not None:
        hdrs["Idempotency-Key"] = key
    if body is None:
        data = None
    elif isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    else:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    response = conn.getresponse()
    payload = response.read()
    status = response.status
    conn.close()
    return status, payload


class Server:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.port = free_port()
        env = os.environ.copy()
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = data_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "server.py"],
            cwd=STAGE,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.wait_health()

    def wait_health(self, timeout=20.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("server exited before health")
            try:
                status, _ = raw_http(self.port, "GET", "/health", timeout=1)
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.03)
        raise RuntimeError("server did not become healthy")

    def api(self, method, path, body=None, token=None, key=None, timeout=15):
        return raw_http(
            self.port, method, path, body=body, token=token, key=key, timeout=timeout
        )

    def json(self, method, path, body=None, token=None, key=None, expect=200, timeout=15):
        status, raw = self.api(method, path, body=body, token=token, key=key, timeout=timeout)
        if status != expect:
            raise AssertionError((method, path, status, raw[:300]))
        return json.loads(raw) if raw else None

    def kill(self, sig=signal.SIGKILL):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(timeout=10)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def reset_body():
    return {
        "teams": [
            {"team_id": "t1", "token": "team-token"},
            {"team_id": "t2", "token": "team2-token"},
        ],
        "deployments": [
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
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


def recompute(doc, state_obj):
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


class DeliveryTests(unittest.TestCase):
    def test_dockerfile_runmd_and_direct_run(self):
        with open(os.path.join(STAGE, "Dockerfile"), encoding="utf-8") as handle:
            dockerfile = handle.read()
        with open(os.path.join(STAGE, "RUN.md"), encoding="utf-8") as handle:
            runmd = handle.read()
        self.assertIn("FROM python:3.12-slim", dockerfile)
        self.assertIn("COPY server.py /app/server.py", dockerfile)
        self.assertIn("COPY exposure /app/exposure", dockerfile)
        self.assertIn("PORT=8080", dockerfile)
        self.assertIn("DATA_DIR=/data", dockerfile)
        self.assertIn('VOLUME ["/data"]', dockerfile)
        self.assertIn('CMD ["python3", "-u", "server.py"]', dockerfile)
        for forbidden in ("pip install", "apt-get", "curl ", "wget "):
            self.assertNotIn(forbidden, dockerfile)
        for needle in (
            "Exposure Stage 4",
            "stage-4/",
            "docker build -t exposure-stage4 .",
            "docker run -d --name exposure-stage4 -p 8080:8080 -e PORT=8080 exposure-stage4",
            "PORT=8080 DATA_DIR=./data python3 -u server.py",
            "GET /_test/export",
            "POST /_test/import",
            "POST /acceptances",
            "known",
            "409 stale_time",
            "422 validation_failed",
            "amendments, withdrawals, acceptances",
        ):
            self.assertIn(needle, runmd)
        # Direct run exactly as documented in RUN.md.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        port = free_port()
        env = os.environ.copy()
        env["PORT"] = str(port)
        env["DATA_DIR"] = data_dir
        proc = subprocess.Popen(
            [sys.executable, "-u", "server.py"],
            cwd=STAGE,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.time() + 10
            healthy = False
            while time.time() < deadline:
                try:
                    status, _ = raw_http(port, "GET", "/health", timeout=1)
                    if status == 200:
                        healthy = True
                        break
                except OSError:
                    pass
                time.sleep(0.03)
            self.assertTrue(healthy)
            status, page = raw_http(port, "GET", "/dashboard")
            self.assertEqual(status, 200)
            for testid in (
                b'dashboard-token',
                b'dashboard-open',
                b'dashboard-refresh',
                b'dashboard-error',
                b'summary-day',
                b'summary-risk',
                b'exposures-ecosystem',
                b'exposures',
            ):
                self.assertIn(testid, page)
            self.assertNotIn(b"http://", page)
            self.assertNotIn(b"https://", page)
            status, raw = raw_http(
                port, "POST", "/_test/reset", body=reset_body()
            )
            self.assertEqual(status, 204)
            raw_http(
                port,
                "POST",
                "/releases",
                token="feed-token",
                key="r1",
                body={"package": "libz", "version": "1.0.0", "day": 0},
            )
            raw_http(
                port,
                "POST",
                "/advisories",
                token="feed-token",
                key="a1",
                body={
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 2,
                },
            )
            raw_http(
                port,
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="s1",
                body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            raw_http(
                port,
                "POST",
                "/advisories/A1/amendments",
                token="feed-token",
                key="am1",
                body={"day": 5, "severity": 90},
            )
            raw_http(
                port,
                "POST",
                "/acceptances",
                token="team-token",
                key="acc1",
                body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 6},
            )
            status, payload = raw_http(
                port,
                "GET",
                "/exposures?as_of=6&known=6",
                token="ops-token",
            )
            self.assertEqual(status, 200)
            exposure = json.loads(payload)["exposures"][0]
            self.assertEqual(exposure["accepted_until"], 20)
            self.assertFalse(exposure["overdue"])
            status, raw_exp = raw_http(port, "GET", "/_test/export")
            self.assertEqual(status, 200)
            status, payload = raw_http(
                port, "POST", "/_test/import", body=raw_exp
            )
            self.assertEqual(status, 204, payload)
        finally:
            proc.kill()
            proc.wait(timeout=5)


class ConcurrencyAndDurabilityTests(unittest.TestCase):
    def test_50_concurrent_mixed_requests_and_sigkill_restart(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        server = Server(data_dir)
        self.addCleanup(server.stop)
        self.assertEqual(
            server.api("POST", "/_test/reset", body=reset_body())[0], 204
        )
        for version in ("1.0.0", "2.0.0"):
            server.json(
                "POST",
                "/releases",
                token="feed-token",
                key=f"rel-{version}",
                body={"package": "libz", "version": version, "day": 0},
                expect=201,
            )
        server.json(
            "POST",
            "/advisories",
            token="feed-token",
            key="pub-a1",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75,
                "likelihood": 10,
                "day": 2,
            },
            expect=201,
        )
        for dep in ("d1", "d2"):
            server.json(
                "POST",
                f"/deployments/{dep}/scans",
                token="scanner-token",
                key=f"pre-scan-{dep}",
                body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                expect=200,
            )

        def task(index):
            started = time.perf_counter()
            try:
                if index < 10:
                    status, raw = server.api(
                        "POST",
                        "/advisories/A1/amendments",
                        token="feed-token",
                        key=f"am-{index}",
                        body={"day": 10, "severity": 80 + index},
                    )
                elif index < 15:
                    status, raw = server.api(
                        "POST",
                        "/advisories/A1/amendments",
                        token="feed-token",
                        key="am-0",
                        body={"day": 10, "severity": 80},
                    )
                elif index == 15:
                    status, raw = server.api(
                        "POST",
                        "/plans",
                        token="ops-token",
                        key="plan-10",
                        body={"day": 10, "slots": 0},
                    )
                elif index < 26:
                    status, raw = server.api(
                        "POST",
                        "/acceptances",
                        token="team-token",
                        key=f"acc-{index}",
                        body={
                            "deployment_id": "d1",
                            "advisory_id": "A1",
                            "until": 20,
                            "day": 10,
                        },
                    )
                elif index < 36:
                    status, raw = server.api(
                        "POST",
                        "/deployments/d2/scans",
                        token="scanner-token",
                        key=f"sc-{index}",
                        body={
                            "day": 10,
                            "packages": [{"package": "libz", "version": "1.0.0"}],
                        },
                    )
                elif index < 40:
                    status, raw = server.api(
                        "GET", "/exposures?as_of=5", token="ops-token"
                    )
                elif index < 45:
                    status, raw = server.api("GET", "/summary", token="ops-token")
                else:
                    status, raw = server.api(
                        "GET", "/deployments/d1", token="team-token"
                    )
            except Exception as exc:  # pragma: no cover
                return (0, repr(exc), time.perf_counter() - started)
            return (status, raw, time.perf_counter() - started)

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(task, range(50)))
        elapsed = time.perf_counter() - started
        statuses = [item[0] for item in results]
        self.assertTrue(all(status in (200, 201) for status in statuses), statuses)
        self.assertEqual(statuses[:10], [200] * 10)
        self.assertEqual(statuses[10:15], [200] * 5)
        self.assertEqual(statuses[15], 201)
        self.assertEqual(statuses[16:26], [201] * 10)
        self.assertEqual(statuses[26:36], [200] * 10)
        self.assertLess(elapsed, 10.0, f"50 concurrent mixed requests took {elapsed:.3f}s")
        print(
            "W6_CONCURRENCY_METRICS",
            json.dumps(
                {
                    "concurrent_50_elapsed": round(elapsed, 3),
                    "max_request_elapsed": round(
                        max(item[2] for item in results), 3
                    ),
                },
                sort_keys=True,
            ),
        )
        # Retried amendment key returns the exact first response body.
        first = results[0][1]
        for replay in results[10:15]:
            self.assertEqual(replay[1], first)
        # Final state is consistent and export/import validates.
        status, raw_doc = server.api("GET", "/_test/export")
        self.assertEqual(status, 200)
        doc = json.loads(raw_doc)
        state = doc["state"]
        self.assertEqual(len(state["amendments"]), 10)
        self.assertEqual(len(state["acceptances"]), 10)
        self.assertEqual(len(state["plans"]), 1)
        d2_scans = [
            scan for scan in state["scans"] if scan["deployment_id"] == "d2"
        ]
        self.assertEqual(len(d2_scans), 11)  # preload + 10 concurrent rescans
        with tempfile.TemporaryDirectory() as check_dir:
            check = StateStore(check_dir)
            status, payload = raw_http_direct_import(check, raw_doc)
            self.assertEqual(status, 204, payload)

        # SIGKILL restart keeps state and replay byte-exact.
        replay_key = "acc-16"
        replay_body = {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "until": 20,
            "day": 10,
        }
        status, expected_replay = server.api(
            "POST",
            "/acceptances",
            token="team-token",
            key=replay_key,
            body=replay_body,
        )
        self.assertEqual(status, 201)
        expected_export = server.api("GET", "/_test/export")[1]
        server.kill()
        started = time.perf_counter()
        restarted = Server(data_dir)
        self.addCleanup(restarted.stop)
        restart_elapsed = time.perf_counter() - started
        self.assertLess(restart_elapsed, 60.0)
        print(
            "W6_RESTART_METRICS",
            json.dumps({"sigkill_restart_elapsed": round(restart_elapsed, 3)}),
        )
        status, after_export = restarted.api("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(after_export, expected_export)
        status, replay = restarted.api(
            "POST",
            "/acceptances",
            token="team-token",
            key=replay_key,
            body=replay_body,
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay, expected_replay)
        # A second SIGKILL restart is identical again.
        restarted.kill()
        third = Server(data_dir)
        self.addCleanup(third.stop)
        self.assertEqual(third.api("GET", "/_test/export")[1], expected_export)


def raw_http_direct_import(store, doc_bytes):
    try:
        return dispatch(store, "POST", "/_test/import", "", {}, doc_bytes)
    except ApiError as exc:
        return exc.status, json_bytes(exc.envelope())


class ForgedAndMalformedSweepTests(unittest.TestCase):
    def build_rich_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            self.store = store

            def call(method, path, token=None, key=None, body=None, query=""):
                headers = {}
                if token is not None:
                    headers["Authorization"] = "Bearer " + token
                if key is not None:
                    headers["Idempotency-Key"] = key
                try:
                    return dispatch(
                        store,
                        method,
                        path,
                        query,
                        headers,
                        None if body is None else json.dumps(body).encode(),
                    )
                except ApiError as exc:
                    return exc.status, json_bytes(exc.envelope())

            self.assertEqual(call("POST", "/_test/reset", body=reset_body())[0], 204)
            for version in ("1.0.0", "2.0.0"):
                self.assertEqual(
                    call(
                        "POST",
                        "/releases",
                        token="feed-token",
                        key=f"r-{version}",
                        body={"package": "libz", "version": version, "day": 0},
                    )[0],
                    201,
                )
            self.assertEqual(
                call(
                    "POST",
                    "/advisories",
                    token="feed-token",
                    key="pub",
                    body={
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 75,
                        "likelihood": 10,
                        "day": 2,
                    },
                )[0],
                201,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/advisories",
                    token="feed-token",
                    key="pub2",
                    body={
                        "advisory_id": "A2",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 60,
                        "likelihood": 10,
                        "day": 2,
                    },
                )[0],
                201,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/deployments/d1/scans",
                    token="scanner-token",
                    key="s1",
                    body={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                )[0],
                200,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/advisories/A1/amendments",
                    token="feed-token",
                    key="am",
                    body={"day": 4, "severity": 90},
                )[0],
                200,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/advisories/A1/exploited",
                    token="feed-token",
                    key="ex",
                    body={"day": 5, "since": 3},
                )[0],
                200,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/acceptances",
                    token="team-token",
                    key="acc",
                    body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 6},
                )[0],
                201,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/deployments/d1/changes",
                    token="ops-token",
                    key="ch",
                    body={"day": 7, "criticality": 4},
                )[0],
                200,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/plans",
                    token="ops-token",
                    key="pl",
                    body={"day": 8, "slots": 1},
                )[0],
                201,
            )
            self.assertEqual(
                call(
                    "POST",
                    "/advisories/A1/withdrawal",
                    token="feed-token",
                    key="wd",
                    body={"day": 9},
                )[0],
                200,
            )
            return json.loads(store.export_bytes())

    def test_forged_stage4_document_mutation_sweep(self):
        doc = self.build_rich_state()
        self.assertTrue(doc["state"]["acceptances"])
        with tempfile.TemporaryDirectory() as target_dir:
            target = StateStore(target_dir)
            before = target.export_bytes()

            def reject(state_obj, label):
                forged = recompute(doc, state_obj)
                status, payload = dispatch(
                    target,
                    "POST",
                    "/_test/import",
                    "",
                    {},
                    json.dumps(forged).encode(),
                ) if False else raw_http_direct_import(
                    target, json.dumps(forged).encode()
                )
                self.assertEqual(status, 422, f"{label}: {status} {payload!r}")
                self.assertEqual(
                    json.loads(payload)["error"]["code"], "validation_failed"
                )
                self.assertEqual(target.export_bytes(), before, label)

            mutators = []

            def add(label, fn):
                mutators.append((label, fn))

            add("missing acceptances", lambda s: s.pop("acceptances"))
            add("acceptances dict", lambda s: s.__setitem__("acceptances", {}))
            add(
                "acceptance extra key",
                lambda s: s["acceptances"][0].__setitem__("x", 1),
            )
            add(
                "acceptance from type",
                lambda s: s["acceptances"][0].__setitem__("from", True),
            )
            add(
                "acceptance until before from",
                lambda s: s["acceptances"][0].__setitem__("until", 5),
            )
            add(
                "acceptance unknown deployment",
                lambda s: s["acceptances"][0].__setitem__("deployment_id", "nope"),
            )
            add(
                "acceptance unknown advisory",
                lambda s: s["acceptances"][0].__setitem__("advisory_id", "nope"),
            )
            add(
                "acceptance accept_seq zero",
                lambda s: s["acceptances"][0].__setitem__("accept_seq", 0),
            )
            add(
                "amendment field type",
                lambda s: s["amendments"][0].__setitem__("severity", "high"),
            )
            add(
                "amendment range bound",
                lambda s: s["amendments"][0]["ranges"][0].__setitem__(
                    "introduced", "2.0.0"
                ),
            )
            add(
                "withdrawal day string",
                lambda s: s["withdrawals"][0].__setitem__("day", "9"),
            )
            add(
                "advisory amended_day wrong",
                lambda s: s["advisories"]["A1"].__setitem__("amended_day", 3),
            )
            add(
                "advisory withdrawn_day wrong",
                lambda s: s["advisories"]["A1"].__setitem__("withdrawn_day", 8),
            )
            add(
                "advisory exploited_day bool",
                lambda s: s["advisories"]["A1"].__setitem__("exploited_day", True),
            )
            add(
                "advisory exploited_accept_seq wrong",
                lambda s: s["advisories"]["A1"].__setitem__(
                    "exploited_accept_seq", 99
                ),
            )
            add(
                "scan accept_seq wrong",
                lambda s: s["scans"][0].__setitem__("accept_seq", 99),
            )
            add(
                "change accept_seq wrong",
                lambda s: s["changes"][0].__setitem__("accept_seq", 99),
            )
            add(
                "exposure fix_by wrong",
                lambda s: s["exposures"]["d1/A2"].__setitem__("fix_by", 100),
            )
            add(
                "accept_seq counter wrong",
                lambda s: s.__setitem__("accept_seq", s["accept_seq"] + 1),
            )
            add(
                "highest_day wrong",
                lambda s: s.__setitem__("highest_day", s["highest_day"] - 1),
            )
            add(
                "takeover_floor injected",
                lambda s: s.__setitem__("takeover_floor", 5),
            )
            add(
                "state extra key",
                lambda s: s.__setitem__("extra_state_key", 1),
            )

            for record_mutator, label, paths in (
                (
                    lambda r: r.pop("request_acceptance_count"),
                    "missing request_acceptance_count",
                    ("/acceptances", "/deployments/d1/scans"),
                ),
                (
                    lambda r: r.pop("accept_seq"),
                    "missing accept_seq",
                    ("/acceptances", "/deployments/d1/scans"),
                ),
                (
                    lambda r: r.pop("scan_event_seq"),
                    "missing scan_event_seq",
                    ("/deployments/d1/scans",),
                ),
                (
                    lambda r: r.__setitem__("request_acceptance_count", True),
                    "bad request_acceptance_count",
                    ("/acceptances", "/deployments/d1/scans"),
                ),
                (
                    lambda r: r.__setitem__("accept_seq", 0),
                    "zero accept_seq",
                    ("/acceptances", "/deployments/d1/scans"),
                ),
                (
                    lambda r: r.__setitem__("path", "/acceptances"),
                    "tampered path",
                    ("/deployments/d1/scans",),
                ),
                (
                    lambda r: r.__setitem__(
                        "response_body", {"error": {"code": "x", "message": "y"}}
                    ),
                    "tampered response",
                    ("/acceptances", "/deployments/d1/scans"),
                ),
            ):
                for path_prefix in paths:
                    def make_mut(prefix=path_prefix, mut=record_mutator):
                        def apply(s):
                            for scope in s["idempotency"].values():
                                for record in scope.values():
                                    if record["path"] == prefix:
                                        mut(record)
                                        return
                            raise AssertionError("record not found")

                        return apply

                    add(f"{label} on {path_prefix}", make_mut())

            for label, fn in mutators:
                state_obj = copy.deepcopy(doc["state"])
                fn(state_obj)
                reject(state_obj, label)

            # Valid document still imports after all forged attempts.
            status, payload = raw_http_direct_import(
                target, json.dumps(doc).encode()
            )
            self.assertEqual(status, 204, payload)
            self.assertEqual(target.export_bytes(), json.dumps(
                doc, sort_keys=True, separators=(",", ":")
            ).encode("utf-8"))

    def test_random_leaf_mutation_sweep(self):
        doc = self.build_rich_state()
        state = doc["state"]
        paths = []

        def collect(obj, prefix=()):
            if type(obj) is dict:
                for key, value in obj.items():
                    collect(value, prefix + (key,))
            elif type(obj) is list:
                for index, value in enumerate(obj):
                    collect(value, prefix + (index,))
            else:
                paths.append(prefix)

        collect(state)
        import random

        rng = random.Random(42)
        values = [None, True, False, -1, 0, 1, 10**12, "", "x", [], {}, [1], {"x": 1}]
        outer = tempfile.TemporaryDirectory()
        self.addCleanup(outer.cleanup)
        target = StateStore(os.path.join(outer.name, "t0"))
        baseline = target.export_bytes()
        for trial in range(120):
            mutated = copy.deepcopy(state)
            path = rng.choice(paths)
            current = mutated
            for part in path[:-1]:
                current = current[part]
            old = current[path[-1]]
            new = rng.choice(values)
            if type(new) is type(old) and new == old:
                continue
            current[path[-1]] = new
            forged = recompute(doc, mutated)
            status, payload = raw_http_direct_import(
                target, json.dumps(forged).encode()
            )
            self.assertIn(status, (204, 422), (path, status, payload[:100]))
            if status == 422:
                self.assertEqual(target.export_bytes(), baseline, path)
            else:
                target = StateStore(os.path.join(outer.name, f"t{trial}"))
                baseline = target.export_bytes()

    def test_malformed_endpoint_and_json_sweep(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            self.store = store
            self.assertEqual(
                raw_http_direct_call(
                    store, "POST", "/_test/reset", body=reset_body()
                )[0],
                204,
            )
            # Seed a few objects so paths mostly exist.
            raw_http_direct_call(
                store,
                "POST",
                "/releases",
                token="feed-token",
                key="r0",
                body={"package": "libz", "version": "1.0.0", "day": 0},
            )
            raw_http_direct_call(
                store,
                "POST",
                "/advisories",
                token="feed-token",
                key="a0",
                body={
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 75,
                    "likelihood": 10,
                    "day": 0,
                },
            )
            raw_http_direct_call(
                store,
                "POST",
                "/deployments/d1/scans",
                token="scanner-token",
                key="s0",
                body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            endpoints = [
                ("POST", "/acceptances", "team-token"),
                ("POST", "/advisories/A1/amendments", "feed-token"),
                ("POST", "/advisories/A1/withdrawal", "feed-token"),
                ("POST", "/advisories/A1/exploited", "feed-token"),
                ("POST", "/deployments/d1/scans", "scanner-token"),
                ("POST", "/deployments/d1/changes", "ops-token"),
                ("POST", "/plans", "ops-token"),
                ("POST", "/releases", "feed-token"),
                ("POST", "/advisories", "feed-token"),
                ("POST", "/freezes", "ops-token"),
                ("POST", "/yanks", "feed-token"),
                ("POST", "/tokens", "ops-token"),
            ]
            bad_bodies = [
                b"",
                b"{",
                b"[]",
                b"null",
                b"true",
                b'"x"',
                b"\xff\xfe",
                json.dumps({"day": -1}).encode(),
                json.dumps({"day": True}).encode(),
                json.dumps({"day": 1, "extra": object(), "x": 1}).encode()
                if False
                else json.dumps({"day": 1, "extra": 1}).encode(),
                json.dumps({"deployment_id": "\u2603", "advisory_id": "A1", "until": 1, "day": 1}).encode(),
            ]
            for method, path, token in endpoints:
                for index, bad in enumerate(bad_bodies):
                    status, _ = raw_http_direct_bytes(
                        store,
                        method,
                        path,
                        token=token,
                        key=f"bad-{path}-{index}",
                        body=bad,
                    )
                    self.assertTrue(
                        400 <= status < 500,
                        (path, index, status, bad[:40]),
                    )
            for query in (
                "as_of=x",
                "as_of=0&known=x",
                "as_of=0&known=999",
                "as_of=0&known=0&known=1",
                "as_of=0&known=0&limit=0",
                "as_of=0&known=0&after=bad",
                "unknown=1",
            ):
                status, _ = raw_http_direct_call(
                    store, "GET", "/exposures", token="ops-token", query=query
                )
                self.assertEqual(status, 422, query)
            # State still valid after malformed sweep.
            exported = store.export_bytes()
            with tempfile.TemporaryDirectory() as target_dir:
                target = StateStore(target_dir)
                status, payload = raw_http_direct_import(target, exported)
                self.assertEqual(status, 204, payload)


def raw_http_direct_call(store, method, path, token=None, key=None, body=None, query=""):
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None if body is None else json.dumps(body).encode()
    try:
        return dispatch(store, method, path, query, headers, data)
    except ApiError as exc:
        return exc.status, json_bytes(exc.envelope())


def raw_http_direct_bytes(store, method, path, token=None, key=None, body=b"", query=""):
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    try:
        return dispatch(store, method, path, query, headers, body)
    except ApiError as exc:
        return exc.status, json_bytes(exc.envelope())


class MaxVolumePerformanceTests(unittest.TestCase):
    def test_max_volume_temporal_import_roundtrip_and_latencies(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fixture = os.path.join(tmp.name, "maxvol4.json")
        data_dir = os.path.join(tmp.name, "builder_data")
        builder = os.path.join(os.path.dirname(__file__), "_maxvol4_builder.py")
        result = subprocess.run(
            [sys.executable, builder, fixture, data_dir],
            cwd=STAGE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=180,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode()[-2000:])
        with open(fixture, "rb") as handle:
            raw = handle.read()
        doc = json.loads(raw)
        self.assertEqual(doc["format"], "exposure-stage4-export")
        self.assertGreaterEqual(doc["state"]["highest_day"], 179)
        self.assertEqual(len(doc["state"]["acceptances"]), 100)

        server_dir = os.path.join(tmp.name, "server")
        server = Server(server_dir)
        self.addCleanup(server.stop)
        started = time.perf_counter()
        status, payload = server.api(
            "POST", "/_test/import", body=raw, timeout=30
        )
        import_elapsed = time.perf_counter() - started
        self.assertEqual(status, 204, payload[:200])
        self.assertLess(import_elapsed, 10.0, f"max-volume import {import_elapsed:.3f}s")
        status, export1 = server.api("GET", "/_test/export", timeout=30)
        self.assertEqual(status, 200)
        self.assertEqual(export1, raw)
        second_dir = os.path.join(tmp.name, "server2")
        second = Server(second_dir)
        self.addCleanup(second.stop)
        started = time.perf_counter()
        status, payload = second.api(
            "POST", "/_test/import", body=export1, timeout=30
        )
        roundtrip_elapsed = time.perf_counter() - started
        self.assertEqual(status, 204, payload[:200])
        self.assertLess(roundtrip_elapsed, 10.0)
        self.assertEqual(second.api("GET", "/_test/export", timeout=30)[1], raw)

        timings = {}
        for label, path in (
            ("exposures", "/exposures?limit=100"),
            ("exposures_as_of", "/exposures?as_of=50&limit=100"),
            ("exposures_known", "/exposures?as_of=50&known=60&limit=100"),
            ("exposures_known_late", "/exposures?as_of=100&known=120&limit=100"),
            ("summary", "/summary"),
            ("summary_as_of", "/summary?as_of=50"),
            ("summary_known", "/summary?as_of=50&known=60"),
            ("deployment", "/deployments/d001"),
            ("deployment_as_of", "/deployments/d001?as_of=50"),
            ("dashboard", "/dashboard"),
        ):
            started = time.perf_counter()
            if label == "dashboard":
                status, out = server.api("GET", path, timeout=10)
            else:
                status, out = server.api("GET", path, token="ops", timeout=10)
            elapsed = time.perf_counter() - started
            self.assertEqual(status, 200, (label, out[:100]))
            timings[label] = elapsed
            self.assertLess(elapsed, 1.0, f"{label} took {elapsed:.3f}s")

        # Typical write endpoints on max-volume state.
        # Find an open exposure pair for acceptance.
        status, payload = server.api(
            "GET", "/exposures?limit=1", token="ops"
        )
        exposure = json.loads(payload)["exposures"][0]
        dep = exposure["deployment_id"]
        adv = exposure["advisory_id"]
        # Determine team token for dep from reset fixture.
        team_index = int(dep[1:]) % 20
        team_token = f"tt{team_index}"
        ops_writes = [
            (
                "amendment",
                "/advisories/A099-0/amendments",
                "feed",
                {"day": 180, "severity": 61},
            ),
            (
                "withdrawal",
                "/advisories/A049-0/withdrawal",
                "feed",
                {"day": 181},
            ),
            (
                "change",
                f"/deployments/{dep}/changes",
                "ops",
                {"day": 182, "criticality": 5},
            ),
            ("plan", "/plans", "ops", {"day": 183, "slots": 4}),
        ]
        for label, path, token, body in ops_writes:
            started = time.perf_counter()
            status, out = server.api(
                "POST",
                path,
                token=token,
                key=f"w6-{label}",
                body=body,
                timeout=10,
            )
            elapsed = time.perf_counter() - started
            self.assertIn(status, (200, 201), (label, out[:200]))
            timings[label] = elapsed
            self.assertLess(elapsed, 1.0, f"{label} took {elapsed:.3f}s")
        # Acceptance must be to an exposure still open at day 184.
        status, payload = server.api(
            "GET", "/exposures?limit=5", token="ops"
        )
        live = json.loads(payload)["exposures"]
        chosen = live[0]
        dep_ac = chosen["deployment_id"]
        adv_ac = chosen["advisory_id"]
        team_token = f"tt{int(dep_ac[1:]) % 20}"
        started = time.perf_counter()
        status, out = server.api(
            "POST",
            "/acceptances",
            token=team_token,
            key="w6-acceptance",
            body={
                "deployment_id": dep_ac,
                "advisory_id": adv_ac,
                "until": 200,
                "day": 184,
            },
            timeout=10,
        )
        elapsed = time.perf_counter() - started
        self.assertEqual(status, 201, out[:200])
        timings["acceptance"] = elapsed
        self.assertLess(elapsed, 1.0)
        # Scan endpoint on max-volume state.
        dep_scan = "d000"
        scan_pkgs = [
            {"package": f"pkg{(i * 3) % 100:03d}", "version": "1.0.0"}
            for i in range(10)
        ]
        # Use packages known to exist in d000 packages from fixture.
        scan_pkgs = [
            {"package": item["package"], "version": "1.0.0"}
            for item in doc["state"]["deployments"][dep_scan]["packages"]
        ]
        started = time.perf_counter()
        status, out = server.api(
            "POST",
            f"/deployments/{dep_scan}/scans",
            token="scan",
            key="w6-scan",
            body={"day": 185, "packages": scan_pkgs},
            timeout=10,
        )
        elapsed = time.perf_counter() - started
        self.assertEqual(status, 200, out[:200])
        timings["scan"] = elapsed
        self.assertLess(elapsed, 1.0)

        # 50 concurrent reads on the max-volume service.
        def read_task(_index):
            return server.api(
                "GET", "/exposures?as_of=50&known=60&limit=100", token="ops", timeout=10
            )[0]

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            read_statuses = list(pool.map(read_task, range(50)))
        concurrent_elapsed = time.perf_counter() - started
        self.assertEqual(read_statuses, [200] * 50)
        self.assertLess(concurrent_elapsed, 10.0)
        print(
            "W6_METRICS",
            json.dumps(
                {
                    "import_elapsed": round(import_elapsed, 3),
                    "roundtrip_elapsed": round(roundtrip_elapsed, 3),
                    "latencies": {k: round(v, 4) for k, v in timings.items()},
                    "concurrent_50_elapsed": round(concurrent_elapsed, 3),
                },
                sort_keys=True,
            ),
        )


if __name__ == "__main__":
    unittest.main()
