"""Stage 3 W3 tests: revised plan rules 3/4 and Stage 3 starting policy."""

from __future__ import annotations

import copy
import hashlib
import http.client
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
import unittest

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

from exposure.plans import PlanCandidateIndex, build_candidate_index  # noqa: E402
from exposure.stage3_plans import compute_stage3_plan_upgrades  # noqa: E402
from exposure.versions import parse_version  # noqa: E402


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


def reset_body():
    return {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 4,
                "windows": [0],
            },
        ],
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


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


def full_range():
    return {"introduced": None, "fixed": None}


def req(package, introduced=None, fixed=None):
    return {
        "package": package,
        "range": {"introduced": introduced, "fixed": fixed},
    }


class PlanTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.server = self.start_server()
        self.port = self.server.port
        self.counter = 0
        self.reset(self.server)

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def reset(self, server, body=None):
        status, payload = api_call(
            server.port, "POST", "/_test/reset", body=body or reset_body()
        )
        self.assertEqual(status, 204, payload)

    def start_server(self, data_dir=None):
        path = data_dir or os.path.join(
            self.tmp.name, f"data-{len(self.servers)}"
        )
        server = ServerProcess(path)
        server.start()
        self.servers.append(server)
        return server

    def fresh_server(self, body=None):
        server = self.start_server()
        self.reset(server, body)
        return server

    def key(self, prefix="k"):
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def release(
        self,
        package,
        version,
        day=0,
        ecosystem="plain",
        requires=None,
        server=None,
    ):
        server = server or self.server
        body = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
        }
        if requires is not None:
            body["requires"] = requires
        status, payload = api_call(
            server.port,
            "POST",
            "/releases",
            token="feed-token",
            key=self.key("rel"),
            body=body,
        )
        self.assertEqual(status, 201, payload)
        return json.loads(payload)["release"]

    def scan(self, deployment_id, packages, day=0, server=None):
        server = server or self.server
        body_packages = []
        for item in packages:
            if len(item) == 2:
                ecosystem, package, version = "plain", item[0], item[1]
            else:
                ecosystem, package, version = item
            body_packages.append(
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                }
            )
        status, payload = api_call(
            server.port,
            "POST",
            f"/deployments/{deployment_id}/scans",
            token="scanner-token",
            key=self.key("scan"),
            body={"day": day, "packages": body_packages},
        )
        self.assertEqual(status, 200, payload)
        return json.loads(payload)["deployment"]

    def advisory(
        self,
        advisory_id,
        package,
        ranges,
        day=0,
        ecosystem="plain",
        severity=75,
        server=None,
    ):
        server = server or self.server
        status, payload = api_call(
            server.port,
            "POST",
            "/advisories",
            token="feed-token",
            key=self.key("adv"),
            body={
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": package,
                "ranges": ranges,
                "severity": severity,
                "likelihood": 10,
                "day": day,
            },
        )
        self.assertEqual(status, 201, payload)
        return json.loads(payload)["advisory"]

    def yank(self, package, version, day=0, ecosystem="plain", server=None):
        server = server or self.server
        status, payload = api_call(
            server.port,
            "POST",
            "/yanks",
            token="feed-token",
            key=self.key("yank"),
            body={
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "day": day,
            },
        )
        self.assertEqual(status, 200, payload)

    def freeze(
        self,
        deployment_id,
        from_day,
        until_day,
        day=0,
        server=None,
    ):
        server = server or self.server
        status, payload = api_call(
            server.port,
            "POST",
            "/freezes",
            token="ops-token",
            key=self.key("freeze"),
            body={
                "deployment_id": deployment_id,
                "from": from_day,
                "until": until_day,
                "day": day,
            },
        )
        self.assertEqual(status, 201, payload)

    def plan(self, day, slots, server=None, key=None):
        server = server or self.server
        status, payload = api_call(
            server.port,
            "POST",
            "/plans",
            token="ops-token",
            key=key or self.key("plan"),
            body={"day": day, "slots": slots},
        )
        self.assertEqual(status, 201, payload)
        return json.loads(payload)["plan"]

    def populate_spec_example(self, server):
        self.release(
            "libz",
            "1.0.0",
            ecosystem="wren",
            server=server,
        )
        self.release("libz", "1.1.0", ecosystem="wren", server=server)
        self.release("libz", "2.0.0", ecosystem="wren", server=server)
        self.release(
            "api",
            "1.0.0",
            ecosystem="wren",
            requires=[req("libz", None, "1.1.0")],
            server=server,
        )
        self.release(
            "worker",
            "1.0.0",
            ecosystem="wren",
            requires=[req("libz", None, "1.1.0")],
            server=server,
        )
        self.release(
            "api",
            "2.0.0",
            ecosystem="wren",
            requires=[req("libz", "1.1.0", None)],
            server=server,
        )
        self.release(
            "worker",
            "2.0.0",
            ecosystem="wren",
            requires=[req("libz", "1.1.0", "2.0.0")],
            server=server,
        )
        self.scan(
            "d1",
            [
                ("wren", "api", "1.0.0"),
                ("wren", "libz", "1.0.0"),
                ("wren", "worker", "1.0.0"),
            ],
            server=server,
        )
        self.advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            ecosystem="wren",
            server=server,
        )

    def export_raw(self, server=None):
        server = server or self.server
        status, raw = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return raw


class Stage3PlanHttpTests(PlanTestBase):
    def test_spec_example_slots_3_2_0(self):
        s3 = self.fresh_server()
        self.populate_spec_example(s3)
        plan3 = self.plan(0, 3, server=s3)
        self.assertEqual(
            plan3,
            {
                "day": 0,
                "slots": 3,
                "upgrades": [
                    {
                        "deployment_id": "d1",
                        "ecosystem": "wren",
                        "package": "api",
                        "version": "2.0.0",
                    },
                    {
                        "deployment_id": "d1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "version": "1.1.0",
                    },
                    {
                        "deployment_id": "d1",
                        "ecosystem": "wren",
                        "package": "worker",
                        "version": "2.0.0",
                    },
                ],
            },
        )
        s2 = self.fresh_server()
        self.populate_spec_example(s2)
        self.assertEqual(self.plan(0, 2, server=s2)["upgrades"], [])
        s0 = self.fresh_server()
        self.populate_spec_example(s0)
        self.assertEqual(self.plan(0, 0, server=s0)["upgrades"], [])

    def test_rule3_unchanged_requirement_blocks_and_dependent_unblocks(self):
        # Blocked: no new api release to satisfy the old requirement.
        self.release("libz", "1.0.0")
        self.release(
            "api", "1.0.0", requires=[req("libz", None, "2.0.0")]
        )
        self.release("libz", "2.0.0")
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        self.assertEqual(self.plan(0, 2)["upgrades"], [])

        # Unblocked: api 2.0.0 accepts libz >= 2.0.0.
        s = self.fresh_server()
        self.release("libz", "1.0.0", server=s)
        self.release(
            "api",
            "1.0.0",
            requires=[req("libz", None, "2.0.0")],
            server=s,
        )
        self.release("libz", "2.0.0", server=s)
        self.release(
            "api",
            "2.0.0",
            requires=[req("libz", "2.0.0", None)],
            server=s,
        )
        self.scan(
            "d1",
            [("libz", "1.0.0"), ("api", "1.0.0")],
            server=s,
        )
        self.advisory(
            "A",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=s,
        )
        plan = self.plan(0, 2, server=s)
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "api",
                    "version": "2.0.0",
                },
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "2.0.0",
                },
            ],
        )

    def test_rule3_dependency_upgrade_and_chain(self):
        # Dependency upgrade satisfies the new requirement of the upgraded
        # exposed package.
        self.release("libz", "1.0.0")
        self.release("tool", "1.0.0")
        self.release("libz", "2.0.0", requires=[req("tool", "2.0.0", None)])
        self.release("tool", "2.0.0")
        self.scan("d1", [("libz", "1.0.0"), ("tool", "1.0.0")])
        self.advisory(
            "A-libz", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        plan = self.plan(0, 2)
        self.assertEqual(
            {(u["package"], u["version"]) for u in plan["upgrades"]},
            {("libz", "2.0.0"), ("tool", "2.0.0")},
        )
        # With only one plain slot no set fits.
        s = self.fresh_server()
        self.release("libz", "1.0.0", server=s)
        self.release("tool", "1.0.0", server=s)
        self.release(
            "libz", "2.0.0", requires=[req("tool", "2.0.0", None)], server=s
        )
        self.release("tool", "2.0.0", server=s)
        self.scan(
            "d1", [("libz", "1.0.0"), ("tool", "1.0.0")], server=s
        )
        self.advisory(
            "A-libz",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=s,
        )
        self.assertEqual(self.plan(0, 1, server=s)["upgrades"], [])

        # Chain of two helper upgrades.
        c = self.fresh_server()
        self.release("p", "1.0.0", server=c)
        self.release("a", "1.0.0", server=c)
        self.release("b", "1.0.0", server=c)
        self.release(
            "p", "2.0.0", requires=[req("a", "2.0.0", None)], server=c
        )
        self.release(
            "a", "2.0.0", requires=[req("b", "2.0.0", None)], server=c
        )
        self.release("b", "2.0.0", server=c)
        self.scan(
            "d1",
            [("p", "1.0.0"), ("a", "1.0.0"), ("b", "1.0.0")],
            server=c,
        )
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=c,
        )
        plan = self.plan(0, 3, server=c)
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "a",
                    "version": "2.0.0",
                },
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "b",
                    "version": "2.0.0",
                },
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "p",
                    "version": "2.0.0",
                },
            ],
        )

    def test_rule3_cycles_missing_target_and_unchanged_pairs(self):
        # Mutual constraints: a2 requires b2 and b2 requires a2, while b1
        # requires a < 2.0.0.
        self.release("a", "1.0.0", requires=[req("b", None, None)])
        self.release("b", "1.0.0", requires=[req("a", None, "2.0.0")])
        self.release("a", "2.0.0", requires=[req("b", "2.0.0", None)])
        self.release("b", "2.0.0", requires=[req("a", "2.0.0", None)])
        self.scan("d1", [("a", "1.0.0"), ("b", "1.0.0")])
        self.advisory(
            "A", "a", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        plan = self.plan(0, 2)
        self.assertEqual(
            {(u["package"], u["version"]) for u in plan["upgrades"]},
            {("a", "2.0.0"), ("b", "2.0.0")},
        )

        # Requirement targeting an unrun package can never hold.
        m = self.fresh_server()
        self.release("p", "1.0.0", server=m)
        self.release(
            "p", "2.0.0", requires=[req("absent", None, None)], server=m
        )
        self.scan("d1", [("p", "1.0.0")], server=m)
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=m,
        )
        self.assertEqual(self.plan(0, 1, server=m)["upgrades"], [])

        # Requirements between unchanged packages are not newly constrained.
        u = self.fresh_server()
        self.release(
            "a", "1.0.0", requires=[req("b", None, "1.0.0")], server=u
        )
        self.release("b", "1.5.0", server=u)
        self.release("c", "1.0.0", server=u)
        self.release("c", "2.0.0", server=u)
        self.scan(
            "d1",
            [("a", "1.0.0"), ("b", "1.5.0"), ("c", "1.0.0")],
            server=u,
        )
        self.advisory(
            "A-c",
            "c",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=u,
        )
        plan = self.plan(0, 1, server=u)
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [("c", "2.0.0")],
        )

    def test_rule3_per_deployment_and_ecosystem_separation(self):
        # d2 has no dependent package, d1's unchanged api blocks libz 2.0.0.
        self.release("libz", "1.0.0")
        self.release(
            "api", "1.0.0", requires=[req("libz", None, "2.0.0")]
        )
        self.release("libz", "2.0.0")
        self.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.scan("d2", [("libz", "1.0.0")])
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        plan = self.plan(0, 2)
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d2",
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "2.0.0",
                }
            ],
        )

        # Ecosystem separation: plain api's requirement does not constrain
        # wren libz.
        s = self.fresh_server()
        self.release("libz", "1.0.0", ecosystem="plain", server=s)
        self.release(
            "api",
            "1.0.0",
            ecosystem="plain",
            requires=[req("libz", None, "2.0.0")],
            server=s,
        )
        self.release("libz", "1.0.0", ecosystem="wren", server=s)
        self.release("libz", "2.0.0", ecosystem="wren", server=s)
        self.scan(
            "d1",
            [
                ("plain", "libz", "1.0.0"),
                ("plain", "api", "1.0.0"),
                ("wren", "libz", "1.0.0"),
            ],
            server=s,
        )
        self.advisory(
            "A-w",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            ecosystem="wren",
            server=s,
        )
        plan = self.plan(0, 1, server=s)
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "2.0.0",
                }
            ],
        )

    def test_plan_nonclosing_upgrade_blocks_second_upgrade(self):
        self.release("libz", "1.0.0")
        self.release("libz", "2.0.0")
        self.release("libz", "3.0.0")
        self.scan("d1", [("libz", "1.0.0")])
        self.advisory(
            "A-high",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            severity=100,
        )
        self.advisory(
            "A-low",
            "libz",
            [{"introduced": "1.0.0", "fixed": "3.0.0"}],
            severity=50,
        )
        plan = self.plan(0, 1)
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "2.0.0",
                }
            ],
        )
        # A-low remains open; a second upgrade of d1/libz is forbidden.
        status, payload = api_call(
            self.port, "GET", "/exposures", token="ops-token"
        )
        self.assertEqual(status, 200)
        open_ids = {
            item["advisory_id"]
            for item in json.loads(payload)["exposures"]
        }
        self.assertEqual(open_ids, {"A-high", "A-low"})

    def test_yank_freeze_window_and_shared_plain_slots(self):
        # Yanked oldest closing version is skipped.
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.release("libz", "2.0.0")
        self.yank("libz", "1.1.0")
        self.scan("d1", [("libz", "1.0.0")])
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        plan = self.plan(0, 1)
        self.assertEqual(
            plan["upgrades"][0]["version"], "2.0.0"
        )

        # Frozen deployment on the plan day gets no upgrade.
        f = self.fresh_server()
        self.release("libz", "1.0.0", server=f)
        self.release("libz", "2.0.0", server=f)
        self.scan("d1", [("libz", "1.0.0")], server=f)
        self.advisory(
            "A",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=f,
        )
        self.freeze("d1", 0, 0, server=f)
        self.assertEqual(self.plan(0, 1, server=f)["upgrades"], [])

        # Plan day outside windows has no upgrades.
        w = self.fresh_server()
        self.release("libz", "1.0.0", server=w)
        self.release("libz", "2.0.0", server=w)
        self.scan("d1", [("libz", "1.0.0")], server=w)
        self.advisory(
            "A",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=w,
        )
        self.assertEqual(self.plan(1, 1, server=w)["upgrades"], [])

        # Shared non-plain slot upgrades both deployments with slots=1.
        ns = self.fresh_server()
        self.release("libz", "1.0.0", ecosystem="wren", server=ns)
        self.release("libz", "2.0.0", ecosystem="wren", server=ns)
        self.scan(
            "d1",
            [("wren", "libz", "1.0.0")],
            server=ns,
        )
        self.scan(
            "d2",
            [("wren", "libz", "1.0.0")],
            server=ns,
        )
        self.advisory(
            "A",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            ecosystem="wren",
            server=ns,
        )
        plan = self.plan(0, 1, server=ns)
        self.assertEqual(
            {
                (u["deployment_id"], u["package"], u["version"])
                for u in plan["upgrades"]
            },
            {("d1", "libz", "2.0.0"), ("d2", "libz", "2.0.0")},
        )

        # Each plain upgrade takes its own slot: slots=1 selects only the
        # higher-weight deployment d2.
        ps = self.fresh_server()
        self.release("libz", "1.0.0", server=ps)
        self.release("libz", "2.0.0", server=ps)
        self.scan("d1", [("libz", "1.0.0")], server=ps)
        self.scan("d2", [("libz", "1.0.0")], server=ps)
        self.advisory(
            "A",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=ps,
        )
        plan = self.plan(0, 1, server=ps)
        self.assertEqual(
            [(u["deployment_id"], u["package"]) for u in plan["upgrades"]],
            [("d2", "libz")],
        )

    def test_walk_rewalk_adds_helper_then_target(self):
        self.release("p", "1.0.0")
        self.release("q", "1.0.0")
        self.release("p", "2.0.0", requires=[req("q", "2.0.0", None)])
        self.release("q", "2.0.0")
        self.scan("d1", [("p", "1.0.0"), ("q", "1.0.0")])
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            severity=100,
        )
        self.advisory(
            "A-q",
            "q",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            severity=50,
        )
        plan = self.plan(0, 2)
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [("q", "2.0.0"), ("p", "2.0.0")],
        )

    def test_set_search_first_closable_fewest_and_tiebreak(self):
        # First ranked exposure p cannot be closed by any set; next one q can.
        self.release("p", "1.0.0")
        self.release("p", "2.0.0", requires=[req("absent", None, None)])
        self.release("q", "1.0.0")
        self.release("q", "2.0.0", requires=[req("a", "2.0.0", None)])
        self.release("a", "1.0.0")
        self.release("a", "2.0.0")
        self.scan(
            "d1",
            [("p", "1.0.0"), ("q", "1.0.0"), ("a", "1.0.0")],
        )
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            severity=100,
        )
        self.advisory(
            "A-q",
            "q",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            severity=50,
        )
        plan = self.plan(0, 2)
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [("a", "2.0.0"), ("q", "2.0.0")],
        )

        # Fewest upgrades: p2 needs a2+b2 (3 upgrades) while p3 needs only a2
        # (2 upgrades), so the plan takes p3+a2.
        f = self.fresh_server()
        self.release("p", "1.0.0", server=f)
        self.release(
            "p",
            "2.0.0",
            requires=[req("a", "2.0.0", None), req("b", "2.0.0", None)],
            server=f,
        )
        self.release(
            "p",
            "3.0.0",
            requires=[req("a", "2.0.0", None)],
            server=f,
        )
        self.release("a", "1.0.0", server=f)
        self.release("a", "2.0.0", server=f)
        self.release("b", "1.0.0", server=f)
        self.release("b", "2.0.0", server=f)
        self.scan(
            "d1",
            [("p", "1.0.0"), ("a", "1.0.0"), ("b", "1.0.0")],
            server=f,
        )
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=f,
        )
        plan = self.plan(0, 3, server=f)
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [("a", "2.0.0"), ("p", "3.0.0")],
        )

        # Deterministic tie-break picks the oldest helper version.
        t = self.fresh_server()
        self.release("p", "1.0.0", server=t)
        self.release(
            "p", "2.0.0", requires=[req("a", "2.0.0", None)], server=t
        )
        self.release("a", "1.0.0", server=t)
        self.release("a", "2.0.0", server=t)
        self.release("a", "3.0.0", server=t)
        self.scan(
            "d1", [("p", "1.0.0"), ("a", "1.0.0")], server=t
        )
        self.advisory(
            "A-p",
            "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            server=t,
        )
        plan = self.plan(0, 2, server=t)
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [("a", "2.0.0"), ("p", "2.0.0")],
        )

    def test_ranking_uses_plan_day_criticality_in_general_path(self):
        # Trigger the requirements path with an unrelated requirement.
        self.release(
            "noise",
            "1.0.0",
            requires=[req("other", None, None)],
        )
        self.release("libz", "1.0.0")
        self.release("libz", "2.0.0")
        self.scan("d1", [("libz", "1.0.0")])
        self.scan("d2", [("libz", "1.0.0")])
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}]
        )
        plan = self.plan(0, 1)
        # d2 has criticality 4 > d1 criticality 3.
        self.assertEqual(
            plan["upgrades"][0]["deployment_id"], "d2"
        )

    def test_plan_roundtrip_forged_rejection_and_restart(self):
        self.populate_spec_example(self.server)
        plan = self.plan(0, 3, key="plan-0")
        raw_before = self.export_raw()
        doc = json.loads(raw_before)
        self.assertEqual(
            doc["state"]["plans"]["0"]["upgrades"], plan["upgrades"]
        )

        other = self.start_server()
        status, body = api_call(other.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        self.assertEqual(self.export_raw(other), raw_before)

        # Replay after import is exact.
        status, payload = api_call(
            other.port,
            "POST",
            "/plans",
            token="ops-token",
            key="plan-0",
            body={"day": 0, "slots": 3},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(payload)["plan"], plan)
        self.assertEqual(self.export_raw(other), raw_before)

        # SIGKILL restart preserves plan and validation.
        self.server.kill(9)
        restarted = self.start_server(data_dir=self.server.data_dir)
        self.assertEqual(self.export_raw(restarted), raw_before)

        target = self.start_server()
        status, body = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        baseline = self.export_raw(target)
        record = doc["state"]["idempotency"]["ops"]["plan-0"]

        def forge(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            return recompute_checksum(doc, state)

        def replace_all_upgrades(state, upgrades):
            state["plans"]["0"]["upgrades"] = copy.deepcopy(upgrades)
            record = state["idempotency"]["ops"]["plan-0"]
            record["response_body"]["plan"]["upgrades"] = copy.deepcopy(
                upgrades
            )

        good = copy.deepcopy(doc["state"]["plans"]["0"]["upgrades"])
        bad_upgrades = copy.deepcopy(good)
        for upgrade in bad_upgrades:
            if upgrade["package"] == "libz":
                upgrade["version"] = "2.0.0"
        bad_upgrades_removed = [
            upgrade for upgrade in good if upgrade["package"] != "api"
        ]
        bad_docs = [
            forge(
                lambda s: replace_all_upgrades(
                    s, [good[0]]
                )
            ),
            forge(
                lambda s: replace_all_upgrades(
                    s, bad_upgrades
                )
            ),
            forge(
                lambda s: replace_all_upgrades(
                    s, bad_upgrades_removed
                )
            ),
            forge(
                lambda s: s["idempotency"]["ops"]["plan-0"][
                    "response_body"
                ]["plan"].__setitem__(
                    "upgrades", [good[0]]
                )
            ),
            forge(
                lambda s: s["plans"]["0"].__setitem__("slots", 2)
            ),
            forge(
                lambda s: s["idempotency"]["ops"]["plan-0"][
                    "response_body"
                ]["plan"].__setitem__("slots", 2)
            ),
        ]
        for index, bad in enumerate(bad_docs):
            status, out = api_call(
                target.port, "POST", "/_test/import", body=bad
            )
            self.assertEqual(
                status, 422, f"forged plan {index} -> {status} {out!r}"
            )
            self.assertEqual(json.loads(out)["error"]["code"], "validation_failed")
            self.assertEqual(self.export_raw(target), baseline, f"plan {index}")

    def test_requirements_heavy_chain_sanity(self):
        chain = [f"p{i}" for i in range(10)]
        for index, package in enumerate(chain):
            self.release(package, "1.0.0")
            if index < len(chain) - 1:
                self.release(
                    package,
                    "2.0.0",
                    requires=[req(chain[index + 1], "2.0.0", None)],
                )
            else:
                self.release(package, "2.0.0")
        self.scan(
            "d1", [(package, "1.0.0") for package in chain]
        )
        self.advisory(
            "A",
            chain[0],
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        )
        started = time.perf_counter()
        plan = self.plan(0, len(chain))
        elapsed = time.perf_counter() - started
        self.assertEqual(
            [(u["package"], u["version"]) for u in plan["upgrades"]],
            [(package, "2.0.0") for package in chain],
        )
        self.assertLess(elapsed, 5.0, f"requirements chain took {elapsed:.3f}s")
        # Round-trip validates the plan policy and rule 3 quickly.
        raw = self.export_raw()
        doc = json.loads(raw)
        target = self.start_server()
        started = time.perf_counter()
        status, body = api_call(
            target.port, "POST", "/_test/import", body=doc
        )
        elapsed = time.perf_counter() - started
        self.assertEqual(status, 204, body)
        self.assertLess(elapsed, 5.0, f"requirements import took {elapsed:.3f}s")


class PlanEquivalenceAndPerformanceTests(unittest.TestCase):
    def test_no_requirements_stage3_equals_stage2_policy(self):
        rng = random.Random(20261218)
        ecosystems = {
            "plain": ["1.0.0", "2.0.0", "3.0.0"],
            "wren": ["1.0.0", "2.0.0", "3.0.0"],
            "heron": ["1.0", "2.0", "3.0"],
            "crane": ["1.0", "2.0", "3.0"],
        }
        for case in range(60):
            releases = []
            advisories = {}
            exposures = []
            deployment_packages: dict[str, list[dict]] = {}
            deployment_values = {}
            deployments = ["d1", "d2", "d3"]
            for dep_index, dep in enumerate(deployments):
                deployment_values[dep] = (
                    rng.randint(1, 5),
                    sorted(rng.sample(range(7), rng.randint(1, 4))),
                )
                deployment_packages[dep] = []
            for package_index in range(5):
                ecosystem = rng.choice(list(ecosystems))
                package = f"pkg{package_index}"
                versions = ecosystems[ecosystem]
                released_count = rng.randint(2, 3)
                for version in versions[:released_count]:
                    releases.append(
                        {
                            "ecosystem": ecosystem,
                            "package": package,
                            "version": version,
                            "day": 0,
                            "requires": [],
                        }
                    )
                ranges = [
                    {
                        "introduced": versions[0],
                        "fixed": versions[1],
                    }
                ]
                advisory_id = f"A{package_index}"
                compiled = ranges
                advisories[advisory_id] = {
                    "advisory_id": advisory_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "ranges": compiled,
                    "severity": rng.randint(1, 100),
                    "likelihood": 10,
                    "published_day": 0,
                    "exploited_day": (
                        0 if rng.random() < 0.3 else None
                    ),
                    "event_seq": package_index + 1,
                }
            for package_index in range(5):
                package = f"pkg{package_index}"
                advisory_id = f"A{package_index}"
                advisory = advisories[advisory_id]
                ecosystem = advisory["ecosystem"]
                version = ecosystems[ecosystem][0]
                for dep in deployments:
                    if rng.random() < 0.55:
                        exposures.append(
                            {
                                "deployment_id": dep,
                                "advisory_id": advisory_id,
                                "ecosystem": ecosystem,
                                "opened_day": 0,
                                "fix_by": rng.randint(0, 20),
                                "version": version,
                            }
                        )
                        key = (ecosystem, package)
                        if key not in {
                            (item["ecosystem"], item["package"])
                            for item in deployment_packages[dep]
                        }:
                            deployment_packages[dep].append(
                                {
                                    "ecosystem": ecosystem,
                                    "package": package,
                                    "version": version,
                                }
                            )
            for packages in deployment_packages.values():
                packages.sort(
                    key=lambda item: (item["ecosystem"], item["package"])
                )
            exploited_ids = {
                advisory_id
                for advisory_id, advisory in advisories.items()
                if advisory["exploited_day"] is not None
            }
            yanks = []
            for release in releases:
                if rng.random() < 0.15:
                    yanks.append(
                        {
                            "ecosystem": release["ecosystem"],
                            "package": release["package"],
                            "version": release["version"],
                            "day": 0,
                        }
                    )
            day = rng.randint(0, 2)
            slots = rng.randint(0, 4)
            frozen = {dep for dep in deployments if rng.random() < 0.25}
            old_candidates = build_candidate_index(
                sorted(
                    exposures,
                    key=lambda item: (
                        item["deployment_id"],
                        item["advisory_id"],
                    ),
                ),
                deployment_values,
                advisories,
                releases,
                exploited_ids,
                yanks,
            )
            old_result = PlanCandidateIndex(old_candidates).select(
                day, slots, frozen
            )
            new_result = compute_stage3_plan_upgrades(
                day,
                slots,
                exposures,
                deployment_packages,
                deployment_values,
                advisories,
                releases,
                exploited_ids,
                yanks,
                frozen,
            )
            self.assertEqual(new_result, old_result, f"case {case}")

    def test_54k_plain_policy_probe(self):
        from exposure.stage3_plans import Stage3PlanSelector

        releases = []
        advisories = {}
        exposures = []
        deployment_packages = {}
        deployment_values = {}
        closing_release_versions = {}
        for package_index in range(100):
            package = f"pkg{package_index:03d}"
            for version in ("1.0.0", "2.0.0"):
                releases.append(
                    {
                        "ecosystem": "plain",
                        "package": package,
                        "version": version,
                        "day": 0,
                        "requires": [],
                    }
                )
            closing_release_versions[package] = None
            for k in range(6):
                advisory_id = f"A{package}-{k}"
                advisories[advisory_id] = {
                    "advisory_id": advisory_id,
                    "ecosystem": "plain",
                    "package": package,
                    "ranges": [
                        {"introduced": "1.0.0", "fixed": "2.0.0"}
                    ],
                    "severity": 90 - k * 10,
                    "likelihood": 10,
                    "published_day": 0,
                    "exploited_day": None,
                    "event_seq": 1,
                }
        for dep_index in range(300):
            dep = f"d{dep_index:03d}"
            deployment_values[dep] = (
                (dep_index % 5) + 1,
                [0, 1, 2, 3, 4, 5, 6],
            )
            packages = []
            for package_index in range(30):
                package = f"pkg{(dep_index * 3 + package_index) % 100:03d}"
                packages.append(
                    {
                        "ecosystem": "plain",
                        "package": package,
                        "version": "1.0.0",
                    }
                )
                for k in range(6):
                    exposures.append(
                        {
                            "deployment_id": dep,
                            "advisory_id": f"A{package}-{k}",
                            "ecosystem": "plain",
                            "opened_day": 0,
                            "fix_by": 10,
                            "version": "1.0.0",
                        }
                    )
            deployment_packages[dep] = packages
        self.assertEqual(len(exposures), 54000)
        selector = Stage3PlanSelector(
            exposures,
            deployment_packages,
            deployment_values,
            advisories,
            releases,
            set(),
            [],
        )
        started = time.perf_counter()
        for day in range(180):
            upgrades = selector.select(day, 4)
            self.assertLessEqual(len(upgrades), 4)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 5.0, f"180 selections took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
