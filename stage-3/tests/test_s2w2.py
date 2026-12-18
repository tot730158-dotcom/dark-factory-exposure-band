"""Stage 2 W2 tests: shared plan slots and the Stage-2 starting policy."""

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

from exposure import api  # noqa: E402
from exposure.plans import PlanCandidateIndex  # noqa: E402
from exposure.state import FORMAT, SCHEMA, VERSION, StateStore  # noqa: E402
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


def reset_body(deployments=None):
    if deployments is None:
        deployments = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 3]},
        ]
    return {
        "teams": [
            {"team_id": "t1", "token": "team-token-1"},
            {"team_id": "t2", "token": "team-token-2"},
        ],
        "deployments": deployments,
        "feed_token": "feed-token",
        "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    }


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


def deployments_all_days(*ids):
    return [
        {
            "deployment_id": deployment_id,
            "team_id": "t1",
            "criticality": 3,
            "windows": [0],
        }
        for deployment_id in ids
    ]


class SlotPolicyApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = Server(cls.temp.name).start()
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp.cleanup()

    def reset(self, deployments):
        status, payload = api_call(
            self.port, "POST", "/_test/reset", body=reset_body(deployments)
        )
        self.assertEqual(status, 204, payload)

    def release(self, package, version, day, key, ecosystem=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        status, payload = api_call(
            self.port, "POST", "/releases", token="feed-token", key=key, body=body
        )
        self.assertEqual(status, 201, payload)
        return payload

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
        status, payload = api_call(
            self.port, "POST", "/advisories", token="feed-token", key=key, body=body
        )
        self.assertEqual(status, 201, payload)
        return payload

    def scan(self, deployment_id, packages, day, key):
        status, payload = api_call(
            self.port,
            "POST",
            f"/deployments/{deployment_id}/scans",
            token="scanner-token",
            key=key,
            body={"day": day, "packages": packages},
        )
        self.assertEqual(status, 200, payload)
        return payload

    def plan(self, day, slots, key, expected_status=201):
        status, payload = api_call(
            self.port,
            "POST",
            "/plans",
            token="ops-token",
            key=key,
            body={"day": day, "slots": slots},
        )
        self.assertEqual(status, expected_status, payload)
        if expected_status == 201:
            return json.loads(payload)["plan"]
        return json.loads(payload)

    def export(self):
        status, payload = api_call(self.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def test_nonplain_shared_slots_and_spec_example(self):
        self.reset(deployments_all_days("d1", "d2", "d3", "d4"))
        for eco, pkg, ver, key in [
            ("heron", "libz", "1.0.0", "h1"),
            ("heron", "libz", "2.0", "h2"),
            ("heron", "libz", "2.1", "h3"),
            ("crane", "libz", "1.0", "c1"),
            ("crane", "libz", "2.0", "c2"),
        ]:
            self.release(pkg, ver, 0, key, eco)
        for dep, packages, key in [
            (
                "d1",
                [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}],
                "s1",
            ),
            (
                "d2",
                [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}],
                "s2",
            ),
            (
                "d3",
                [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}],
                "s3",
            ),
            (
                "d4",
                [
                    {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                ],
                "s4",
            ),
        ]:
            self.scan(dep, packages, 0, key)
        self.advisory(
            "A-heron-20", "libz",
            [{"introduced": "1.0.0", "fixed": "2.0"}], 90, 0, "ah20", "heron"
        )
        self.advisory(
            "A-heron-21", "libz",
            [{"introduced": "2.0", "fixed": "2.1"}], 80, 0, "ah21", "heron"
        )
        self.advisory(
            "A-crane", "libz",
            [{"introduced": "1.0", "fixed": "2.0"}], 70, 0, "ac", "crane"
        )
        plan3 = self.plan(0, 3, "p3")
        self.assertEqual(
            plan3["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d3",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d4",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.1",
                },
                {
                    "deployment_id": "d4",
                    "ecosystem": "crane",
                    "package": "libz",
                    "version": "2.0",
                },
            ],
        )
        # Same state on later day: 3 shared slots become 2 then 1.
        plan2 = self.plan(7, 2, "p2")
        self.assertEqual(
            plan2["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d3",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d4",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.1",
                },
            ],
        )
        plan1 = self.plan(14, 1, "p1")
        self.assertEqual(
            plan1["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d3",
                    "ecosystem": "heron",
                    "package": "libz",
                    "version": "2.0",
                },
            ],
        )

    def test_plain_slots_and_slots_zero(self):
        self.reset(deployments_all_days("d1", "d2"))
        self.release("p", "1.0.0", 0, "r1")
        self.release("p", "2.0.0", 0, "r2")
        self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")
        self.scan("d2", [{"package": "p", "version": "1.0.0"}], 0, "s2")
        self.advisory(
            "A1", "p", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, 0, "a1"
        )
        plan1 = self.plan(0, 1, "p1")
        self.assertEqual(
            plan1["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "p",
                    "version": "2.0.0",
                }
            ],
        )
        plan2 = self.plan(7, 2, "p2")
        self.assertEqual(
            plan2["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "p",
                    "version": "2.0.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "plain",
                    "package": "p",
                    "version": "2.0.0",
                },
            ],
        )
        plan0 = self.plan(14, 0, "p0")
        self.assertEqual(plan0["upgrades"], [])
        self.assertEqual(plan0["slots"], 0)

    def test_slot_full_pass_over_and_later_shared_addition(self):
        self.reset(deployments_all_days("d1", "d2", "d3", "d4"))
        for eco, pkg, ver, key in [
            ("heron", "r", "1.0.0", "r1"),
            ("heron", "r", "1.5.0", "r2"),
            ("heron", "r", "2.0", "r3"),
            ("heron", "s", "1.0.0", "s1"),
            ("heron", "s", "2.0", "s2"),
            ("plain", "q", "1.0.0", "q1"),
            ("plain", "q", "2.0.0", "q2"),
        ]:
            self.release(pkg, ver, 0, key, eco)
        self.scan(
            "d1", [{"ecosystem": "heron", "package": "r", "version": "1.5.0"}], 0, "s1"
        )
        self.scan("d2", [{"package": "q", "version": "1.0.0"}], 0, "s2")
        self.scan(
            "d3", [{"ecosystem": "heron", "package": "r", "version": "1.0.0"}], 0, "s3"
        )
        self.scan(
            "d4", [{"ecosystem": "heron", "package": "s", "version": "1.0.0"}], 0, "s4"
        )
        self.advisory(
            "A-high", "r",
            [{"introduced": "1.5", "fixed": "2.0"}], 90, 0, "ah", "heron"
        )
        self.advisory(
            "A-plain", "q",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}], 80, 0, "ap"
        )
        self.advisory(
            "A-share", "r",
            [{"introduced": "1.0", "fixed": "2.0"}], 70, 0, "as", "heron"
        )
        self.advisory(
            "A-none-fit", "s",
            [{"introduced": "1.0.0", "fixed": "2.0"}], 60, 0, "an", "heron"
        )
        plan = self.plan(0, 1, "pass")
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "2.0",
                },
                {
                    "deployment_id": "d3",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "2.0",
                },
            ],
        )

    def test_oldest_that_fits_skips_to_shared_slot_version(self):
        self.reset(deployments_all_days("d1", "d2"))
        for eco, pkg, ver, key in [
            ("heron", "r", "1.0.0", "r1"),
            ("heron", "r", "1.5.0", "r2"),
            ("heron", "r", "2.0", "r3"),
            ("heron", "r", "3.0", "r4"),
        ]:
            self.release(pkg, ver, 0, key, eco)
        self.scan(
            "d1", [{"ecosystem": "heron", "package": "r", "version": "1.5.0"}], 0, "s1"
        )
        self.scan(
            "d2", [{"ecosystem": "heron", "package": "r", "version": "1.0.0"}], 0, "s2"
        )
        self.advisory(
            "A1", "r",
            [{"introduced": "1.5", "fixed": "3.0"}], 90, 0, "a1", "heron"
        )
        self.advisory(
            "A2", "r",
            [{"introduced": "1.0", "fixed": "2.0"}], 80, 0, "a2", "heron"
        )
        plan = self.plan(0, 1, "p1")
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "3.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "3.0",
                },
            ],
        )
        plan2 = self.plan(7, 2, "p2")
        self.assertEqual(
            plan2["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "3.0",
                },
                {
                    "deployment_id": "d2",
                    "ecosystem": "heron",
                    "package": "r",
                    "version": "2.0",
                },
            ],
        )

    def test_release_text_naming_and_export_forgeries(self):
        self.reset(deployments_all_days("d1"))
        self.release("r", "1.0.0", 0, "r1", "wren")
        self.release("r", "2.0.0+patched.7", 0, "r2", "wren")
        self.release("r", "2.1.0+later", 0, "r3", "wren")
        self.scan(
            "d1", [{"ecosystem": "wren", "package": "r", "version": "1.0.0"}], 0, "s1"
        )
        self.advisory(
            "A1", "r",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, 0, "a1", "wren"
        )
        plan = self.plan(0, 1, "p1")
        self.assertEqual(
            plan["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "wren",
                    "package": "r",
                    "version": "2.0.0+patched.7",
                }
            ],
        )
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

                def set_upgrades(state_obj, upgrades):
                    state_obj["plans"]["0"]["upgrades"] = copy.deepcopy(upgrades)
                    state_obj["idempotency"]["ops"]["p1"]["response_body"]["plan"][
                        "upgrades"
                    ] = copy.deepcopy(upgrades)

                def set_slots(state_obj, slots):
                    state_obj["plans"]["0"]["slots"] = slots
                    state_obj["idempotency"]["ops"]["p1"]["request_body"]["slots"] = slots

                assert_forged(
                    lambda st: set_upgrades(st, []),
                    "rule4 missing upgrade",
                )
                assert_forged(
                    lambda st: st["plans"]["0"]["upgrades"][0].__setitem__(
                        "version", "2.0.0+other"
                    ),
                    "version equivalent but not release text",
                )
                assert_forged(
                    lambda st: set_upgrades(
                        st,
                        [
                            {
                                "deployment_id": "d1",
                                "ecosystem": "wren",
                                "package": "r",
                                "version": "2.0.0+patched.7",
                            },
                            {
                                "deployment_id": "d1",
                                "ecosystem": "wren",
                                "package": "r",
                                "version": "2.1.0+later",
                            },
                        ],
                    ),
                    "duplicate deployment ecosystem package",
                )
                assert_forged(
                    lambda st: set_upgrades(
                        st,
                        [
                            {
                                "deployment_id": "d1",
                                "ecosystem": "plain",
                                "package": "r",
                                "version": "2.0.0+patched.7",
                            }
                        ],
                    ),
                    "upgrade wrong ecosystem version",
                )
                assert_forged(
                    lambda st: set_slots(st, 0),
                    "upgrade with zero slots",
                )
            finally:
                target.stop()

    def test_plain_slot_overflow_and_shared_slot_forgeries(self):
        self.reset(deployments_all_days("d1", "d2", "d3"))
        for eco, pkg, ver, key in [
            ("plain", "p", "1.0.0", "p1"),
            ("plain", "p", "2.0.0", "p2"),
            ("heron", "h", "1.0.0", "h1"),
            ("heron", "h", "2.0", "h2"),
        ]:
            self.release(pkg, ver, 0, key, eco)
        self.scan("d1", [{"package": "p", "version": "1.0.0"}], 0, "s1")
        self.scan("d2", [{"package": "p", "version": "1.0.0"}], 0, "s2")
        self.scan("d3", [{"ecosystem": "heron", "package": "h", "version": "1.0.0"}], 0, "s3")
        self.advisory(
            "A-plain", "p",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}], 90, 0, "ap"
        )
        self.advisory(
            "A-heron", "h",
            [{"introduced": "1.0.0", "fixed": "2.0"}], 80, 0, "ah", "heron"
        )
        # Two plain upgrades need two slots; heron needs one.
        plan = self.plan(0, 3, "p3")
        self.assertEqual(len(plan["upgrades"]), 3)
        # Forge a state where slots=1 while two plain upgrades take 2 slots.
        doc = self.export()
        with tempfile.TemporaryDirectory() as other_dir:
            target = Server(other_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, baseline = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)

                def try_forge(state_obj):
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

                forged_state = copy.deepcopy(doc["state"])
                forged_state["plans"]["0"]["slots"] = 1
                forged_state["idempotency"]["ops"]["p3"]["request_body"]["slots"] = 1
                status, out = try_forge(forged_state)
                self.assertEqual(status, 422, out)
                status, out = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(out, baseline)
            finally:
                target.stop()


class SlotHashOrderingUnitTests(unittest.TestCase):
    def candidate(self, dep, adv, eco, pkg, closing, weight, fix_by=10):
        return (dep, adv, eco, pkg, tuple(closing), weight, fix_by, 1 << 0)

    def test_equivalent_versions_share_slot_and_hash(self):
        p20 = parse_version("heron", "2.0")
        p200 = parse_version("heron", "2.0.0")
        p21 = parse_version("heron", "2.1")
        self.assertEqual(p20, p200)
        self.assertEqual(hash(p20), hash(p200))
        candidates = [
            self.candidate("d1", "A1", "heron", "r", [(p20, "2.0")], 100),
            self.candidate("d2", "A2", "heron", "r", [(p200, "2.0.0")], 90),
            self.candidate("d3", "A3", "heron", "r", [(p21, "2.1")], 80),
        ]
        upgrades = PlanCandidateIndex(candidates).select(0, 1)
        self.assertEqual(
            [(u["deployment_id"], u["version"]) for u in upgrades],
            [("d1", "2.0"), ("d2", "2.0.0")],
        )
        upgrades2 = PlanCandidateIndex(candidates).select(0, 2)
        self.assertEqual(
            [(u["deployment_id"], u["version"]) for u in upgrades2],
            [("d1", "2.0"), ("d2", "2.0.0"), ("d3", "2.1")],
        )
        w1 = parse_version("wren", "1.4.0+exp.a")
        w2 = parse_version("wren", "1.4.0+exp.b")
        self.assertEqual(w1, w2)
        self.assertEqual(hash(w1), hash(w2))
        c12 = parse_version("crane", "1.2")
        c120 = parse_version("crane", "1.2-0")
        self.assertEqual(c12, c120)
        self.assertEqual(hash(c12), hash(c120))

    def test_ranking_tie_and_pass_over_ordering(self):
        p1 = parse_version("heron", "2.0")
        candidates = [
            self.candidate("d1", "A2", "heron", "r", [(p1, "2.0")], 100),
            self.candidate("d1", "A3", "heron", "q", [(p1, "2.0")], 100),
            self.candidate("d2", "A1", "heron", "r", [(p1, "2.0")], 100),
        ]
        # Candidates must arrive sorted by (deployment_id, advisory_id), as the
        # policy index assumes; verify tie ordering and shared-slot selection.
        upgrades = PlanCandidateIndex(candidates).select(0, 1)
        self.assertEqual(
            [(u["deployment_id"], u["package"]) for u in upgrades],
            [("d1", "r"), ("d2", "r")],
        )


class PlanSelectionEquivalenceTests(unittest.TestCase):
    def reference_select(self, candidates, day, slots, frozen):
        if slots <= 0:
            return []
        buckets = {}
        bit = 1 << (day % 7)
        for candidate in candidates:
            if candidate[7] & bit:
                buckets.setdefault(candidate[5], []).append(candidate)
        if not buckets:
            return []
        levels = set()
        for base_weight in buckets:
            levels.add(base_weight)
            levels.add(base_weight * 5)
        selected_pairs = set()
        slot_keys = set()
        slot_count = 0
        upgrades = []
        for weight in sorted(levels, reverse=True):
            sources = []
            direct = buckets.get(weight)
            if direct is not None:
                sources.append((direct, False))
            if weight % 5 == 0:
                overdue_base = buckets.get(weight // 5)
                if overdue_base is not None:
                    sources.append((overdue_base, True))
            if not sources:
                continue
            pointers = [0] * len(sources)
            while True:
                best_index = None
                best_candidate = None
                for source_index, (source, must_be_overdue) in enumerate(sources):
                    pointer = pointers[source_index]
                    while pointer < len(source):
                        candidate = source[pointer]
                        if (day > candidate[6]) == must_be_overdue:
                            break
                        pointer += 1
                    pointers[source_index] = pointer
                    if pointer < len(source):
                        candidate = source[pointer]
                        if best_candidate is None or (
                            candidate[0],
                            candidate[1],
                        ) < (best_candidate[0], best_candidate[1]):
                            best_candidate = candidate
                            best_index = source_index
                if best_candidate is None:
                    break
                pointers[best_index] += 1
                (
                    deployment_id,
                    advisory_id,
                    ecosystem,
                    package,
                    closing_versions,
                ) = best_candidate[:5]
                if frozen and deployment_id in frozen:
                    continue
                pair = (deployment_id, ecosystem, package)
                if pair in selected_pairs or not closing_versions:
                    continue
                chosen_text = None
                chosen_key = None
                if slot_count < slots:
                    chosen_parsed, chosen_text = closing_versions[0]
                    if ecosystem != "plain":
                        chosen_key = (ecosystem, package, chosen_parsed)
                elif ecosystem != "plain":
                    for released_parsed, released_text in closing_versions:
                        key = (ecosystem, package, released_parsed)
                        if key in slot_keys:
                            chosen_text = released_text
                            chosen_key = key
                            break
                if chosen_text is None:
                    continue
                selected_pairs.add(pair)
                if ecosystem == "plain":
                    slot_count += 1
                elif chosen_key not in slot_keys:
                    slot_keys.add(chosen_key)
                    slot_count += 1
                upgrades.append(
                    {
                        "deployment_id": deployment_id,
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": chosen_text,
                    }
                )
        return upgrades

    def test_optimized_selection_matches_reference(self):
        import random

        rng = random.Random(20261218)
        ecosystems = ["plain", "heron", "wren"]
        version_cache = {}
        for eco in ecosystems:
            version_cache[eco] = [
                (parse_version(eco, f"2.{i}.0"), f"2.{i}.0") for i in range(4)
            ]
        for _ in range(40):
            candidates = []
            seen = set()
            for _ in range(rng.randint(1, 45)):
                dep = f"d{rng.randint(0, 9)}"
                adv = f"A{rng.randint(0, 12)}"
                if (dep, adv) in seen:
                    continue
                seen.add((dep, adv))
                eco = rng.choice(ecosystems)
                pkg = f"p{rng.randint(0, 3)}"
                closing = tuple(
                    rng.sample(version_cache[eco], rng.randint(1, 3))
                )
                closing = tuple(sorted(closing, key=lambda item: item[0]))
                weight = rng.choice([10, 20, 50, 100])
                fix_by = rng.choice([0, 1, 2])
                mask = 0
                for d in range(7):
                    if rng.random() < 0.6:
                        mask |= 1 << d
                if mask == 0:
                    mask = 1
                candidates.append(
                    (dep, adv, eco, pkg, closing, weight, fix_by, mask)
                )
            candidates.sort(key=lambda item: (item[0], item[1]))
            index = PlanCandidateIndex(candidates)
            for day in range(7):
                for slots in (0, 1, 2, 4, 50):
                    frozen = (
                        {f"d{rng.randint(0, 9)}"} if rng.random() < 0.3 else set()
                    )
                    self.assertEqual(
                        index.select(day, slots, frozen),
                        self.reference_select(candidates, day, slots, frozen),
                        (day, slots, frozen),
                    )


class PlainSelectionScaleRegressionTests(unittest.TestCase):
    def test_plain_54k_candidates_180_plans_stay_fast(self):
        candidates = []
        closing = ((parse_version("plain", "2.0.0"), "2.0.0"),)
        for dep_index in range(300):
            dep = f"d{dep_index:03d}"
            for package_index in range(30):
                pkg = f"pkg{(dep_index * 3 + package_index) % 100:03d}"
                for advisory_index in range(6):
                    candidates.append(
                        (
                            dep,
                            f"A{pkg}-{advisory_index}",
                            "plain",
                            pkg,
                            closing,
                            90 - advisory_index * 10,
                            0,
                            (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6),
                        )
                    )
        candidates.sort(key=lambda item: (item[0], item[1]))
        self.assertEqual(len(candidates), 54000)
        index = PlanCandidateIndex(candidates)
        started = time.perf_counter()
        for day in range(180):
            upgrades = index.select(day, 4)
            self.assertLessEqual(len(upgrades), 4)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 5.0, f"180 plain selections took {elapsed:.3f}s")


class MaxVolumePerfTest(unittest.TestCase):
    def test_54k_exposure_180_plan_import(self):
        with tempfile.TemporaryDirectory() as data_dir:
            store = StateStore(data_dir)

            def dispatch(method, path, *, token=None, key=None, body=None, query=""):
                headers = {}
                if token is not None:
                    headers["Authorization"] = f"Bearer {token}"
                if key is not None:
                    headers["Idempotency-Key"] = key
                data = None
                if body is not None:
                    data = json.dumps(body).encode("utf-8")
                    headers["Content-Type"] = "application/json"
                status, out = api.dispatch(
                    store, method, path, query, headers, data or b""
                )
                if status not in (200, 201, 204):
                    raise AssertionError((status, out[:300]))
                return out

            teams = [
                {"team_id": f"t{i}", "token": f"tt{i}"} for i in range(20)
            ]
            deployments = [
                {
                    "deployment_id": f"d{i:03d}",
                    "team_id": f"t{i % 20}",
                    "criticality": 1 + (i % 5),
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                }
                for i in range(300)
            ]
            dispatch(
                "POST",
                "/_test/reset",
                body={
                    "teams": teams,
                    "deployments": deployments,
                    "feed_token": "feed",
                    "scanner_token": "scan",
                    "ops_token": "ops",
                },
            )
            ecosystems = ["wren", "heron", "crane", "plain"]
            packages = [f"pkg{i:03d}" for i in range(100)]
            versions = ["1.0.0"] + [f"2.{j}.0" for j in range(29)]
            for pi, package in enumerate(packages):
                ecosystem = ecosystems[pi % 4]
                for j, version in enumerate(versions):
                    dispatch(
                        "POST",
                        "/releases",
                        token="feed",
                        key=f"r-{pi}-{j}",
                        body={
                            "ecosystem": ecosystem,
                            "package": package,
                            "version": version,
                            "day": 0,
                        },
                    )
            severities = [90, 80, 70, 60, 50, 40]
            for pi, package in enumerate(packages):
                ecosystem = ecosystems[pi % 4]
                for k in range(6):
                    dispatch(
                        "POST",
                        "/advisories",
                        token="feed",
                        key=f"a-{pi}-{k}",
                        body={
                            "advisory_id": f"A{pi:03d}-{k}",
                            "ecosystem": ecosystem,
                            "package": package,
                            "ranges": [
                                {"introduced": "1.0.0", "fixed": "2.0.0"}
                            ],
                            "severity": severities[k],
                            "likelihood": 100,
                            "day": 0,
                        },
                    )
            for i in range(300):
                chosen = list(
                    dict.fromkeys(packages[(i * 3 + j) % 100] for j in range(30))
                )
                scan_packages = [
                    {
                        "ecosystem": ecosystems[packages.index(package) % 4],
                        "package": package,
                        "version": "1.0.0",
                    }
                    for package in chosen
                ]
                dispatch(
                    "POST",
                    f"/deployments/d{i:03d}/scans",
                    token="scan",
                    key=f"s-{i}",
                    body={"day": 0, "packages": scan_packages},
                )
            yank_count = 0
            for pi, package in enumerate(packages):
                ecosystem = ecosystems[pi % 4]
                for j in range(23, 29):
                    dispatch(
                        "POST",
                        "/yanks",
                        token="feed",
                        key=f"y-{pi}-{j}",
                        body={
                            "ecosystem": ecosystem,
                            "package": package,
                            "version": f"2.{j}.0",
                            "day": 0,
                        },
                    )
                    yank_count += 1
            dispatch(
                "POST",
                "/plans",
                token="ops",
                key="plan-3",
                body={"day": 3, "slots": 1000},
            )
            for day in range(4, 183):
                dispatch(
                    "POST",
                    "/plans",
                    token="ops",
                    key=f"plan-{day}",
                    body={"day": day, "slots": 0},
                )
            doc_bytes = store.export_bytes()
            self.assertEqual(len(store.state["exposures"]), 54000)
            self.assertEqual(len(store.state["yanks"]), 600)
            self.assertEqual(len(store.state["plans"]), 180)
        with tempfile.TemporaryDirectory() as server_dir:
            target = Server(server_dir).start()
            try:
                started = time.perf_counter()
                status, payload = raw_call(
                    target.port,
                    "POST",
                    "/_test/import",
                    headers={"Content-Type": "application/json"},
                    body_bytes=doc_bytes,
                    timeout=30.0,
                )
                elapsed = time.perf_counter() - started
                self.assertEqual(status, 204, payload)
                self.assertLess(elapsed, 10.0, f"import took {elapsed:.3f}s")
                status, exported = raw_call(
                    target.port, "GET", "/_test/export", timeout=30.0
                )
                self.assertEqual(status, 200)
                self.assertEqual(exported, doc_bytes)
            finally:
                target.stop()


if __name__ == "__main__":
    unittest.main()
