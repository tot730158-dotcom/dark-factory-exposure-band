"""Stage 2 W1 tests: ecosystems, version orders, records and filtering."""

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

from exposure.errors import ApiError  # noqa: E402
from exposure.state import FORMAT, SCHEMA, VERSION  # noqa: E402
from exposure.validation import validate_version  # noqa: E402
from exposure.versions import (  # noqa: E402
    parse_version,
    same_version,
    validate_ecosystem,
)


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
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [0]},
        ],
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


class VersionParserTests(unittest.TestCase):
    def assertBadVersion(self, ecosystem, value):
        with self.assertRaises(ApiError) as ctx:
            validate_version(value, ecosystem)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_plain_versions(self):
        self.assertTrue(same_version("plain", "1.2.3", "1.2.3"))
        self.assertLess(parse_version("plain", "1.9.0"), parse_version("plain", "1.10.0"))
        for bad in ["01.0.0", "1.0", "1.0.0-rc", "1.0.0+meta", "a.b.c", ""]:
            self.assertBadVersion("plain", bad)

    def test_wren_versions(self):
        valid = [
            "1.4.0",
            "1.4.0-rc.2",
            "1.4.0+exp.7",
            "1.4.0-rc.2+exp.7",
            "0.0.0-0",
            "1.2.3-alpha.1",
            "1.2.3-0a",
            "1.2.3--",
            "1.2.3+001",
        ]
        for value in valid:
            self.assertEqual(validate_version(value, "wren"), value)
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0-1",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ]
        for left, right in zip(ordered, ordered[1:]):
            self.assertLess(
                parse_version("wren", left),
                parse_version("wren", right),
                f"{left} should be older than {right}",
            )
        self.assertTrue(
            same_version("wren", "1.4.0+exp.7", "1.4.0")
        )
        self.assertTrue(
            same_version("wren", "1.4.0-rc.2+a", "1.4.0-rc.2+b")
        )
        for bad in [
            "1.0.0-01",
            "1.0.0-1234567890",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-a..b",
            "01.0.0",
            "1.0.0-rc.2+build..1",
            "1.0.0-rc.2+",
            "1.0.0-café",
        ]:
            self.assertBadVersion("wren", bad)

    def test_heron_versions(self):
        valid = [
            "2.0",
            "1.4.2",
            "1!0.3",
            "2.0rc1",
            "2.0.post3",
            "3.1.dev0",
            "1.2.3.4.5",
            "0!1.0",
        ]
        for value in valid:
            self.assertEqual(validate_version(value, "heron"), value)
        ordered = [
            "1.0.dev1",
            "1.0.dev2",
            "1.0a1",
            "1.0b1",
            "1.0rc1",
            "1.0rc2",
            "1.0",
            "1.0.post1",
            "1.0.post2",
            "1.9",
            "1.10",
            "2.0",
            "1!0.1",
        ]
        for left, right in zip(ordered, ordered[1:]):
            self.assertLess(
                parse_version("heron", left),
                parse_version("heron", right),
                f"{left} should be older than {right}",
            )
        self.assertTrue(same_version("heron", "2.0", "2.0.0"))
        self.assertTrue(same_version("heron", "2.0.0.0.0", "2.0"))
        for bad in [
            "2.0.0.0.0.0",
            "01.0",
            "2.0alpha1",
            "2.0-post1",
            "2.0a",
            "2.0.post",
            "1!2.0a1.post2",
            "2.0rc01",
            "2.0 ",
            "!2.0",
        ]:
            self.assertBadVersion("heron", bad)

    def test_crane_versions(self):
        valid = [
            "1.2",
            "1.2-3",
            "2:0.9~rc1-1",
            "1.10+dfsg.1",
            "1.001",
            "1.2-0",
            "1.0~",
            "1a",
            "1.2-007",
            "1..2",
        ]
        for value in valid:
            self.assertEqual(validate_version(value, "crane"), value)
        ordered = [
            "1.0~~",
            "1.0~",
            "1.0",
            "1.0-1",
            "1.0-2",
            "1.0a",
            "1.0b",
            "1.0.",
            "1.0+",
            "1.2",
            "1.02a",
            "1.9",
            "1.10",
            "9.9",
            "1:0.1",
        ]
        for left, right in zip(ordered, ordered[1:]):
            self.assertLess(
                parse_version("crane", left),
                parse_version("crane", right),
                f"{left} should be older than {right}",
            )
        self.assertTrue(same_version("crane", "1.2", "1.2-0"))
        self.assertTrue(same_version("crane", "1.2", "1.2-00"))
        self.assertTrue(same_version("crane", "1.02", "1.2"))
        self.assertLess(parse_version("crane", "1.0~"), parse_version("crane", "1.0a"))
        self.assertLess(parse_version("crane", "1.0A"), parse_version("crane", "1.0a"))
        self.assertLess(parse_version("crane", "1.0~a"), parse_version("crane", "1.0~b"))
        for bad in [
            "abc",
            "1.2-",
            ":1.2",
            "1:2:3",
            "1.2-3-4",
            "1234567890.1",
            "1.2-1234567890",
            "01:1.0",
            "1.2_3",
            "1.2 ",
        ]:
            self.assertBadVersion("crane", bad)

    def test_length_and_ecosystem_validation(self):
        long_wren = "1.0.0-" + "a" * 60
        long_crane = "1" + "a" * 64
        self.assertGreater(len(long_wren), 64)
        self.assertGreater(len(long_crane), 64)
        self.assertBadVersion("wren", long_wren)
        self.assertBadVersion("crane", long_crane)
        for bad in ["rust", "", "Plain", None, 1]:
            with self.assertRaises(ApiError) as ctx:
                validate_ecosystem(bad)
            self.assertEqual(ctx.exception.status, 422)


class EcosystemApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = Server(cls.temp.name).start()
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp.cleanup()

    def setUp(self):
        status, payload = api_call(
            self.port, "POST", "/_test/reset", body=reset_body()
        )
        self.assertEqual(status, 204, payload)

    def call(self, method, path, **kwargs):
        return api_call(self.port, method, path, **kwargs)

    def release(self, package, version, day, key, ecosystem=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call(
            "POST", "/releases", token="feed-token", key=key, body=body
        )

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

    def export(self):
        status, payload = self.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        return json.loads(payload)

    def test_ecosystem_defaults_and_validation(self):
        status, payload = self.release("libz", "1.0.0", 0, "r1")
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload),
            {
                "release": {
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [],
                }
            },
        )
        status, payload = self.release("libz", "1.4.0-rc.2+exp.7", 0, "r2", "wren")
        self.assertEqual(status, 201, payload)
        self.assertEqual(json.loads(payload)["release"]["ecosystem"], "wren")
        for index, bad in enumerate(["rust", "", "Plain", None, 3, [], {}]):
            status, payload = self.call(
                "POST",
                "/releases",
                token="feed-token",
                key=f"bad-eco-{index}",
                body={
                    "ecosystem": bad,
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                },
            )
            self.assertEqual(status, 422, (bad, payload))
            self.assertEqual(json.loads(payload)["error"]["code"], "validation_failed")
        status, payload = self.release("libz", "1.0.0-rc.1", 0, "plain-bad", "plain")
        self.assertEqual(status, 422, payload)
        status, payload = self.call(
            "POST",
            "/releases",
            token="feed-token",
            key="extra-field",
            body={
                "ecosystem": "plain",
                "package": "libz",
                "version": "2.0.0",
                "day": 0,
                "unknown": 1,
            },
        )
        self.assertEqual(status, 422, payload)
        # Advisory default and version validation in advisory ecosystem.
        status, payload = self.advisory(
            "A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 0, "a1"
        )
        self.assertEqual(status, 201, payload)
        advisory = json.loads(payload)["advisory"]
        self.assertEqual(advisory["ecosystem"], "plain")
        status, payload = self.advisory(
            "A-bad",
            "libz",
            [{"introduced": "2.0rc1", "fixed": "2.0"}],
            50,
            0,
            "a-bad",
            "plain",
        )
        self.assertEqual(status, 422, payload)
        status, payload = self.advisory(
            "A-heron",
            "libz",
            [{"introduced": "2.0rc1", "fixed": "2.0"}],
            50,
            0,
            "a-heron",
            "heron",
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(json.loads(payload)["advisory"]["ecosystem"], "heron")

    def test_packages_and_exposures_across_ecosystems(self):
        for eco, ver, key in [
            ("plain", "1.0.0", "rp"),
            ("wren", "1.0.0", "rw"),
            ("crane", "1.0.0", "rc"),
            ("heron", "1.0.0", "rh"),
            ("wren", "2.0.0", "rw2"),
            ("crane", "2.0.0", "rc2"),
            ("plain", "2.0.0", "rp2"),
        ]:
            status, payload = self.release("libz", ver, 0, key, eco)
            self.assertEqual(status, 201, payload)
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "heron", "package": "alpha", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "zeta", "version": "1.0.0"},
            ],
            0,
            "scan-d1",
        )
        self.assertEqual(status, 409, payload)
        for eco, pkg in [
            ("heron", "alpha"),
            ("crane", "zeta"),
        ]:
            status, payload = self.release(pkg, "1.0.0", 0, f"rel-{eco}-{pkg}", eco)
            self.assertEqual(status, 201, payload)
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "heron", "package": "alpha", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "zeta", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
            ],
            0,
            "scan-d1b",
        )
        self.assertEqual(status, 200, payload)
        packages = json.loads(payload)["deployment"]["packages"]
        self.assertEqual(
            packages,
            [
                {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "zeta", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "alpha", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        )
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
            0,
            "scan-distinct-ok",
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
            0,
            "scan-dup-bad",
        )
        self.assertEqual(status, 422, payload)
        # Deployment packages carry ecosystems.
        status, payload = self.call(
            "GET", "/deployments/d1", token="team-token-1"
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload)["deployment"]["packages"][0]["ecosystem"], "plain"
        )

        # Two advisories on the same package name in different ecosystems.
        for aid, eco, day, key in [
            ("A-plain", "plain", 0, "ap"),
            ("A-wren", "wren", 0, "aw"),
            ("A-crane", "crane", 0, "ac"),
        ]:
            status, payload = self.advisory(
                aid,
                "libz",
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                80,
                day,
                key,
                eco,
            )
            self.assertEqual(status, 201, payload)
        status, payload = self.scan(
            "d2",
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
            ],
            1,
            "scan-d2",
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.call("GET", "/exposures?ecosystem=wren", token="ops-token")
        self.assertEqual(status, 200, payload)
        doc = json.loads(payload)
        self.assertFalse(doc["has_more"])
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"], e["ecosystem"], e["package"])
             for e in doc["exposures"]],
            [("d1", "A-wren", "wren", "libz"), ("d2", "A-wren", "wren", "libz")],
        )
        status, payload = self.call(
            "GET", "/exposures?ecosystem=wren&limit=1", token="ops-token"
        )
        self.assertEqual(status, 200, payload)
        doc = json.loads(payload)
        self.assertEqual([e["advisory_id"] for e in doc["exposures"]], ["A-wren"])
        self.assertTrue(doc["has_more"])
        status, payload = self.call(
            "GET", "/exposures?ecosystem=wren&after=d1/A-wren", token="ops-token"
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            [e["deployment_id"] for e in json.loads(payload)["exposures"]], ["d2"]
        )
        status, payload = self.call(
            "GET", "/exposures?ecosystem=wren&after=d2/A-wren", token="ops-token"
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["exposures"], [])
        status, payload = self.call(
            "GET", "/exposures?ecosystem=crane&deployment_id=d2", token="ops-token"
        )
        self.assertEqual(status, 200, payload)
        doc = json.loads(payload)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"], e["ecosystem"])
             for e in doc["exposures"]],
            [("d2", "A-crane", "crane")],
        )
        status, payload = self.call("GET", "/exposures?ecosystem=heron", token="ops-token")
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["exposures"], [])
        for bad in ["", "rust", "Plain", "wren&ecosystem=crane"]:
            status, payload = self.call(
                "GET", f"/exposures?ecosystem={bad}", token="ops-token"
            )
            self.assertEqual(status, 422, (bad, payload))
            self.assertEqual(json.loads(payload)["error"]["code"], "validation_failed")
        status, payload = self.call("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200, payload)
        self.assertEqual(len(json.loads(payload)["exposures"]), 4)

    def test_version_equivalence_release_scan_and_plan(self):
        # Wren build metadata ignored; heron padded; crane revision 0 equivalence.
        cases = [
            ("wren", "1.4.0+exp.7", "1.4.0", "1.4.0+build.2", "we"),
            ("heron", "2.0", "2.0.0", "2.0.0.0", "he"),
            ("crane", "1.2", "1.2-0", "1.2-00", "ce"),
        ]
        day = 0
        for eco, first, second, third, prefix in cases:
            status, payload = self.release("eq", first, day, f"{prefix}-r", eco)
            self.assertEqual(status, 201, payload)
            for index, dup in enumerate([second, third]):
                status, payload = self.release(
                    "eq", dup, day, f"{prefix}-dup-{index}", eco
                )
                self.assertEqual(status, 409, payload)
                self.assertEqual(json.loads(payload)["error"]["code"], "already_released")
        # Scan resolves by equivalence and keeps the text the scan wrote.
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "wren", "package": "eq", "version": "1.4.0"},
                {"ecosystem": "heron", "package": "eq", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "eq", "version": "1.2-00"},
            ],
            1,
            "scan-eq",
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            json.loads(payload)["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "eq", "version": "1.2-00"},
                {"ecosystem": "heron", "package": "eq", "version": "2.0.0"},
                {"ecosystem": "wren", "package": "eq", "version": "1.4.0"},
            ],
        )
        # Plan closing uses ecosystem order and equivalence at the range boundary,
        # and names each release text as it was released.
        for eco, newer, key in [
            ("wren", "2.0.0+patched", "w2"),
            ("heron", "2.1", "h2"),
            ("crane", "2.4-0", "c2"),
        ]:
            status, payload = self.release("eq", newer, 1, key, eco)
            self.assertEqual(status, 201, payload)
        range_cases = [
            ("A-wren", "wren", "1.0.0", "2.0.0", "aw"),
            ("A-heron", "heron", "1.0", "2.1.0", "ah"),
            ("A-crane", "crane", "1.0", "2.4", "ac"),
        ]
        for aid, eco, introduced, fixed, key in range_cases:
            status, payload = self.advisory(
                aid,
                "eq",
                [{"introduced": introduced, "fixed": fixed}],
                90,
                1,
                key,
                eco,
            )
            self.assertEqual(status, 201, payload)
        status, payload = self.call(
            "POST",
            "/plans",
            token="ops-token",
            key="plan-1",
            body={"day": 3, "slots": 10},
        )
        self.assertEqual(status, 201, payload)
        upgrades = json.loads(payload)["plan"]["upgrades"]
        self.assertEqual(
            sorted(
                (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                for u in upgrades
            ),
            [
                ("d1", "crane", "eq", "2.4-0"),
                ("d1", "heron", "eq", "2.1"),
                ("d1", "wren", "eq", "2.0.0+patched"),
            ],
        )

    def test_plan_upgrades_include_ecosystem_and_release_text(self):
        for eco, key in [("wren", "w1"), ("crane", "c1"), ("plain", "p1")]:
            status, payload = self.release(
                "libz", "1.0.0" if eco != "crane" else "1.0", 0, key, eco
            )
            self.assertEqual(status, 201, payload)
        for eco, new, key in [
            ("wren", "2.0.0+patched", "w1"),
            ("wren", "2.1.0+later", "w2"),
            ("crane", "2.0-0", "c1"),
            ("plain", "2.0.0", "p1"),
        ]:
            status, payload = self.release("libz", new, 0, key + "-new", eco)
            self.assertEqual(status, 201, payload)
        for eco, aid, fixed, key in [
            ("wren", "A-wren", "2.0.0", "aw"),
            ("crane", "A-crane", "2.0", "ac"),
            ("plain", "A-plain", "2.0.0", "ap"),
        ]:
            status, payload = self.advisory(
                aid,
                "libz",
                [{"introduced": None, "fixed": fixed}],
                90,
                0,
                key,
                eco,
            )
            self.assertEqual(status, 201, payload)
        status, payload = self.scan(
            "d1",
            [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
            0,
            "scan-plan",
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.call(
            "POST",
            "/plans",
            token="ops-token",
            key="plan-day3",
            body={"day": 3, "slots": 10},
        )
        self.assertEqual(status, 201, payload)
        upgrades = json.loads(payload)["plan"]["upgrades"]
        self.assertEqual(
            sorted(
                (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                for u in upgrades
            ),
            [
                ("d1", "crane", "libz", "2.0-0"),
                ("d1", "plain", "libz", "2.0.0"),
                ("d1", "wren", "libz", "2.0.0+patched"),
            ],
        )

    def test_unknown_release_ecosystem_and_export_forgeries(self):
        status, payload = self.release("libz", "1.0.0+meta", 0, "r-wren", "wren")
        self.assertEqual(status, 201, payload)
        status, payload = self.release("libz", "1.0.0-rc.1", 0, "r-wren-pre", "wren")
        self.assertEqual(status, 201, payload)
        status, payload = self.release("libz", "2.0.0", 0, "r-wren2", "wren")
        self.assertEqual(status, 201, payload)
        status, payload = self.scan(
            "d1",
            [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
            0,
            "scan-ok",
        )
        self.assertEqual(status, 200, payload)
        status, payload = self.scan(
            "d2",
            [{"ecosystem": "wren", "package": "libz", "version": "9.9.9"}],
            0,
            "scan-bad",
        )
        self.assertEqual(status, 409, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "unknown_release")
        status2, payload2 = self.scan(
            "d2",
            [{"ecosystem": "wren", "package": "libz", "version": "9.9.9"}],
            0,
            "scan-bad",
        )
        self.assertEqual(status2, 409)
        self.assertEqual(payload2, payload)
        status, payload = self.advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            90,
            0,
            "adv1",
            "wren",
        )
        self.assertEqual(status, 201, payload)
        status, payload = self.call(
            "POST",
            "/plans",
            token="ops-token",
            key="plan-export",
            body={"day": 0, "slots": 2},
        )
        self.assertEqual(status, 201, payload)
        self.assertEqual(
            json.loads(payload)["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "2.0.0",
                }
            ],
        )
        doc = self.export()
        self.assertEqual(doc["format"], FORMAT)
        self.assertEqual(doc["schema"], SCHEMA)
        self.assertEqual(doc["version"], VERSION)
        self.assertIn('"ecosystem": "wren"', json.dumps(doc["state"]))

        # Roundtrip into a fresh server is exact.
        with tempfile.TemporaryDirectory() as other_dir:
            target = Server(other_dir).start()
            try:
                status, payload = api_call(
                    target.port, "POST", "/_test/import", body=doc
                )
                self.assertEqual(status, 204, payload)
                status, payload = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(payload), doc)

                def recompute(state_obj):
                    checksum_payload = {
                        "format": FORMAT,
                        "version": VERSION,
                        "schema": SCHEMA,
                        "state": state_obj,
                    }
                    canonical = json.dumps(
                        checksum_payload,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                    forged = dict(checksum_payload)
                    forged["checksum"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
                    return forged

                def assert_forged(mutator, label):
                    state_obj = copy.deepcopy(doc["state"])
                    mutator(state_obj)
                    status, payload = api_call(
                        target.port,
                        "POST",
                        "/_test/import",
                        body=recompute(state_obj),
                    )
                    self.assertEqual(status, 422, (label, payload))
                    self.assertEqual(
                        json.loads(payload)["error"]["code"], "validation_failed", label
                    )

                assert_forged(
                    lambda st: st["releases"][0].pop("ecosystem"),
                    "release missing ecosystem",
                )
                assert_forged(
                    lambda st: st["releases"][0].__setitem__("ecosystem", "rust"),
                    "release unknown ecosystem",
                )
                assert_forged(
                    lambda st: st["advisories"]["A1"].pop("ecosystem"),
                    "advisory missing ecosystem",
                )
                assert_forged(
                    lambda st: st["deployments"]["d1"]["packages"][0].__setitem__(
                        "ecosystem", "crane"
                    ),
                    "deployment package ecosystem mismatch",
                )
                assert_forged(
                    lambda st: st["deployments"]["d1"]["packages"].append(
                        dict(st["deployments"]["d1"]["packages"][0])
                    ),
                    "deployment duplicate package",
                )
                assert_forged(
                    lambda st: st["exposures"]["d1/A1"].__setitem__("ecosystem", "plain"),
                    "exposure ecosystem mismatch",
                )
                assert_forged(
                    lambda st: st["plans"]["0"]["upgrades"][0].pop("ecosystem"),
                    "plan upgrade missing ecosystem",
                )
                assert_forged(
                    lambda st: st["releases"][0].__setitem__("version", "1.0.0-01"),
                    "release invalid version for ecosystem",
                )
                assert_forged(
                    lambda st: st["scans"][0]["packages"][0].pop("ecosystem"),
                    "scan package missing ecosystem",
                )
                assert_forged(
                    lambda st: st["plans"]["0"]["upgrades"][0].__setitem__(
                        "version", "2.0.0+other"
                    ),
                    "plan upgrade version not release text",
                )
                assert_forged(
                    lambda st: st["releases"].append(
                        {
                            "ecosystem": "wren",
                            "package": "libz",
                            "version": "1.0.0+build9",
                            "day": 0,
                        }
                    ),
                    "duplicate version equivalence release",
                )
                # Verify failed imports changed nothing.
                status, payload = api_call(target.port, "GET", "/_test/export")
                self.assertEqual(json.loads(payload), doc)
            finally:
                target.stop()


if __name__ == "__main__":
    unittest.main()
