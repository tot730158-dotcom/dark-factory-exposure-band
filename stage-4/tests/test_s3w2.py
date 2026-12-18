"""Stage 3 W2 tests: top-level packages and exposure via."""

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

from exposure.requirements import (  # noqa: E402
    DeploymentRequirementGraph,
    exposure_via,
    top_level_packages,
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


class BaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []
        self.server = self.start_server()
        self.port = self.server.port
        self.counter = 0
        status, _ = api_call(
            self.port, "POST", "/_test/reset", body=reset_body()
        )
        self.assertEqual(status, 204)

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start_server(self, data_dir=None):
        path = data_dir or os.path.join(
            self.tmp.name, f"data-{len(self.servers)}"
        )
        server = ServerProcess(path)
        server.start()
        self.servers.append(server)
        return server

    def key(self, prefix="k"):
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def release(
        self,
        package,
        version,
        day,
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

    def scan(self, deployment_id, packages, day, server=None):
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
        day,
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

    def exposures(self, query="", token="ops-token", server=None):
        server = server or self.server
        path = "/exposures" + (f"?{query}" if query else "")
        status, payload = api_call(server.port, "GET", path, token=token)
        self.assertEqual(status, 200, payload)
        return json.loads(payload)

    def via_map(self, token="ops-token", server=None):
        return {
            (item["deployment_id"], item["advisory_id"]): item["via"]
            for item in self.exposures(token=token, server=server)["exposures"]
        }

    def export_raw(self, server=None):
        server = server or self.server
        status, raw = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return raw

    def graph_releases(self, specs):
        releases = []
        for spec in specs:
            ecosystem, package, version, requires = spec
            releases.append(
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                    "day": 0,
                    "requires": [
                        {
                            "package": item["package"],
                            "range": {
                                "introduced": item["range"]["introduced"],
                                "fixed": item["range"]["fixed"],
                            },
                        }
                        for item in requires
                    ],
                }
            )
        return releases


class ViaApiTests(BaseTests):
    def test_direct_top_level_and_self_via(self):
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory(
            "A1",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            0,
        )
        result = self.exposures()
        self.assertEqual(len(result["exposures"]), 1)
        view = result["exposures"][0]
        self.assertEqual(view["via"], ["libz"])
        self.assertEqual(
            set(view.keys()),
            {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "version",
                "via",
                "opened_day",
                "fix_by",
                "exploited",
                "overdue",
                "accepted_until",
            },
        )
        # Deployment records remain unchanged (no via there).
        status, payload = api_call(
            self.port, "GET", "/deployments/d1", token="ops-token"
        )
        self.assertEqual(status, 200)
        deployment = json.loads(payload)["deployment"]
        self.assertEqual(
            deployment["packages"],
            [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        )
        self.assertNotIn("via", deployment)
        self.assertNotIn("via", deployment["packages"][0])

    def test_parent_child_chain(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "app",
            "1.0.0",
            0,
            requires=[{"package": "api", "range": full}],
        )
        self.release(
            "api",
            "1.0.0",
            0,
            requires=[{"package": "libz", "range": full}],
        )
        self.release("libz", "1.0.0", 0)
        self.scan(
            "d1",
            [("app", "1.0.0"), ("api", "1.0.0"), ("libz", "1.0.0")],
            0,
        )
        for advisory_id, package in [
            ("A-app", "app"),
            ("A-api", "api"),
            ("A-libz", "libz"),
        ]:
            self.advisory(
                advisory_id,
                package,
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                0,
            )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-app"): ["app"],
                ("d1", "A-api"): ["app"],
                ("d1", "A-libz"): ["app"],
            },
        )

    def test_multiple_top_levels_ordering_and_diamond_dedupe(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "beta", "1.0.0", 0, requires=[{"package": "mid2", "range": full}]
        )
        self.release(
            "alpha", "1.0.0", 0, requires=[{"package": "mid1", "range": full}]
        )
        self.release(
            "mid1", "1.0.0", 0, requires=[{"package": "shared", "range": full}]
        )
        self.release(
            "mid2", "1.0.0", 0, requires=[{"package": "shared", "range": full}]
        )
        self.release("shared", "1.0.0", 0)
        self.scan(
            "d1",
            [
                ("beta", "1.0.0"),
                ("alpha", "1.0.0"),
                ("mid1", "1.0.0"),
                ("mid2", "1.0.0"),
                ("shared", "1.0.0"),
            ],
            0,
        )
        for advisory_id, package in [
            ("A-shared", "shared"),
            ("A-mid1", "mid1"),
            ("A-mid2", "mid2"),
            ("A-alpha", "alpha"),
            ("A-beta", "beta"),
        ]:
            self.advisory(
                advisory_id,
                package,
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                0,
            )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-shared"): ["alpha", "beta"],
                ("d1", "A-mid1"): ["alpha"],
                ("d1", "A-mid2"): ["beta"],
                ("d1", "A-alpha"): ["alpha"],
                ("d1", "A-beta"): ["beta"],
            },
        )

    def test_cycles_with_and_without_top_level_entry(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "a", "1.0.0", 0, requires=[{"package": "b", "range": full}]
        )
        self.release(
            "b", "1.0.0", 0, requires=[{"package": "a", "range": full}]
        )
        self.release(
            "c", "1.0.0", 0, requires=[{"package": "a", "range": full}]
        )
        # d1 runs only the cycle: neither is top-level, via is empty.
        self.scan("d1", [("a", "1.0.0"), ("b", "1.0.0")], 0)
        # d2 runs the cycle plus top-level c, which reaches both.
        self.scan(
            "d2",
            [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0")],
            0,
        )
        for advisory_id, package in [
            ("A-a", "a"),
            ("A-b", "b"),
            ("A-c", "c"),
        ]:
            self.advisory(
                advisory_id,
                package,
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                0,
            )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-a"): [],
                ("d1", "A-b"): [],
                ("d2", "A-a"): ["c"],
                ("d2", "A-b"): ["c"],
                ("d2", "A-c"): ["c"],
            },
        )

    def test_unreachable_component_empty_via(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "x", "1.0.0", 0, requires=[{"package": "y", "range": full}]
        )
        self.release(
            "y", "1.0.0", 0, requires=[{"package": "x", "range": full}]
        )
        self.release("solo", "1.0.0", 0)
        self.scan(
            "d1",
            [("x", "1.0.0"), ("y", "1.0.0"), ("solo", "1.0.0")],
            0,
        )
        for advisory_id, package in [
            ("A-x", "x"),
            ("A-y", "y"),
            ("A-solo", "solo"),
        ]:
            self.advisory(
                advisory_id,
                package,
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                0,
            )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-x"): [],
                ("d1", "A-y"): [],
                ("d1", "A-solo"): ["solo"],
            },
        )

    def test_requirement_to_unrun_package(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "a", "1.0.0", 0, requires=[{"package": "absent", "range": full}]
        )
        self.scan("d1", [("a", "1.0.0")], 0)
        self.advisory(
            "A", "a", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0
        )
        self.assertEqual(self.via_map(), {("d1", "A"): ["a"]})

    def test_unsatisfied_range_still_defines_requires_and_top_level(self):
        self.release(
            "app",
            "1.0.0",
            0,
            requires=[
                {
                    "package": "libz",
                    "range": {"introduced": "5.0.0", "fixed": "6.0.0"},
                }
            ],
        )
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("app", "1.0.0"), ("libz", "1.0.0")], 0)
        self.advisory(
            "A-libz", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0
        )
        self.advisory(
            "A-app", "app", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0
        )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-libz"): ["app"],
                ("d1", "A-app"): ["app"],
            },
        )

    def test_same_name_across_ecosystems_independent(self):
        full = {"introduced": None, "fixed": None}
        self.release("libz", "1.0.0", 0, ecosystem="wren")
        self.release("libz", "1.0.0", 0, ecosystem="plain")
        self.release(
            "app",
            "1.0.0",
            0,
            ecosystem="wren",
            requires=[{"package": "libz", "range": full}],
        )
        self.scan(
            "d1",
            [
                ("wren", "libz", "1.0.0"),
                ("plain", "libz", "1.0.0"),
                ("wren", "app", "1.0.0"),
            ],
            0,
        )
        self.advisory(
            "A-wlibz",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            0,
            ecosystem="wren",
        )
        self.advisory(
            "A-plibz",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            0,
            ecosystem="plain",
        )
        self.advisory(
            "A-app",
            "app",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            0,
            ecosystem="wren",
        )
        self.assertEqual(
            self.via_map(),
            {
                ("d1", "A-wlibz"): ["app"],
                ("d1", "A-plibz"): ["libz"],
                ("d1", "A-app"): ["app"],
            },
        )

    def test_via_changes_on_rescan_without_exposure_closing(self):
        full = {"introduced": None, "fixed": None}
        self.release("libz", "1.0.0", 0)
        self.scan("d1", [("libz", "1.0.0")], 0)
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0
        )
        initial = self.exposures()["exposures"][0]
        self.assertEqual(initial["via"], ["libz"])
        self.assertEqual(initial["opened_day"], 0)
        self.assertEqual(initial["fix_by"], 30)

        # Adding a package that requires libz changes via while version/opened_day
        # and fix_by stay unchanged.
        self.release(
            "app",
            "1.0.0",
            1,
            requires=[{"package": "libz", "range": full}],
        )
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 1)
        after = self.exposures()["exposures"][0]
        self.assertEqual(after["via"], ["app"])
        self.assertEqual(after["version"], "1.0.0")
        self.assertEqual(after["opened_day"], 0)
        self.assertEqual(after["fix_by"], 30)
        state = json.loads(self.export_raw())["state"]
        self.assertEqual(state["exposures"]["d1/A"]["via"], ["app"])

        # Upgrading app to a release that no longer requires libz makes libz
        # top-level again even though libz's own version did not change.
        self.release("app", "2.0.0", 2, requires=[])
        self.scan("d1", [("libz", "1.0.0"), ("app", "2.0.0")], 2)
        final = self.exposures()["exposures"][0]
        self.assertEqual(final["via"], ["libz"])
        self.assertEqual(final["opened_day"], 0)
        self.assertEqual(final["fix_by"], 30)

    def test_scan_closes_and_reopens_and_advisory_after_scan(self):
        full = {"introduced": None, "fixed": None}
        self.release("libz", "1.0.0", 0)
        self.release("libz", "2.0.0", 0)
        self.release(
            "app",
            "1.0.0",
            0,
            requires=[{"package": "libz", "range": full}],
        )
        # Scan before any advisory exists.
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 0)
        self.advisory(
            "A", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 1
        )
        exposure = self.exposures()["exposures"][0]
        self.assertEqual(exposure["via"], ["app"])
        self.assertEqual(exposure["opened_day"], 1)
        self.assertEqual(exposure["fix_by"], 31)

        # Close the exposure by scanning a fixed version.
        self.scan("d1", [("libz", "2.0.0"), ("app", "1.0.0")], 2)
        self.assertEqual(self.exposures()["exposures"], [])
        # Reopen while app still requires libz: new opened_day, via recomputed.
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 3)
        reopened = self.exposures()["exposures"][0]
        self.assertEqual(reopened["via"], ["app"])
        self.assertEqual(reopened["opened_day"], 3)
        self.assertEqual(reopened["fix_by"], 33)

    def test_filters_pagination_and_team_scoping_with_via(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "app",
            "1.0.0",
            0,
            requires=[{"package": "libz", "range": full}],
        )
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.0.0", 0, ecosystem="wren")
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 0)
        self.scan("d2", [("libz", "1.0.0"), ("app", "1.0.0")], 0)
        for advisory_id, dev_id_filter, day in [
            ("A1", None, 0),
            ("A2", None, 0),
        ]:
            self.advisory(
                advisory_id,
                "libz",
                [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                day,
            )
        all_exposures = self.exposures()["exposures"]
        self.assertEqual(len(all_exposures), 4)
        self.assertTrue(all(item["via"] == ["app"] for item in all_exposures))

        filtered = self.exposures("deployment_id=d1")["exposures"]
        self.assertEqual(
            [(item["deployment_id"], item["advisory_id"]) for item in filtered],
            [("d1", "A1"), ("d1", "A2")],
        )
        self.assertTrue(all(item["via"] == ["app"] for item in filtered))

        ecosystem_filtered = self.exposures("ecosystem=wren")["exposures"]
        self.assertEqual(ecosystem_filtered, [])

        page1 = self.exposures("limit=1")
        self.assertTrue(page1["has_more"])
        self.assertEqual(len(page1["exposures"]), 1)
        self.assertEqual(page1["exposures"][0]["via"], ["app"])
        after = (
            f"{page1['exposures'][0]['deployment_id']}/"
            f"{page1['exposures'][0]['advisory_id']}"
        )
        page2 = self.exposures(f"limit=10&after={after}")
        self.assertFalse(page2["has_more"])
        self.assertEqual(len(page2["exposures"]), 3)
        self.assertTrue(all(item["via"] == ["app"] for item in page2["exposures"]))

        team1 = self.exposures(token="team-token-1")["exposures"]
        self.assertEqual(
            [(item["deployment_id"], item["advisory_id"]) for item in team1],
            [("d1", "A1"), ("d1", "A2")],
        )
        self.assertTrue(all(item["via"] == ["app"] for item in team1))

    def test_export_import_roundtrip_forged_via_and_restart(self):
        full = {"introduced": None, "fixed": None}
        self.release(
            "beta", "1.0.0", 0, requires=[{"package": "shared", "range": full}]
        )
        self.release(
            "alpha", "1.0.0", 0, requires=[{"package": "shared", "range": full}]
        )
        self.release("shared", "1.0.0", 0)
        self.scan(
            "d1",
            [("beta", "1.0.0"), ("alpha", "1.0.0"), ("shared", "1.0.0")],
            0,
        )
        self.advisory(
            "A", "shared", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0
        )
        raw_before = self.export_raw()
        doc = json.loads(raw_before)
        self.assertEqual(
            doc["state"]["exposures"]["d1/A"]["via"], ["alpha", "beta"]
        )

        # Exact roundtrip into a fresh server.
        other = self.start_server()
        status, body = api_call(other.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        self.assertEqual(self.export_raw(other), raw_before)
        self.assertEqual(
            self.exposures(server=other)["exposures"][0]["via"],
            ["alpha", "beta"],
        )

        # SIGKILL restart preserves via and exact export.
        self.server.kill(9)
        restarted = self.start_server(data_dir=self.server.data_dir)
        self.assertEqual(self.export_raw(restarted), raw_before)
        self.assertEqual(
            self.exposures(server=restarted)["exposures"][0]["via"],
            ["alpha", "beta"],
        )

        # Forged via documents are rejected atomically.
        target = self.start_server()
        status, body = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        baseline = self.export_raw(target)

        def forge(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            return recompute_checksum(doc, state)

        bad_docs = [
            forge(lambda s: s["exposures"]["d1/A"].pop("via")),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", "alpha")),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", None)),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", [1])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["Alpha"])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["a" * 65])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["alpha", "alpha"])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["beta", "alpha"])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", [])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["alpha"])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["alpha", "beta", "shared"])),
            forge(lambda s: s["exposures"]["d1/A"].__setitem__("via", ["shared", "beta"])),
        ]
        for index, bad in enumerate(bad_docs):
            status, out = api_call(
                target.port, "POST", "/_test/import", body=bad
            )
            self.assertEqual(
                status, 422, f"forged doc {index} -> {status} {out!r}"
            )
            self.assertEqual(json.loads(out)["error"]["code"], "validation_failed")
            self.assertEqual(self.export_raw(target), baseline, f"doc {index}")


class ViaHelperTests(unittest.TestCase):
    def test_graph_helper_semantics(self):
        full = {"introduced": None, "fixed": None}
        releases = []
        for spec in [
            ("plain", "cycle-a", "1.0.0", [{"package": "cycle-b", "range": full}]),
            ("plain", "cycle-b", "1.0.0", [{"package": "cycle-a", "range": full}]),
            ("plain", "entry", "1.0.0", [{"package": "cycle-a", "range": full}]),
            (
                "plain",
                "top",
                "1.0.0",
                [{"package": "leaf", "range": {"introduced": "9.0.0", "fixed": None}}],
            ),
            ("plain", "leaf", "1.0.0", []),
            ("wren", "leaf", "1.0.0", []),
        ]:
            ecosystem, package, version, requires = spec
            releases.append(
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                    "day": 0,
                    "requires": requires,
                }
            )
        packages = [
            {"ecosystem": "plain", "package": "cycle-a", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "cycle-b", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "top", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "leaf", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"},
        ]
        self.assertEqual(
            top_level_packages("plain", packages, releases),
            ["top"],
        )
        graph = DeploymentRequirementGraph(packages, releases)
        self.assertEqual(graph.top_level("plain"), {"top"})
        self.assertEqual(graph.via("plain", "cycle-a"), [])
        self.assertEqual(graph.via("plain", "leaf"), ["top"])
        # Unsatisfied range (leaf 1.0.0 not in >=9.0.0) still creates the edge.
        self.assertEqual(exposure_via("plain", "leaf", packages, releases), ["top"])
        # Wren leaf is unrelated to the plain graph and is top-level itself.
        self.assertEqual(graph.via("wren", "leaf"), ["leaf"])
        self.assertEqual(graph.via("plain", "missing"), [])

        with_entry = packages + [
            {"ecosystem": "plain", "package": "entry", "version": "1.0.0"}
        ]
        graph2 = DeploymentRequirementGraph(with_entry, releases)
        self.assertEqual(graph2.top_level("plain"), {"entry", "top"})
        self.assertEqual(graph2.via("plain", "cycle-a"), ["entry"])
        self.assertEqual(graph2.via("plain", "cycle-b"), ["entry"])
        self.assertEqual(graph2.via("plain", "entry"), ["entry"])
        self.assertEqual(graph2.via("plain", "leaf"), ["top"])


if __name__ == "__main__":
    unittest.main()
