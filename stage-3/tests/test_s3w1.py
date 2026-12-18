"""Stage 3 W1 tests: release requirements, persistence, import strictness."""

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
from exposure.requirements import (  # noqa: E402
    find_exact_release,
    release_requires,
    requirement_holds,
)
from exposure.state import FORMAT, SCHEMA, VERSION  # noqa: E402
from exposure.validation import validate_release_body  # noqa: E402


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
        "teams": [{"team_id": "t1", "token": "team-token-1"}],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
            }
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


class RequirementValidationTests(unittest.TestCase):
    def assertBad(self, body):
        with self.assertRaises(ApiError) as ctx:
            validate_release_body(body)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")

    def test_defaults_and_counts(self):
        base = {"package": "app", "version": "1.0.0", "day": 0}
        self.assertEqual(validate_release_body(dict(base))["requires"], [])
        self.assertEqual(
            validate_release_body({**base, "requires": []})["requires"], []
        )
        one = {
            "package": "libz",
            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
        }
        ten = [
            {
                "package": f"pkg{index}",
                "range": {"introduced": "1.0.0", "fixed": None},
            }
            for index in range(10)
        ]
        body = validate_release_body({**base, "requires": ten})
        self.assertEqual(body["requires"], ten)
        self.assertBad({**base, "requires": ten + [dict(one, package="extra")]})
        for bad in [None, {}, "x", 1, True]:
            self.assertBad({**base, "requires": bad})

    def test_field_and_type_validation(self):
        base = {"package": "app", "version": "1.0.0", "day": 0}
        good_req = {
            "package": "libz",
            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
        }
        bad_requires = [
            [None],
            [[]],
            ["x"],
            [{"package": "libz"}],
            [{"range": {"introduced": None, "fixed": None}}],
            [{**good_req, "extra": 1}],
            [{"package": "libz", "range": {"introduced": None, "fixed": None}, "x": 1}],
            [{"package": "libz", "range": {"introduced": None}}],
            [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
            [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
            [{"package": "libz", "range": {"introduced": None, "fixed": True}}],
            [{"package": "libz", "range": None}],
            [{"package": 1, "range": {"introduced": None, "fixed": None}}],
            [{"package": "Libz", "range": {"introduced": None, "fixed": None}}],
            [{"package": "", "range": {"introduced": None, "fixed": None}}],
            [{"package": "a" * 65, "range": {"introduced": None, "fixed": None}}],
            [good_req, dict(good_req)],
        ]
        for bad in bad_requires:
            self.assertBad({**base, "requires": bad})
        # Self requirement is refused; a different package need not be released.
        self.assertBad(
            {
                **base,
                "requires": [
                    {"package": "app", "range": {"introduced": None, "fixed": None}}
                ],
            }
        )
        accepted = validate_release_body(
            {
                **base,
                "requires": [
                    {"package": "unreleased", "range": {"introduced": None, "fixed": None}}
                ],
            }
        )
        self.assertEqual(accepted["requires"][0]["package"], "unreleased")
        # Extra field on the release body itself is still refused.
        self.assertBad({**base, "requires": [], "other": 1})

    def test_ecosystem_version_syntax_and_order(self):
        def release(ecosystem, introduced, fixed, package="app", version="1.0.0"):
            return {
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": introduced, "fixed": fixed},
                    }
                ],
            }

        valid = [
            ("plain", "1.9.0", "1.10.0", "1.2.3"),
            ("wren", "1.4.0-rc.2", "1.4.0", "1.4.0+build.1"),
            ("heron", "2.0.dev1", "2.0.post1", "2.0rc1"),
            ("heron", "2.0a1", "2.0rc1", "2.0"),
            ("crane", "2:0.9~rc1-1", "2:0.9-1", "2:0.10"),
            ("crane", "1.9", "1.10+dfsg.1", "1.10"),
        ]
        for ecosystem, intro, fixed, version in valid:
            body = validate_release_body(
                release(ecosystem, intro, fixed, version=version)
            )
            self.assertEqual(body["requires"][0]["range"]["introduced"], intro)
            self.assertEqual(body["requires"][0]["range"]["fixed"], fixed)

        invalid = [
            ("plain", "1.10.0", "1.9.0", "1.2.3"),
            ("plain", "1.0.0", "1.0.0", "1.2.3"),
            ("plain", "1.2.3-rc.1", None, "1.2.3"),
            ("plain", "1.2", None, "1.2.3"),
            ("wren", "1.4.0", "1.4.0-rc.2", "1.4.0"),
            ("wren", "1.2", None, "1.4.0"),
            ("wren", "1.0.0-01", None, "1.4.0"),
            ("heron", "2.0rc1", "2.0b1", "2.0"),
            ("heron", "2.0-1", None, "2.0"),
            ("heron", "1.4.0-rc.2", None, "2.0"),
            ("crane", "1.0", "1.0~rc1", "1.0"),
            ("crane", "x1.0", None, "1.0"),
            ("crane", "1.0-1-2", None, "1.0.0"),
            ("wren", "1.0.0+" + "a" * 60, None, "1.4.0"),
            ("wren", "1.0.0-01", None, "1.4.0"),
        ]
        for ecosystem, intro, fixed, version in invalid:
            self.assertBad(release(ecosystem, intro, fixed, version=version))
        # Max version length 64 is accepted, 65 is refused.
        ok_version = "1.0.0+" + "a" * 58
        self.assertEqual(len(ok_version), 64)
        body = validate_release_body(
            release("wren", ok_version, None, version="1.0.0")
        )
        self.assertEqual(body["requires"][0]["range"]["introduced"], ok_version)
        too_long = "1.0.0+" + "a" * 59
        self.assertEqual(len(too_long), 65)
        self.assertBad(release("wren", too_long, None, version="1.0.0"))


class RequirementHelperTests(unittest.TestCase):
    def test_requirement_holds_all_ecosystems(self):
        releases = [
            {
                "ecosystem": "plain",
                "package": "api",
                "version": "1.0.0",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                    },
                    {
                        "package": "tool",
                        "range": {"introduced": None, "fixed": None},
                    },
                ],
            },
            {
                "ecosystem": "wren",
                "package": "api",
                "version": "1.0.0+built-1",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.0.0-rc.1", "fixed": "1.0.0"},
                    }
                ],
            },
            {
                "ecosystem": "heron",
                "package": "api",
                "version": "2.0",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "2.0a1", "fixed": "2.0"},
                    }
                ],
            },
            {
                "ecosystem": "crane",
                "package": "api",
                "version": "1:2.0-1",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1:1.9~rc0", "fixed": "1:2.0"},
                    }
                ],
            },
        ]
        plain_req = releases[0]["requires"][0]

        def pkgs(ecosystem, package, version):
            return [{"ecosystem": ecosystem, "package": package, "version": version}]

        self.assertTrue(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("plain", "libz", "1.5.0"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("plain", "libz", "2.0.0"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("plain", "libz", "0.9.0"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0"),
                releases,
            )
        )
        # Missing the requiring package in the deployment still consults only
        # the release and the required package.
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "libz", "1.5.0"),
                releases,
            )
        )
        # Required package in another ecosystem does not satisfy the requirement.
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("wren", "libz", "1.5.0"),
                releases,
            )
        )
        # An unreleased requiring version has no requirement.
        self.assertFalse(
            requirement_holds(
                plain_req, "api", "9.0.0", "plain",
                pkgs("plain", "api", "9.0.0") + pkgs("plain", "libz", "1.5.0"),
                releases,
            )
        )
        # A requirement not listed by the release does not hold.
        other_req = {
            "package": "libz",
            "range": {"introduced": "1.2.0", "fixed": "2.0.0"},
        }
        self.assertFalse(
            requirement_holds(
                other_req, "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("plain", "libz", "1.5.0"),
                releases,
            )
        )
        # Second requirement on the same release, both bounds null.
        self.assertTrue(
            requirement_holds(
                releases[0]["requires"][1], "api", "1.0.0", "plain",
                pkgs("plain", "api", "1.0.0") + pkgs("plain", "tool", "0.0.0"),
                releases,
            )
        )
        # Wren: build metadata differences are the same version; pre-release order.
        wren_req = releases[1]["requires"][0]
        self.assertTrue(
            requirement_holds(
                wren_req, "api", "1.0.0+built-2", "wren",
                pkgs("wren", "api", "1.0.0+built-2")
                + pkgs("wren", "libz", "1.0.0-rc.2"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                wren_req, "api", "1.0.0", "wren",
                pkgs("wren", "api", "1.0.0") + pkgs("wren", "libz", "1.0.0"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                wren_req, "api", "9.0.0", "wren",
                pkgs("wren", "api", "9.0.0") + pkgs("wren", "libz", "1.0.0-rc.2"),
                releases,
            )
        )
        # Heron: suffix order inside range, fixed exclusive.
        heron_req = releases[2]["requires"][0]
        self.assertTrue(
            requirement_holds(
                heron_req, "api", "2.0", "heron",
                pkgs("heron", "api", "2.0") + pkgs("heron", "libz", "2.0b1"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                heron_req, "api", "2.0", "heron",
                pkgs("heron", "api", "2.0") + pkgs("heron", "libz", "2.0"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                heron_req, "api", "2.0", "heron",
                pkgs("heron", "api", "2.0") + pkgs("heron", "libz", "1.9.9"),
                releases,
            )
        )
        # Crane: epoch and ~ ordering inside range.
        crane_req = releases[3]["requires"][0]
        self.assertTrue(
            requirement_holds(
                crane_req, "api", "1:2.0-1", "crane",
                pkgs("crane", "api", "1:2.0-1")
                + pkgs("crane", "libz", "1:1.9~rc1"),
                releases,
            )
        )
        self.assertFalse(
            requirement_holds(
                crane_req, "api", "1:2.0-1", "crane",
                pkgs("crane", "api", "1:2.0-1") + pkgs("crane", "libz", "1:2.0"),
                releases,
            )
        )

    def test_release_requires_lookup(self):
        releases = [
            {
                "ecosystem": "wren",
                "package": "app",
                "version": "2.1.0+build.1",
                "day": 0,
                "requires": [
                    {
                        "package": "libz",
                        "range": {"introduced": "1.2.0", "fixed": "2.0.0"},
                    }
                ],
            }
        ]
        found = find_exact_release(releases, "wren", "app", "2.1.0+build.2")
        self.assertIs(found, releases[0])
        self.assertEqual(
            release_requires(releases, "wren", "app", "2.1.0"),
            releases[0]["requires"],
        )
        self.assertEqual(release_requires(releases, "wren", "app", "2.0.0"), [])
        self.assertEqual(release_requires(releases, "plain", "app", "2.1.0"), [])
        self.assertEqual(release_requires(releases, "wren", "other", "2.1.0"), [])


class RequirementApiTests(unittest.TestCase):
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

    def start_server(self, data_dir=None):
        path = data_dir or os.path.join(self.tmp.name, f"data-{len(self.servers)}")
        server = ServerProcess(path)
        server.start()
        self.servers.append(server)
        return server

    def export(self, server):
        status, raw = api_call(server.port, "GET", "/_test/export")
        self.assertEqual(status, 200)
        return raw

    def release(self, package, version, day, key, ecosystem="plain", requires=None, server=None):
        server = server or self.server
        body = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
        }
        if requires is not None:
            body["requires"] = requires
        return api_call(
            server.port,
            "POST",
            "/releases",
            token="feed-token",
            key=key,
            body=body,
        )

    def test_release_responses_replay_persistence_and_roundtrip(self):
        reqs = [
            {
                "package": "libz",
                "range": {"introduced": "1.2.0", "fixed": "2.0.0"},
            },
            {"package": "tool", "range": {"introduced": None, "fixed": None}},
        ]
        status, payload = self.release(
            "app", "2.1.0", 0, "rel-app", ecosystem="wren", requires=reqs
        )
        self.assertEqual(status, 201, payload)
        expected = {
            "release": {
                "ecosystem": "wren",
                "package": "app",
                "version": "2.1.0",
                "day": 0,
                "requires": reqs,
            }
        }
        self.assertEqual(json.loads(payload), expected)

        # Replay returns exactly the same response and adds no release.
        status, replay = self.release(
            "app", "2.1.0", 0, "rel-app", ecosystem="wren", requires=reqs
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay, payload)

        status, payload2 = self.release("plainpkg", "1.0.0", 0, "rel-plain")
        self.assertEqual(status, 201, payload2)
        self.assertEqual(
            json.loads(payload2),
            {
                "release": {
                    "ecosystem": "plain",
                    "package": "plainpkg",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [],
                }
            },
        )

        doc = json.loads(self.export(self.server))
        self.assertEqual(doc["format"], FORMAT)
        self.assertEqual(doc["version"], VERSION)
        self.assertEqual(doc["schema"], SCHEMA)
        releases = doc["state"]["releases"]
        self.assertEqual(releases[0]["requires"], reqs)
        self.assertEqual(releases[1]["requires"], [])

        # Exact roundtrip into a fresh server.
        other = self.start_server()
        raw_before = self.export(self.server)
        status, body = api_call(other.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        self.assertEqual(self.export(other), raw_before)

        # Replay after import is still byte-exact.
        status, replay2 = self.release(
            "app", "2.1.0", 0, "rel-app", ecosystem="wren", requires=reqs,
            server=other,
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay2, payload)

        # Persistence across SIGKILL restart.
        self.server.kill(9)
        restarted = self.start_server(data_dir=self.server.data_dir)
        self.assertEqual(self.export(restarted), raw_before)
        status, replay3 = self.release(
            "app", "2.1.0", 0, "rel-app", ecosystem="wren", requires=reqs,
            server=restarted,
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay3, payload)
        status, replay4 = self.release(
            "plainpkg", "1.0.0", 0, "rel-plain", server=restarted
        )
        self.assertEqual(status, 201)
        self.assertEqual(replay4, payload2)

    def test_forged_requires_imports_rejected_atomically(self):
        reqs = [
            {
                "package": "libz",
                "range": {"introduced": "1.2.0", "fixed": "2.0.0"},
            }
        ]
        status, payload = self.release(
            "app", "2.1.0", 0, "rel-app", ecosystem="wren", requires=reqs
        )
        self.assertEqual(status, 201, payload)
        doc = json.loads(self.export(self.server))
        target = self.start_server()
        status, body = api_call(target.port, "POST", "/_test/import", body=doc)
        self.assertEqual(status, 204, body)
        baseline = self.export(target)

        def forge(mutator):
            state = copy.deepcopy(doc["state"])
            mutator(state)
            return recompute_checksum(doc, state)

        bad_docs = []
        bad_docs.append(
            forge(lambda s: s["releases"][0].pop("requires"))
        )
        bad_docs.append(
            forge(lambda s: s["releases"][0].__setitem__("requires", "x"))
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0].__setitem__(
                    "requires",
                    [
                        {
                            "package": "app",
                            "range": {"introduced": None, "fixed": None},
                        }
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0].__setitem__(
                    "requires",
                    [
                        {
                            "package": "libz",
                            "range": {"introduced": None, "fixed": None},
                        },
                        {
                            "package": "libz",
                            "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                        },
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0].__setitem__(
                    "requires",
                    [
                        {
                            "package": "libz",
                            "range": {"introduced": "2.0.0", "fixed": "1.0.0"},
                        }
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0]["requires"][0].__setitem__("extra", 1)
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0]["requires"][0]["range"].__setitem__(
                    "introduced", "1.0.0-x"
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["releases"][0].__setitem__(
                    "requires",
                    [
                        {
                            "package": "libz",
                            "range": {"introduced": "1.2.0", "fixed": "3.0.0"},
                        }
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["idempotency"]["feed"]["rel-app"]["response_body"][
                    "release"
                ].__setitem__(
                    "requires",
                    [
                        {
                            "package": "libz",
                            "range": {"introduced": "1.2.0", "fixed": "3.0.0"},
                        }
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["idempotency"]["feed"]["rel-app"]["request_body"].__setitem__(
                    "requires",
                    [
                        {
                            "package": "libz",
                            "range": {"introduced": "1.2.0", "fixed": "3.0.0"},
                        }
                    ],
                )
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["idempotency"]["feed"]["rel-app"]["response_body"][
                    "release"
                ].pop("requires")
            )
        )
        bad_docs.append(
            forge(
                lambda s: s["idempotency"]["feed"]["rel-app"]["request_body"].__setitem__(
                    "requires", []
                )
            )
        )

        for index, bad in enumerate(bad_docs):
            status, out = api_call(target.port, "POST", "/_test/import", body=bad)
            self.assertEqual(
                status, 422, f"forged doc {index} -> {status} {out!r}"
            )
            self.assertEqual(json.loads(out)["error"]["code"], "validation_failed")
            self.assertEqual(self.export(target), baseline, f"doc {index}")


if __name__ == "__main__":
    unittest.main()
