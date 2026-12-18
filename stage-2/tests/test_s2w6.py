"""Stage 2 W6 tests: self-contained operations dashboard."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser

STAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE not in sys.path:
    sys.path.insert(0, STAGE)

try:
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover - optional browser dependency
    sync_playwright = None

CHROMIUM_CANDIDATES = [
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
]
CHROMIUM = next((path for path in CHROMIUM_CANDIDATES if os.path.exists(path)), None)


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
        return resp.status, resp.getheader("Content-Type"), payload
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
    status, _, payload = raw_call(
        port, method, path, headers=headers, body_bytes=data
    )
    return status, payload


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
                status, _, _ = raw_call(self.port, "GET", "/health", timeout=1.0)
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


OPS_TOKEN = "ops-secret-token"
TEAM_TOKEN = "team-token-1"


def base_reset():
    return {
        "teams": [{"team_id": "t1", "token": TEAM_TOKEN}],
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
        "ops_token": OPS_TOKEN,
    }


def seed_dashboard_data(port):
    status, payload = api_call(port, "POST", "/_test/reset", body=base_reset())
    assert status == 204, payload

    def post(path, token, key, body, expected):
        st, out = api_call(port, "POST", path, token=token, key=key, body=body)
        assert st == expected, (path, st, out)

    packages = []
    for index in range(30):
        package = f"p{index:02d}"
        ecosystem = "plain" if index < 20 else "heron"
        packages.append((ecosystem, package))
        post(
            "/releases",
            "feed-token",
            f"r-{index}",
            {
                "ecosystem": ecosystem,
                "package": package,
                "version": "1.0.0",
                "day": 0,
            },
            201,
        )
    scan_packages = [
        {"ecosystem": ecosystem, "package": package, "version": "1.0.0"}
        for ecosystem, package in packages
    ]
    for deployment_id in ("d1", "d2"):
        post(
            f"/deployments/{deployment_id}/scans",
            "scanner-token",
            f"scan-{deployment_id}",
            {"day": 0, "packages": scan_packages},
            200,
        )
    for index, (ecosystem, package) in enumerate(packages):
        severity = 30 if index == 7 else 80
        post(
            "/advisories",
            "feed-token",
            f"a-{index}",
            {
                "advisory_id": f"A{index:02d}",
                "ecosystem": ecosystem,
                "package": package,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": severity,
                "likelihood": 100,
                "day": 0,
            },
            201,
        )
    # A05 is both exploited and overdue; A06 is overdue only; A07 is open only.
    post("/advisories/A05/exploited", "feed-token", "ex-A05", {"day": 5}, 200)
    post(
        "/releases",
        "feed-token",
        "r-z",
        {"package": "z", "version": "1.0.0", "day": 40},
        201,
    )


class DashboardHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.testids = {}
        self.select_options = []
        self.in_select = False
        self.tags = []

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        self.tags.append((tag, attrs_dict))
        testid = attrs_dict.get("data-testid")
        if testid is not None:
            self.testids[testid] = tag
        if tag == "select" and testid == "exposures-ecosystem":
            self.in_select = True
        if tag == "option" and self.in_select:
            self.select_options.append(attrs_dict.get("value"))

    def handle_endtag(self, tag):
        if tag == "select":
            self.in_select = False


class DashboardStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = Server(cls.temp.name).start()
        cls.port = cls.server.port
        seed_dashboard_data(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.temp.cleanup()

    def test_dashboard_html_contract(self):
        status, content_type, body = raw_call(self.port, "GET", "/dashboard")
        self.assertEqual(status, 200)
        self.assertTrue(content_type.lower().startswith("text/html"))
        html = body.decode("utf-8")
        # No token or secret embedded, and no external hosts/assets.
        self.assertNotIn(OPS_TOKEN, html)
        self.assertNotIn(TEAM_TOKEN, html)
        self.assertNotRegex(html, r"https?://")
        self.assertNotRegex(html, r"(?i)\b(src|href)\s*=")
        self.assertNotRegex(html, r"(?i)url\s*\(")
        self.assertNotRegex(html, r"(?i)@import")
        self.assertIn("<script>", html)
        self.assertIn("<style>", html)

        parser = DashboardHTMLParser()
        parser.feed(html)
        required = {
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "dashboard-error",
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
            "exposures-ecosystem",
            "exposures",
        }
        for testid in required:
            self.assertIn(testid, parser.testids)
        self.assertEqual(parser.testids["dashboard-token"], "input")
        self.assertEqual(parser.testids["dashboard-open"], "button")
        self.assertEqual(parser.testids["dashboard-refresh"], "button")
        self.assertEqual(parser.testids["exposures-ecosystem"], "select")
        self.assertEqual(
            parser.select_options, ["", "plain", "wren", "heron", "crane"]
        )
        token_input = next(
            attrs
            for tag, attrs in parser.tags
            if tag == "input" and attrs.get("data-testid") == "dashboard-token"
        )
        self.assertEqual(token_input.get("type"), "text")
        # Error and fleet sections start hidden.
        error_tag = next(
            attrs
            for tag, attrs in parser.tags
            if attrs.get("data-testid") == "dashboard-error"
        )
        self.assertIn("hidden", error_tag)
        fleet_tag = next(
            attrs for tag, attrs in parser.tags if attrs.get("id") == "dashboard-fleet"
        )
        self.assertIn("hidden", fleet_tag)

    def test_dashboard_head_and_health(self):
        status, content_type, body = raw_call(self.port, "HEAD", "/dashboard")
        self.assertEqual(status, 200)
        self.assertTrue(content_type.lower().startswith("text/html"))
        self.assertEqual(body, b"")
        status, _, payload = raw_call(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload), {"status": "ok"})
        # Dashboard requires no token and does not alter API behavior.
        status, _, payload = raw_call(self.port, "GET", "/summary")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(payload)["error"]["code"], "unauthenticated")


def browser_available():
    return sync_playwright is not None and CHROMIUM is not None


@unittest.skipUnless(browser_available(), "Playwright Chromium is not available")
class DashboardBrowserTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = Server(self.temp.name).start()
        self.port = self.server.port
        seed_dashboard_data(self.port)
        self.pw = sync_playwright().start()
        self.browser = None
        for kwargs in (
            {"headless": True, "executable_path": CHROMIUM, "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]},
            {"headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]},
        ):
            try:
                self.browser = self.pw.chromium.launch(**kwargs)
                break
            except Exception:
                self.browser = None
        if self.browser is None:
            self.pw.stop()
            self.server.stop()
            self.temp.cleanup()
            self.skipTest("Chromium could not be launched")
        self.context = self.browser.new_context()
        self.page = self.context.new_page()
        self.page_requests = []
        self.page.on(
            "request",
            lambda request: self.page_requests.append(request.url),
        )

    def tearDown(self):
        if getattr(self, "browser", None) is not None:
            self.browser.close()
        if getattr(self, "pw", None) is not None:
            self.pw.stop()
        if getattr(self, "server", None) is not None:
            self.server.stop()
        self.temp.cleanup()

    def visible_count(self, selector):
        return self.page.locator(selector).evaluate_all(
            "els => els.filter(el => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length)).length"
        )

    def api_json(self, path):
        status, payload = api_call(self.port, "GET", path, token=OPS_TOKEN)
        self.assertEqual(status, 200, payload)
        return json.loads(payload)

    def expected_rows(self, ecosystem=None):
        path = "/exposures"
        if ecosystem:
            path += "?ecosystem=" + ecosystem
        return self.api_json(path)["exposures"][:50]

    def test_full_dashboard_flow(self):
        base = f"http://127.0.0.1:{self.port}"
        response = self.page.goto(base + "/dashboard", wait_until="load")
        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.headers.get("content-type", ""))
        # No external requests on load.
        self.assertTrue(
            all(url.startswith(base + "/") for url in self.page_requests),
            self.page_requests,
        )
        # Required controls present; nothing fleet-related visible before open.
        for testid in (
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "exposures-ecosystem",
        ):
            self.assertTrue(self.page.locator(f'[data-testid="{testid}"]').is_visible())
        self.assertEqual(self.visible_count('[data-testid^="summary-"]'), 0)
        self.assertEqual(self.visible_count('[data-testid^="exposure-"]'), 0)
        self.assertFalse(self.page.locator('[data-testid="dashboard-error"]').is_visible())
        option_values = self.page.locator(
            '[data-testid="exposures-ecosystem"] option'
        ).evaluate_all("opts => opts.map(o => o.value)")
        self.assertEqual(option_values, ["", "plain", "wren", "heron", "crane"])

        # Wrong token shows visible error, message, and no fleet.
        self.page.fill('[data-testid="dashboard-token"]', "wrong-token")
        self.page.click('[data-testid="dashboard-open"]')
        self.page.locator('[data-testid="dashboard-error"]').wait_for(state="visible")
        self.assertTrue(
            self.page.locator('[data-testid="dashboard-error"]').text_content().strip()
        )
        self.assertEqual(self.visible_count('[data-testid^="summary-"]'), 0)
        self.assertEqual(self.visible_count('[data-testid^="exposure-"]'), 0)
        # A team token is also not the ops token.
        self.page.fill('[data-testid="dashboard-token"]', TEAM_TOKEN)
        self.page.click('[data-testid="dashboard-open"]')
        self.page.wait_for_function(
            "document.querySelector('[data-testid=\"dashboard-error\"]').textContent.includes('ops token')"
        )
        self.assertEqual(self.visible_count('[data-testid^="summary-"]'), 0)
        self.assertEqual(self.visible_count('[data-testid^="exposure-"]'), 0)

        # Valid ops token opens the fleet and clears the error.
        self.page.fill('[data-testid="dashboard-token"]', OPS_TOKEN)
        self.page.click('[data-testid="dashboard-open"]')
        self.page.locator('[data-testid="summary-day"]').wait_for(state="visible")
        self.assertFalse(self.page.locator('[data-testid="dashboard-error"]').is_visible())
        summary = self.api_json("/summary")
        for field, testid in (
            ("day", "summary-day"),
            ("open_exposures", "summary-open-exposures"),
            ("overdue", "summary-overdue"),
            ("exploited_open", "summary-exploited-open"),
            ("risk", "summary-risk"),
        ):
            text = self.page.locator(f'[data-testid="{testid}"]').text_content()
            self.assertRegex(text, r"^[0-9]+$")
            self.assertEqual(text, str(summary[field]))

        # First 50 rows in API order with exact row fields and state priority.
        expected_all = self.expected_rows()
        self.assertEqual(len(expected_all), 50)
        rows = self.page.locator('[data-testid="exposures"] > *')
        self.assertEqual(rows.count(), 50)
        rendered_ids = rows.evaluate_all(
            "els => els.map(el => el.getAttribute('data-testid'))"
        )
        self.assertEqual(
            rendered_ids,
            [
                f"exposure-{item['deployment_id']}/{item['advisory_id']}"
                for item in expected_all
            ],
        )
        for item in expected_all:
            base_id = f"exposure-{item['deployment_id']}/{item['advisory_id']}"
            self.assertEqual(
                self.page.locator(f'[data-testid="{base_id}-package"]').text_content(),
                f"{item['ecosystem']} {item['package']}",
            )
            self.assertEqual(
                self.page.locator(f'[data-testid="{base_id}-version"]').text_content(),
                item["version"],
            )
            self.assertEqual(
                self.page.locator(f'[data-testid="{base_id}-due"]').text_content(),
                str(item["fix_by"]),
            )
            state = "exploited" if item["exploited"] else (
                "overdue" if item["overdue"] else "open"
            )
            self.assertEqual(
                self.page.locator(f'[data-testid="{base_id}-state"]').text_content(),
                state,
            )
        # Explicit state priority checks: A05 exploited+overdue, A06 overdue, A07 open.
        self.assertEqual(
            self.page.locator('[data-testid="exposure-d1/A05-state"]').text_content(),
            "exploited",
        )
        self.assertEqual(
            self.page.locator('[data-testid="exposure-d1/A06-state"]').text_content(),
            "overdue",
        )
        self.assertEqual(
            self.page.locator('[data-testid="exposure-d1/A07-state"]').text_content(),
            "open",
        )

        # Ecosystem filtering preserves API order.
        for ecosystem in ("heron", "plain", "wren"):
            self.page.select_option(
                '[data-testid="exposures-ecosystem"]', ecosystem
            )
            expected = self.expected_rows(ecosystem)
            self.page.locator('[data-testid="exposures"] > *').nth(
                len(expected) - 1
            ).wait_for(state="visible") if expected else self.page.wait_for_timeout(100)
            self.page.wait_for_function(
                "count => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === count",
                arg=len(expected),
            )
            rendered = self.page.locator('[data-testid="exposures"] > *').evaluate_all(
                "els => els.map(el => el.getAttribute('data-testid'))"
            )
            self.assertEqual(
                rendered,
                [
                    f"exposure-{item['deployment_id']}/{item['advisory_id']}"
                    for item in expected
                ],
            )

        # Refresh keeps token/filter and re-fetches summary and exposures.
        self.page.select_option('[data-testid="exposures-ecosystem"]', "heron")
        self.page.wait_for_function(
            "document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 20"
        )
        status, payload = api_call(
            self.port,
            "POST",
            "/advisories/A27/exploited",
            token="feed-token",
            key="ex-A27",
            body={"day": 41},
        )
        self.assertEqual(status, 200, payload)
        self.page_requests.clear()
        self.page.click('[data-testid="dashboard-refresh"]')
        self.page.wait_for_function(
            "document.querySelector('[data-testid=\"summary-day\"]').textContent === '41'"
        )
        self.assertEqual(
            self.page.locator('[data-testid="exposure-d1/A27-state"]').text_content(),
            "exploited",
        )
        self.assertEqual(
            self.page.locator('[data-testid="dashboard-token"]').input_value(),
            OPS_TOKEN,
        )
        self.assertEqual(
            self.page.locator('[data-testid="exposures-ecosystem"]').input_value(),
            "heron",
        )
        summary_requests = [u for u in self.page_requests if u.endswith("/summary")]
        exposure_requests = [
            u for u in self.page_requests if "/exposures?ecosystem=heron" in u
        ]
        self.assertTrue(summary_requests, self.page_requests)
        self.assertTrue(exposure_requests, self.page_requests)

        # Empty ecosystem/fleet states render without errors or stale rows.
        self.page.select_option('[data-testid="exposures-ecosystem"]', "crane")
        self.page.wait_for_function(
            "document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 0"
        )
        self.assertFalse(self.page.locator('[data-testid="dashboard-error"]').is_visible())
        self.assertTrue(self.page.locator("#exposures-empty").is_visible())
        status, payload = api_call(
            self.port, "POST", "/_test/reset", body=base_reset()
        )
        self.assertEqual(status, 204, payload)
        self.page.click('[data-testid="dashboard-refresh"]')
        self.page.wait_for_function(
            "document.querySelector('[data-testid=\"summary-day\"]').textContent === '0' && document.querySelector('[data-testid=\"summary-open-exposures\"]').textContent === '0'"
        )
        self.assertEqual(
            self.page.locator('[data-testid="exposures"] > *').count(), 0
        )
        self.assertFalse(self.page.locator('[data-testid="dashboard-error"]').is_visible())
        # No external hosts were contacted during the whole session.
        self.assertTrue(
            all(url.startswith(base + "/") for url in self.page_requests),
            self.page_requests,
        )


if __name__ == "__main__":
    unittest.main()
