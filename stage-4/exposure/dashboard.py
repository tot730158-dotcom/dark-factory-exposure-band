"""Self-contained operations dashboard served at GET /dashboard."""

from __future__ import annotations

DASHBOARD_CONTENT_TYPE = "text/html; charset=utf-8"

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
[hidden] { display: none !important; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: #f6f8fa;
  color: #1f2328;
  line-height: 1.45;
}
main { max-width: 1120px; margin: 0 auto; }
h1 { margin: 0 0 16px; font-size: 1.6rem; }
h2 { margin: 24px 0 8px; font-size: 1.1rem; }
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 16px;
  background: #ffffff;
  border: 1px solid #d0d7de;
  border-radius: 8px;
}
.controls label { font-size: 0.9rem; font-weight: 600; }
input[type="text"], select, button {
  font: inherit;
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid #d0d7de;
}
input[type="text"] { min-width: 220px; }
button { cursor: pointer; background: #0969da; color: #ffffff; border-color: #0969da; }
button:hover { background: #0550ae; }
#dashboard-error {
  margin-top: 16px;
  padding: 12px 16px;
  border: 1px solid #cf222e;
  border-radius: 8px;
  background: #ffebe9;
  color: #82071e;
  font-weight: 600;
}
.summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
  margin-top: 16px;
}
.summary-card {
  padding: 12px 16px;
  background: #ffffff;
  border: 1px solid #d0d7de;
  border-radius: 8px;
}
.summary-label { display: block; font-size: 0.8rem; color: #57606a; text-transform: uppercase; letter-spacing: 0.03em; }
.summary-value { display: block; margin-top: 4px; font-size: 1.35rem; font-weight: 700; }
#empty-state { margin-top: 12px; color: #57606a; }
.exposures-section { margin-top: 8px; }
#exposures { display: flex; flex-direction: column; gap: 8px; }
.exposure-row {
  display: grid;
  grid-template-columns: minmax(180px, 2fr) 1fr 0.8fr 0.9fr;
  gap: 12px;
  align-items: center;
  padding: 10px 14px;
  background: #ffffff;
  border: 1px solid #d0d7de;
  border-radius: 8px;
  font-size: 0.92rem;
}
.exposure-row > span { overflow-wrap: anywhere; }
</style>
</head>
<body>
<main>
  <h1>Exposure dashboard</h1>
  <section class="controls" aria-label="Dashboard controls">
    <label for="dashboard-token-input">Ops token</label>
    <input id="dashboard-token-input" data-testid="dashboard-token" type="text" autocomplete="off" spellcheck="false" placeholder="Enter the ops token">
    <button id="dashboard-open-button" data-testid="dashboard-open" type="button">Open</button>
    <button id="dashboard-refresh-button" data-testid="dashboard-refresh" type="button">Refresh</button>
    <label for="exposures-ecosystem-select">Ecosystem</label>
    <select id="exposures-ecosystem-select" data-testid="exposures-ecosystem">
      <option value="">All ecosystems</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </section>
  <div id="dashboard-error-box" data-testid="dashboard-error" role="alert" hidden></div>
  <section id="dashboard-fleet" hidden>
    <section class="summary" aria-label="Summary">
      <div class="summary-card">
        <span class="summary-label">Day</span>
        <span class="summary-value" data-testid="summary-day">0</span>
      </div>
      <div class="summary-card">
        <span class="summary-label">Open exposures</span>
        <span class="summary-value" data-testid="summary-open-exposures">0</span>
      </div>
      <div class="summary-card">
        <span class="summary-label">Overdue</span>
        <span class="summary-value" data-testid="summary-overdue">0</span>
      </div>
      <div class="summary-card">
        <span class="summary-label">Exploited open</span>
        <span class="summary-value" data-testid="summary-exploited-open">0</span>
      </div>
      <div class="summary-card">
        <span class="summary-label">Risk</span>
        <span class="summary-value" data-testid="summary-risk">0</span>
      </div>
    </section>
    <p id="exposures-empty" hidden>No open exposures for this ecosystem.</p>
    <section class="exposures-section">
      <h2>Open exposures</h2>
      <div id="exposures-container" data-testid="exposures"></div>
    </section>
  </section>
</main>
<script>
(function () {
  "use strict";

  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openButton = document.querySelector('[data-testid="dashboard-open"]');
  var refreshButton = document.querySelector('[data-testid="dashboard-refresh"]');
  var ecosystemSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var errorBox = document.querySelector('[data-testid="dashboard-error"]');
  var fleetSection = document.getElementById("dashboard-fleet");
  var exposuresContainer = document.querySelector('[data-testid="exposures"]');
  var emptyState = document.getElementById("exposures-empty");
  var summaryElements = {
    day: document.querySelector('[data-testid="summary-day"]'),
    open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
    overdue: document.querySelector('[data-testid="summary-overdue"]'),
    exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
    risk: document.querySelector('[data-testid="summary-risk"]')
  };

  var requestSerial = 0;
  var fleetVisible = false;

  function clearExposureRows() {
    exposuresContainer.replaceChildren();
    emptyState.hidden = true;
  }

  function hideFleet() {
    fleetVisible = false;
    fleetSection.hidden = true;
    clearExposureRows();
  }

  function showError(message) {
    hideFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.hidden = true;
  }

  async function fetchJson(url, token) {
    var response;
    try {
      response = await fetch(url, {
        method: "GET",
        headers: { "Authorization": "Bearer " + token },
        cache: "no-store"
      });
    } catch (networkError) {
      throw new Error("Could not reach the service.");
    }
    if (!response.ok) {
      var code = "";
      try {
        var data = await response.json();
        if (data && data.error && typeof data.error.code === "string") {
          code = data.error.code;
        }
      } catch (parseError) {
        code = "";
      }
      if (response.status === 401 || response.status === 403) {
        throw new Error("The token is not a valid ops token.");
      }
      throw new Error(
        "Request failed with status " + response.status + (code ? " (" + code + ")" : "") + "."
      );
    }
    try {
      return await response.json();
    } catch (jsonError) {
      throw new Error("The service returned an invalid response.");
    }
  }

  function renderSummary(summary) {
    summaryElements.day.textContent = String(summary.day);
    summaryElements.open_exposures.textContent = String(summary.open_exposures);
    summaryElements.overdue.textContent = String(summary.overdue);
    summaryElements.exploited_open.textContent = String(summary.exploited_open);
    summaryElements.risk.textContent = String(summary.risk);
  }

  function renderExposures(exposures) {
    var first = exposures.slice(0, 50);
    var rows = [];
    for (var index = 0; index < first.length; index += 1) {
      var item = first[index];
      var row = document.createElement("div");
      row.className = "exposure-row";
      var baseId = "exposure-" + item.deployment_id + "/" + item.advisory_id;
      row.setAttribute("data-testid", baseId);

      var packageSpan = document.createElement("span");
      packageSpan.setAttribute("data-testid", baseId + "-package");
      packageSpan.textContent = String(item.ecosystem) + " " + String(item.package);

      var versionSpan = document.createElement("span");
      versionSpan.setAttribute("data-testid", baseId + "-version");
      versionSpan.textContent = String(item.version);

      var dueSpan = document.createElement("span");
      dueSpan.setAttribute("data-testid", baseId + "-due");
      dueSpan.textContent = String(item.fix_by);

      var stateSpan = document.createElement("span");
      stateSpan.setAttribute("data-testid", baseId + "-state");
      if (item.exploited) {
        stateSpan.textContent = "exploited";
      } else if (item.overdue) {
        stateSpan.textContent = "overdue";
      } else {
        stateSpan.textContent = "open";
      }

      row.appendChild(packageSpan);
      row.appendChild(versionSpan);
      row.appendChild(dueSpan);
      row.appendChild(stateSpan);
      rows.push(row);
    }
    exposuresContainer.replaceChildren.apply(exposuresContainer, rows);
    emptyState.hidden = first.length !== 0;
  }

  async function loadFleet() {
    var serial = requestSerial + 1;
    requestSerial = serial;
    var token = tokenInput.value;
    var ecosystem = ecosystemSelect.value;
    var exposuresUrl = "/exposures";
    if (ecosystem !== "") {
      exposuresUrl += "?ecosystem=" + encodeURIComponent(ecosystem);
    }
    try {
      var results = await Promise.all([
        fetchJson("/summary", token),
        fetchJson(exposuresUrl, token)
      ]);
      if (serial !== requestSerial) {
        return;
      }
      var summary = results[0] || {};
      var exposureData = results[1] || {};
      var exposures = Array.isArray(exposureData.exposures) ? exposureData.exposures : [];
      renderSummary(summary);
      renderExposures(exposures);
      clearError();
      fleetSection.hidden = false;
      fleetVisible = true;
    } catch (loadError) {
      if (serial !== requestSerial) {
        return;
      }
      var message = loadError && loadError.message ? loadError.message : "Could not load the fleet.";
      showError(message);
    }
  }

  openButton.addEventListener("click", function () {
    loadFleet();
  });

  refreshButton.addEventListener("click", function () {
    loadFleet();
  });

  ecosystemSelect.addEventListener("change", function () {
    if (fleetVisible) {
      loadFleet();
    }
  });
})();
</script>
</body>
</html>
"""

DASHBOARD_HTML_BYTES = DASHBOARD_HTML.encode("utf-8")
