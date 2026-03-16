const form = document.getElementById("analyzeForm");
const queryInput = document.getElementById("queryInput");
const resultCard = document.getElementById("resultCard");
const statsCards = document.getElementById("statsCards");
const feedStatus = document.getElementById("feedStatus");
const recentLookups = document.getElementById("recentLookups");
const refreshFeedsButton = document.getElementById("refreshFeedsButton");
const seedDemoButton = document.getElementById("seedDemoButton");
const clearDemoButton = document.getElementById("clearDemoButton");
const demoBanner = document.getElementById("demoBanner");

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function verdictClass(verdict) {
  return verdict.toLowerCase().replace(/\s+/g, "-");
}

function renderHighlights(highlights) {
  if (!highlights.length) {
    return '<div class="empty-inline">No suspicious characters or segments highlighted.</div>';
  }

  return `
    <div class="highlight-list">
      ${highlights
        .map(
          (item) => `
            <div class="highlight-item severity-${item.severity}">
              <strong>${escapeHtml(item.segment)}</strong>
              <span>${escapeHtml(item.reason)}</span>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function renderThreatMatches(matches) {
  if (!matches.length) {
    return '<div class="empty-inline">No direct threat-feed matches found.</div>';
  }

  return `
    <div class="table-list">
      ${matches
        .map(
          (match) => `
            <div class="table-row">
              <div>
                <strong>${escapeHtml(match.indicator)}</strong>
                <p>${escapeHtml(match.indicator_type)} indicator</p>
              </div>
              <div class="badge-stack">
                <span class="feed-badge">${escapeHtml(match.source)}</span>
                <span class="secondary-badge">${Math.round(match.confidence * 100)}% confidence</span>
              </div>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function renderHeuristics(heuristics) {
  if (!heuristics.length) {
    return '<div class="empty-inline">No significant suspicious-domain heuristics triggered.</div>';
  }

  return `
    <div class="heuristic-list">
      ${heuristics
        .map(
          (item) => `
            <article class="heuristic-card severity-${item.severity}">
              <div class="heuristic-head">
                <strong>${escapeHtml(item.title)}</strong>
                <span class="secondary-badge">+${item.score}</span>
              </div>
              <p>${escapeHtml(item.description)}</p>
            </article>
          `
        )
        .join("")}
    </div>
  `;
}

function renderResult(result) {
  resultCard.innerHTML = `
    <div class="section-head">
      <div>
        <h2>Analysis Result</h2>
        <p class="muted">${escapeHtml(result.hostname || result.normalized_input)}</p>
      </div>
      <span class="verdict-badge ${verdictClass(result.verdict)}">${escapeHtml(result.verdict)}</span>
    </div>

    <div class="summary-grid">
      <div class="summary-panel">
        <span class="metric-label">Risk Score</span>
        <strong class="score-value">${result.risk_score}</strong>
      </div>
      <div class="summary-panel">
        <span class="metric-label">Type</span>
        <strong>${escapeHtml(result.input_type)}</strong>
      </div>
      <div class="summary-panel">
        <span class="metric-label">Registered Domain</span>
        <strong>${escapeHtml(result.registered_domain || "n/a")}</strong>
      </div>
      <div class="summary-panel">
        <span class="metric-label">Decoded Hostname</span>
        <strong>${escapeHtml(result.decoded_hostname || "n/a")}</strong>
      </div>
    </div>

    <section class="result-section">
      <h3>Verdict explanation</h3>
      <p>${escapeHtml(result.explanation)}</p>
    </section>

    <section class="result-section">
      <h3>Suspicious highlights</h3>
      ${renderHighlights(result.highlights)}
    </section>

    <section class="result-section">
      <h3>Threat feed matches</h3>
      ${renderThreatMatches(result.threat_matches)}
    </section>

    <section class="result-section">
      <h3>Heuristic findings</h3>
      ${renderHeuristics(result.heuristics)}
    </section>
  `;
}

function renderStats(stats) {
  statsCards.innerHTML = `
    <div class="stat-card">
      <span class="metric-label">Indicators</span>
      <strong>${stats.total_indicators}</strong>
    </div>
    <div class="stat-card">
      <span class="metric-label">Phishing URLs</span>
      <strong>${stats.phishing_urls}</strong>
    </div>
    <div class="stat-card">
      <span class="metric-label">Malicious IPs</span>
      <strong>${stats.malicious_ips}</strong>
    </div>
    <div class="stat-card">
      <span class="metric-label">Demo Seed</span>
      <strong>${stats.demo_seeded ? "Loaded" : "Empty"}</strong>
    </div>
  `;

  feedStatus.innerHTML = stats.feed_status
    .map(
      (feed) => `
        <div class="feed-row">
          <div>
            <strong>${escapeHtml(feed.name)}</strong>
            <p>${escapeHtml(feed.url)}</p>
          </div>
          <div class="badge-stack">
            <span class="feed-badge ${escapeHtml(feed.status)}">${escapeHtml(feed.status)}</span>
            <span class="secondary-badge">${escapeHtml(feed.last_success_at || "never")}</span>
          </div>
        </div>
      `
    )
    .join("");

  if (stats.demo_seeded) {
    demoBanner.classList.remove("hidden");
    demoBanner.innerHTML = `
      <div class="section-head">
        <div>
          <h2>Demo Data Loaded</h2>
          <p class="muted">
            The dashboard currently includes seeded demo indicators and recent lookups for evaluation.
          </p>
        </div>
        <span class="secondary-badge">Clear with the button above</span>
      </div>
    `;
    return;
  }

  demoBanner.classList.add("hidden");
  demoBanner.innerHTML = "";
}

function renderRecent(items) {
  if (!items.length) {
    recentLookups.innerHTML = '<div class="empty-inline">No recent lookups yet.</div>';
    return;
  }
  recentLookups.innerHTML = items
    .map(
      (item) => `
        <div class="table-row">
          <div>
            <strong>${escapeHtml(item.query)}</strong>
            <p>${escapeHtml(item.hostname || "")}</p>
          </div>
          <div class="badge-stack">
            <span class="verdict-badge ${verdictClass(item.verdict)}">${escapeHtml(item.verdict)}</span>
            <span class="secondary-badge">${item.risk_score}</span>
          </div>
        </div>
      `
    )
    .join("");
}

async function loadStats() {
  const response = await fetch("/stats");
  const stats = await response.json();
  renderStats(stats);
}

async function loadRecent() {
  const response = await fetch("/recent-lookups");
  const items = await response.json();
  renderRecent(items);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const value = queryInput.value.trim();
  if (!value) {
    return;
  }
  resultCard.innerHTML = '<div class="empty-state">Analyzing input...</div>';
  const response = await fetch("/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input: value }),
  });
  const payload = await response.json();
  if (!response.ok) {
    resultCard.innerHTML = `<div class="empty-state">Analysis failed: ${escapeHtml(payload.detail || "unknown error")}</div>`;
    return;
  }
  renderResult(payload);
  loadRecent();
});

refreshFeedsButton.addEventListener("click", async () => {
  refreshFeedsButton.disabled = true;
  refreshFeedsButton.textContent = "Updating...";
  try {
    await fetch("/update-feeds", { method: "POST" });
    await loadStats();
  } finally {
    refreshFeedsButton.disabled = false;
    refreshFeedsButton.textContent = "Update feeds";
  }
});

seedDemoButton.addEventListener("click", async () => {
  seedDemoButton.disabled = true;
  seedDemoButton.textContent = "Seeding...";
  try {
    await fetch("/seed-demo-data", { method: "POST" });
    await loadStats();
    await loadRecent();
  } finally {
    seedDemoButton.disabled = false;
    seedDemoButton.textContent = "Seed demo data";
  }
});

clearDemoButton.addEventListener("click", async () => {
  clearDemoButton.disabled = true;
  clearDemoButton.textContent = "Clearing...";
  try {
    await fetch("/seed-demo-data", { method: "DELETE" });
    await loadStats();
    await loadRecent();
  } finally {
    clearDemoButton.disabled = false;
    clearDemoButton.textContent = "Clear demo data";
  }
});

loadStats();
loadRecent();
