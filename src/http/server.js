const http = require('node:http');
const { URL } = require('node:url');
const { formatDetectionList } = require('../core/detectionOutput');

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(payload));
}

function sendHtml(res, html) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(html);
}

function buildDashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Threat Intelligence Console</title>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');

    :root {
      --bg-1: #eef4ef;
      --bg-2: #dbe8f0;
      --ink: #17212b;
      --muted: #4a5968;
      --panel: rgba(255, 255, 255, 0.86);
      --panel-strong: #ffffff;
      --line: #ccd5dd;
      --accent: #17624f;
      --accent-soft: #d8efe8;
      --critical: #ba1f33;
      --high: #e07a12;
      --medium: #138a76;
      --low: #4f6b80;
      --shadow: 0 18px 45px rgba(20, 36, 56, 0.16);
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      color: var(--ink);
      font-family: 'Space Grotesk', sans-serif;
      background:
        radial-gradient(1300px 700px at -5% -10%, #f4dfc7 0%, transparent 62%),
        radial-gradient(900px 500px at 105% 0%, #d0ebe0 0%, transparent 58%),
        linear-gradient(130deg, var(--bg-1), var(--bg-2));
      min-height: 100vh;
    }

    .shell {
      max-width: 1400px;
      margin: 0 auto;
      padding: 18px;
    }

    .top {
      display: grid;
      grid-template-columns: 1.2fr 1fr;
      gap: 14px;
      margin-bottom: 14px;
      animation: rise 480ms ease;
    }

    .hero,
    .controls,
    .stat,
    .table-card,
    .detail-card {
      border: 1px solid var(--line);
      border-radius: 16px;
      background: var(--panel);
      backdrop-filter: blur(6px);
      box-shadow: var(--shadow);
    }

    .hero {
      padding: 20px;
      position: relative;
      overflow: hidden;
    }

    .hero:before {
      content: '';
      position: absolute;
      width: 230px;
      height: 230px;
      border-radius: 50%;
      right: -50px;
      top: -80px;
      background: radial-gradient(circle at 30% 30%, #f6ead4, #e5f4ea);
      opacity: 0.9;
      pointer-events: none;
    }

    .title {
      margin: 0;
      font-size: clamp(1.35rem, 2.4vw, 2rem);
      line-height: 1.1;
      letter-spacing: 0.02em;
      text-wrap: balance;
    }

    .subtitle {
      margin: 8px 0 0;
      color: var(--muted);
      font-size: 0.95rem;
      max-width: 70ch;
      text-wrap: pretty;
    }

    .timestamp {
      margin-top: 14px;
      font-family: 'IBM Plex Mono', monospace;
      color: var(--muted);
      font-size: 0.78rem;
      letter-spacing: 0.03em;
    }

    .controls {
      padding: 14px;
      animation: rise 560ms ease;
    }

    .controls-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }

    .control {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .control label {
      color: var(--muted);
      font-size: 0.74rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      font-weight: 600;
    }

    .control input,
    .control select,
    .control button {
      height: 38px;
      border-radius: 10px;
      border: 1px solid var(--line);
      padding: 0 11px;
      background: var(--panel-strong);
      color: var(--ink);
      font-family: 'Space Grotesk', sans-serif;
      font-size: 0.9rem;
    }

    .control button {
      background: linear-gradient(120deg, #1e7c63, #266b8e);
      color: #f4fbff;
      font-weight: 600;
      border: none;
      cursor: pointer;
      transition: transform 140ms ease, filter 140ms ease;
    }

    .control button:hover {
      transform: translateY(-1px);
      filter: brightness(1.06);
    }

    .stats {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 14px;
      animation: rise 640ms ease;
    }

    .stat {
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-height: 86px;
    }

    .stat .k {
      font-size: 0.72rem;
      letter-spacing: 0.06em;
      color: var(--muted);
      text-transform: uppercase;
      font-weight: 600;
    }

    .stat .v {
      font-size: 1.45rem;
      font-weight: 700;
      line-height: 1;
    }

    .stat-critical .v { color: var(--critical); }
    .stat-high .v { color: var(--high); }
    .stat-medium .v { color: var(--medium); }
    .stat-low .v { color: var(--low); }

    .layout {
      display: grid;
      grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
      gap: 12px;
      min-height: 60vh;
      animation: rise 760ms ease;
    }

    .table-card {
      overflow: hidden;
      display: flex;
      flex-direction: column;
      min-height: 0;
    }

    .table-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 12px 14px;
      border-bottom: 1px solid var(--line);
      background: rgba(255, 255, 255, 0.64);
    }

    .table-head h2,
    .detail-head h2 {
      margin: 0;
      font-size: 0.95rem;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: #2d4556;
    }

    .table-meta {
      color: var(--muted);
      font-family: 'IBM Plex Mono', monospace;
      font-size: 0.72rem;
    }

    .table-wrap {
      overflow: auto;
      min-height: 0;
    }

    table {
      width: 100%;
      border-collapse: collapse;
    }

    th,
    td {
      padding: 10px 12px;
      text-align: left;
      border-bottom: 1px solid var(--line);
      vertical-align: top;
      font-size: 0.83rem;
    }

    th {
      position: sticky;
      top: 0;
      background: #f8fbfd;
      z-index: 2;
      color: var(--muted);
      text-transform: uppercase;
      font-size: 0.7rem;
      letter-spacing: 0.05em;
      font-weight: 600;
    }

    tbody tr {
      cursor: pointer;
      transition: background 120ms ease;
      animation: rowFade 320ms ease;
    }

    tbody tr:hover {
      background: #eef5f9;
    }

    tbody tr.selected {
      background: #dff2ea;
    }

    tbody tr.group-row {
      cursor: default;
      background: #e8f0f5;
    }

    tbody tr.group-row:hover {
      background: #e8f0f5;
    }

    .group-cell {
      font-size: 0.74rem;
      font-weight: 600;
      letter-spacing: 0.03em;
      color: #2c4a5f;
      text-transform: uppercase;
    }

    .group-path {
      font-family: 'IBM Plex Mono', monospace;
      font-weight: 400;
      text-transform: none;
      letter-spacing: 0;
      color: #4d6477;
      font-size: 0.7rem;
      margin-left: 8px;
    }

    .chip {
      display: inline-flex;
      align-items: center;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      padding: 3px 8px;
      border: 1px solid transparent;
    }

    .sev-critical { background: #ffe0e4; color: var(--critical); border-color: #f6bcc6; }
    .sev-high { background: #fff1df; color: #a85c00; border-color: #f4d5ab; }
    .sev-medium { background: #e1f5ef; color: #106b59; border-color: #bce8dc; }
    .sev-low { background: #e4eef7; color: #34566c; border-color: #bfd4e7; }

    .detail-card {
      display: flex;
      flex-direction: column;
      min-height: 0;
    }

    .detail-head {
      border-bottom: 1px solid var(--line);
      padding: 12px 14px;
      background: rgba(255, 255, 255, 0.64);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }

    .detail-body {
      padding: 12px;
      overflow: auto;
      min-height: 0;
    }

    .field-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 9px;
    }

    .field {
      border: 1px solid var(--line);
      border-radius: 10px;
      background: #ffffff;
      padding: 8px 9px;
      min-height: 62px;
    }

    .field.full {
      grid-column: 1 / -1;
      min-height: 90px;
    }

    .field .k {
      font-size: 0.68rem;
      color: var(--muted);
      letter-spacing: 0.05em;
      text-transform: uppercase;
      margin-bottom: 6px;
      font-weight: 600;
    }

    .field .v {
      font-size: 0.83rem;
      line-height: 1.35;
      word-break: break-word;
      white-space: pre-wrap;
    }

    .empty {
      border: 1px dashed var(--line);
      border-radius: 12px;
      padding: 22px;
      text-align: center;
      color: var(--muted);
      font-size: 0.9rem;
      background: #ffffff;
    }

    @keyframes rise {
      from { opacity: 0; transform: translateY(10px); }
      to { opacity: 1; transform: translateY(0); }
    }

    @keyframes rowFade {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }

    @media (max-width: 1160px) {
      .stats { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .layout { grid-template-columns: 1fr; }
      .detail-card { min-height: 430px; }
    }

    @media (max-width: 760px) {
      .top { grid-template-columns: 1fr; }
      .controls-grid { grid-template-columns: 1fr; }
      .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .field-grid { grid-template-columns: 1fr; }
      th, td { font-size: 0.76rem; padding: 8px 9px; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <section class="top">
      <article class="hero">
        <h1 class="title">Threat Intelligence Console</h1>
        <p class="subtitle">Advanced analyst view with full detection context, mitigation guidance, and source attribution.</p>
        <div id="lastUpdated" class="timestamp">Last update: --</div>
      </article>

      <aside class="controls">
        <div class="controls-grid">
          <div class="control">
            <label for="searchInput">Search</label>
            <input id="searchInput" type="text" placeholder="Threat, IP, evidence, URL..." />
          </div>
          <div class="control">
            <label for="severitySelect">Severity</label>
            <select id="severitySelect">
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
          <div class="control">
            <label for="threatTypeSelect">Threat Type</label>
            <select id="threatTypeSelect">
              <option value="">All Types</option>
            </select>
          </div>
          <div class="control">
            <label for="sourceFileSelect">Source File</label>
            <select id="sourceFileSelect">
              <option value="">All Files</option>
            </select>
          </div>
          <div class="control">
            <label for="refreshButton">Actions</label>
            <button id="refreshButton" type="button">Refresh Now</button>
          </div>
        </div>
      </aside>
    </section>

    <section class="stats">
      <article class="stat">
        <div class="k">Total Events</div>
        <div class="v" id="totalEvents">0</div>
      </article>
      <article class="stat">
        <div class="k">Total Detections</div>
        <div class="v" id="totalDetections">0</div>
      </article>
      <article class="stat stat-critical">
        <div class="k">Critical</div>
        <div class="v" id="criticalCount">0</div>
      </article>
      <article class="stat stat-high">
        <div class="k">High</div>
        <div class="v" id="highCount">0</div>
      </article>
      <article class="stat stat-medium">
        <div class="k">Medium</div>
        <div class="v" id="mediumCount">0</div>
      </article>
      <article class="stat stat-low">
        <div class="k">Low</div>
        <div class="v" id="lowCount">0</div>
      </article>
    </section>

    <section class="layout">
      <article class="table-card">
        <header class="table-head">
          <h2>Detection Stream</h2>
          <div id="visibleCount" class="table-meta">0 visible</div>
        </header>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Title</th>
                <th>Type</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Source IP</th>
                <th>Attack Vector</th>
              </tr>
            </thead>
            <tbody id="rows"></tbody>
          </table>
        </div>
      </article>

      <article class="detail-card">
        <header class="detail-head">
          <h2>Detection Details</h2>
          <div id="detailHint" class="table-meta">Select a row</div>
        </header>
        <div id="detailBody" class="detail-body"></div>
      </article>
    </section>
  </div>

  <script>
    const state = {
      detections: [],
      filtered: [],
      selectedThreatId: null,
    };

    const detailFields = [
      'threat_id',
      'title',
      'threat_type',
      'severity',
      'confidence',
      'description',
      'evidence',
      'matched_patterns',
      'mitigation',
      'source_ip',
      'target_ip',
      'hostname',
      'username',
      'event_type',
      'attack_vector',
      'impact_assessment',
      'chunk',
      'created_at',
      'owasp_category',
      'mitre_technique',
      'method',
      'status',
      'url',
      'query',
      'user_agent',
      'source_file'
    ];

    function escapeHtml(input) {
      return String(input == null ? '' : input)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }

    function severityClass(value) {
      const key = String(value || '').toLowerCase();
      if (key === 'critical') return 'chip sev-critical';
      if (key === 'high') return 'chip sev-high';
      if (key === 'medium') return 'chip sev-medium';
      return 'chip sev-low';
    }

    function normalizeSourceFile(value) {
      const normalized = String(value || '').trim();
      return normalized || 'Unknown';
    }

    function sourceFileName(value) {
      const normalized = normalizeSourceFile(value);
      if (normalized === 'Unknown') {
        return normalized;
      }

      const parts = normalized.split(/[/\\\\]/).filter(Boolean);
      return parts[parts.length - 1] || normalized;
    }

    function detectionId(item, fallbackIndex) {
      return String(item.threat_id != null ? item.threat_id : 'idx-' + fallbackIndex);
    }

    function renderStats(stats, detections) {
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const item of detections) {
        const key = String(item.severity || '').toLowerCase();
        if (counts[key] != null) counts[key] += 1;
      }

      document.getElementById('totalEvents').textContent = stats.total_events || 0;
      document.getElementById('totalDetections').textContent = stats.total_detections || 0;
      document.getElementById('criticalCount').textContent = counts.critical;
      document.getElementById('highCount').textContent = counts.high;
      document.getElementById('mediumCount').textContent = counts.medium;
      document.getElementById('lowCount').textContent = counts.low;
      document.getElementById('lastUpdated').textContent = 'Last update: ' + new Date().toLocaleString();
    }

    function hydrateThreatTypeFilter(items) {
      const select = document.getElementById('threatTypeSelect');
      const previous = select.value;
      const values = Array.from(new Set(items.map(function (item) { return item.threat_type; }).filter(Boolean))).sort();

      select.innerHTML = '<option value="">All Types</option>';
      for (const value of values) {
        const opt = document.createElement('option');
        opt.value = value;
        opt.textContent = value;
        select.appendChild(opt);
      }

      if (values.includes(previous)) {
        select.value = previous;
      }
    }

    function hydrateSourceFileFilter(items) {
      const select = document.getElementById('sourceFileSelect');
      const previous = select.value;
      const values = Array.from(
        new Set(
          items
            .map(function (item) { return normalizeSourceFile(item.source_file); })
            .filter(Boolean),
        ),
      ).sort(function (a, b) {
        return sourceFileName(a).localeCompare(sourceFileName(b));
      });

      select.innerHTML = '<option value="">All Files</option>';
      for (const value of values) {
        const opt = document.createElement('option');
        opt.value = value;
        opt.textContent = sourceFileName(value);
        select.appendChild(opt);
      }

      if (values.includes(previous)) {
        select.value = previous;
      }
    }

    function applyFilters() {
      const search = document.getElementById('searchInput').value.trim().toLowerCase();
      const severity = document.getElementById('severitySelect').value;
      const threatType = document.getElementById('threatTypeSelect').value;
      const sourceFile = document.getElementById('sourceFileSelect').value;

      state.filtered = state.detections.filter(function (item) {
        if (severity && item.severity !== severity) return false;
        if (threatType && item.threat_type !== threatType) return false;
        if (sourceFile && normalizeSourceFile(item.source_file) !== sourceFile) return false;

        if (!search) return true;

        const bag = [
          item.title,
          item.threat_type,
          item.description,
          item.evidence,
          item.source_ip,
          item.target_ip,
          item.url,
          item.source_file,
          sourceFileName(item.source_file),
          item.attack_vector,
          item.mitigation,
          item.matched_patterns,
        ].join(' ').toLowerCase();

        return bag.includes(search);
      });

      renderRows();
      renderDetails();
      document.getElementById('visibleCount').textContent = state.filtered.length + ' visible';
    }

    function renderRows() {
      const tbody = document.getElementById('rows');
      tbody.innerHTML = '';

      if (state.filtered.length === 0) {
        const tr = document.createElement('tr');
        tr.innerHTML = '<td colspan="7" style="text-align:center;color:#5d6e7d;padding:20px;">No detections match current filters.</td>';
        tbody.appendChild(tr);
        return;
      }

      const groups = new Map();
      state.filtered.forEach(function (row, index) {
        const key = normalizeSourceFile(row.source_file);
        if (!groups.has(key)) {
          groups.set(key, []);
        }
        groups.get(key).push({ row: row, index: index });
      });

      const groupKeys = Array.from(groups.keys()).sort(function (a, b) {
        return sourceFileName(a).localeCompare(sourceFileName(b));
      });

      let rowOrder = 0;
      for (const groupKey of groupKeys) {
        const items = groups.get(groupKey);
        const groupHeader = document.createElement('tr');
        groupHeader.className = 'group-row';
        groupHeader.innerHTML =
          '<td class="group-cell" colspan="7">File: ' +
          escapeHtml(sourceFileName(groupKey)) +
          ' (' +
          items.length +
          ')' +
          (groupKey !== 'Unknown' ? '<span class="group-path">' + escapeHtml(groupKey) + '</span>' : '') +
          '</td>';
        tbody.appendChild(groupHeader);

        items.forEach(function (entry) {
          const row = entry.row;
          const rowId = detectionId(row, entry.index);
          const tr = document.createElement('tr');
          tr.dataset.threatId = rowId;
          if (state.selectedThreatId != null && String(state.selectedThreatId) === tr.dataset.threatId) {
            tr.classList.add('selected');
          }

          tr.style.animationDelay = String(rowOrder * 22) + 'ms';

          tr.innerHTML = [
            '<td>' + escapeHtml(row.created_at || '') + '</td>',
            '<td>' + escapeHtml(row.title || '') + '</td>',
            '<td>' + escapeHtml(row.threat_type || '') + '</td>',
            '<td><span class="' + severityClass(row.severity) + '">' + escapeHtml(row.severity || '') + '</span></td>',
            '<td>' + escapeHtml(row.confidence != null ? row.confidence + '%' : '') + '</td>',
            '<td>' + escapeHtml(row.source_ip || '') + '</td>',
            '<td>' + escapeHtml(row.attack_vector || '') + '</td>'
          ].join('');

          tr.addEventListener('click', function () {
            state.selectedThreatId = tr.dataset.threatId;
            renderRows();
            renderDetails();
          });

          tbody.appendChild(tr);
          rowOrder += 1;
        });
      }
    }

    function renderDetails() {
      const panel = document.getElementById('detailBody');

      if (state.filtered.length === 0) {
        panel.innerHTML = '<div class="empty">No detection selected.</div>';
        document.getElementById('detailHint').textContent = 'No items';
        return;
      }

      let selected = state.filtered.find(function (item, idx) {
        return detectionId(item, idx) === String(state.selectedThreatId);
      });

      if (!selected) {
        selected = state.filtered[0];
        state.selectedThreatId = detectionId(selected, 0);
      }

      document.getElementById('detailHint').textContent = 'Threat #' + (selected.threat_id != null ? selected.threat_id : '--');

      const blocks = detailFields.map(function (key) {
        const value = selected[key];
        const display = value == null || value === '' ? '—' : String(value);
        const isLarge = key === 'description' || key === 'evidence' || key === 'mitigation' || key === 'impact_assessment' || key === 'query' || key === 'user_agent';
        const klass = isLarge ? 'field full' : 'field';

        return [
          '<div class="' + klass + '">',
          '<div class="k">' + escapeHtml(key) + '</div>',
          '<div class="v">' + escapeHtml(display) + '</div>',
          '</div>'
        ].join('');
      }).join('');

      panel.innerHTML = '<div class="field-grid">' + blocks + '</div>';
    }

    async function fetchData() {
      const pair = await Promise.all([
        fetch('/api/stats'),
        fetch('/api/detections?limit=400')
      ]);

      const stats = await pair[0].json();
      const payload = await pair[1].json();
      const items = Array.isArray(payload.items) ? payload.items : [];

      state.detections = items;
      hydrateThreatTypeFilter(items);
      hydrateSourceFileFilter(items);
      renderStats(stats, items);
      applyFilters();
    }

    function bindControls() {
      document.getElementById('searchInput').addEventListener('input', applyFilters);
      document.getElementById('severitySelect').addEventListener('change', applyFilters);
      document.getElementById('threatTypeSelect').addEventListener('change', applyFilters);
      document.getElementById('sourceFileSelect').addEventListener('change', applyFilters);
      document.getElementById('refreshButton').addEventListener('click', function () {
        fetchData().catch(function (error) {
          console.error(error);
        });
      });
    }

    bindControls();
    fetchData().catch(console.error);
  </script>
</body>
</html>`;
}

function createApiServer({ db, port }) {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, `http://${req.headers.host}`);

    if (reqUrl.pathname === '/health') {
      return sendJson(res, 200, { status: 'ok' });
    }

    if (reqUrl.pathname === '/api/stats') {
      return sendJson(res, 200, db.getStats());
    }

    if (reqUrl.pathname === '/api/runs') {
      const limit = Number.parseInt(reqUrl.searchParams.get('limit') || '20', 10);
      return sendJson(res, 200, { items: db.getRecentRuns(Number.isFinite(limit) ? limit : 20) });
    }

    if (reqUrl.pathname === '/api/detections') {
      const limit = Number.parseInt(reqUrl.searchParams.get('limit') || '100', 10);
      const severity = reqUrl.searchParams.get('severity');
      const rawItems = db.getDetections({
        limit: Number.isFinite(limit) ? limit : 100,
        severity: severity || null,
      });
      const items = formatDetectionList(rawItems, { chunkSize: 100 });
      return sendJson(res, 200, { items });
    }

    if (reqUrl.pathname === '/') {
      return sendHtml(res, buildDashboardHtml());
    }

    return sendJson(res, 404, { error: 'Not found' });
  });

  return {
    start() {
      return new Promise((resolve) => {
        server.listen(port, () => {
          resolve();
        });
      });
    },
    stop() {
      return new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve();
        });
      });
    },
  };
}

module.exports = {
  createApiServer,
};

