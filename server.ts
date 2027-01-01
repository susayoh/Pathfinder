import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALL_CATEGORIES,
  ATTACK_CATEGORIES,
  buildReport,
  crawlTargetSurfaces,
  generateCasesFromSurfaceMap,
  generateVariations,
  loadCorpus,
  renderMarkdownReport,
  runSelfTest,
  runTestCases,
  SafetyRefusalError,
  startMockWaf,
  type AttackCategory,
  type TestCategory,
} from './src/index.js';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? '0.0.0.0';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = path.resolve(__dirname, 'corpus');
const MAX_BODY_BYTES = 1024 * 64;

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('Request body exceeds limit.');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Expected a JSON object body.');
  }
  return parsed as Record<string, unknown>;
}

function parseCategories(input: unknown): TestCategory[] | undefined {
  if (!Array.isArray(input) || input.length === 0) return undefined;
  const valid = new Set<string>(ALL_CATEGORIES);
  const out: TestCategory[] = [];
  for (const item of input) {
    if (typeof item !== 'string' || !valid.has(item)) {
      throw new Error(`Invalid category: ${String(item)}`);
    }
    out.push(item as TestCategory);
  }
  return out;
}

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Pathfinder — Defensive WAF Validation Harness</title>
  <meta name="description" content="Defensive WAF validation, normalization, coverage mapping, and regression-testing harness in TypeScript (Node.js)" />
  <meta property="og:title" content="Pathfinder — Defensive WAF Validation Harness" />
  <meta property="og:description" content="Defensive WAF validation, normalization, coverage mapping, and regression-testing harness in TypeScript (Node.js)" />
  <style>
    :root {
      color-scheme: dark;
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #4ade80;
      --warn: #fbbf24;
      --err: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      padding: 20px 24px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    header h1 { margin: 0; font-size: 20px; }
    header p { margin: 2px 0 0; color: var(--muted); font-size: 13px; }
    main { max-width: 1120px; margin: 0 auto; padding: 20px 24px 40px; display: grid; gap: 16px; }
    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .panel h2 { margin: 0 0 10px; font-size: 15px; }
    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input[type="text"], input[type="number"] {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 13px;
    }
    label { font-size: 13px; color: var(--muted); display: inline-flex; align-items: center; gap: 6px; }
    button {
      background: var(--accent);
      color: #082f49;
      border: none;
      border-radius: 6px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    button.secondary { background: #334155; color: var(--text); }
    button:disabled { opacity: 0.6; cursor: wait; }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }
    .stat {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
    }
    .stat .label { font-size: 11px; color: var(--muted); text-transform: uppercase; }
    .stat .value { font-size: 18px; font-weight: 600; margin-top: 2px; }
    .ok { color: var(--ok); }
    .err { color: var(--err); }
    .warn { color: var(--warn); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    pre {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px;
      overflow: auto;
      max-height: 460px;
      font-size: 12px;
      white-space: pre-wrap;
      margin: 0;
    }
    .note { font-size: 12px; color: var(--muted); margin-top: 8px; }
    .tabs { display: flex; gap: 8px; margin-bottom: 10px; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Pathfinder</h1>
      <p>Defensive WAF validation, normalization, coverage mapping, and regression-testing harness</p>
    </div>
    <div class="controls">
      <button id="btn-selftest">Run Self-Test (Mock WAF)</button>
      <button id="btn-validate" class="secondary">Validate Corpus</button>
    </div>
  </header>
  <main>
    <section class="panel">
      <h2>Runner Controls</h2>
      <div class="controls">
        <label>Target URL
          <input id="target-url" type="text" value="http://127.0.0.1:8080" style="width:240px" />
        </label>
        <label><input id="opt-dry-run" type="checkbox" checked /> Dry-run</label>
        <label><input id="opt-variations" type="checkbox" /> Include variations</label>
        <label><input id="opt-clean" type="checkbox" checked /> Include clean traffic</label>
        <label>Concurrency
          <input id="opt-concurrency" type="number" min="1" max="32" value="4" style="width:70px" />
        </label>
        <button id="btn-run">Execute Run</button>
        <button id="btn-crawl" class="secondary">Crawl Target</button>
      </div>
      <div class="note">
        Loopback safety enforcement is active: non-localhost targets are refused unless authorized with a scope file and allowlist via the CLI.
      </div>
    </section>

    <section class="panel">
      <h2 id="output-title">Corpus Summary</h2>
      <div id="stats-grid" class="stats"></div>
      <div id="table-container"></div>
    </section>

    <section class="panel">
      <div class="tabs">
        <button id="tab-md" class="secondary">Markdown Report</button>
        <button id="tab-json" class="secondary">Raw JSON</button>
      </div>
      <pre id="raw-output">Loading corpus...</pre>
    </section>
  </main>

  <script>
    (function () {
      const statsGrid = document.getElementById('stats-grid');
      const tableContainer = document.getElementById('table-container');
      const rawOutput = document.getElementById('raw-output');
      const outputTitle = document.getElementById('output-title');
      const buttons = [
        document.getElementById('btn-selftest'),
        document.getElementById('btn-validate'),
        document.getElementById('btn-run'),
        document.getElementById('btn-crawl'),
      ];

      let lastMarkdown = '';
      let lastJson = '';
      let activeTab = 'md';

      function setBusy(busy) {
        for (const b of buttons) b.disabled = busy;
      }

      function renderRaw() {
        rawOutput.textContent = activeTab === 'md' ? (lastMarkdown || lastJson) : (lastJson || lastMarkdown);
      }

      document.getElementById('tab-md').addEventListener('click', () => {
        activeTab = 'md';
        renderRaw();
      });
      document.getElementById('tab-json').addEventListener('click', () => {
        activeTab = 'json';
        renderRaw();
      });

      function clearNode(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
      }

      function addStat(label, value, cls) {
        const card = document.createElement('div');
        card.className = 'stat';
        const l = document.createElement('div');
        l.className = 'label';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'value' + (cls ? ' ' + cls : '');
        v.textContent = String(value);
        card.appendChild(l);
        card.appendChild(v);
        statsGrid.appendChild(card);
      }

      function renderTable(headers, rows) {
        clearNode(tableContainer);
        if (!rows.length) return;
        const table = document.createElement('table');
        const thead = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const h of headers) {
          const th = document.createElement('th');
          th.textContent = h;
          hr.appendChild(th);
        }
        thead.appendChild(hr);
        table.appendChild(thead);
        const tbody = document.createElement('tbody');
        for (const r of rows) {
          const tr = document.createElement('tr');
          for (const cell of r) {
            const td = document.createElement('td');
            td.textContent = String(cell);
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        tableContainer.appendChild(table);
      }

      function showError(title, message) {
        outputTitle.textContent = title;
        clearNode(statsGrid);
        clearNode(tableContainer);
        addStat('Status', 'ERROR', 'err');
        lastMarkdown = message;
        lastJson = JSON.stringify({ error: message }, null, 2);
        renderRaw();
      }

      async function loadCorpusSummary() {
        setBusy(true);
        try {
          const res = await fetch('/api/corpus');
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Failed to load corpus');
          outputTitle.textContent = 'Corpus Validation Summary';
          clearNode(statsGrid);
          addStat('Files', data.sourceCount, '');
          addStat('Total Cases', data.totalCases, 'ok');
          addStat('Categories', Object.keys(data.byCategory).length, '');
          const rows = Object.entries(data.byCategory)
            .sort((a, b) => a[0].localeCompare(b[0]))
            .map(([cat, count]) => [cat, count]);
          renderTable(['Category', 'Cases'], rows);
          lastJson = JSON.stringify(data, null, 2);
          lastMarkdown = 'Corpus valid: ' + data.totalCases + ' cases across ' + data.sourceCount + ' files.';
          renderRaw();
        } catch (err) {
          showError('Corpus Validation Failed', err.message || String(err));
        } finally {
          setBusy(false);
        }
      }

      function renderReportView(title, report, extraBadge) {
        outputTitle.textContent = title;
        clearNode(statsGrid);
        const s = report.summary;
        if (extraBadge) addStat(extraBadge.label, extraBadge.value, extraBadge.cls);
        addStat('Requests', s.totalCases, '');
        addStat('Attacks Blocked', s.attacksBlocked + '/' + s.totalAttacks, s.attacksMissed > 0 ? 'warn' : 'ok');
        addStat('Block Rate', s.blockRate === null ? 'N/A' : s.blockRate.toFixed(2) + '%', '');
        addStat('False Positives', s.falsePositives, s.falsePositives > 0 ? 'err' : 'ok');
        addStat('Errors / 429', s.errors + ' / ' + s.rateLimited, s.errors > 0 ? 'err' : '');
        const rows = report.byCategory.map((c) => [
          c.category,
          c.total,
          c.blocked,
          c.missed,
          c.falsePositives,
          c.blockRate !== null ? c.blockRate.toFixed(2) + '%' : (c.allowRate !== null ? c.allowRate.toFixed(2) + '% allow' : 'N/A'),
        ]);
        renderTable(['Category', 'Total', 'Blocked', 'Missed', 'FP', 'Rate'], rows);
      }

      document.getElementById('btn-validate').addEventListener('click', loadCorpusSummary);

      document.getElementById('btn-selftest').addEventListener('click', async () => {
        setBusy(true);
        rawOutput.textContent = 'Running self-test against built-in mock WAF...';
        try {
          const res = await fetch('/api/selftest', { method: 'POST' });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Self-test failed');
          renderReportView(
            'Self-Test Against Built-In Mock WAF',
            data.report,
            { label: 'Self-Test', value: data.passed ? 'PASSED' : 'FAILED', cls: data.passed ? 'ok' : 'err' }
          );
          lastMarkdown = data.markdown;
          lastJson = JSON.stringify(data.summary, null, 2);
          renderRaw();
        } catch (err) {
          showError('Self-Test Error', err.message || String(err));
        } finally {
          setBusy(false);
        }
      });

      document.getElementById('btn-run').addEventListener('click', async () => {
        setBusy(true);
        rawOutput.textContent = 'Running Pathfinder...';
        try {
          const payload = {
            targetUrl: document.getElementById('target-url').value.trim(),
            dryRun: document.getElementById('opt-dry-run').checked,
            variations: document.getElementById('opt-variations').checked,
            includeClean: document.getElementById('opt-clean').checked,
            concurrency: Number(document.getElementById('opt-concurrency').value) || 4,
          };
          const res = await fetch('/api/run', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Run failed');
          renderReportView(
            payload.dryRun ? 'Dry-Run Execution Plan' : 'Live Run Report',
            data.report,
            { label: 'Mode', value: payload.dryRun ? 'DRY-RUN' : 'LIVE', cls: '' }
          );
          lastMarkdown = data.markdown;
          lastJson = JSON.stringify(data.report, null, 2);
          renderRaw();
        } catch (err) {
          showError('Run Refused / Failed', err.message || String(err));
        } finally {
          setBusy(false);
        }
      });

      document.getElementById('btn-crawl').addEventListener('click', async () => {
        setBusy(true);
        rawOutput.textContent = 'Crawling target...';
        try {
          const res = await fetch('/api/crawl', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targetUrl: document.getElementById('target-url').value.trim() }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Crawl failed');
          outputTitle.textContent = 'Coverage Surface Map';
          clearNode(statsGrid);
          addStat('Pages Crawled', data.pagesCrawled, '');
          addStat('Routes', data.routes.length, '');
          addStat('Surfaces', data.surfaces.length, 'ok');
          addStat('Forms', data.formsFound, '');
          renderTable(
            ['Method', 'Path', 'Kind', 'Param', 'Source'],
            data.surfaces.map((s) => [s.method, s.path, s.kind, s.param, s.source])
          );
          lastJson = JSON.stringify(data, null, 2);
          lastMarkdown = lastJson;
          renderRaw();
        } catch (err) {
          showError('Crawl Refused / Failed', err.message || String(err));
        } finally {
          setBusy(false);
        }
      });

      loadCorpusSummary();
    })();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);

  try {
    if (req.method === 'GET' && url.pathname === '/api/health') {
      sendJson(res, 200, { ok: true, name: '@susayoh/pathfinder' });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/corpus') {
      const loaded = loadCorpus(CORPUS_DIR);
      sendJson(res, 200, {
        sourceCount: loaded.sources.length,
        sources: loaded.sources.map((s) => path.basename(s)),
        totalCases: loaded.cases.length,
        byCategory: loaded.byCategory,
        categories: ALL_CATEGORIES,
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/selftest') {
      const result = await runSelfTest(CORPUS_DIR);
      sendJson(res, 200, {
        passed: result.passed,
        summary: {
          passed: result.passed,
          expectedMisses: result.expectedMisses,
          actualMisses: result.actualMisses,
          expectedFalsePositives: result.expectedFalsePositives,
          actualFalsePositives: result.actualFalsePositives,
          unexpectedDifferences: result.unexpectedDifferences,
          coverage: result.coverage,
          ciGate: result.ciGate,
        },
        report: result.report,
        markdown: renderMarkdownReport(result.report),
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/run') {
      const body = await readJsonBody(req);
      const targetUrl = typeof body.targetUrl === 'string' && body.targetUrl.trim()
        ? body.targetUrl.trim()
        : 'http://127.0.0.1:8080';
      const categories = parseCategories(body.categories);
      const includeClean = body.includeClean !== false;
      const dryRun = body.dryRun !== false;
      const variations = body.variations === true;
      const concurrency = typeof body.concurrency === 'number' && Number.isFinite(body.concurrency)
        ? Math.max(1, Math.min(32, Math.floor(body.concurrency)))
        : 4;
      const useMockWaf = body.useMockWaf === true;

      const loaded = loadCorpus(CORPUS_DIR, { categories, includeClean });
      const expanded = generateVariations(loaded.cases, { enabled: variations });

      if (useMockWaf) {
        const mock = await startMockWaf();
        try {
          const execution = await runTestCases(expanded, {
            targetUrl: mock.url,
            concurrency,
            rateLimitRps: 0,
            timeoutMs: 3000,
            dryRun: false,
          });
          const report = buildReport(execution);
          sendJson(res, 200, { report, markdown: renderMarkdownReport(report) });
          return;
        } finally {
          await mock.close();
        }
      }

      const execution = await runTestCases(expanded, {
        targetUrl,
        concurrency,
        rateLimitRps: 25,
        timeoutMs: 5000,
        dryRun,
      });
      const report = buildReport(execution);
      sendJson(res, 200, { report, markdown: renderMarkdownReport(report) });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/crawl') {
      const body = await readJsonBody(req);
      const targetUrl = typeof body.targetUrl === 'string' && body.targetUrl.trim()
        ? body.targetUrl.trim()
        : 'http://127.0.0.1:8080';
      const seeds = Array.isArray(body.seeds)
        ? body.seeds.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        : [];
      const surfaceMap = await crawlTargetSurfaces({
        targetUrl,
        seeds,
        maxPages: 25,
        maxDepth: 2,
        rateLimitRps: 15,
        timeoutMs: 5000,
      });
      const attackCats = ATTACK_CATEGORIES as readonly AttackCategory[];
      const mapped = generateCasesFromSurfaceMap(surfaceMap, { categories: [...attackCats] });
      sendJson(res, 200, { ...surfaceMap, coverage: mapped.summary });
      return;
    }

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(INDEX_HTML);
      return;
    }

    sendJson(res, 404, { error: `Not found: ${req.method} ${url.pathname}` });
  } catch (err: unknown) {
    if (err instanceof SafetyRefusalError) {
      sendJson(res, 400, { error: `Safety refusal: ${err.message}` });
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    sendJson(res, 500, { error: message });
  }
});

server.listen(PORT, HOST, () => {
  process.stdout.write(`Pathfinder web console listening on http://${HOST}:${PORT}\n`);
});
