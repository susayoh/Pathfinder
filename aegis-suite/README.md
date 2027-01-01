# Aegis Suite

Visual desktop control panel (Electron + React + TypeScript + Tailwind CSS) for **Aegis** (reverse-proxy WAF) and **Pathfinder** (adaptive WAF regression-testing harness).

> **Honest status note:** The `susayoh/Aegis` repository was not accessible or present in the workspace where this app was built, so Aegis integration uses a configurable child-process adapter (NDJSON log parser + optional HTTP admin API) paired with **Demo Mode** so the entire interface works immediately. Pathfinder (`schemaVersion: "1.1.0"`) is wired directly to the real engine and JSON report format.

## Features

### Aegis Proxy View
- **Start / Stop proxy** as a child process with configurable upstream target and listen port
- **Live metrics**: requests/min, blocked count, block rate, and banned IP count
- **Traffic chart**: allowed vs. blocked throughput timeline (Recharts)
- **Live log stream**: color-coded (`ALLOWED` vs. `BLOCKED`), filterable by decision and search query, pause/resume in Demo Mode
- **Rule toggles**: enable/disable per-category rules and switch action (`block` / `log`)
- **Rate-limit settings**: RPM, burst limit, auto-ban threshold, ban TTL, and `trustProxy` (`X-Forwarded-For`) toggle
- **Banned IP list**: view active bans with hit counts and expiry times, plus one-click **Unban**

### Pathfinder View
- **Run configurator**: run against the built-in Mock WAF (real engine), a local target URL, or Demo Mode sample data
- **Category checkboxes**: all 14 Pathfinder corpus categories (`sqli`, `xss`, `path-traversal`, `command-injection`, `ssrf`, `header-injection`, `sensitive-file-probes`, `open-redirect`, `crlf-injection`, `xxe`, `ldap-injection`, `nosql-injection`, `ssti`, `clean`)
- **Pipeline toggles & budgets**: variations, retry-with-transforms, response analysis, follow-up checks, coverage crawl, `useXff`, retry/follow-up budgets, concurrency, and `fail-on-severity`
- **Live progress** bar while scans run
- **Executive summary cards**: block rate (with delta), false positives, severity breakdown (`C`/`H`/`M`/`L`), and route coverage %
- **Per-category block-rate bar chart** sorted lowest first to expose gaps
- **Tabbed detail panels**:
  - **Findings** sorted by severity with expandable HTTP reproduction requests (copyable), evidence, error signatures, and reflection context
  - **Coverage Matrix** showing per-route tested/partial/untested status and untested surfaces
  - **Follow-Ups** listing confirmation checks linked to parent findings
  - **Report History & Diff** showing side-by-side deltas against the previous run

### Settings & Persistence
- Settings and report history persist locally in Electron `userData` (`settings.json` + `history/`) when running as a desktop app, or in `localStorage` in web preview mode.
- Parses Pathfinder JSON output (`schemaVersion: "1.1.0"`) directly without reimplementing WAF or test-harness logic.

## Setup

```bash
cd aegis-suite
npm install
npm run typecheck
npm run build
```

### Run as Electron Desktop App

Install Electron locally (kept out of default install for fast headless builds):

```bash
npm install -D electron electron-builder
npm run electron:start
```

In **Settings**, point:
- **Pathfinder Repository Path** to your built Pathfinder checkout (containing `dist/cli.js`).
- **Aegis Repository / Binary Path** to your local Aegis clone, and adjust **Start Command** (default: `node dist/index.js`) and optional **Admin API URL** if your proxy exposes `/api/bans`, `/api/config`, and `/api/unban`.

### Aegis Adapter Assumptions

When spawned from Aegis Suite, the adapter passes:
- `UPSTREAM_URL`, `PORT`, `HOST`
- `AEGIS_RATE_LIMIT_RPM`, `AEGIS_BAN_THRESHOLD`, `AEGIS_TRUST_PROXY`

Structured NDJSON lines on `stdout` are parsed automatically (`timestamp`, `method`, `path`/`url`, `clientIp`/`ip`, `status`/`statusCode`, `decision`/`action`/`blocked`, `category`, `ruleId`, `latencyMs`, `reason`). Plain-text lines are also displayed safely.

## Publishing to GitHub (`susayoh/Aegis-Suite`)

This folder includes `.gitignore`, `LICENSE` (MIT), and `.github/workflows/ci.yml`:

```bash
cd aegis-suite
git init -b main
git add .
git commit -m "feat: initial Aegis Suite desktop control panel"
gh repo create susayoh/Aegis-Suite --public --source=. --push
```

## License

MIT — see [LICENSE](./LICENSE).
