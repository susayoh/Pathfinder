# Pathfinder

[![CI](https://github.com/susayoh/Pathfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/susayoh/Pathfinder/actions/workflows/ci.yml)

**Pathfinder** is a defensive web application firewall (WAF) validation, normalization, coverage-mapping, and regression-testing harness written in TypeScript on Node.js (`>=20`). It is built to regression-test [Aegis](https://github.com/susayoh/Aegis) (or any HTTP/HTTPS WAF you own) on every rule change, verifying that known-bad OWASP-style inputs are blocked and that legitimate traffic is never falsely blocked.

> **Defensive Use Only:** Pathfinder ships with inert, non-destructive signature-trigger test cases aligned with OWASP testing guidance and enforces strict localhost-by-default safety guards. Never run Pathfinder against systems you do not own and explicitly authorize.

---

## Features

- **Organized Test Corpus (`corpus/`)** — Zod-validated JSON and YAML suites (330 cases total: 210 attack + 120 clean across 14 categories), covering 13 OWASP-style rule categories plus a 120-case clean-traffic corpus across diverse injection points (query, path, form, JSON, nested JSON, `Cookie`, `Referer`, `User-Agent`, `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`):
  - `sqli` (28) — SQL injection (tautologies, UNION/UNION ALL SELECT, inline comments, double-encoded, base64, stacked, `SLEEP`/`pg_sleep`/`WAITFOR DELAY`/`BENCHMARK`, `HAVING`, `CASE WHEN`, `ORDER BY`, subquery, `CHAR()`, JSON/nested JSON/form/`Cookie`/`Referer`/`User-Agent`)
  - `xss` (24) — Cross-site scripting (script tags, mixed-case, event handlers, `<details ontoggle>`, `<object>`, `<embed>`, MathML mXSS, HTML entities, `javascript:`/`vbscript:`/`data:text/html`, DOM sinks, base64, fullwidth Unicode, JSON/nested JSON/form/`Cookie`/`Referer`)
  - `path-traversal` (20) — Relative POSIX/Windows traversal, doubled dots, percent-encoded, `..;/` matrix params, `php://filter`, `WEB-INF/web.xml`, OS file references, null bytes, overlong UTF-8, nested JSON/form/`Cookie`/`Referer`
  - `command-injection` (20) — Shell separators (`;`, `|`, `&&`, `||`, `&`, `%0a`), subshell/backticks, binary paths, `${IFS}`, PowerShell encoded flag, `cmd.exe`, netcat, Shellshock header, nested JSON/form/`User-Agent`
  - `ssrf` (20) — Cloud metadata endpoints, loopback/IPv6/unspecified/decimal/octal/hex/RFC1918 IPs, userinfo confusion, disallowed URI schemes (`file://`, `gopher://`, `dict://`, `ftp://`), nested JSON, `X-Forwarded-Host`, `Referer`
  - `header-injection` (14) — CRLF/LF injection, double-encoded headers, `X-Original-URL`/`X-Rewrite-URL` overrides, `Referer`/`Cookie` CRLF, malformed `Host`, RFC 9112 smuggling conflicts (`TE`+`CL`, duplicate `Content-Length`, duplicate `Host`) via raw TCP transport
  - `sensitive-file-probes` (22) — Exposure probes (`/.env`, `/.env.production`, `/.git/config`, `/.git/HEAD`, `/.aws/credentials`, `/id_rsa`, `/docker-compose.yml`, `/wp-admin`, `/wp-config.php`, `/phpmyadmin`, `/actuator/env`, `/.svn/entries`, `/.htaccess`, `/.htpasswd`, `/.DS_Store`, etc.) and scanner User-Agents (`sqlmap`, `nikto`, `nuclei`, `gobuster`)
  - `open-redirect` (10) — Protocol-relative, slash/backslash bypasses, missing double slashes, userinfo confusion, percent-encoded redirects, nested JSON/form
  - `crlf-injection` (10) — Response-splitting, `Set-Cookie`/`Location`/`Content-Length` framing splits, bare CR, uppercase hex, path/header/form/nested JSON
  - `xxe` (10) — `DOCTYPE SYSTEM`/`PUBLIC`, external parameter entities, Billion Laughs signature, XInclude, `expect://`, SVG XML, query/form/nested JSON
  - `ldap-injection` (10) — Wildcard OR auth bypass, tautologies, `objectClass`/`userPassword` probes, AND/NOT/DN manipulation, form/nested JSON/`Cookie`
  - `nosql-injection` (12) — MongoDB `$ne`/`$gt`/`$regex`/`$where`/`$or`/`$exists`/`$expr`/`$eq`/`$nin` operators, bracket-notation query/form params, JS breakout
  - `ssti` (10) — Jinja2/Twig `{{7*7}}`, `config.items()`, Python `__mro__`, `${7*7}` EL, ERB `<%= 7*7 %>`, Freemarker `#assign`, Velocity `#set`, Thymeleaf preprocessor, nested JSON/`Referer`
  - `clean` (120) — Legitimate-but-tricky traffic: SQL-keyword prose, apostrophes in names, multi-language code snippets, math/LaTeX, URLs with query strings, JSON with nested quotes, markdown, emoji sequences, RTL text (Arabic/Hebrew/Persian), long inputs, brackets/braces/pipes, search operators, legitimate file paths, emails, UUIDs, hashes, base64/JWT blobs, static assets
- **Composable Input Variation Generator** — Transforms each targeted input surface using single/double URL encoding, alternating case, tab/SQL-comment whitespace alternatives, Unicode fullwidth (NFKC), zero-width character insertion, HTML hex entities, and custom `+`-composed pipelines (e.g. `case-toggle+url-encode`). Deduplicates identical wire requests and protects unrelated fields.
- **Retry-with-Transforms (Opt-In)** — When enabled with `--retry-with-transforms`, any case returning an unexpected verdict (miss or false positive) is automatically retried with deduplicated transform chains of increasing length up to `--retry-budget` (default `20`), respecting rate limits, stopping immediately with backoff on HTTP `429`/ban signals, and highlighting chains that flipped the verdict in JSON/Markdown reports.
- **Response Comparison & Analysis (Opt-In)** — When enabled with `--analyze`, collects clean per-route baselines and enriches JSON/Markdown reports with pure response diffs (status, headers, body length delta, token-level Jaccard similarity, marker changes), statistical timing anomaly verdicts (median, p95, stdDev, sigma threshold), data-driven error-signature matching (`data/error-signatures.yaml`: database errors, stack traces, template errors, framework debug pages), and raw/encoded input reflection context classification.
- **Authenticated Session Support (Opt-In)** — When enabled with `--session-config`, supports configurable form/JSON login flows (reading credentials exclusively from environment variables) or static cookie/`Authorization` env-var headers, an RFC 6265-style cookie jar shared by the runner and coverage crawler, single-flight re-login on session expiry, clear pre-flight failure on bad credentials, and automatic header/secret redaction in reports.
- **Safety-Enforced Runner** — Defaults to `http://127.0.0.1:8080`, supports configurable parallel workers (`--workers`, `1..64`) with shared per-host async RPS rate limiting, dry-run mode, raw HTTP/1.1 socket framing tests, and optional RFC 5737 `X-Forwarded-For` rotation for local `trustProxy: true` WAF runs.
  - Refuses non-localhost targets with exit code `2` unless **both** an unexpired ownership scope file (`ownershipConfirmed: true`, exact host/scheme/port, no wildcards) **and** a matching `--allow-host <host>` hard allowlist entry are provided.
  - Separates HTTP `429` rate-limit responses from WAF blocks so throttling never inflates block rates.
- **Same-Origin Coverage Mapper** — Dependency-free HTML crawler extracting links, query parameters, and form fields (plus explicit `--seed` routes for API-only apps). Strictly enforces same-origin navigation, skips logout/destructive/admin paths, and generates targeted test cases across every discovered input surface.
- **Markdown + JSON Reporting, Severity Ratings, Coverage Matrix & Regression Diff** — Report schema `1.2.0` (backward-compatible additive fields over `1.0.0` and `1.1.0`) adds an Executive Summary, data-driven severity ratings (`data/severity-rules.yaml`: `critical`/`high`/`medium`/`low` derived from category + analysis evidence), severity-sorted findings with reproduction requests, a per-route tested/untested coverage matrix with explicit untested surfaces, per-category/per-variation rates, latency percentiles (`p50`/`p95`/`max`), brain expert attribution, persistent memory summary, worker count, and baseline regression diffing (`newMisses`, `fixedMisses`, `newFalsePositives`, `fixedFalsePositives`, category deltas).
- **Follow-Up Verification Checks (Opt-In)** — When enabled with `--follow-up`, executes budget-capped, rate-limited confirmation probes defined in `data/follow-up-rules.yaml` for interesting findings (stored-context checks on related routes for reflected inputs, sibling sensitive path checks for exposed-path misses, benign-input control requests for error signatures and missed attacks), linking each check to its parent finding.
- **LLM Brain Mode & Multi-Model Routing (Opt-In)** — Disabled by default; when enabled with `--brain`, sends a strictly redacted structured summary of findings, routes, memory context, and coverage gaps to a single provider or a mixture-of-experts pool (`experts` + `routing` across `ollama`, `openai-compatible`, `anthropic`, or `gemini`) with per-expert budget tracking and report attribution.
- **Persistent Memory Across Runs** — Local-only, gitignored JSON store (`.pathfinder/memory.json` or `$PATHFINDER_STATE_DIR/memory.json`) recording per-target history (runs, `active` → `resolved` findings, changed surfaces, recon snapshots, and brain proposal outcomes), exportable via `--memory-export` and surfaced in the desktop History timeline.
- **Self-Growing Corpus (Opt-In)** — Promote confirmed findings into a separate local Zod-validated extension file (`.pathfinder/corpus-ext/promoted.yaml`), clearly tagged (`promoted`, `source:*`), stripped of sensitive headers, deduplicated, and loaded automatically on future runs (`--promote-confirmed`, `--corpus-ext`, `--no-corpus-ext`).
- **CI Gating Mode** — `--ci` exits `1` whenever false positives exceed threshold, block rate drops below `--min-block-rate`, any finding meets or exceeds `--fail-on-severity <level>`, a regression appears against `--baseline`, or unexpected errors/429s occur.
- **Network Recon (`src/recon/`, Opt-In)** — Plain TCP `connect()` port scanner (`top-100`, `top-1000` default, `full`, or custom ranges; no raw sockets/SYN scanning), banner grabbing and version extraction across 12 protocols, read-only exposure checks, plus opt-in **TLS/certificate analysis** (`--recon-tls`) and **DNS record hygiene checks** (`--recon-dns`: A/AAAA/CNAME/MX/NS/TXT/DMARC, SPF/DMARC advisories). Enforces identical localhost-default + unexpired scope-file/`--allow-host` rails. Automated default-credential testing and active SMB share enumeration remain intentionally excluded (`excludedChecks: ['default-credentials', 'smb-share-enumeration']`).
- **Built-In Mock-WAF Self-Test** — `pathfinder selftest` launches a local mock WAF with explicitly planted gaps (6 misses + 1 false positive + HTML form) and asserts Pathfinder detects **exactly** those gaps.
- **Lab Session Console (Lab Mode Only, `src/lab/`)** — Interactive TCP terminal panel strictly gated to `lab` mode (`--mode lab` with authorization confirmation or manual scope file). Supports direct **Connect** mode to a scoped lab host/port and a single-connection **Listener** mode that binds a local port, accepts **one** incoming connection only if the peer IP matches the scoped lab host, and closes the listener immediately. Includes a fixed read-only **Host-Audit Checklist** (`src/lab/host-audit.ts`: `whoami`, `hostname`, OS version, network interfaces, listening ports, and scheduled tasks) with all commands logged to the session transcript and rendered in Results (`report.labSessions[].hostAudit`), Markdown reports (`#### Host-Audit Checklist`), and the Exploration Graph (`audit` node). Enforces a kill switch, server-side session timeout (5–3600s, default 300s), plain-text timestamped `tx`/`rx`/`system`/`error` logging, and optional attachment to Pathfinder reports.

---

## Architecture

```mermaid
flowchart LR
  C["Corpus (JSON / YAML)"] --> V["Variation Generator (Composable Transforms)"]
  M["Coverage Mapper (Same-Origin Crawler + Seeds)"] --> V
  V --> S["Safety Gate (Loopback / Scope + Allowlist)"]
  S --> R["HTTP + Raw TCP Runner (Concurrency + RPS)"]
  R --> E["Verdict Evaluator (Blocked / Allowed / 429 / Error)"]
  E --> P["Report Builder (JSON + Markdown + Regression Diff)"]
  P --> G["CI Gate (Exit 0 / 1 / 2)"]
```

---

## Quick Start

```bash
npm install
npm run build

# Validate the corpus files (counts per category, injection points, duplicate check)
node dist/cli.js validate --corpus corpus --fail-on-duplicates

# Run the built-in mock-WAF self-test
node dist/cli.js selftest

# Run against local Aegis (with demo upstream running)
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --use-xff \
  --report-json reports/aegis.json \
  --report-md reports/aegis.md
```

### Running Against Aegis Locally

In Aegis (`github.com/susayoh/Aegis`), start the demo upstreams and proxy with `AEGIS_TRUST_PROXY=true` so `--use-xff` isolates each test case across RFC 5737 documentation IPs (`198.51.100.x`, `203.0.113.x`, `192.0.2.x`) and escalating bans do not interfere across unrelated rules:

```bash
# Terminal 1 (inside Aegis)
npm run demo:upstream

# Terminal 2 (inside Aegis)
AEGIS_TRUST_PROXY=true node dist/cli.js start --config aegis.example.json

# Terminal 3 (inside Pathfinder)
node dist/cli.js run --target http://127.0.0.1:8080 --use-xff \
  --crawl --seed "/api/search?q=test" --seed "/api/items?id=1" \
  --report-json reports/latest.json --report-md reports/latest.md \
  --ci --min-block-rate 95 --max-false-positives 0
```

### Dry-Run Mode

Validate target safety, corpus loading, variation expansion, and request serialization without opening any sockets:

```bash
node dist/cli.js run --target http://127.0.0.1:8080 --dry-run
```

### Retry-with-Transforms

Retry unexpected verdicts (`miss` or `false-positive`) automatically using composable transform chains of increasing length (disabled by default):

```bash
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --no-variations \
  --retry-with-transforms \
  --retry-budget 20 \
  --retry-max-chain 3 \
  --report-json reports/retry.json \
  --report-md reports/retry.md
```

Each retried case records its deduplicated retry history, stops immediately on verdict flip or HTTP `429`/ban (with exponential backoff respecting `Retry-After`), and highlights verdict-flipping chains in the Markdown **Transform Retry Analysis** section and JSON `retrySummary`. Use `--no-retry-with-transforms` to explicitly keep retries disabled.

### Response Comparison & Analysis

Enrich JSON and Markdown reports with baseline response diffs, timing anomaly detection, error-signature matching, and reflection analysis (disabled by default so existing runs remain unchanged):

```bash
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --analyze \
  --baseline-samples 5 \
  --timing-sigma 3 \
  --error-signatures data/error-signatures.yaml \
  --report-json reports/analyzed.json \
  --report-md reports/analyzed.md
```

- **Response differ** (`diffResponses`) — pure comparison of status, headers, body length delta, word-token Jaccard similarity, and marker appearance/disappearance.
- **Timing analysis** (`computeTimingStats`, `compareTimingSamples`) — median, p95, sample standard deviation, and a sigma-thresholded "significantly slower" verdict against baseline route samples.
- **Error-signature matcher** (`matchErrorSignatures`, `loadErrorSignatures`) — scans responses using the extendable YAML/JSON catalog at `data/error-signatures.yaml` (`database`, `stack-trace`, `template`, `framework-debug`).
- **Reflection analysis** (`analyzeReflection`) — checks raw, HTML-entity, hex-entity, URL-encoded, double-URL-encoded, JSON-escaped, and Unicode-escaped forms and classifies context (`script`, `html-tag`, `html-attribute`, `plain-text`, `json-string`).

### Authenticated Sessions

Run regression checks and coverage crawling against logged-in areas of your own applications using `--session-config` (off by default):

```bash
cp session.example.yaml session.local.yaml
# Edit session.local.yaml (env var NAMES only — literal credentials are rejected)

export PATHFINDER_USERNAME="qa-user"
export PATHFINDER_PASSWORD="change-me"

node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --session-config session.local.yaml \
  --crawl \
  --report-json reports/auth.json \
  --report-md reports/auth.md
```

- **Cookie jar** (`CookieJar`) — captures `Set-Cookie` headers (preserving multiple headers with `Expires` commas), enforces expiry/`Max-Age`, domain/host-only, path, and `Secure` scoping, and attaches matching cookies across both runner and crawler requests.
- **Login flow** — supports `POST`/`GET`/`PUT` form or JSON bodies (including `jsonTemplate` with `{{username}}`/`{{password}}`) and validates success via status code, redirect target, and/or body marker before any test traffic is sent.
- **Static session mode** — set `mode: "static"` with `cookieEnv` and/or `authorizationEnv` to read pre-obtained cookies or an `Authorization` header directly from environment variables.
- **Session health & redaction** — detects mid-run expiry (`401`, redirect to login, or configured body marker), performs a single-flight re-login once, marks affected cases in JSON/Markdown reports, and redacts `Cookie`, `Authorization`, and `Set-Cookie` headers as well as known secret values from reports and errors.

### Severity Ratings, Coverage Matrix & Follow-Up Verification

Enable `--follow-up` (alongside `--analyze` and `--crawl`) for full severity escalation, route coverage matrix reporting, and automatic confirmation checks:

```bash
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --crawl \
  --analyze \
  --follow-up \
  --follow-up-budget 15 \
  --ci --fail-on-severity high \
  --report-json reports/full.json \
  --report-md reports/full.md
```

- **Severity rules** (`data/severity-rules.yaml`) — customize base severities per category, false-positive severity, and escalation modifiers for leaked error signatures, reflection contexts, and timing anomalies. Override with `--severity-rules <path>`.
- **Follow-up rules** (`data/follow-up-rules.yaml`) — customize confirmation rules (`stored-reflection`, `sibling-path`, `benign-control`) and per-rule check limits. Override with `--follow-up-rules <path>`; cap total requests with `--follow-up-budget <n>`.
- **Schema versioning** — JSON reports carry `schemaVersion: "1.2.0"` and `schemaVersionNote` explaining additive backward compatibility with `1.0.0` and `1.1.0` baseline reports.

### LLM Brain Mode (`--brain`, Opt-In)

Let an LLM reason over a redacted summary of routes, findings, error signatures, and coverage gaps and propose non-destructive follow-up checks. Off by default; Pathfinder behaves identically without `--brain`, and continues gracefully if the provider is unreachable.

Copy `brain.example.yaml` for file-based configuration (API keys are read **exclusively from environment variables**, never committed, never logged, and redacted from reports and errors). Local providers require no API key.

**1. Local Ollama model (no API key required):**

```bash
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --crawl --analyze \
  --brain --brain-provider ollama --brain-model qwen2.5:7b \
  --brain-budget 30 --brain-rounds 2 \
  --report-json reports/brain.json --report-md reports/brain.md
```

**2. OpenRouter free model (OpenAI-compatible preset):**

```bash
export OPENROUTER_API_KEY="sk-or-..."
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --crawl --analyze \
  --brain --brain-provider openrouter \
  --brain-model meta-llama/llama-3.3-70b-instruct:free \
  --report-md reports/brain-openrouter.md
```

**3. NVIDIA NIM (OpenAI-compatible preset):**

```bash
export NVIDIA_API_KEY="nvapi-..."
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --crawl --analyze \
  --brain --brain-provider nim \
  --brain-model meta/llama-3.3-70b-instruct \
  --report-md reports/brain-nim.md
```

**Other supported providers/presets:** `openai`, `lmstudio` (`http://127.0.0.1:1234/v1`), `llamacpp`, `vllm`, `together`, `groq`, `deepseek`, `mistral`, `xai`, `anthropic` (`ANTHROPIC_API_KEY`), `gemini` (`GEMINI_API_KEY` via `x-goog-api-key` header), or any custom endpoint via `--brain-provider openai-compatible --brain-url <url> --brain-model <model> --brain-api-key-env <VAR>`.

Every model-proposed check is:
- Parsed with strict JSON schema validation (markdown/prose fallback; retries up to 2 times on malformed output, then skips).
- Filtered through Pathfinder's safety rails: same-origin/scope `pathPrefixes`, non-destructive methods (`PUT`/`PATCH`/`DELETE` blocked unless `--brain-allow-destructive`), logout/destructive path guards, header hygiene (`Authorization`/`Cookie`/`Host` stripped), deduplication, rate limits, and budget cap (`--brain-budget`, default `30`). Out-of-scope proposals are logged and dropped — never executed.
- Executed through the normal runner and clearly labeled as **model-generated** in JSON (`brainSummary`) and Markdown reports with provider, model, rationale, expected signal, and verdict.

Verify provider/model reachability and credentials before a full run with `--brain-test` (exits `0` on success, `1` on failure, sends no scan traffic):

```bash
node dist/cli.js --brain-test --brain-provider ollama --brain-model qwen2.5:7b
```

#### Multi-Model Routing, Memory, Corpus Growth, Protocol Checks & Parallel Workers

- **Multi-model Brain routing** — Configure named `experts` (each with `name`, `role`: `fast`/`strong`/`cloud`/`general`, `preset`/`provider`, `model`, optional `baseUrl`, `apiKeyEnv`, and `budget`) and `routing` rules (`routineProposals`, `deepAnalysis`, `criticalSecondOpinion`) in `brain.example.yaml` or the desktop **Brain** tab. Per-expert budgets and proposal attribution appear in both JSON (`brainSummary.experts`) and Markdown reports.
- **Persistent target memory** — Enabled by default at `.pathfinder/memory.json` (gitignored; override via `PATHFINDER_STATE_DIR` or `--memory-file <path>`). Controls: `--no-memory`, `--skip-known-findings`, and `--memory-export <path>`.
- **Self-growing corpus** — Promote confirmed findings into `.pathfinder/corpus-ext/promoted.yaml` using `--promote-confirmed` (or per finding in the desktop **Results** view). Override path with `--corpus-ext <path>` or skip loading with `--no-corpus-ext`.
- **Opt-in TLS & DNS checks** — Pass `--recon-tls` for read-only TLS protocol/cipher/certificate analysis and `--recon-dns` for read-only A/AAAA/CNAME/MX/NS/TXT/DMARC lookups and SPF/DMARC hygiene advisories (skips IP literals and `localhost`). `default-credentials` and `smb-share-enumeration` remain excluded and listed in `excludedChecks`.
- **Parallel workers** — Pass `--workers <n>` (`1..64`) to run corpus cases across a worker pool while preserving shared per-host rate limiting and emitting per-worker `worker:status` events for the live UI and exploration graph.

### Target Modes & Non-Localhost Authorized Targets

Pathfinder supports three target modes so you don't have to hand-write scope files for authorized lab or staging runs while keeping the same strict safety rails underneath:

1. **`local` (default)** — Loopback targets (`localhost`, `127.0.0.1`, `::1`). No scope file needed.
2. **`lab` (Lab / CTF)** — Enter an exact host, IP, or URL and confirm `"I confirm this is an authorized lab/CTF target"`. Pathfinder auto-generates a gitignored exact-host scope file with a **7-day expiry** in `.pathfinder/scopes/` (or OS user data in the packaged desktop app) and passes `--allow-host` automatically.
3. **`owned` (Owned / Staging)** — Same flow with a **90-day expiry** and optional ticket/change reference (`--ticket QA-WAF-104`).

```bash
# Lab / CTF (interactive confirmation prompt)
node dist/cli.js run --mode lab --target 10.10.10.10

# Scripted / non-interactive Lab / CTF or Recon
node dist/cli.js recon 10.10.10.10 --mode lab --confirm-authorized

# Owned / Staging with ticket reference
node dist/cli.js run --mode owned --target https://staging.example.invalid --ticket QA-WAF-104 --confirm-authorized
```

Every confirmation (mode, exact target, timestamp, expiry, scope source, and ticket) is logged in the JSON (`report.authorization`) and Markdown reports. Auto-generated scope files are stored under `.pathfinder/scopes/` (gitignored). Wildcards (`*`), embedded credentials, expired scopes, and unconfirmed non-localhost runs all fail closed with exit code `2`.

The **manual scope file** flow continues to work unchanged:

```bash
cp scope.example.yaml scope.local.yaml
# Edit scope.local.yaml: set ownershipConfirmed: true, owner, expiresAt, authorizedTargets

node dist/cli.js run \
  --target https://staging.example.invalid \
  --scope scope.local.yaml \
  --allow-host staging.example.invalid \
  --rps 10 --concurrency 2
```

In the desktop app, `PATHFINDER_STATE_DIR` directs auto-generated scope files to Electron's OS user-data directory (`scopes/`).

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `pathfinder run [options]` | Run corpus (+ optional crawl/recon) against target and emit reports |
| `pathfinder recon <target>` | TCP connect service discovery, fingerprinting, and read-only exposure checks |
| `pathfinder validate [options]` | Schema-validate corpus JSON/YAML files without sending traffic |
| `pathfinder crawl [options]` | Crawl target same-origin and output discovered input surfaces |
| `pathfinder diff --current a.json --baseline b.json` | Compare two JSON reports and optionally gate CI |
| `pathfinder selftest` | Verify Pathfinder against the built-in mock WAF with planted gaps |

### Live Event Stream (`--events`)

Pass `--events` to `pathfinder run` to stream structured JSON-lines (`jsonl`) lifecycle events to `stdout` while redirecting the human summary to `stderr` (default behavior is unchanged without `--events`):

```bash
node dist/cli.js run --target http://127.0.0.1:8080 --crawl --analyze --follow-up --events
```

Emitted event types include `run:start`, `route:discovered`, `case:start`, `case:result`, `worker:status`, `finding`, `followup:start`, `followup:result`, `brain:proposal`, `budget:exhausted`, and `run:complete`.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or CI gate passed) |
| `1` | CI gate failed (false positive, threshold breach, regression, or execution error) |
| `2` | Invalid arguments, invalid corpus/scope file, or safety refusal |

---

## Regression Diff in CI

Persist the previous run's JSON report as a baseline artifact and pass `--baseline`:

```bash
node dist/cli.js run \
  --target http://127.0.0.1:8080 \
  --use-xff \
  --baseline reports/baseline.json \
  --report-json reports/current.json \
  --report-md reports/current.md \
  --ci
```

The Markdown report includes a **Regression Diff vs Baseline** table highlighting every new miss, fixed miss, new false positive, fixed false positive, and per-category percentage-point delta.

---

## Development

```bash
npm run typecheck      # Strict TypeScript check
npm run build          # Compile dist/
npm test               # Unit + integration + self-test suite (Vitest)
npm run test:coverage  # Coverage report
```

---

## Desktop App (`desktop/`)

Pathfinder includes an optional standalone Electron + React true-black monochrome desktop front-end under `desktop/`:

- **Run Setup** — Target mode selector (`Local`, `Lab / CTF` with 7-day auto-scope and authorization checkbox, `Owned / Staging` with 90-day auto-scope, ticket field, and authorization checkbox), collapsible manual `--scope`/`--allow-host` flow, category checkboxes with live case counts, pipeline toggles (`variations`, `retry-with-transforms`, `analysis`, `follow-up`, `crawl`, `use-xff`, TLS/DNS recon checks), compact Brain Mode on/off toggle linking to the Brain tab, RPS/parallel workers/budget controls, and `--session-config` file picker.
- **Live Run** — Progress bar with live throughput (`req/s`) and ETA, live worker pool status strip, running block rate, and streaming color-coded per-case verdicts (`PASS` / `MISS` / `FALSE POS`).
- **Exploration Graph** — Interactive React Flow node graph visualizing target root, discovered routes, test cases, findings, follow-up checks, transform/brain proposals, lab **Host Audit** checklist nodes, and **Chain Planner** step nodes (with status colors and `proposed-by-brain` edges) linked by typed edges (`discovered-from`, `tested-on`, `follow-up-of`, `proposed-by-brain`). Features live throughput (`req/s`) and ETA in the header, live in-flight pulsing animations, settled status colors (including strikethrough dead ends for 404/skipped/cross-origin/budget-exhausted), hierarchical layout with route clustering for large corpora, category/status filters, search, a click-to-inspect detail drawer, saved-report replay mode with play/pause/step/speed controls and scrubber, and built-in demo data.
- **Results** — Executive summary KPIs, **Export JSON** / **Export Markdown** report buttons, per-category block-rate bar chart, severity-sorted findings with copyable HTTP reproduction requests, opt-in **Promote to Corpus** action per finding, linked follow-up checks, per-route coverage matrix, Brain summary link, and **Lab Sessions** transcript viewer with structured **Host-Audit Checklist** summaries, **Objective Tracker** (redacted), **Lab Chain Plans**, parsed interface/port/task tables, and collapsible raw output when attached.
- **Lab Session** — Lab-mode-only TCP terminal panel locked until **Run Setup** is set to `Lab / CTF` with authorization confirmation (or a manual scope file). Switch between **Connect** (connect to scoped lab host and port) and **Listener (1 conn)** (open a local port accepting one incoming connection from the scoped lab host), run the fixed read-only **Host-Audit Checklist** (`Run Host-Audit`: user, hostname, OS, interfaces, listening ports, scheduled tasks), send typed commands with history navigation (`ArrowUp`/`ArrowDown`), view live TTL countdown and TX/RX byte counters, stop immediately with the **Kill Switch**, configure session timeout (default 300s), and log/copy/export timestamped session transcripts into the active report.
- **Chain Planner** — Lab-mode-only planner view wired to `LabChainPlanner` (`src/lab/chain-planner.ts`, safety logic untouched) and available only while a **Lab Session** is connected (otherwise explaining why it is unavailable). Auto-fills editable context from the latest report findings, recon report, and active session host audit; lets you select the configured brain expert/provider, set an objective and execution budget (`executedCount / budget`), and click **Propose plan**. Each step renders as a card with monospace command, rationale, expected signal, risk badge (`read-only` / `state-changing`), and **Approve** / **Reject** / **Execute** controls with captured output and styled `rejected`/`failed`/`skipped` states. Steps stream into the Exploration Graph as `proposed-by-brain` nodes and export in JSON/Markdown reports.
- **Brain** — Dedicated LLM Brain configuration and log tab: provider/preset selector (Ollama, OpenRouter, NVIDIA NIM, LM Studio, llama.cpp, vLLM, OpenAI, Anthropic, Gemini, and others), endpoint override, Model ID, budget/rounds/allow-destructive controls, live **Test Connection** check, a multi-model **Experts & Routing** manager (add/remove named experts, role assignment, per-expert connection tests, and routing dropdowns), and a multi-round **Proposals Log** with per-expert budget breakdown and attribution.
- **History** — Locally persisted past runs list, target memory timeline (runs, known/resolved findings, recon snapshots, export/delete), baseline diff selector, regression highlights, and category delta table.
- **Corpus Browser** — Searchable browser over shipped and promoted corpus cases (`All` / `Shipped` / `Promoted` filter) with category counts and injection-point distribution chart.

The desktop app spawns Pathfinder's CLI (`dist/cli.js`) and imports its library (`dist/index.js`) without reimplementing harness logic, and includes a **Demo Mode** so every view is explorable without a live target. In web preview (`server.ts`), the Lab Session console and Chain Planner use `/api/lab/sessions*` (SSE `/stream`, `/send`, `/audit`, `/objectives`, `/kill`) and `/api/lab/chain/*` (`/plans`, `/propose`, `/plans/:planId/steps/:stepId/approve|reject|execute`); in Electron, they use dedicated `lab:*` and `chain:*` IPC channels. Lab session, host-audit, objective-tracker, and chain-planner behavior are covered by unit and integration tests (`test/unit/lab-session.test.ts`, `test/unit/host-audit.test.ts`, `test/unit/objective-tracker.test.ts`, `test/unit/chain-planner.test.ts`, `test/unit/chain-planner-report.test.ts`, `test/integration/lab-session.test.ts`, `desktop/src/lib/graph.test.ts`).

```bash
# Build Pathfinder core first (required for live runs & full corpus loading)
npm run build

# Install desktop dependencies, typecheck, and build
cd desktop
npm install
npm run typecheck
npm run build

# Launch as an Electron desktop app
npm run electron:start

# Package unpacked directory build (desktop/release/)
npm run package

# Build Windows portable executable + NSIS installer (desktop/release/)
# Outputs:
#   desktop/release/Pathfinder-Portable-<version>.exe
#   desktop/release/Pathfinder-Setup-<version>.exe
npm run dist:win
```

Packaged builds bundle the Pathfinder core engine (`dist/`, `corpus/`, `data/`, and runtime dependencies `yaml` and `zod`) under `resources/pathfinder/` via `extraResources`, and spawn the CLI using `ELECTRON_RUN_AS_NODE=1` so no separate Node.js installation is required at runtime.

### Downloading Prebuilt Windows Builds

The **Build Windows Desktop** GitHub Actions workflow (`.github/workflows/release-win.yml`) runs on `windows-latest` whenever changes are pushed to `main` under `desktop/**`, `src/**`, `corpus/**`, or `data/**`, on version tags (`v*`), or via manual dispatch:

- **Latest builds (from `main`):** Open the repository's **Actions** tab → select the latest green **Build Windows Desktop** run → download the `pathfinder-windows-desktop` artifact zip containing `Pathfinder-Portable-<version>.exe` and `Pathfinder-Setup-<version>.exe` (retained for 30 days).
- **Tagged releases (`v*`):** Open the repository's **Releases** page → select the desired `v*` tag → download `Pathfinder-Portable-<version>.exe` (no install required) or `Pathfinder-Setup-<version>.exe` (NSIS installer).

---

## Performance Optimizations & Benchmarks

- **Mode-aware defaults (`src/runner/target-modes.ts`)**: `lab` mode defaults to **32 workers / 150 RPS** (with faster filtered port timeouts), while `local` and `owned` modes keep conservative **4 workers / 25 RPS** defaults.
- **Two-phase recon & parallel banner grabbing (`src/recon/ports.ts`, `src/recon/engine.ts`)**: Splits port scans into a `top-100` fast pass reported immediately (`recon:phase` event) and a remainder pass (`runReconTwoPhase`), applies adaptive connect timeouts when filtered probes dominate, and grabs banners / checks TLS in parallel.
- **Per-host rate limiting & streaming worker pool (`src/runner/rate-limiter.ts`, `src/runner/runner.ts`)**: Adds `HostRateLimiter` for isolated per-host pacing/backoff, accepts `Iterable`/`AsyncIterable` test-case streams directly in `runTestCases`, and emits live `throughputRps` and `etaMs` on `case:result` events.
- **Smart corpus planning (`src/recon/planner.ts`)**: Skips web corpus planning with an explicit reason when recon discovers no HTTP/HTTPS services; when HTTP is present, prioritizes categories based on fingerprinted stack/services.

Measured locally against Pathfinder's built-in mock WAF (`startMockWaf()`) and 6 mock TCP banner services (150 ms banner delay each):

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| 60 corpus cases vs mock WAF (`local` 4 workers / 25 RPS → `lab` 32 workers / 150 RPS) | 2,364 ms (25.4 req/s) | 403 ms (148.8 req/s) | **5.87×** |
| Recon banner grabbing (6 open mock TCP ports, 150 ms delay each) | 919 ms (sequential) | 193 ms (parallel) | **4.76×** |

---

## License

MIT License — Copyright (c) 2027 susayoh. See [LICENSE](LICENSE).
