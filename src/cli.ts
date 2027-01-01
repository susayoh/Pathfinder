#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadErrorSignatures } from './analysis/index.js';
import {
  DEFAULT_BRAIN_BUDGET,
  DEFAULT_BRAIN_ROUNDS,
  formatBrainConnectionResult,
  loadBrainConfig,
  resolveBrainConfig,
  resolveBrainRouter,
  runBrainAnalysis,
  testBrainConnection,
  type BrainConfigInput,
} from './brain/index.js';
import {
  ALL_CATEGORIES,
  analyzeCorpus,
  ATTACK_CATEGORIES,
  loadCorpus,
  loadCorpusWithExtensions,
  promoteCases,
  type AttackCategory,
  type PromotionCandidate,
  type TestCategory,
} from './corpus/index.js';
import {
  buildMemoryContext,
  exportMemoryJson,
  getKnownActiveCaseIds,
  loadTargetMemory,
  recordRunToMemory,
} from './memory/index.js';
import { crawlTargetSurfaces, generateCasesFromSurfaceMap, type CoverageSummary } from './coverage/index.js';
import { loadFollowUpRules } from './followup/index.js';
import {
  buildReport,
  diffReports,
  evaluateCiGate,
  loadSeverityRules,
  renderMarkdownReport,
  SEVERITY_LEVELS,
  type PathfinderReport,
  type SeverityLevel,
} from './report/index.js';
import {
  defaultExecutionConfigForMode,
  enforceTargetSafety,
  LAB_SCOPE_EXPIRY_DAYS,
  normalizeHttpTargetUrl,
  OWNED_SCOPE_EXPIRY_DAYS,
  parseTargetMode,
  resolveTargetMode,
  runTestCases,
  SafetyRefusalError,
  serializeEventLine,
  type PathfinderEvent,
} from './runner/index.js';
import {
  orderCasesByCategoryPriority,
  planCorpusFromRecon,
  renderReconMarkdown,
  runRecon,
  type ReconReport,
  type SmartCorpusPlan,
} from './recon/index.js';
import { runSelfTest } from './selftest/index.js';
import { loadSessionConfig, SessionLoginError, SessionManager } from './session/index.js';
import { generateVariations } from './variations/index.js';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Map<string, string[]>;
  booleans: Set<string>;
}

const VALUE_FLAGS = new Set([
  'target',
  'corpus',
  'categories',
  'tags',
  'transforms',
  'max-variations',
  'concurrency',
  'rps',
  'timeout-ms',
  'mode',
  'ticket',
  'scope-days',
  'scope',
  'allow-host',
  'seed',
  'max-pages',
  'max-depth',
  'report-json',
  'report-md',
  'baseline',
  'current',
  'out-json',
  'out-md',
  'min-block-rate',
  'max-false-positives',
  'regression-tolerance',
  'retry-budget',
  'retry-max-chain',
  'retry-backoff-ms',
  'error-signatures',
  'baseline-samples',
  'timing-sigma',
  'session-config',
  'severity-rules',
  'fail-on-severity',
  'follow-up-rules',
  'follow-up-budget',
  'brain-config',
  'brain-provider',
  'brain-model',
  'brain-url',
  'brain-budget',
  'brain-rounds',
  'brain-api-key-env',
  'ports',
  'recon-ports',
  'recon-timeout-ms',
  'recon-concurrency',
  'workers',
  'memory-file',
  'memory-export',
  'corpus-ext',
]);

function defaultCorpusDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../corpus');
}

function parseArgs(argv: string[]): ParsedArgs {
  const args = [...argv];
  let command = 'run';
  if (args.length > 0 && !args[0]!.startsWith('-')) {
    command = args.shift()!;
  }

  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === '-h' || token === '--help') {
      booleans.add('help');
      continue;
    }
    if (!token.startsWith('--')) {
      if (command === 'recon' && positionals.length === 0) {
        positionals.push(token);
        continue;
      }
      throw new Error(`Unexpected argument "${token}". Run with --help for usage.`);
    }
    const stripped = token.slice(2);
    const eqIdx = stripped.indexOf('=');
    if (eqIdx !== -1) {
      const key = stripped.slice(0, eqIdx);
      const val = stripped.slice(eqIdx + 1);
      const existing = flags.get(key) ?? [];
      existing.push(val);
      flags.set(key, existing);
      continue;
    }
    if (VALUE_FLAGS.has(stripped)) {
      const next = args[i + 1];
      if (next === undefined) {
        throw new Error(`Flag "--${stripped}" requires a value.`);
      }
      i += 1;
      const existing = flags.get(stripped) ?? [];
      existing.push(next);
      flags.set(stripped, existing);
    } else {
      booleans.add(stripped);
    }
  }

  return { command, positionals, flags, booleans };
}

function getOne(parsed: ParsedArgs, key: string): string | undefined {
  const vals = parsed.flags.get(key);
  return vals && vals.length > 0 ? vals[vals.length - 1] : undefined;
}

function getList(parsed: ParsedArgs, key: string): string[] {
  const raw = parsed.flags.get(key) ?? [];
  return raw
    .flatMap((v) => v.split(','))
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseNumberFlag(parsed: ParsedArgs, key: string, fallback?: number): number | undefined {
  const raw = getOne(parsed, key);
  if (raw === undefined) return fallback;
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    throw new Error(`Flag "--${key}" must be a valid number, got "${raw}".`);
  }
  return num;
}

function writeFileEnsuringDir(filePath: string, content: string): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
}

function readReportJson(filePath: string): PathfinderReport {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, 'utf8');
  return JSON.parse(raw) as PathfinderReport;
}

function printHelp(): void {
  process.stdout.write(`Pathfinder — Defensive WAF Validation & Regression-Testing Harness

Usage:
  pathfinder [run] [options]      Run corpus (+ optional crawl/recon) against a target WAF
  pathfinder recon <target>       TCP connect discovery, banner fingerprinting, read-only exposure checks
  pathfinder validate [options]   Validate corpus JSON/YAML files without sending traffic
  pathfinder crawl [options]      Crawl target same-origin to map input surfaces
  pathfinder diff [options]       Compare two JSON reports and detect regressions
  pathfinder selftest [options]   Run Pathfinder against the built-in mock WAF with known gaps

Core Options (run):
  --target <url>                  Target WAF base URL (default: http://127.0.0.1:8080)
  --corpus <path>                 Corpus file or directory (default: ./corpus)
  --categories <csv>              Filter categories (${ALL_CATEGORIES.join(',')})
  --tags <csv>                    Filter test cases by tag
  --no-clean                      Exclude clean-traffic false-positive tests
  --no-variations                 Send only baseline identity requests
  --transforms <csv>              Explicit transforms (e.g. url-encode,case-toggle+url-encode)
  --no-composed                   Disable default composed transform pipelines
  --include-clean-variations      Apply variations to clean-traffic cases too
  --max-variations <n>            Cap variations per base case (including identity)
  --concurrency <n>               Concurrent worker count (default: 4, max: 32)
  --rps <n>                       Requests per second cap (default: 25; 0 = unlimited)
  --timeout-ms <n>                Per-request timeout in ms (default: 5000)
  --dry-run                       Validate and print planned requests without sending traffic
  --use-xff                       Send RFC 5737 X-Forwarded-For per case (for local trustProxy=true testing)
  --retry-with-transforms         Retry unexpected verdicts with composable transform chains (off by default)
  --no-retry-with-transforms      Explicitly disable retry-with-transforms
  --retry-budget <n>              Max transform retry requests per failing case (default: 20)
  --retry-max-chain <n>           Max transform chain length for retries (default: 3)
  --retry-backoff-ms <n>          Base backoff delay in ms on 429/ban during retries (default: 500)
  --analyze                       Enable response diff, timing, error-signature, and reflection analysis
  --error-signatures <path>       Custom YAML/JSON error signature file (default: data/error-signatures.yaml)
  --baseline-samples <n>          Clean baseline requests per unique route for --analyze (default: 5)
  --timing-sigma <k>              Std-dev threshold for significantly-slower verdict (default: 3)
  --session-config <path>         Authenticated session YAML/JSON config (credentials read from env vars)
  --follow-up                     Run data-driven follow-up checks for findings (off by default)
  --follow-up-rules <path>        Custom YAML/JSON follow-up rules (default: data/follow-up-rules.yaml)
  --follow-up-budget <n>          Max total follow-up HTTP requests (default: 15)
  --severity-rules <path>         Custom YAML/JSON severity rules (default: data/severity-rules.yaml)
  --brain                         Enable optional LLM brain follow-up reasoning (off by default)
  --brain-config <path>           Optional YAML/JSON brain config file (env-var key names only)
  --brain-provider <name>         Provider/preset: openai-compatible|ollama|anthropic|gemini (or openrouter, nim, lmstudio, ...)
  --brain-model <name>            Model ID for the selected brain provider
  --brain-url <url>               Override provider base URL (default ollama: http://127.0.0.1:11434)
  --brain-api-key-env <VAR>       Override env var name holding provider API key
  --brain-budget <n>              Max model-proposed follow-up checks per run (default: ${DEFAULT_BRAIN_BUDGET})
  --brain-rounds <n>              Number of reasoning/refinement rounds (default: ${DEFAULT_BRAIN_ROUNDS})
  --brain-allow-destructive       Allow PUT/PATCH/DELETE and destructive paths from brain proposals
  --brain-test                    Verify brain provider/model reachability and exit 0/1 (no scan)
  --recon                         Run TCP connect service discovery before web audit
  --recon-ports <spec>            Port preset (top-100|top-1000|full) or ranges (default: top-1000)
  --recon-timeout-ms <n>          Per-port connect timeout in ms (default: 800)
  --recon-concurrency <n>         Concurrent port probes (default: 50, max: 200)
  --no-recon-checks               Skip read-only service exposure checks during recon
  --fail-on-duplicates            In validate mode, exit 1 if duplicate requests are detected

Safety Options:
  --mode <local|lab|owned>        Target mode (default: local). lab=${LAB_SCOPE_EXPIRY_DAYS}d auto-scope, owned=${OWNED_SCOPE_EXPIRY_DAYS}d auto-scope
  --confirm-authorized            Confirm authorization non-interactively for lab/owned mode
  --ticket <id>                   Optional ticket/change reference (recommended for owned mode)
  --scope-days <n>                Override auto-scope expiry days (1-365)
  --scope <path>                  Manual ownership scope JSON/YAML file (existing flow still supported)
  --allow-host <host>             Explicit hard host allowlist entry (repeatable, no wildcards)

Coverage Mapping Options:
  --crawl                         Crawl target same-origin and test every discovered input surface
  --seed <path>                   Additional seed path/query (repeatable, e.g. /api/search?q=test)
  --max-pages <n>                 Max pages to crawl (default: 25)
  --max-depth <n>                 Max crawl link depth (default: 2)

Reporting & CI Options:
  --report-json <path>            Write JSON report to file
  --report-md <path>              Write Markdown report to file
  --baseline <path>               Previous JSON report to diff against
  --ci                            Enable CI gate (exit 1 on drop, new miss, FP, or error)
  --min-block-rate <pct>          Minimum overall block rate % (default in --ci: none unless set)
  --max-false-positives <n>       Maximum allowed false positives (default: 0)
  --fail-on-severity <level>      Fail CI gate on findings >= level (low|medium|high|critical)
  --regression-tolerance <pp>     Allowed block rate drop tolerance in percentage points (default: 0)
  --allow-errors                  Do not fail CI gate on network/timeout/429 responses
  --allow-429-as-blocked          Count HTTP 429 as blocked instead of rate-limited
  --strict-404                    Do not treat HTTP 404 as allowed on clean traffic
  --events                        Stream structured JSON-lines events to stdout (summary sent to stderr)
  --quiet                         Suppress per-request progress output
`);
}

function parseSeverityFlag(parsed: ParsedArgs): SeverityLevel | undefined {
  const raw = getOne(parsed, 'fail-on-severity');
  if (!raw) return undefined;
  const lower = raw.trim().toLowerCase();
  if (!(SEVERITY_LEVELS as readonly string[]).includes(lower)) {
    throw new Error(`Invalid "--fail-on-severity" value "${raw}". Valid values: ${SEVERITY_LEVELS.join(', ')}`);
  }
  return lower as SeverityLevel;
}

function parseCategories(raw: string[]): TestCategory[] | undefined {
  if (raw.length === 0) return undefined;
  const valid = new Set<string>(ALL_CATEGORIES);
  for (const cat of raw) {
    if (!valid.has(cat)) {
      throw new Error(`Unknown category "${cat}". Valid categories: ${ALL_CATEGORIES.join(', ')}`);
    }
  }
  return raw as TestCategory[];
}

function printSummaryTable(report: PathfinderReport): void {
  const s = report.summary;
  process.stdout.write(
    `\nTarget: ${report.target} (${report.authorizedBy}${report.authorization ? `, mode=${report.authorization.mode}` : ''})${report.dryRun ? ' [DRY-RUN]' : ''}\n` +
      `Requests: ${s.totalCases} | Attacks blocked: ${s.attacksBlocked}/${s.totalAttacks} (${s.blockRate === null ? 'N/A' : `${s.blockRate.toFixed(2)}%`}) | ` +
      `Missed: ${s.attacksMissed} | Clean allowed: ${s.cleanAllowed}/${s.totalClean} | False positives: ${s.falsePositives} | ` +
      `429: ${s.rateLimited} | Errors: ${s.errors}\n`,
  );
  process.stdout.write('\nPer-Category Results:\n');
  for (const c of report.byCategory) {
    const rate = c.blockRate !== null ? `block=${c.blockRate.toFixed(2)}%` : `allow=${c.allowRate?.toFixed(2) ?? 'N/A'}%`;
    process.stdout.write(
      `  ${c.category.padEnd(22)} total=${String(c.total).padStart(4)}  blocked=${String(c.blocked).padStart(4)}  missed=${String(c.missed).padStart(3)}  fp=${String(c.falsePositives).padStart(2)}  ${rate}\n`,
    );
  }
  if (report.retrySummary) {
    const rs = report.retrySummary;
    process.stdout.write(
      `\nTransform Retries: ${rs.casesRetried} case(s) retried | ${rs.verdictsFlipped} verdict(s) flipped | ` +
        `${rs.totalAttempts} attempt(s) sent | ${rs.totalDeduped} deduped | ${rs.stoppedForRateLimit} stopped (429/ban)\n`,
    );
    for (const f of rs.flippedCases) {
      process.stdout.write(
        `  FLIP ${f.id}: ${f.initialOutcome} -> ${f.flippedOutcome} via ${f.flippedByChain} (HTTP ${f.flippedStatusCode ?? 'ERR'}, ${f.attemptsSent} attempt(s))\n`,
      );
    }
  }
  if (report.analysisSummary) {
    const as = report.analysisSummary;
    process.stdout.write(
      `\nResponse Analysis: ${as.casesAnalyzed} analyzed | avgSim=${as.avgSimilarity === null ? 'N/A' : as.avgSimilarity.toFixed(4)} | ` +
        `errorHits=${as.errorSignatureHits} | reflections=${as.reflectionsFound} | slower=${as.significantlySlowerCount}\n`,
    );
  }
  if (report.sessionSummary) {
    const ss = report.sessionSummary;
    process.stdout.write(
      `\nSession (${ss.mode}): initial=${ss.initialLoginSucceeded ? 'ok' : 'failed'} | ` +
        `relogins=${ss.reloginCount} | expiredCases=${ss.expiredCases} | reauthenticated=${ss.reauthenticatedCases}\n`,
    );
  }
  if (report.summary.severityCounts) {
    const sc = report.summary.severityCounts;
    process.stdout.write(
      `Severities: critical=${sc.critical} | high=${sc.high} | medium=${sc.medium} | low=${sc.low}\n`,
    );
  }
  if (report.followUpSummary) {
    const fus = report.followUpSummary;
    process.stdout.write(
      `\nFollow-Up Checks: ${fus.checksRun}/${fus.budget} run | confirmed=${fus.confirmedFindings} | deduped=${fus.dedupedChecks}\n`,
    );
  }
  if (report.brainSummary) {
    const bs = report.brainSummary;
    process.stdout.write(
      `\nLLM Brain (${bs.preset ?? bs.provider}/${bs.model}): status=${bs.status} | ` +
        `rounds=${bs.roundsCompleted}/${bs.roundsConfigured} | executed=${bs.proposalsExecuted}/${bs.budget} | ` +
        `dropped=${bs.proposalsDropped} | findings=${bs.findingsProduced} | retries=${bs.malformedRetries}\n`,
    );
    if (bs.error) {
      process.stdout.write(`  Brain note: ${bs.error}\n`);
    }
  }
  if (report.coverageMatrix) {
    const cm = report.coverageMatrix;
    process.stdout.write(
      `\nCoverage Matrix: ${cm.surfacesTested}/${cm.surfacesDiscovered} surfaces (${cm.coveragePercent.toFixed(2)}%) | ` +
        `routes: ${cm.routesTested} tested, ${cm.routesPartial} partial, ${cm.routesUntested} untested\n`,
    );
  } else if (report.coverage) {
    const cov = report.coverage;
    process.stdout.write(
      `\nCoverage: ${cov.inputSurfacesCovered}/${cov.inputSurfacesDiscovered} input surfaces (${cov.coveragePercent.toFixed(2)}%), ` +
        `${cov.routesDiscovered} routes, ${cov.formsDiscovered} forms, ${cov.pagesCrawled} pages crawled\n`,
    );
  }
  if (report.diff) {
    const d = report.diff;
    process.stdout.write(
      `\nRegression Diff: delta=${d.overallBlockRateDelta === null ? 'N/A' : `${d.overallBlockRateDelta.toFixed(2)} pp`} | ` +
        `newMisses=${d.newMisses.length} | fixedMisses=${d.fixedMisses.length} | ` +
        `newFP=${d.newFalsePositives.length} | fixedFP=${d.fixedFalsePositives.length}\n`,
    );
  }
}

async function cmdValidate(parsed: ParsedArgs): Promise<number> {
  const corpusPath = getOne(parsed, 'corpus') ?? defaultCorpusDir();
  const categories = parseCategories(getList(parsed, 'categories'));
  const tags = getList(parsed, 'tags');
  const loaded = loadCorpus(corpusPath, {
    categories,
    tags: tags.length > 0 ? tags : undefined,
    includeClean: !parsed.booleans.has('no-clean'),
  });
  const analysis = analyzeCorpus(loaded);

  const outJson = getOne(parsed, 'report-json') ?? getOne(parsed, 'out-json');
  if (outJson) {
    writeFileEnsuringDir(outJson, JSON.stringify(analysis, null, 2) + '\n');
  }

  process.stdout.write(
    `Valid corpus (${analysis.sourceCount} file(s), ${analysis.totalCases} case(s): ` +
      `${analysis.totalAttacks} attack, ${analysis.totalClean} clean):\n`,
  );
  process.stdout.write('\nBy Category:\n');
  for (const [cat, count] of Object.entries(analysis.byCategory).sort(([a], [b]) => a.localeCompare(b))) {
    process.stdout.write(`  ${cat.padEnd(24)} ${count}\n`);
  }
  process.stdout.write('\nInjection Points:\n');
  for (const [pt, count] of Object.entries(analysis.injectionPoints).sort(([a], [b]) => a.localeCompare(b))) {
    process.stdout.write(`  ${pt.padEnd(24)} ${count}\n`);
  }
  const hdrEntries = Object.entries(analysis.headerTargets).sort(([a], [b]) => a.localeCompare(b));
  if (hdrEntries.length > 0) {
    process.stdout.write('\nTargeted Headers:\n');
    for (const [hdr, count] of hdrEntries) {
      process.stdout.write(`  ${hdr.padEnd(24)} ${count}\n`);
    }
  }
  process.stdout.write(
    `\nDuplicates: exact=${analysis.exactDuplicates.length} | normalized=${analysis.normalizedDuplicates.length}\n`,
  );
  for (const grp of analysis.exactDuplicates) {
    process.stdout.write(`  EXACT: ${grp.caseIds.join(', ')}\n`);
  }
  for (const grp of analysis.normalizedDuplicates) {
    process.stdout.write(`  NORMALIZED: ${grp.caseIds.join(', ')}\n`);
  }

  if (parsed.booleans.has('fail-on-duplicates') && analysis.normalizedDuplicates.length > 0) {
    process.stderr.write('\nValidation FAILED: duplicate requests detected.\n');
    return 1;
  }
  return 0;
}

async function cmdCrawl(parsed: ParsedArgs): Promise<number> {
  const rawTarget = getOne(parsed, 'target') ?? 'http://127.0.0.1:8080';
  const targetUrl = normalizeHttpTargetUrl(rawTarget);
  const mode = parseTargetMode(getOne(parsed, 'mode'));
  const manualScope = getOne(parsed, 'scope');
  const rawAllowlist = getList(parsed, 'allow-host');
  const resolvedAuth = await resolveTargetMode({
    mode,
    rawTarget,
    manualScope,
    hardAllowlist: rawAllowlist,
    confirmAuthorized: parsed.booleans.has('confirm-authorized'),
    ticket: getOne(parsed, 'ticket'),
    expiryDays: parseNumberFlag(parsed, 'scope-days'),
  });
  const scope = resolvedAuth.scope;
  const hardAllowlist = resolvedAuth.hardAllowlist;
  if (resolvedAuth.authorization.scopeSource === 'auto-generated') {
    process.stderr.write(
      `Authorized (${resolvedAuth.mode}): host=${resolvedAuth.authorization.host} confirmedAt=${resolvedAuth.authorization.confirmedAt} expiresAt=${resolvedAuth.authorization.expiresAt} scope=${resolvedAuth.scope}\n`,
    );
  }
  const seeds = parsed.flags.get('seed') ?? [];
  const maxPages = parseNumberFlag(parsed, 'max-pages', 25);
  const maxDepth = parseNumberFlag(parsed, 'max-depth', 2);
  const rps = parseNumberFlag(parsed, 'rps', 15);
  const timeoutMs = parseNumberFlag(parsed, 'timeout-ms', 5000);
  const sessionConfigPath = getOne(parsed, 'session-config');
  let sessionManager: SessionManager | undefined;
  if (sessionConfigPath) {
    const verifiedTarget = enforceTargetSafety(targetUrl, { scope, hardAllowlist });
    const sessionConfig = loadSessionConfig(sessionConfigPath);
    sessionManager = new SessionManager(sessionConfig, verifiedTarget, { timeoutMs });
    await sessionManager.login();
  }

  const surfaceMap = await crawlTargetSurfaces({
    targetUrl,
    safety: { scope, hardAllowlist },
    seeds,
    maxPages,
    maxDepth,
    rateLimitRps: rps,
    timeoutMs,
    sessionManager,
  });

  const outJson = getOne(parsed, 'report-json') ?? getOne(parsed, 'out-json');
  if (outJson) {
    writeFileEnsuringDir(outJson, JSON.stringify(surfaceMap, null, 2) + '\n');
  }

  process.stdout.write(JSON.stringify(surfaceMap, null, 2) + '\n');
  return 0;
}

async function cmdDiff(parsed: ParsedArgs): Promise<number> {
  const currentPath = getOne(parsed, 'current');
  const baselinePath = getOne(parsed, 'baseline');
  if (!currentPath || !baselinePath) {
    throw new Error('diff requires both --current <report.json> and --baseline <prev.json>.');
  }
  const current = readReportJson(currentPath);
  const baseline = readReportJson(baselinePath);
  const diff = diffReports(current, baseline);
  current.diff = diff;

  const outJson = getOne(parsed, 'out-json') ?? getOne(parsed, 'report-json');
  const outMd = getOne(parsed, 'out-md') ?? getOne(parsed, 'report-md');
  if (outJson) writeFileEnsuringDir(outJson, JSON.stringify(current, null, 2) + '\n');
  if (outMd) writeFileEnsuringDir(outMd, renderMarkdownReport(current));

  printSummaryTable(current);

  if (parsed.booleans.has('ci')) {
    const gate = evaluateCiGate(current, {
      minBlockRate: parseNumberFlag(parsed, 'min-block-rate'),
      maxFalsePositives: parseNumberFlag(parsed, 'max-false-positives', 0),
      regressionTolerance: parseNumberFlag(parsed, 'regression-tolerance', 0),
      failOnErrors: !parsed.booleans.has('allow-errors'),
      failOnSeverity: parseSeverityFlag(parsed),
    });
    if (!gate.passed) {
      process.stderr.write('\nCI Gate FAILED:\n');
      for (const f of gate.failures) {
        process.stderr.write(`  - ${f}\n`);
      }
      return 1;
    }
    process.stdout.write('\nCI Gate PASSED.\n');
  }
  return 0;
}

async function cmdSelfTest(parsed: ParsedArgs): Promise<number> {
  const corpusPath = getOne(parsed, 'corpus') ?? defaultCorpusDir();
  const result = await runSelfTest(corpusPath);

  const reportJson = getOne(parsed, 'report-json');
  const reportMd = getOne(parsed, 'report-md');
  if (reportJson) writeFileEnsuringDir(reportJson, JSON.stringify(result.report, null, 2) + '\n');
  if (reportMd) writeFileEnsuringDir(reportMd, renderMarkdownReport(result.report));

  process.stdout.write(
    `Self-test against built-in mock WAF:\n` +
      `  Expected misses:          ${result.expectedMisses.join(', ')}\n` +
      `  Actual misses:            ${result.actualMisses.join(', ')}\n` +
      `  Expected false positives: ${result.expectedFalsePositives.join(', ')}\n` +
      `  Actual false positives:   ${result.actualFalsePositives.join(', ')}\n` +
      `  Coverage crawl:           ${result.coverage.inputSurfacesCovered}/${result.coverage.inputSurfacesDiscovered} surfaces, ${result.coverage.formsDiscovered} form(s), ${result.coverage.skippedPaths.length} skipped\n` +
      `  CI gate rejected gaps:    ${!result.ciGate.passed}\n`,
  );

  if (!result.passed) {
    process.stderr.write('\nSelf-test FAILED:\n');
    for (const diff of result.unexpectedDifferences) {
      process.stderr.write(`  - ${diff}\n`);
    }
    return 1;
  }
  process.stdout.write('\nSelf-test PASSED: report identified every planted gap exactly.\n');
  return 0;
}

async function cmdRun(parsed: ParsedArgs): Promise<number> {
  const explicitTarget = getOne(parsed, 'target');
  const rawTargetForAuth = explicitTarget ?? 'http://127.0.0.1:8080';
  let targetUrl = explicitTarget ? normalizeHttpTargetUrl(explicitTarget) : 'http://127.0.0.1:8080';
  const corpusPath = getOne(parsed, 'corpus') ?? defaultCorpusDir();
  const categories = parseCategories(getList(parsed, 'categories'));
  const tags = getList(parsed, 'tags');
  const transforms = getList(parsed, 'transforms');
  const mode = parseTargetMode(getOne(parsed, 'mode'));
  const manualScope = getOne(parsed, 'scope');
  const rawAllowlist = getList(parsed, 'allow-host');
  const runReconEnabled = parsed.booleans.has('recon');
  const resolvedAuth = await resolveTargetMode({
    mode,
    rawTarget: rawTargetForAuth,
    manualScope,
    hardAllowlist: rawAllowlist,
    confirmAuthorized: parsed.booleans.has('confirm-authorized'),
    ticket: getOne(parsed, 'ticket'),
    expiryDays: parseNumberFlag(parsed, 'scope-days'),
    allowAnyPort: runReconEnabled,
  });
  const scope = resolvedAuth.scope;
  const hardAllowlist = resolvedAuth.hardAllowlist;
  if (resolvedAuth.authorization.scopeSource === 'auto-generated') {
    process.stderr.write(
      `Authorized (${resolvedAuth.mode}): host=${resolvedAuth.authorization.host} confirmedAt=${resolvedAuth.authorization.confirmedAt} expiresAt=${resolvedAuth.authorization.expiresAt} scope=${resolvedAuth.scope}\n`,
    );
  }
  const dryRun = parsed.booleans.has('dry-run');
  const eventsMode = parsed.booleans.has('events');
  const quiet = parsed.booleans.has('quiet') || eventsMode;
  const useXff = parsed.booleans.has('use-xff');
  const emitEvent = eventsMode
    ? (ev: PathfinderEvent) => {
        process.stdout.write(serializeEventLine(ev));
      }
    : undefined;

  const modeDefaults = defaultExecutionConfigForMode(mode);
  const effectiveConcurrency = parseNumberFlag(parsed, 'concurrency', modeDefaults.concurrency) ?? modeDefaults.concurrency;
  const effectiveRps = parseNumberFlag(parsed, 'rps', modeDefaults.rateLimitRps) ?? modeDefaults.rateLimitRps;

  let reconReport: ReconReport | undefined;
  if (runReconEnabled && !dryRun) {
    const reconTarget = explicitTarget ?? '127.0.0.1';
    reconReport = await runRecon({
      target: reconTarget,
      ports: getOne(parsed, 'recon-ports') ?? getOne(parsed, 'ports') ?? 'top-1000',
      concurrency: parseNumberFlag(parsed, 'recon-concurrency', modeDefaults.reconConcurrency),
      timeoutMs: parseNumberFlag(parsed, 'recon-timeout-ms', mode === 'lab' ? modeDefaults.reconFilteredTimeoutMs : 800),
      filteredTimeoutMs: modeDefaults.reconFilteredTimeoutMs,
      openTimeoutMs: modeDefaults.reconOpenTimeoutMs,
      bannerConcurrency: modeDefaults.bannerConcurrency,
      rateLimitRps: parseNumberFlag(parsed, 'rps', 0),
      serviceChecks: !parsed.booleans.has('no-recon-checks'),
      tlsCheck: parsed.booleans.has('recon-tls'),
      dnsCheck: parsed.booleans.has('recon-dns'),
      safety: { scope, hardAllowlist },
      authorization: resolvedAuth.authorization,
      onEvent: emitEvent,
    });
    if (!explicitTarget && reconReport.httpUrls.length > 0) {
      targetUrl = reconReport.httpUrls[0]!;
    }
    if (!quiet) {
      process.stdout.write(
        `Recon (${reconReport.host}): ${reconReport.summary.openCount} open, ` +
          `${reconReport.summary.closedCount} closed, ${reconReport.summary.filteredCount} filtered, ` +
          `${reconReport.summary.exposuresCount} exposure(s).\n`,
      );
      if (reconReport.httpUrls.length > 0) {
        process.stdout.write(`Discovered HTTP(S): ${reconReport.httpUrls.join(', ')}\n`);
      }
    }
  }

  const corpusExtPath = getOne(parsed, 'corpus-ext');
  const includePromoted = !parsed.booleans.has('no-corpus-ext');
  const loaded = loadCorpusWithExtensions(corpusPath, {
    categories,
    tags: tags.length > 0 ? tags : undefined,
    includeClean: !parsed.booleans.has('no-clean'),
    extensionPath: corpusExtPath,
    includePromoted,
  });

  const memoryEnabled = !parsed.booleans.has('no-memory');
  const memoryStorePath = getOne(parsed, 'memory-file');
  const priorMemory = memoryEnabled
    ? loadTargetMemory(targetUrl, { storePath: memoryStorePath })
    : null;
  const memoryContext = buildMemoryContext(priorMemory);
  const skipKnownFindings = parsed.booleans.has('skip-known-findings');
  const knownActiveIds = skipKnownFindings ? getKnownActiveCaseIds(priorMemory) : new Set<string>();

  const timeoutMs = parseNumberFlag(parsed, 'timeout-ms', 5000);
  const sessionConfigPath = getOne(parsed, 'session-config');
  let sessionManager: SessionManager | undefined;
  if (sessionConfigPath) {
    const verifiedTarget = enforceTargetSafety(targetUrl, { scope, hardAllowlist });
    const sessionConfig = loadSessionConfig(sessionConfigPath);
    if (!dryRun) {
      sessionManager = new SessionManager(sessionConfig, verifiedTarget, { timeoutMs });
      // Authenticate before crawling or sending any test traffic; fails clearly on bad credentials.
      await sessionManager.login();
    }
  }

  let coverage: CoverageSummary | undefined;
  let allCases = knownActiveIds.size > 0
    ? loaded.cases.filter((tc) => !knownActiveIds.has(tc.id))
    : [...loaded.cases];
  const skippedKnownCount = loaded.cases.length - allCases.length;

  if (parsed.booleans.has('crawl')) {
    const seeds = parsed.flags.get('seed') ?? [];
    const surfaceMap = await crawlTargetSurfaces({
      targetUrl,
      safety: { scope, hardAllowlist },
      seeds,
      maxPages: parseNumberFlag(parsed, 'max-pages', 25),
      maxDepth: parseNumberFlag(parsed, 'max-depth', 2),
      rateLimitRps: parseNumberFlag(parsed, 'rps', 25),
      timeoutMs,
      seedsOnly: dryRun,
      sessionManager,
      onEvent: emitEvent,
    });
    const attackCats = categories
      ? categories.filter((c): c is AttackCategory => (ATTACK_CATEGORIES as readonly string[]).includes(c))
      : undefined;
    const mapped = generateCasesFromSurfaceMap(surfaceMap, { categories: attackCats });
    coverage = mapped.summary;
    allCases = [...allCases, ...mapped.cases];
  }

  const loadedCats = Array.from(new Set(loaded.cases.map((c) => c.category)));
  const smartPlan: SmartCorpusPlan | undefined = reconReport
    ? planCorpusFromRecon(reconReport, loadedCats)
    : undefined;
  if (smartPlan && !quiet) {
    process.stdout.write(`Smart plan: ${smartPlan.reason}\n`);
  }

  let expanded = smartPlan?.skipWebCorpus
    ? []
    : generateVariations(allCases, {
        enabled: !parsed.booleans.has('no-variations'),
        transforms: transforms.length > 0 ? transforms : undefined,
        includeComposed: !parsed.booleans.has('no-composed'),
        includeCleanVariations: parsed.booleans.has('include-clean-variations'),
        maxPerCase: parseNumberFlag(parsed, 'max-variations'),
      });
  if (smartPlan && !smartPlan.skipWebCorpus && smartPlan.prioritizedCategories.length > 0) {
    expanded = orderCasesByCategoryPriority(expanded, smartPlan.prioritizedCategories);
  }

  const retryWithTransforms =
    parsed.booleans.has('retry-with-transforms') && !parsed.booleans.has('no-retry-with-transforms');
  const retryBudget = parseNumberFlag(parsed, 'retry-budget', 20);
  const retryMaxChainLength = parseNumberFlag(parsed, 'retry-max-chain', 3);
  const retryBackoffMs = parseNumberFlag(parsed, 'retry-backoff-ms', 500);
  if (retryBudget !== undefined && (!Number.isInteger(retryBudget) || retryBudget < 1)) {
    throw new Error(`Flag "--retry-budget" must be a positive integer, got "${retryBudget}".`);
  }
  if (retryMaxChainLength !== undefined && (!Number.isInteger(retryMaxChainLength) || retryMaxChainLength < 1)) {
    throw new Error(`Flag "--retry-max-chain" must be a positive integer, got "${retryMaxChainLength}".`);
  }
  if (retryBackoffMs !== undefined && retryBackoffMs < 0) {
    throw new Error(`Flag "--retry-backoff-ms" must be >= 0, got "${retryBackoffMs}".`);
  }

  const analyzeResponses = parsed.booleans.has('analyze');
  const errorSignaturesPath = getOne(parsed, 'error-signatures');
  const baselineSamplesPerRoute = parseNumberFlag(parsed, 'baseline-samples', 5);
  const timingSigmaThreshold = parseNumberFlag(parsed, 'timing-sigma', 3);
  if (baselineSamplesPerRoute !== undefined && (!Number.isInteger(baselineSamplesPerRoute) || baselineSamplesPerRoute < 1)) {
    throw new Error(`Flag "--baseline-samples" must be a positive integer, got "${baselineSamplesPerRoute}".`);
  }
  if (timingSigmaThreshold !== undefined && timingSigmaThreshold <= 0) {
    throw new Error(`Flag "--timing-sigma" must be > 0, got "${timingSigmaThreshold}".`);
  }
  const errorSignatures = analyzeResponses && errorSignaturesPath
    ? loadErrorSignatures(errorSignaturesPath)
    : undefined;

  const followUp = parsed.booleans.has('follow-up');
  const followUpRulesPath = getOne(parsed, 'follow-up-rules');
  const followUpBudget = parseNumberFlag(parsed, 'follow-up-budget', 15);
  if (followUpBudget !== undefined && (!Number.isInteger(followUpBudget) || followUpBudget < 1)) {
    throw new Error(`Flag "--follow-up-budget" must be a positive integer, got "${followUpBudget}".`);
  }
  const followUpRules = followUp && followUpRulesPath
    ? loadFollowUpRules(followUpRulesPath)
    : undefined;
  const severityRulesPath = getOne(parsed, 'severity-rules');
  const severityRules = severityRulesPath ? loadSeverityRules(severityRulesPath) : undefined;
  const failOnSeverity = parseSeverityFlag(parsed);

  const execution = await runTestCases(expanded, {
    targetUrl,
    safety: { scope, hardAllowlist },
    concurrency: effectiveConcurrency,
    workers: parseNumberFlag(parsed, 'workers'),
    rateLimitRps: effectiveRps,
    timeoutMs,
    dryRun,
    useXff,
    retryWithTransforms,
    retryBudget,
    retryMaxChainLength,
    retryBackoffMs,
    analyzeResponses,
    errorSignatures,
    baselineSamplesPerRoute,
    timingSigmaThreshold,
    sessionManager,
    followUp,
    followUpRules,
    followUpBudget,
    verdictOptions: {
      treat429AsBlocked: parsed.booleans.has('allow-429-as-blocked'),
      allow404AsAllowed: !parsed.booleans.has('strict-404'),
    },
    onEvent: emitEvent,
    onProgress: quiet
      ? undefined
      : (done, total, latest) => {
          if (!latest.passed && !dryRun) {
            process.stdout.write(
              `[${done}/${total}] FAIL (${latest.failureKind}) ${latest.id} -> HTTP ${latest.statusCode ?? 'ERR'}\n`,
            );
          } else if (done % 50 === 0 || done === total) {
            process.stdout.write(`[${done}/${total}] processed...\n`);
          }
        },
  });

  const report = buildReport(execution, {
    coverage,
    severityRules,
    recon: reconReport,
    authorization: resolvedAuth.authorization,
  });
  if (smartPlan) {
    report.smartPlan = smartPlan;
  }

  if (parsed.booleans.has('brain')) {
    const brainConfigPath = getOne(parsed, 'brain-config');
    const fileCfg: Partial<BrainConfigInput> = brainConfigPath ? loadBrainConfig(brainConfigPath) : {};
    const cliProvider = getOne(parsed, 'brain-provider');
    const cliModel = getOne(parsed, 'brain-model');
    const cliUrl = getOne(parsed, 'brain-url');
    const cliApiKeyEnv = getOne(parsed, 'brain-api-key-env');
    const cliBudget = parseNumberFlag(parsed, 'brain-budget');
    const cliRounds = parseNumberFlag(parsed, 'brain-rounds');

    try {
      const mergedBrainInput: Partial<BrainConfigInput> = {
        ...fileCfg,
        ...(cliProvider ? { provider: undefined, preset: cliProvider } : {}),
        ...(cliModel ? { model: cliModel } : {}),
        ...(cliUrl ? { baseUrl: cliUrl } : {}),
        ...(cliApiKeyEnv ? { apiKeyEnv: cliApiKeyEnv } : {}),
        ...(cliBudget !== undefined ? { budget: cliBudget } : {}),
        ...(cliRounds !== undefined ? { rounds: cliRounds } : {}),
        ...(parsed.booleans.has('brain-allow-destructive') ? { allowDestructive: true } : {}),
      };
      const resolvedRouter = resolveBrainRouter(mergedBrainInput);
      const resolvedBrain = resolvedRouter.experts[0] ?? resolveBrainConfig(mergedBrainInput);

      const brainOutcome = await runBrainAnalysis(report, {
        config: resolvedBrain,
        router: resolvedRouter,
        memoryContext,
        targetUrl,
        safety: { scope, hardAllowlist },
        concurrency: Math.min(4, parseNumberFlag(parsed, 'workers') ?? parseNumberFlag(parsed, 'concurrency', 4) ?? 4),
        rateLimitRps: parseNumberFlag(parsed, 'rps', 25),
        timeoutMs,
        dryRun,
        useXff,
        analyzeResponses,
        errorSignatures,
        baselineSamplesPerRoute,
        timingSigmaThreshold,
        sessionManager,
        severityRules,
        verdictOptions: {
          treat429AsBlocked: parsed.booleans.has('allow-429-as-blocked'),
          allow404AsAllowed: !parsed.booleans.has('strict-404'),
        },
        onEvent: emitEvent,
      });

      report.brainSummary = brainOutcome.summary;
      if (brainOutcome.summary.status !== 'completed' && brainOutcome.summary.error) {
        process.stderr.write(`Brain warning: ${brainOutcome.summary.error} (continuing without brain)\n`);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Brain warning: ${message} (continuing without brain)\n`);
      report.brainSummary = {
        enabled: true,
        status: 'skipped',
        provider: 'ollama',
        model: cliModel ?? fileCfg.model ?? 'unconfigured',
        endpoint: cliUrl ?? fileCfg.baseUrl ?? 'unconfigured',
        budget: cliBudget ?? fileCfg.budget ?? DEFAULT_BRAIN_BUDGET,
        roundsConfigured: cliRounds ?? fileCfg.rounds ?? DEFAULT_BRAIN_ROUNDS,
        roundsCompleted: 0,
        proposalsGenerated: 0,
        proposalsApproved: 0,
        proposalsExecuted: 0,
        proposalsDropped: 0,
        malformedRetries: 0,
        findingsProduced: 0,
        budgetExhausted: false,
        error: message,
        records: [],
        dropped: [],
      };
    }
  }

  if (memoryEnabled && !dryRun) {
    try {
      const recorded = recordRunToMemory(report, {
        storePath: memoryStorePath,
        skippedKnownCount,
      });
      report.memorySummary = recorded.summary;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Memory warning: ${message}\n`);
    }
  }

  const memoryExportPath = getOne(parsed, 'memory-export');
  if (memoryExportPath) {
    writeFileEnsuringDir(memoryExportPath, exportMemoryJson({ storePath: memoryStorePath }) + '\n');
  }

  if (parsed.booleans.has('promote-confirmed')) {
    const candidates: PromotionCandidate[] = [];
    for (const rec of report.brainSummary?.records ?? []) {
      if (rec.failureKind === 'miss' || rec.failureKind === 'false-positive') {
        candidates.push({
          id: rec.id,
          name: `[Brain] ${rec.rationale.slice(0, 80)}`,
          category: rec.category,
          expectedVerdict: rec.expectedVerdict,
          method: rec.request.method,
          rawPath: rec.request.rawPath,
          headers: rec.request.headers,
          body: rec.request.body,
          notes: `Promoted confirmed brain finding: ${rec.rationale}`,
          source: 'brain',
          sourceRef: rec.expertName ? `${rec.expertName}/${rec.id}` : rec.id,
        });
      }
    }
    for (const fu of report.followUps ?? []) {
      if (!fu.confirmed) continue;
      const parent = report.results.find((r) => r.id === fu.parentCaseId);
      if (!parent) continue;
      candidates.push({
        id: `${fu.parentCaseId}-${fu.id}`,
        name: `[FollowUp] ${fu.ruleLabel}`,
        category: parent.category,
        expectedVerdict: parent.expectedVerdict,
        method: parent.request.method,
        rawPath: parent.request.rawPath,
        headers: parent.request.headers,
        body: parent.request.body,
        notes: `Promoted confirmed follow-up (${fu.kind}): ${fu.summary}`,
        source: 'followup',
        sourceRef: fu.id,
      });
    }
    if (candidates.length > 0) {
      const promo = promoteCases(candidates, {
        extensionPath: corpusExtPath,
        shippedCorpusPath: corpusPath,
      });
      if (!quiet) {
        process.stdout.write(
          `Promoted ${promo.promoted.length} confirmed case(s) to ${promo.filePath} (${promo.skippedDuplicates} duplicate(s) skipped).\n`,
        );
      }
    }
  }

  const baselinePath = getOne(parsed, 'baseline');
  if (baselinePath) {
    const baseline = readReportJson(baselinePath);
    report.diff = diffReports(report, baseline);
  }

  const reportJson = getOne(parsed, 'report-json');
  const reportMd = getOne(parsed, 'report-md');
  if (reportJson) {
    writeFileEnsuringDir(reportJson, JSON.stringify(report, null, 2) + '\n');
  }
  if (reportMd) {
    writeFileEnsuringDir(reportMd, renderMarkdownReport(report));
  }

  if (eventsMode) {
    process.stderr.write(
      `Done: ${report.summary.attacksBlocked}/${report.summary.totalAttacks} attacks blocked, ` +
        `${report.summary.attacksMissed} missed, ${report.summary.falsePositives} FP.\n`,
    );
    if (reportJson) process.stderr.write(`JSON report written to ${path.resolve(reportJson)}\n`);
    if (reportMd) process.stderr.write(`Markdown report written to ${path.resolve(reportMd)}\n`);
  } else {
    printSummaryTable(report);
    if (reportJson) process.stdout.write(`JSON report written to ${path.resolve(reportJson)}\n`);
    if (reportMd) process.stdout.write(`Markdown report written to ${path.resolve(reportMd)}\n`);
  }

  if (parsed.booleans.has('ci')) {
    const gate = evaluateCiGate(report, {
      minBlockRate: parseNumberFlag(parsed, 'min-block-rate'),
      maxFalsePositives: parseNumberFlag(parsed, 'max-false-positives', 0),
      regressionTolerance: parseNumberFlag(parsed, 'regression-tolerance', 0),
      failOnErrors: !parsed.booleans.has('allow-errors'),
      failOnSeverity,
    });
    if (!gate.passed) {
      process.stderr.write('\nCI Gate FAILED:\n');
      for (const f of gate.failures) {
        process.stderr.write(`  - ${f}\n`);
      }
      return 1;
    }
    process.stdout.write('\nCI Gate PASSED.\n');
  }

  return 0;
}

async function cmdBrainTest(parsed: ParsedArgs): Promise<number> {
  const brainConfigPath = getOne(parsed, 'brain-config');
  const fileCfg: Partial<BrainConfigInput> = brainConfigPath ? loadBrainConfig(brainConfigPath) : {};
  const cliProvider = getOne(parsed, 'brain-provider');
  const cliModel = getOne(parsed, 'brain-model');
  const cliUrl = getOne(parsed, 'brain-url');
  const cliApiKeyEnv = getOne(parsed, 'brain-api-key-env');
  const timeoutMs = parseNumberFlag(parsed, 'timeout-ms', 8000);

  const resolvedBrain = resolveBrainConfig({
    ...fileCfg,
    ...(cliProvider ? { provider: undefined, preset: cliProvider } : {}),
    ...(cliModel ? { model: cliModel } : {}),
    ...(cliUrl ? { baseUrl: cliUrl } : {}),
    ...(cliApiKeyEnv ? { apiKeyEnv: cliApiKeyEnv } : {}),
  });

  const result = await testBrainConnection(resolvedBrain, { timeoutMs });
  if (parsed.booleans.has('events')) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } else {
    const out = formatBrainConnectionResult(result);
    if (result.ok) {
      process.stdout.write(out);
    } else {
      process.stderr.write(out);
    }
  }
  return result.ok ? 0 : 1;
}

async function cmdRecon(parsed: ParsedArgs): Promise<number> {
  const target = parsed.positionals[0] ?? getOne(parsed, 'target') ?? '127.0.0.1';
  const portsSpec = getOne(parsed, 'ports') ?? getOne(parsed, 'recon-ports') ?? 'top-1000';
  const concurrency = parseNumberFlag(parsed, 'recon-concurrency') ?? parseNumberFlag(parsed, 'concurrency', 50);
  const timeoutMs = parseNumberFlag(parsed, 'recon-timeout-ms') ?? parseNumberFlag(parsed, 'timeout-ms', 800);
  const rps = parseNumberFlag(parsed, 'rps', 0);
  const mode = parseTargetMode(getOne(parsed, 'mode'));
  const manualScope = getOne(parsed, 'scope');
  const rawAllowlist = getList(parsed, 'allow-host');
  const resolvedAuth = await resolveTargetMode({
    mode,
    rawTarget: target,
    manualScope,
    hardAllowlist: rawAllowlist,
    confirmAuthorized: parsed.booleans.has('confirm-authorized'),
    ticket: getOne(parsed, 'ticket'),
    expiryDays: parseNumberFlag(parsed, 'scope-days'),
    allowAnyPort: true,
  });
  const scope = resolvedAuth.scope;
  const hardAllowlist = resolvedAuth.hardAllowlist;
  if (resolvedAuth.authorization.scopeSource === 'auto-generated') {
    process.stderr.write(
      `Authorized (${resolvedAuth.mode}): host=${resolvedAuth.authorization.host} confirmedAt=${resolvedAuth.authorization.confirmedAt} expiresAt=${resolvedAuth.authorization.expiresAt} scope=${resolvedAuth.scope}\n`,
    );
  }
  const eventsMode = parsed.booleans.has('events');
  const emitEvent = eventsMode
    ? (ev: PathfinderEvent) => {
        process.stdout.write(serializeEventLine(ev));
      }
    : undefined;

  const report = await runRecon({
    target,
    ports: portsSpec,
    concurrency,
    timeoutMs,
    rateLimitRps: rps,
    serviceChecks: !parsed.booleans.has('no-recon-checks'),
    tlsCheck: parsed.booleans.has('recon-tls'),
    dnsCheck: parsed.booleans.has('recon-dns'),
    safety: { scope, hardAllowlist },
    authorization: resolvedAuth.authorization,
    onEvent: emitEvent,
  });

  const reportJson = getOne(parsed, 'report-json');
  const reportMd = getOne(parsed, 'report-md');
  if (reportJson) {
    writeFileEnsuringDir(reportJson, JSON.stringify(report, null, 2) + '\n');
  }
  if (reportMd) {
    writeFileEnsuringDir(reportMd, renderReconMarkdown(report));
  }

  if (eventsMode) {
    process.stderr.write(
      `Recon complete (${report.host}): ${report.summary.openCount} open, ${report.summary.closedCount} closed, ` +
        `${report.summary.filteredCount} filtered, ${report.summary.exposuresCount} exposure(s).\n`,
    );
  } else {
    process.stdout.write(
      `Pathfinder Recon — ${report.host} (${report.authorizedBy})\n` +
        `Preset: ${report.preset} (${report.portsScanned} ports) · Duration: ${report.durationMs} ms\n` +
        `Open: ${report.summary.openCount} · Closed: ${report.summary.closedCount} · Filtered: ${report.summary.filteredCount}\n`,
    );
    if (report.services.length > 0) {
      process.stdout.write('\nDiscovered Services:\n');
      for (const s of report.services) {
        const pv = [s.product, s.version].filter(Boolean).join(' ');
        process.stdout.write(
          `  ${String(s.port).padStart(5)}/tcp  ${s.service.padEnd(14)} ${pv ? `${pv} · ` : ''}${s.banner}\n`,
        );
      }
    }
    if (report.exposures.length > 0) {
      process.stdout.write('\nRead-Only Exposures:\n');
      for (const ex of report.exposures) {
        process.stdout.write(`  [${ex.severity.toUpperCase()}] port ${ex.port} (${ex.service}) — ${ex.title}\n`);
        process.stdout.write(`    Evidence: ${ex.evidence}\n`);
      }
    }
    if (report.excludedChecks.length > 0) {
      process.stdout.write(`\nExcluded checks: ${report.excludedChecks.join(', ')}\n`);
    }
    if (reportJson) process.stdout.write(`\nJSON report written to ${path.resolve(reportJson)}\n`);
    if (reportMd) process.stdout.write(`Markdown report written to ${path.resolve(reportMd)}\n`);
  }

  return 0;
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.booleans.has('help')) {
    printHelp();
    process.exit(0);
  }
  if (parsed.booleans.has('brain-test') || parsed.command === 'brain-test') {
    const code = await cmdBrainTest(parsed);
    process.exit(code);
  }

  let code = 0;
  switch (parsed.command) {
    case 'run':
      code = await cmdRun(parsed);
      break;
    case 'recon':
      code = await cmdRecon(parsed);
      break;
    case 'validate':
      code = await cmdValidate(parsed);
      break;
    case 'crawl':
      code = await cmdCrawl(parsed);
      break;
    case 'diff':
      code = await cmdDiff(parsed);
      break;
    case 'selftest':
      code = await cmdSelfTest(parsed);
      break;
    default:
      throw new Error(`Unknown command "${parsed.command}". Run with --help for usage.`);
  }
  process.exit(code);
}

main().catch((err: unknown) => {
  if (err instanceof SafetyRefusalError) {
    process.stderr.write(`Safety refusal: ${err.message}\n`);
    process.exit(2);
  }
  if (err instanceof SessionLoginError) {
    process.stderr.write(`Session login failed: ${err.message}\n`);
    process.exit(2);
  }
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Error: ${message}\n`);
  process.exit(2);
});
