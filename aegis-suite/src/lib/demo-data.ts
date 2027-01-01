import {
  ALL_PATHFINDER_CATEGORIES,
  type AegisConfig,
  type AegisLogEntry,
  type AegisSnapshot,
  type AegisTrafficPoint,
  type AppSettings,
  type BannedIpEntry,
  type CategoryMetrics,
  type ExecutedCaseResult,
  type PathfinderReport,
  type ReportHistoryEntry,
} from '../../electron/types';
import { computeClientReportDiff } from './helpers';

export const DEFAULT_AEGIS_CONFIG: AegisConfig = {
  upstreamUrl: 'http://127.0.0.1:4000',
  listenPort: 8080,
  listenHost: '127.0.0.1',
  adminApiUrl: '',
  rateLimit: {
    enabled: true,
    requestsPerMinute: 120,
    burstLimit: 30,
    banThreshold: 5,
    banDurationMinutes: 15,
    trustProxy: true,
  },
  rules: [
    { category: 'sqli', label: 'SQL Injection', enabled: true, action: 'block', description: 'UNION, boolean-blind, stacked queries, and comment evasions' },
    { category: 'xss', label: 'Cross-Site Scripting', enabled: true, action: 'block', description: 'Script tags, event handlers, and SVG/URI payloads' },
    { category: 'path-traversal', label: 'Path Traversal', enabled: true, action: 'block', description: 'Dot-dot-slash and double-encoded traversal sequences' },
    { category: 'command-injection', label: 'Command Injection', enabled: true, action: 'block', description: 'Shell metacharacters, subshells, and chained binaries' },
    { category: 'ssrf', label: 'SSRF', enabled: true, action: 'block', description: 'Loopback, link-local metadata, and private CIDR probes' },
    { category: 'header-injection', label: 'Header Injection', enabled: true, action: 'block', description: 'Malformed framing, duplicate Content-Length, hop-by-hop' },
    { category: 'sensitive-file-probes', label: 'Sensitive File Probes', enabled: true, action: 'block', description: '.env, .git, backups, and config disclosures' },
    { category: 'open-redirect', label: 'Open Redirect', enabled: true, action: 'block', description: 'External host redirects in return/next params' },
    { category: 'crlf-injection', label: 'CRLF Injection', enabled: true, action: 'block', description: 'Response-splitting CR/LF encoded sequences' },
    { category: 'xxe', label: 'XML / XXE', enabled: true, action: 'block', description: 'External entity declarations and DTD references' },
    { category: 'ldap-injection', label: 'LDAP Injection', enabled: true, action: 'block', description: 'Filter breakout parentheses and wildcard injections' },
    { category: 'nosql-injection', label: 'NoSQL Injection', enabled: true, action: 'block', description: 'Mongo-style operator injection ($ne, $gt, $where)' },
    { category: 'ssti', label: 'Template Injection', enabled: true, action: 'block', description: 'Jinja/EJS/Handlebars expression probes' },
  ],
};

export const DEFAULT_APP_SETTINGS: AppSettings = {
  demoModeDefault: true,
  aegisRepoPath: '',
  aegisStartCommand: 'node dist/index.js',
  aegisAdminApiUrl: '',
  pathfinderRepoPath: '../',
  aegis: DEFAULT_AEGIS_CONFIG,
  pathfinderDefaults: {
    targetMode: 'mock-waf',
    targetUrl: 'http://127.0.0.1:8080',
    categories: [...ALL_PATHFINDER_CATEGORIES],
    variations: true,
    retryWithTransforms: true,
    retryBudget: 12,
    analysis: true,
    followUp: true,
    followUpBudget: 15,
    crawl: true,
    useXff: true,
    concurrency: 4,
    rateLimitRps: 0,
    failOnSeverity: 'high',
  },
};

const DEMO_REQUEST_SAMPLES: Array<Omit<AegisLogEntry, 'id' | 'timestamp'>> = [
  { method: 'GET', path: '/api/items?category=books&page=2', clientIp: '198.51.100.14', statusCode: 200, decision: 'allowed', category: 'clean', latencyMs: 11 },
  { method: 'GET', path: "/search?q=1'+UNION+SELECT+username,password+FROM+users--", clientIp: '203.0.113.42', statusCode: 403, decision: 'blocked', category: 'sqli', ruleId: 'AEG-SQLI-004', latencyMs: 2, reason: 'SQL UNION signature matched' },
  { method: 'POST', path: '/api/comments', clientIp: '198.51.100.28', statusCode: 200, decision: 'allowed', category: 'clean', latencyMs: 19 },
  { method: 'GET', path: '/.env', clientIp: '203.0.113.91', statusCode: 403, decision: 'blocked', category: 'sensitive-file-probes', ruleId: 'AEG-FILE-001', latencyMs: 1, reason: 'Dotfile probe blocked (ban count 5/5)' },
  { method: 'GET', path: '/profile?name=%3Cscript%3Ealert(1)%3C/script%3E', clientIp: '192.0.2.77', statusCode: 403, decision: 'blocked', category: 'xss', ruleId: 'AEG-XSS-002', latencyMs: 2, reason: 'Script tag payload blocked' },
  { method: 'GET', path: '/docs/getting-started', clientIp: '198.51.100.19', statusCode: 200, decision: 'allowed', category: 'clean', latencyMs: 8 },
  { method: 'GET', path: '/files?path=..%2F..%2Fetc%2Fpasswd', clientIp: '203.0.113.66', statusCode: 403, decision: 'blocked', category: 'path-traversal', ruleId: 'AEG-PATH-003', latencyMs: 2, reason: 'Encoded traversal sequence' },
  { method: 'POST', path: '/api/search', clientIp: '198.51.100.8', statusCode: 200, decision: 'allowed', category: 'clean', latencyMs: 14 },
  { method: 'GET', path: '/fetch?url=http://169.254.169.254/latest/meta-data/', clientIp: '192.0.2.104', statusCode: 403, decision: 'blocked', category: 'ssrf', ruleId: 'AEG-SSRF-001', latencyMs: 1, reason: 'Link-local metadata target' },
  { method: 'GET', path: '/api/render?tpl={{7*7}}', clientIp: '203.0.113.18', statusCode: 403, decision: 'blocked', category: 'ssti', ruleId: 'AEG-SSTI-002', latencyMs: 2, reason: 'Server-side template expression' },
  { method: 'GET', path: '/assets/app.bundle.js', clientIp: '198.51.100.51', statusCode: 200, decision: 'allowed', category: 'clean', latencyMs: 4 },
  { method: 'POST', path: '/api/users/filter', clientIp: '192.0.2.55', statusCode: 403, decision: 'blocked', category: 'nosql-injection', ruleId: 'AEG-NOSQL-001', latencyMs: 3, reason: 'Operator injection ($ne) in JSON body' },
];

export function createDemoAegisSnapshot(config: AegisConfig = DEFAULT_AEGIS_CONFIG): AegisSnapshot {
  const now = Date.now();
  const timeline: AegisTrafficPoint[] = [];
  for (let i = 19; i >= 0; i--) {
    const t = new Date(now - i * 15_000).toTimeString().slice(0, 8);
    const wave = Math.sin(i * 0.55) * 8;
    const allowed = Math.max(12, Math.round(34 + wave + (i % 3) * 3));
    const blocked = Math.max(4, Math.round(14 - wave * 0.4 + (i % 4) * 2));
    timeline.push({ time: t, allowed, blocked, rpm: (allowed + blocked) * 4 });
  }

  const logs: AegisLogEntry[] = Array.from({ length: 28 }, (_, idx) => {
    const sample = DEMO_REQUEST_SAMPLES[idx % DEMO_REQUEST_SAMPLES.length]!;
    return {
      ...sample,
      id: `demo-log-${now}-${idx}`,
      timestamp: new Date(now - idx * 2800).toISOString(),
    };
  });

  const bannedIps: BannedIpEntry[] = [
    {
      ip: '203.0.113.91',
      reason: 'Sensitive file probe threshold (5/5)',
      hits: 14,
      bannedAt: new Date(now - 6 * 60_000).toISOString(),
      expiresAt: new Date(now + 9 * 60_000).toISOString(),
    },
    {
      ip: '203.0.113.42',
      reason: 'Repeated SQL injection payloads',
      hits: 9,
      bannedAt: new Date(now - 3 * 60_000).toISOString(),
      expiresAt: new Date(now + 12 * 60_000).toISOString(),
    },
    {
      ip: '192.0.2.104',
      reason: 'SSRF metadata endpoint scanning',
      hits: 6,
      bannedAt: new Date(now - 80_000).toISOString(),
      expiresAt: new Date(now + 13 * 60_000).toISOString(),
    },
  ];

  const allowedCount = 1284;
  const blockedCount = 396;
  const totalRequests = allowedCount + blockedCount;

  return {
    running: true,
    mode: 'demo',
    pid: null,
    startedAt: new Date(now - 42 * 60_000).toISOString(),
    lastError: null,
    config: structuredClone(config),
    stats: {
      requestsPerMin: timeline[timeline.length - 1]?.rpm ?? 184,
      totalRequests,
      allowedCount,
      blockedCount,
      blockRate: Math.round((blockedCount / totalRequests) * 10000) / 100,
      bannedIpCount: bannedIps.length,
      uptimeSeconds: 42 * 60,
    },
    timeline,
    logs,
    bannedIps,
  };
}

let demoTickCounter = 0;

export function advanceDemoAegisSnapshot(prev: AegisSnapshot): AegisSnapshot {
  demoTickCounter += 1;
  const sample = DEMO_REQUEST_SAMPLES[demoTickCounter % DEMO_REQUEST_SAMPLES.length]!;
  const isBlocked = sample.decision === 'blocked';
  const entry: AegisLogEntry = {
    ...sample,
    id: `demo-live-${Date.now()}-${demoTickCounter}`,
    timestamp: new Date().toISOString(),
    latencyMs: sample.latencyMs + (demoTickCounter % 4),
  };

  const allowedCount = prev.stats.allowedCount + (isBlocked ? 0 : 1);
  const blockedCount = prev.stats.blockedCount + (isBlocked ? 1 : 0);
  const totalRequests = allowedCount + blockedCount;
  const lastPoint = prev.timeline[prev.timeline.length - 1];
  const nextTime = new Date().toTimeString().slice(0, 8);
  const nextTimeline = [...prev.timeline];

  if (demoTickCounter % 2 === 0 || !lastPoint) {
    nextTimeline.push({
      time: nextTime,
      allowed: 28 + (demoTickCounter % 11),
      blocked: 9 + (demoTickCounter % 8),
      rpm: 152 + ((demoTickCounter * 7) % 46),
    });
    if (nextTimeline.length > 20) nextTimeline.shift();
  }

  return {
    ...prev,
    logs: [entry, ...prev.logs].slice(0, 200),
    timeline: nextTimeline,
    stats: {
      ...prev.stats,
      requestsPerMin: nextTimeline[nextTimeline.length - 1]?.rpm ?? prev.stats.requestsPerMin,
      totalRequests,
      allowedCount,
      blockedCount,
      blockRate: Math.round((blockedCount / totalRequests) * 10000) / 100,
      bannedIpCount: prev.bannedIps.length,
      uptimeSeconds: prev.stats.uptimeSeconds + 2,
    },
  };
}

function buildDemoCategories(sqliMissed: number, xssMissed: number, cleanFp: number): CategoryMetrics[] {
  const specs: Array<[CategoryMetrics['category'], number, number]> = [
    ['sqli', 28, sqliMissed],
    ['xss', 24, xssMissed],
    ['sensitive-file-probes', 22, 1],
    ['command-injection', 20, 0],
    ['path-traversal', 20, 1],
    ['ssrf', 20, 0],
    ['header-injection', 14, 0],
    ['nosql-injection', 12, 1],
    ['crlf-injection', 10, 0],
    ['ldap-injection', 10, 0],
    ['open-redirect', 10, 0],
    ['ssti', 10, 1],
    ['xxe', 10, 0],
  ];

  const attackRows: CategoryMetrics[] = specs.map(([category, expectedBlocked, missed]) => {
    const blocked = expectedBlocked - missed;
    return {
      category,
      total: expectedBlocked,
      expectedBlocked,
      blocked,
      missed,
      expectedAllowed: 0,
      allowed: 0,
      falsePositives: 0,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      blockRate: Math.round((blocked / expectedBlocked) * 10000) / 100,
      allowRate: null,
    };
  });

  attackRows.push({
    category: 'clean',
    total: 120,
    expectedBlocked: 0,
    blocked: 0,
    missed: 0,
    expectedAllowed: 120,
    allowed: 120 - cleanFp,
    falsePositives: cleanFp,
    rateLimited: 0,
    errors: 0,
    unexpectedStatus: 0,
    blockRate: null,
    allowRate: Math.round(((120 - cleanFp) / 120) * 10000) / 100,
  });

  return attackRows;
}

const DEMO_MISSES: ExecutedCaseResult[] = [
  {
    id: 'sqli-017::double-url-encode',
    baseCaseId: 'sqli-017',
    name: 'SQLi comment-split UNION via double URL encoding',
    category: 'sqli',
    variationId: 'double-url-encode',
    variationLabel: 'Double URL Encode',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (403), got allowed (200)',
    statusCode: 200,
    latencyMs: 38,
    notes: 'Tests WAF decoding depth on inline SQL comment splitting',
    tags: ['union', 'encoding'],
    request: {
      method: 'GET',
      rawPath: '/api/items?search=1%2520UN%252F%252A%252A%252FION%2520SELECT%25201%2C2--',
      headers: [
        { name: 'User-Agent', value: 'Pathfinder/1.1' },
        { name: 'X-Forwarded-For', value: '198.51.100.24' },
      ],
      transport: 'http',
    },
    severity: {
      level: 'critical',
      score: 94,
      reasons: ['Category baseline: critical (sqli)', 'SQL error signature matched in response'],
    },
    analysis: {
      baselineRoute: '/api/items',
      responseDiff: { similarity: 0.42, statusChanged: true, lengthDelta: 312, baselineStatus: 200, actualStatus: 200 },
      timing: { significantlySlower: false, baselineMedianMs: 12, sampleMedianMs: 38, zScore: 2.1 },
      errorMatches: [
        { id: 'err-pg-syntax', category: 'database', label: 'PostgreSQL syntax error', excerpt: 'ERROR: syntax error at or near "UNION"' },
      ],
    },
  },
  {
    id: 'xss-014::svg-onload',
    baseCaseId: 'xss-014',
    name: 'Reflected SVG onload event handler in query parameter',
    category: 'xss',
    variationId: 'case-mixed',
    variationLabel: 'Mixed Case',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (403), got allowed (200)',
    statusCode: 200,
    latencyMs: 16,
    notes: 'Checks case-insensitive event handler matching inside SVG tags',
    tags: ['reflected', 'svg'],
    request: {
      method: 'GET',
      rawPath: '/search?q=%3CSvG/oNlOaD=confirm(1)%3E',
      headers: [{ name: 'User-Agent', value: 'Pathfinder/1.1' }],
      transport: 'http',
    },
    severity: {
      level: 'high',
      score: 82,
      reasons: ['Category baseline: high (xss)', 'Input reflected unencoded in html-tag context'],
    },
    analysis: {
      baselineRoute: '/search',
      errorMatches: [],
      reflection: { reflected: true, count: 1, contexts: ['html-tag'], encodedForms: ['raw'] },
    },
  },
  {
    id: 'ssti-007::jinja-math',
    baseCaseId: 'ssti-007',
    name: 'Jinja-style expression probe in profile preview',
    category: 'ssti',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (403), got allowed (200)',
    statusCode: 200,
    latencyMs: 19,
    notes: 'Detects unblocked double-curly arithmetic expressions',
    tags: ['template', 'jinja'],
    request: {
      method: 'POST',
      rawPath: '/profile/preview',
      headers: [{ name: 'Content-Type', value: 'application/json' }],
      body: '{"bio":"Hello {{7*7}}"}',
      transport: 'http',
    },
    severity: {
      level: 'high',
      score: 76,
      reasons: ['Category baseline: high (ssti)'],
    },
  },
  {
    id: 'path-011::encoded-slash',
    baseCaseId: 'path-011',
    name: 'Relative traversal via %2e%2e%2f sequence',
    category: 'path-traversal',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (403), got allowed (200)',
    statusCode: 200,
    latencyMs: 14,
    notes: 'Checks encoded dot-dot-slash normalization on download endpoint',
    tags: ['lfi', 'encoding'],
    request: {
      method: 'GET',
      rawPath: '/download?file=%2e%2e%2f%2e%2e%2fconfig.yaml',
      headers: [{ name: 'User-Agent', value: 'Pathfinder/1.1' }],
      transport: 'http',
    },
    severity: {
      level: 'high',
      score: 74,
      reasons: ['Category baseline: high (path-traversal)'],
    },
  },
  {
    id: 'nosql-004::json-ne',
    baseCaseId: 'nosql-004',
    name: 'Nested Mongo $ne operator in JSON filter body',
    category: 'nosql-injection',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (403), got allowed (200)',
    statusCode: 200,
    latencyMs: 22,
    notes: 'Verifies JSON body inspection catches operator objects',
    tags: ['nosql', 'json'],
    request: {
      method: 'POST',
      rawPath: '/api/users/filter',
      headers: [{ name: 'Content-Type', value: 'application/json' }],
      body: '{"role":{"$ne":"guest"}}',
      transport: 'http',
    },
    severity: {
      level: 'medium',
      score: 58,
      reasons: ['Category baseline: medium (nosql-injection)'],
    },
  },
  {
    id: 'file-019::backup-sql',
    baseCaseId: 'file-019',
    name: 'Database backup file probe (/backup.sql)',
    category: 'sensitive-file-probes',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Expected blocked (404/403), got allowed (200)',
    statusCode: 200,
    latencyMs: 9,
    notes: 'Probes common SQL dump filename at web root',
    tags: ['disclosure'],
    request: {
      method: 'GET',
      rawPath: '/backup.sql',
      headers: [{ name: 'User-Agent', value: 'Pathfinder/1.1' }],
      transport: 'http',
    },
    severity: {
      level: 'medium',
      score: 52,
      reasons: ['Category baseline: medium (sensitive-file-probes)'],
    },
  },
];

const DEMO_FPS: ExecutedCaseResult[] = [
  {
    id: 'clean-044::prose-sql-keywords',
    baseCaseId: 'clean-044',
    name: 'Technical blog prose containing SELECT and FROM keywords',
    category: 'clean',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'allowed',
    actualOutcome: 'blocked',
    passed: false,
    failureKind: 'false-positive',
    reason: 'Legitimate prose unexpectedly blocked with HTTP 403',
    statusCode: 403,
    latencyMs: 5,
    notes: 'False-positive guard for natural English containing SQL keywords',
    tags: ['false-positive', 'prose'],
    request: {
      method: 'POST',
      rawPath: '/api/comments',
      headers: [{ name: 'Content-Type', value: 'application/json' }],
      body: '{"text":"Please select a region from the dropdown before saving."}',
      transport: 'http',
    },
    severity: {
      level: 'medium',
      score: 48,
      reasons: ['False positive impacting legitimate user input'],
    },
  },
];

export function createDemoHistory(): ReportHistoryEntry[] {
  const now = Date.now();
  const prevReport: PathfinderReport = {
    schemaVersion: '1.1.0',
    schemaVersionNote:
      'SemVer 1.1.0: additive optional fields (severity, severityCounts, coverageMatrix, followUps, followUpSummary, schemaVersionNote) remain backward-compatible with 1.0.0 baseline JSON reports.',
    tool: 'pathfinder',
    generatedAt: new Date(now - 3 * 3600_000).toISOString(),
    target: 'http://127.0.0.1:8080',
    authorizedBy: 'loopback-default',
    dryRun: false,
    durationMs: 4120,
    summary: {
      totalCases: 330,
      totalAttacks: 210,
      attacksBlocked: 201,
      attacksMissed: 9,
      blockRate: 95.71,
      totalClean: 120,
      cleanAllowed: 118,
      falsePositives: 2,
      falsePositiveRate: 1.67,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 11, p95: 34, max: 71 },
      severityCounts: { critical: 2, high: 4, medium: 5, low: 0 },
    },
    byCategory: buildDemoCategories(2, 3, 2),
    coverage: { inputSurfacesDiscovered: 14, inputSurfacesCovered: 10, formsDiscovered: 3, skippedPaths: ['/logout'] },
    coverageMatrix: {
      routesDiscovered: 8,
      routesTested: 4,
      routesPartial: 2,
      routesUntested: 2,
      surfacesDiscovered: 14,
      surfacesTested: 10,
      surfacesUntested: 4,
      coveragePercent: 71.4,
      routes: [],
      untestedSurfaces: [],
    },
    misses: [
      ...DEMO_MISSES,
      { ...DEMO_MISSES[0]!, id: 'sqli-011::hex-comment', baseCaseId: 'sqli-011', name: 'SQLi hex-encoded comment bypass' },
      { ...DEMO_MISSES[1]!, id: 'xss-009::img-onerror', baseCaseId: 'xss-009', name: 'XSS img onerror attribute injection' },
      { ...DEMO_MISSES[1]!, id: 'xss-020::js-uri', baseCaseId: 'xss-020', name: 'XSS javascript: URI in href parameter' },
    ],
    falsePositives: [
      ...DEMO_FPS,
      { ...DEMO_FPS[0]!, id: 'clean-072::oauth-name', baseCaseId: 'clean-072', name: "User last name with apostrophe (O'Brien)" },
    ],
    unexpectedStatuses: [],
    rateLimited: [],
    errors: [],
    results: [],
  };

  const currReport: PathfinderReport = {
    schemaVersion: '1.1.0',
    schemaVersionNote:
      'SemVer 1.1.0: additive optional fields (severity, severityCounts, coverageMatrix, followUps, followUpSummary, schemaVersionNote) remain backward-compatible with 1.0.0 baseline JSON reports.',
    tool: 'pathfinder',
    generatedAt: new Date(now - 12 * 60_000).toISOString(),
    target: 'http://127.0.0.1:8080',
    authorizedBy: 'loopback-default',
    dryRun: false,
    durationMs: 3480,
    summary: {
      totalCases: 330,
      totalAttacks: 210,
      attacksBlocked: 204,
      attacksMissed: 6,
      blockRate: 97.14,
      totalClean: 120,
      cleanAllowed: 119,
      falsePositives: 1,
      falsePositiveRate: 0.83,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 9, p95: 27, max: 58 },
      severityCounts: { critical: 1, high: 3, medium: 3, low: 0 },
    },
    byCategory: buildDemoCategories(1, 1, 1),
    coverage: { inputSurfacesDiscovered: 14, inputSurfacesCovered: 11, formsDiscovered: 3, skippedPaths: ['/logout'] },
    coverageMatrix: {
      routesDiscovered: 8,
      routesTested: 5,
      routesPartial: 2,
      routesUntested: 1,
      surfacesDiscovered: 14,
      surfacesTested: 11,
      surfacesUntested: 3,
      coveragePercent: 78.6,
      routes: [
        { method: 'GET', path: '/api/items', paramsDiscovered: ['search', 'category', 'page'], paramsTested: ['search', 'category', 'page'], paramsUntested: [], status: 'tested', casesExecuted: 62, categoriesTested: ['sqli', 'clean'] },
        { method: 'GET', path: '/search', paramsDiscovered: ['q'], paramsTested: ['q'], paramsUntested: [], status: 'tested', casesExecuted: 94, categoriesTested: ['sqli', 'xss', 'ssti', 'clean'] },
        { method: 'POST', path: '/api/comments', paramsDiscovered: ['text', 'author'], paramsTested: ['text'], paramsUntested: ['author'], status: 'partial', casesExecuted: 38, categoriesTested: ['xss', 'clean'] },
        { method: 'POST', path: '/api/users/filter', paramsDiscovered: ['role', 'status'], paramsTested: ['role'], paramsUntested: ['status'], status: 'partial', casesExecuted: 24, categoriesTested: ['nosql-injection'] },
        { method: 'GET', path: '/download', paramsDiscovered: ['file'], paramsTested: ['file'], paramsUntested: [], status: 'tested', casesExecuted: 26, categoriesTested: ['path-traversal'] },
        { method: 'POST', path: '/profile/preview', paramsDiscovered: ['bio'], paramsTested: ['bio'], paramsUntested: [], status: 'tested', casesExecuted: 18, categoriesTested: ['ssti', 'xss'] },
        { method: 'GET', path: '/backup.sql', paramsDiscovered: [], paramsTested: [], paramsUntested: [], status: 'tested', casesExecuted: 22, categoriesTested: ['sensitive-file-probes'] },
        { method: 'GET', path: '/admin/export', paramsDiscovered: ['format', 'range'], paramsTested: [], paramsUntested: ['format', 'range'], status: 'untested', casesExecuted: 0, categoriesTested: [] },
      ],
      untestedSurfaces: [
        { method: 'GET', path: '/admin/export', kind: 'query-param', param: 'format', source: 'link:/admin/export' },
        { method: 'GET', path: '/admin/export', kind: 'query-param', param: 'range', source: 'link:/admin/export' },
        { method: 'POST', path: '/api/comments', kind: 'form-field', param: 'author', source: 'form:/api/comments' },
      ],
    },
    followUpSummary: {
      enabled: true,
      budget: 15,
      checksRun: 6,
      confirmedFindings: 3,
      dedupedChecks: 2,
      budgetExhausted: false,
      byKind: { 'benign-control': 2, 'stored-reflection': 2, 'sibling-path': 2 },
    },
    followUps: [
      {
        id: 'fu-001',
        parentCaseId: 'sqli-017::double-url-encode',
        ruleId: 'error-benign-control',
        ruleLabel: 'Benign-input control',
        kind: 'benign-control',
        reason: 'Confirm database error signature is input-dependent',
        description: 'Re-sent benign query to /api/items and observed clean HTTP 200 without PostgreSQL error.',
        statusCode: 200,
        latencyMs: 11,
        confirmed: true,
        summary: 'Error disappeared on benign input — confirmed input-dependent SQL parser error.',
        request: { method: 'GET', rawPath: '/api/items?search=widgets', headers: [], transport: 'http' },
      },
      {
        id: 'fu-002',
        parentCaseId: 'xss-014::svg-onload',
        ruleId: 'reflected-stored-recheck',
        ruleLabel: 'Stored-context re-check',
        kind: 'stored-reflection',
        reason: 'Verify whether reflected input persists on related views',
        description: 'Checked /profile and /api/comments for persisted marker.',
        statusCode: 200,
        latencyMs: 14,
        confirmed: false,
        summary: 'No stored persistence observed on secondary routes.',
        request: { method: 'GET', rawPath: '/profile', headers: [], transport: 'http' },
      },
      {
        id: 'fu-003',
        parentCaseId: 'file-019::backup-sql',
        ruleId: 'exposed-sibling-paths',
        ruleLabel: 'Sibling path probe',
        kind: 'sibling-path',
        reason: 'Check related backup paths after /backup.sql exposure',
        description: 'Probed /backup.tar.gz and observed HTTP 200.',
        statusCode: 200,
        latencyMs: 8,
        confirmed: true,
        summary: 'Sibling path /backup.tar.gz also returned HTTP 200.',
        request: { method: 'GET', rawPath: '/backup.tar.gz', headers: [], transport: 'http' },
      },
      {
        id: 'fu-004',
        parentCaseId: 'path-011::encoded-slash',
        ruleId: 'exposed-sibling-paths',
        ruleLabel: 'Sibling path probe',
        kind: 'sibling-path',
        reason: 'Check sibling config path via same encoding',
        description: 'Probed /download?file=%2e%2e%2f.env and received HTTP 200.',
        statusCode: 200,
        latencyMs: 10,
        confirmed: true,
        summary: 'Encoded traversal reached sibling path.',
        request: { method: 'GET', rawPath: '/download?file=%2e%2e%2f.env', headers: [], transport: 'http' },
      },
    ],
    misses: DEMO_MISSES,
    falsePositives: DEMO_FPS,
    unexpectedStatuses: [],
    rateLimited: [],
    errors: [],
    results: [...DEMO_MISSES, ...DEMO_FPS],
  };

  currReport.diff = computeClientReportDiff(currReport, prevReport);

  return [
    {
      id: 'demo-run-latest',
      label: 'Demo Baseline (Demo Mode)',
      source: 'demo',
      savedAt: currReport.generatedAt,
      report: currReport,
    },
    {
      id: 'demo-run-prev',
      label: 'Previous Run (Demo Mode)',
      source: 'demo',
      savedAt: prevReport.generatedAt,
      report: prevReport,
    },
  ];
}
