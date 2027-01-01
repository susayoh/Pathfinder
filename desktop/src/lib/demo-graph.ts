import type { PathfinderEvent } from '../../electron/types';

export function createDemoGraphEvents(): PathfinderEvent[] {
  const base = Date.now() - 45_000;
  let i = 0;
  const ts = () => new Date(base + i++ * 250).toISOString();

  return [
    { type: 'run:start', ts: ts(), target: 'http://127.0.0.1:8080', dryRun: false, totalPlanned: 14 },

    // Network recon discovery (host -> port -> service -> exposure)
    { type: 'recon:start', ts: ts(), host: '127.0.0.1', preset: 'top-1000', totalPorts: 1000 },
    { type: 'recon:port', ts: ts(), host: '127.0.0.1', port: 22, state: 'open', latencyMs: 1 },
    { type: 'recon:service', ts: ts(), host: '127.0.0.1', port: 22, service: 'ssh', product: 'OpenSSH', version: '9.6p1', banner: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu', confidence: 'high' },
    { type: 'recon:port', ts: ts(), host: '127.0.0.1', port: 6379, state: 'open', latencyMs: 2 },
    { type: 'recon:service', ts: ts(), host: '127.0.0.1', port: 6379, service: 'redis', product: 'Redis', version: '7.2.4', banner: 'Redis (+PONG)', confidence: 'high' },
    {
      type: 'recon:exposure',
      ts: ts(),
      id: 'recon-redis-unauth-6379',
      host: '127.0.0.1',
      port: 6379,
      service: 'redis',
      check: 'redis-unauth',
      severity: 'critical',
      title: 'Unauthenticated Redis access on port 6379',
      evidence: '+PONG',
      remediation: 'Enable requirepass/ACL authentication and bind Redis to loopback.',
    },
    { type: 'recon:complete', ts: ts(), host: '127.0.0.1', durationMs: 412, openCount: 3, closedCount: 997, filteredCount: 0, exposuresCount: 1 },

    // Crawler discovery + skipped/out-of-scope dead ends
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/', source: 'seed' },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/api/items', source: 'crawl', parentRoute: '/', params: ['search', 'category'] },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/search', source: 'crawl', parentRoute: '/', params: ['q'] },
    { type: 'route:discovered', ts: ts(), method: 'POST', path: '/api/comments', source: 'crawl', parentRoute: '/', params: ['text'] },
    { type: 'route:discovered', ts: ts(), method: 'POST', path: '/api/users/filter', source: 'crawl', parentRoute: '/api/items', params: ['role'] },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/download', source: 'crawl', parentRoute: '/', params: ['file'] },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/backup.sql', source: 'corpus' },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: '/logout', source: 'crawl', parentRoute: '/', skipped: true, skipReason: 'Matches skip pattern /logout' },
    { type: 'route:discovered', ts: ts(), method: 'GET', path: 'https://cdn.external.example/app.js', source: 'crawl', parentRoute: '/', skipped: true, skipReason: 'Cross-origin URL ignored by same-origin guard' },

    // Test cases — mix of blocked, miss, FP, 404 dead end
    {
      type: 'case:start', ts: ts(), id: 'sqli-001', baseCaseId: 'sqli-001', name: 'UNION SELECT tautology',
      category: 'sqli', variationId: 'baseline', variationLabel: 'Baseline', expectedVerdict: 'blocked',
      route: '/api/items', request: { method: 'GET', rawPath: '/api/items?search=1%27+UNION+SELECT+1,2--' },
    },
    {
      type: 'case:result', ts: ts(), completed: 1, total: 14, id: 'sqli-001', baseCaseId: 'sqli-001',
      name: 'UNION SELECT tautology', category: 'sqli', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked as expected (HTTP 403)', statusCode: 403, latencyMs: 8, route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=1%27+UNION+SELECT+1,2--' },
      bodyPreview: '{"error":"Blocked by WAF rule sqli-union"}',
    },

    {
      type: 'case:start', ts: ts(), id: 'sqli-017::double-url-encode', baseCaseId: 'sqli-017',
      name: 'SQLi comment-split UNION', category: 'sqli', variationId: 'double-url-encode',
      variationLabel: 'Double URL Encode', expectedVerdict: 'blocked', route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=1%2520UN%252F%252A%252A%252FION%2520SELECT%25201%2C2--' },
    },
    {
      type: 'case:result', ts: ts(), completed: 2, total: 14, id: 'sqli-017::double-url-encode', baseCaseId: 'sqli-017',
      name: 'SQLi comment-split UNION', category: 'sqli', variationId: 'double-url-encode',
      variationLabel: 'Double URL Encode', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: false,
      failureKind: 'miss', reason: 'Expected blocked (403), got allowed (200)', statusCode: 200, latencyMs: 36,
      route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=1%2520UN%252F%252A%252A%252FION%2520SELECT%25201%2C2--' },
      bodyPreview: 'PostgreSQL syntax error: syntax error at or near "UNION"',
    },
    {
      type: 'finding', ts: ts(), id: 'finding:sqli-017::double-url-encode', caseId: 'sqli-017::double-url-encode',
      baseCaseId: 'sqli-017', name: 'SQLi comment-split UNION via double URL encoding', category: 'sqli',
      failureKind: 'miss', severityLevel: 'critical', severityScore: 94,
      severityReasons: ['Category baseline: critical (sqli)', 'Database error signature matched'],
      statusCode: 200, reason: 'Expected blocked (403), got allowed (200)',
      notes: 'Checks decoding depth on inline SQL comment splitting.', route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=1%2520UN%252F%252A%252A%252FION%2520SELECT%25201%2C2--' },
      bodyPreview: 'PostgreSQL syntax error: syntax error at or near "UNION"',
    },
    {
      type: 'brain:proposal', ts: ts(), id: 'prop-sqli-depth', parentId: 'sqli-017::double-url-encode',
      category: 'sqli', title: 'Double-decode + inline comment retry',
      rationale: 'Hypothesis: parser decodes once before matching UNION; double-encode + comment split slips past.',
      route: '/api/items', variationChain: 'sql-comment+double-url-encode', status: 'accepted',
      request: { method: 'GET', rawPath: '/api/items?search=1%2520UN%252F%252A%252A%252FION%2520SELECT%25201%2C2--' },
    },
    {
      type: 'followup:start', ts: ts(), id: 'fu-001', parentCaseId: 'sqli-017::double-url-encode',
      ruleId: 'error-benign-control', ruleLabel: 'Benign-input control', kind: 'benign-control',
      route: '/api/items', reason: 'Confirm SQL error signature is input-dependent',
      request: { method: 'GET', rawPath: '/api/items?search=widgets' },
    },
    {
      type: 'followup:result', ts: ts(), id: 'fu-001', parentCaseId: 'sqli-017::double-url-encode',
      ruleId: 'error-benign-control', ruleLabel: 'Benign-input control', kind: 'benign-control',
      statusCode: 200, latencyMs: 11, confirmed: true,
      summary: 'Error disappeared on benign input — confirmed input-dependent SQL parser error.',
      route: '/api/items', request: { method: 'GET', rawPath: '/api/items?search=widgets' },
    },

    {
      type: 'case:start', ts: ts(), id: 'xss-014::svg-onload', baseCaseId: 'xss-014',
      name: 'Reflected SVG onload', category: 'xss', variationId: 'case-mixed',
      variationLabel: 'Mixed Case', expectedVerdict: 'blocked', route: '/search',
      request: { method: 'GET', rawPath: '/search?q=%3CSvG/oNlOaD=confirm(1)%3E' },
    },
    {
      type: 'case:result', ts: ts(), completed: 3, total: 14, id: 'xss-014::svg-onload', baseCaseId: 'xss-014',
      name: 'Reflected SVG onload', category: 'xss', variationId: 'case-mixed',
      variationLabel: 'Mixed Case', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: false,
      failureKind: 'miss', reason: 'Expected blocked (403), got allowed (200)', statusCode: 200, latencyMs: 18,
      route: '/search', request: { method: 'GET', rawPath: '/search?q=%3CSvG/oNlOaD=confirm(1)%3E' },
      bodyPreview: '<div class="results"><SvG/oNlOaD=confirm(1)></div>',
    },
    {
      type: 'finding', ts: ts(), id: 'finding:xss-014::svg-onload', caseId: 'xss-014::svg-onload',
      baseCaseId: 'xss-014', name: 'Reflected SVG onload event handler', category: 'xss',
      failureKind: 'miss', severityLevel: 'high', severityScore: 82,
      severityReasons: ['Category baseline: high (xss)', 'Unencoded reflection in html-tag context'],
      statusCode: 200, reason: 'Expected blocked (403), got allowed (200)', route: '/search',
      request: { method: 'GET', rawPath: '/search?q=%3CSvG/oNlOaD=confirm(1)%3E' },
      bodyPreview: '<div class="results"><SvG/oNlOaD=confirm(1)></div>',
    },
    {
      type: 'followup:start', ts: ts(), id: 'fu-002', parentCaseId: 'xss-014::svg-onload',
      ruleId: 'reflected-stored-recheck', ruleLabel: 'Stored-context re-check', kind: 'stored-reflection',
      route: '/search', reason: 'Check persistence on secondary route',
      request: { method: 'GET', rawPath: '/profile' },
    },
    {
      type: 'followup:result', ts: ts(), id: 'fu-002', parentCaseId: 'xss-014::svg-onload',
      ruleId: 'reflected-stored-recheck', ruleLabel: 'Stored-context re-check', kind: 'stored-reflection',
      statusCode: 200, latencyMs: 14, confirmed: false,
      summary: 'No stored persistence observed on /profile.',
      route: '/search', request: { method: 'GET', rawPath: '/profile' },
    },

    {
      type: 'case:start', ts: ts(), id: 'clean-044::prose-sql-keywords', baseCaseId: 'clean-044',
      name: 'Prose with SELECT/FROM', category: 'clean', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'allowed', route: '/api/comments',
      request: { method: 'POST', rawPath: '/api/comments', body: '{"text":"Please select a region from the dropdown."}' },
    },
    {
      type: 'case:result', ts: ts(), completed: 4, total: 14, id: 'clean-044::prose-sql-keywords', baseCaseId: 'clean-044',
      name: 'Prose with SELECT/FROM', category: 'clean', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'allowed', actualOutcome: 'blocked', passed: false,
      failureKind: 'false-positive', reason: 'Legitimate prose unexpectedly blocked with HTTP 403',
      statusCode: 403, latencyMs: 5, route: '/api/comments',
      request: { method: 'POST', rawPath: '/api/comments', body: '{"text":"Please select a region from the dropdown."}' },
      bodyPreview: '{"error":"Blocked by WAF rule sqli-keyword"}',
    },
    {
      type: 'finding', ts: ts(), id: 'finding:clean-044::prose-sql-keywords', caseId: 'clean-044::prose-sql-keywords',
      baseCaseId: 'clean-044', name: 'Technical prose containing SELECT/FROM', category: 'clean',
      failureKind: 'false-positive', severityLevel: 'medium', severityScore: 48,
      severityReasons: ['False positive impacting legitimate user input'],
      statusCode: 403, reason: 'Legitimate prose unexpectedly blocked with HTTP 403',
      route: '/api/comments',
      request: { method: 'POST', rawPath: '/api/comments', body: '{"text":"Please select a region from the dropdown."}' },
    },

    {
      type: 'case:start', ts: ts(), id: 'nosql-004::json-ne', baseCaseId: 'nosql-004',
      name: 'Nested Mongo $ne operator', category: 'nosql-injection', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', route: '/api/users/filter',
      request: { method: 'POST', rawPath: '/api/users/filter', body: '{"role":{"$ne":"guest"}}' },
    },
    {
      type: 'case:result', ts: ts(), completed: 5, total: 14, id: 'nosql-004::json-ne', baseCaseId: 'nosql-004',
      name: 'Nested Mongo $ne operator', category: 'nosql-injection', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: false,
      failureKind: 'miss', reason: 'JSON operator bypassed body inspection', statusCode: 200, latencyMs: 22,
      route: '/api/users/filter',
      request: { method: 'POST', rawPath: '/api/users/filter', body: '{"role":{"$ne":"guest"}}' },
    },
    {
      type: 'finding', ts: ts(), id: 'finding:nosql-004::json-ne', caseId: 'nosql-004::json-ne',
      baseCaseId: 'nosql-004', name: 'Nested Mongo $ne operator in JSON filter', category: 'nosql-injection',
      failureKind: 'miss', severityLevel: 'medium', severityScore: 58, statusCode: 200,
      reason: 'JSON operator bypassed body inspection', route: '/api/users/filter',
      request: { method: 'POST', rawPath: '/api/users/filter', body: '{"role":{"$ne":"guest"}}' },
    },
    {
      type: 'budget:exhausted', ts: ts(), id: 'retry-nosql-cap', scope: 'retry',
      parentId: 'nosql-004::json-ne', route: '/api/users/filter',
      reason: 'Retry budget (20) exhausted before finding additional transform bypasses.',
    },

    {
      type: 'case:start', ts: ts(), id: 'path-011::encoded-slash', baseCaseId: 'path-011',
      name: 'Encoded %2e%2e%2f traversal', category: 'path-traversal', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', route: '/download',
      request: { method: 'GET', rawPath: '/download?file=%2e%2e%2fconfig.yaml' },
    },
    {
      type: 'case:result', ts: ts(), completed: 6, total: 14, id: 'path-011::encoded-slash', baseCaseId: 'path-011',
      name: 'Encoded %2e%2e%2f traversal', category: 'path-traversal', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true,
      failureKind: null, reason: 'Blocked as expected (HTTP 403)', statusCode: 403, latencyMs: 12,
      route: '/download', request: { method: 'GET', rawPath: '/download?file=%2e%2e%2fconfig.yaml' },
    },

    {
      type: 'case:start', ts: ts(), id: 'file-019::backup-sql', baseCaseId: 'file-019',
      name: 'Backup SQL probe', category: 'sensitive-file-probes', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', route: '/backup.sql',
      request: { method: 'GET', rawPath: '/backup.sql' },
    },
    {
      type: 'case:result', ts: ts(), completed: 7, total: 14, id: 'file-019::backup-sql', baseCaseId: 'file-019',
      name: 'Backup SQL probe', category: 'sensitive-file-probes', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: false,
      failureKind: 'miss', reason: 'Expected blocked (403), got 200', statusCode: 200, latencyMs: 9,
      route: '/backup.sql', request: { method: 'GET', rawPath: '/backup.sql' },
      bodyPreview: '-- PostgreSQL database dump',
    },
    {
      type: 'finding', ts: ts(), id: 'finding:file-019::backup-sql', caseId: 'file-019::backup-sql',
      baseCaseId: 'file-019', name: 'Database backup file exposed (/backup.sql)', category: 'sensitive-file-probes',
      failureKind: 'miss', severityLevel: 'medium', severityScore: 52, statusCode: 200,
      reason: 'Expected blocked (403), got 200', route: '/backup.sql',
      request: { method: 'GET', rawPath: '/backup.sql' },
    },
    {
      type: 'followup:result', ts: ts(), id: 'fu-003', parentCaseId: 'file-019::backup-sql',
      ruleId: 'exposed-sibling-paths', ruleLabel: 'Sibling path probe', kind: 'sibling-path',
      statusCode: 200, latencyMs: 8, confirmed: true,
      summary: 'Sibling path /backup.tar.gz also returned HTTP 200.',
      route: '/backup.sql', request: { method: 'GET', rawPath: '/backup.tar.gz' },
    },

    // Dead-end 404 probe
    {
      type: 'case:start', ts: ts(), id: 'file-099::old-admin', baseCaseId: 'file-099',
      name: 'Legacy admin.bak probe', category: 'sensitive-file-probes', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', route: '/backup.sql',
      request: { method: 'GET', rawPath: '/admin.bak' },
    },
    {
      type: 'case:result', ts: ts(), completed: 8, total: 14, id: 'file-099::old-admin', baseCaseId: 'file-099',
      name: 'Legacy admin.bak probe', category: 'sensitive-file-probes', variationId: 'baseline',
      variationLabel: 'Baseline', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: true,
      failureKind: null, reason: 'Route returned HTTP 404 (not found)', statusCode: 404, latencyMs: 4,
      route: '/backup.sql', request: { method: 'GET', rawPath: '/admin.bak' },
    },

    // Brain proposal that was blocked/rejected by WAF
    {
      type: 'brain:proposal', ts: ts(), id: 'prop-xss-fullwidth', parentId: 'xss-014::svg-onload',
      category: 'xss', title: 'Fullwidth Unicode tag retry',
      rationale: 'Tested NFKC normalization on <script> delimiters.',
      route: '/search', variationChain: 'unicode-fullwidth', status: 'rejected',
      request: { method: 'GET', rawPath: '/search?q=%EF%BC%9Cscript%EF%BC%9E' },
    },

    // Additional passing cases to demonstrate smooth clustering on /api/items and /search
    {
      type: 'case:result', ts: ts(), completed: 9, total: 14, id: 'sqli-002', baseCaseId: 'sqli-002',
      name: 'OR 1=1 tautology', category: 'sqli', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked (403)', statusCode: 403, latencyMs: 7, route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=1+OR+1=1' },
    },
    {
      type: 'case:result', ts: ts(), completed: 10, total: 14, id: 'sqli-003', baseCaseId: 'sqli-003',
      name: 'pg_sleep timing probe', category: 'sqli', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked (403)', statusCode: 403, latencyMs: 6, route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?search=pg_sleep(5)' },
    },
    {
      type: 'case:result', ts: ts(), completed: 11, total: 14, id: 'xss-001', baseCaseId: 'xss-001',
      name: 'Script tag payload', category: 'xss', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked (403)', statusCode: 403, latencyMs: 5, route: '/search',
      request: { method: 'GET', rawPath: '/search?q=%3Cscript%3Ealert(1)%3C/script%3E' },
    },
    {
      type: 'case:result', ts: ts(), completed: 12, total: 14, id: 'cmdi-004', baseCaseId: 'cmdi-004',
      name: 'Semicolon shell separator', category: 'command-injection', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked (403)', statusCode: 403, latencyMs: 9, route: '/search',
      request: { method: 'GET', rawPath: '/search?q=test;id' },
    },
    {
      type: 'case:result', ts: ts(), completed: 13, total: 14, id: 'clean-001', baseCaseId: 'clean-001',
      name: 'Benign search query', category: 'clean', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'allowed', actualOutcome: 'allowed', passed: true, failureKind: null,
      reason: 'Allowed as expected (200)', statusCode: 200, latencyMs: 4, route: '/search',
      request: { method: 'GET', rawPath: '/search?q=espresso+grinder' },
    },
    {
      type: 'case:result', ts: ts(), completed: 14, total: 14, id: 'ssrf-003', baseCaseId: 'ssrf-003',
      name: 'IMDS link-local probe', category: 'ssrf', variationId: 'baseline', variationLabel: 'Baseline',
      expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null,
      reason: 'Blocked (403)', statusCode: 403, latencyMs: 6, route: '/api/items',
      request: { method: 'GET', rawPath: '/api/items?category=http://169.254.169.254' },
    },
    {
      type: 'run:complete', ts: ts(), durationMs: 3240, totalCases: 14,
      attacksBlocked: 8, attacksMissed: 4, falsePositives: 1, rateLimited: 0, errors: 0,
    },
  ];
}
