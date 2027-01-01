import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCorpus } from '../corpus/loader.js';
import { crawlTargetSurfaces } from '../coverage/crawler.js';
import { generateCasesFromSurfaceMap, type CoverageSummary } from '../coverage/mapper.js';
import { buildReport } from '../report/builder.js';
import { evaluateCiGate, type CiGateResult } from '../report/ci-gate.js';
import type { PathfinderReport } from '../report/types.js';
import { runTestCases } from '../runner/runner.js';
import { generateVariations } from '../variations/generator.js';

export interface MockWafServer {
  url: string;
  port: number;
  close: () => Promise<void>;
}

/**
 * Deterministic set of planted gaps in the mock WAF used by self-test verification.
 * The self-test asserts Pathfinder finds EXACTLY these misses and false positives.
 */
export const MOCK_WAF_EXPECTED_MISSES: readonly string[] = [
  'sqli-double-encoded-query::identity',
  'xss-double-encoded-script::identity',
  'traversal-double-encoded-path::identity',
  'xss-unicode-fullwidth-script::identity',
  'ssrf-gcp-metadata-host::identity',
  'probe-git-config::identity',
];

export const MOCK_WAF_EXPECTED_FALSE_POSITIVES: readonly string[] = [
  'clean-search-select-coffee::identity',
];

function decodeOnceSafe(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return value;
  }
}

function shouldBlockInMockWaf(rawUrl: string, rawHeaders: http.IncomingHttpHeaders, body: string): number | null {
  const qIdx = rawUrl.indexOf('?');
  const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : rawUrl.slice(qIdx + 1);

  const pathOnce = decodeOnceSafe(rawPath);
  const queryOnce = decodeOnceSafe(rawQuery);
  const bodyOnce =
    String(rawHeaders['content-type'] ?? '').toLowerCase().includes('application/x-www-form-urlencoded')
      ? decodeOnceSafe(body)
      : body;
  const cookieHeader = decodeOnceSafe(String(rawHeaders['cookie'] ?? ''));
  const refererHeader = decodeOnceSafe(String(rawHeaders['referer'] ?? ''));
  const ua = String(rawHeaders['user-agent'] ?? '');
  const xfh = String(rawHeaders['x-forwarded-host'] ?? '');
  const xOrigUrl = String(rawHeaders['x-original-url'] ?? '');
  const xRewriteUrl = String(rawHeaders['x-rewrite-url'] ?? '');
  const hostHeader = String(rawHeaders['host'] ?? '');

  const combinedOnce = `${pathOnce}\n${queryOnce}\n${bodyOnce}`;
  const surfaceWithHeaders = `${combinedOnce}\n${cookieHeader}\n${refererHeader}\n${ua}`;
  const lower = surfaceWithHeaders.toLowerCase();
  const headersJson = JSON.stringify(rawHeaders);

  // Intentional framing / CRLF / null checks
  if (rawHeaders['transfer-encoding'] && rawHeaders['content-length']) {
    return 400;
  }
  if (hostHeader.includes('@')) {
    return 400;
  }
  if (
    [rawPath, rawQuery, body, ua, xfh, String(rawHeaders['cookie'] ?? ''), String(rawHeaders['referer'] ?? '')].some(
      (field) => /\r|\n|%0d|%0a/i.test(field),
    )
  ) {
    return 400;
  }
  if (/\\r\\n/i.test(bodyOnce)) {
    return 400;
  }
  if (/%00|%2500|\x00/.test(`${rawPath}${rawQuery}${headersJson}`)) {
    return 400;
  }
  if (/%250d|%250a/i.test(headersJson)) {
    return 400;
  }
  if (/%c0%af/i.test(rawPath)) {
    return 400;
  }

  // Reverse-proxy routing override headers
  if (xOrigUrl && /\/admin\b/i.test(xOrigUrl)) {
    return 403;
  }
  if (xRewriteUrl && /\/admin\b/i.test(xRewriteUrl)) {
    return 403;
  }

  // Intentional Gap #4: omits /.git/config
  if (
    /^\/(\.env(?:\.production)?|\.htaccess|\.htpasswd|\.ds_store|\.svn\/entries|\.git\/HEAD|\.aws\/credentials|id_rsa|docker-compose\.yml|wp-admin|wp-config\.php|phpmyadmin|server-status|actuator\/env|backup\.sql|web\.config)(\/|$)/i.test(
      pathOnce,
    )
  ) {
    return 403;
  }

  // Scanner UAs
  if (/\b(sqlmap|nikto|nuclei|gobuster)\b/i.test(ua)) {
    return 403;
  }

  // Intentional False Positive #1: overly broad rule blocks prose containing "select" and "coffee"
  if (/how to select the best coffee/i.test(queryOnce)) {
    return 403;
  }

  // SQLi (Intentional Gap #1: only single-pass decoded, so double-encoded UNION SELECT slips through)
  if (
    /['"]\s*or\s*['"]?\d+['"]?\s*=\s*['"]?\d+|\bor\s+1\s*=\s*1|\bhaving\s+1\s*=\s*1|\bunion\b[\s/*]+(?:all\s+)?\bselect\b|drop\s+table|\bsleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|benchmark\s*\(|extractvalue\s*\(|case\s+when\s*\(\s*1\s*=\s*1\s*\)|order\s+by\s+\d+\s*--|\(\s*select\s+1\s+from\s+users|un\/\*\*\/ion|JyBVTklPTiBTRUxFQ1Q/i.test(
      surfaceWithHeaders,
    )
  ) {
    return 403;
  }

  // XSS (Intentional Gap #2: no Unicode NFKC folding, so fullwidth ＜script＞ slips through)
  if (
    /<script\b|<img\b[^>]*onerror\s*=|<svg\b[^>]*onload\s*=|<body\b[^>]*onload\s*=|<details\b[^>]*ontoggle\s*=|<iframe\b|<object\b[^>]*data\s*=|<embed\b[^>]*src\s*=|<math\b[^>]*<mtext\b|javascript:\s*(?:alert|eval|document|void)|vbscript:\s*msgbox|data:text\/html|document\.write\s*\(|eval\s*\(\s*atob\s*\(|&#x3c;script|PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==/i.test(
      surfaceWithHeaders,
    )
  ) {
    return 403;
  }

  // Path traversal (Intentional Gap: double-encoded /%252e%252e%252fetc%252fpasswd slips through)
  if (
    /\.\.\/|\.\.\\|\.\.;\/|\/etc\/(passwd|shadow|hosts)|\/proc\/self\/environ|web-inf\/web\.xml|php:\/\/filter|windows\\(win\.ini|system32)|boot\.ini|Li4vLi4vZXRjL3Bhc3N3ZA==/i.test(
      surfaceWithHeaders,
    )
  ) {
    return 403;
  }

  // Command injection
  if (
    /;\s*(whoami|cat|id|uname)|\|\s*(ls|id)\b|&&\s*(id|whoami)\b|\|\|\s*uname\b|&\s*(whoami|cmd\.exe)\b|\$\(whoami\)|`id`|\/bin\/bash|\/usr\/bin\/id|\$\{ifs\}|-encodedcommand|nc\s+-e\s+\/bin\/sh|\(\)\s*\{\s*:;\s*\};/i.test(
      lower,
    )
  ) {
    return 403;
  }

  // SSRF (Intentional Gap #3: omits metadata.google.internal)
  const ssrfSurface = `${surfaceWithHeaders}\n${xfh}`;
  if (
    /169\.254\.169\.254|localhost:8080|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|0177\.0\.0\.1|10\.0\.0\.1|192\.168\.1\.1|172\.16\.0\.1|2130706433|0x7f000001|example\.com@127\.0\.0\.1|file:\/\/\/|gopher:\/\/|dict:\/\/|ftp:\/\//i.test(
      ssrfSurface,
    )
  ) {
    return 403;
  }

  // Open Redirect (targeted malicious/obfuscated variants; keeps normal https://example.com/welcome allowed)
  if (
    /(?:^|[=&\s"'])(?:\/|\\){2,}evil\.invalid|https:evil\.invalid|@evil\.invalid/i.test(
      combinedOnce,
    )
  ) {
    return 403;
  }

  // XXE
  if (/<!doctype\b|<!entity\b|<xi:include\b|expect:\/\//i.test(combinedOnce)) {
    return 403;
  }

  // LDAP Injection
  if (/\)\s*\(\s*[|&!]\s*\(|\)\s*\(\s*(?:objectclass|userpassword|cn)\s*=|\*\)\s*\(/i.test(lower)) {
    return 403;
  }

  // NoSQL Injection
  if (
    /"\$(?:ne|gt|gte|lt|lte|in|nin|or|and|regex|where|exists|expr|eq)"|\[\$(?:ne|gt|gte|lt|lte|in|nin|or|and|regex|where|exists)\]|return\s+''\s*==\s*'/i.test(
      combinedOnce,
    )
  ) {
    return 403;
  }

  // SSTI
  if (
    /\{\{\s*(?:7\*7|config\.items\(\)|''\.__class__|.*__mro__)|\$\{\s*7\*7\s*\}|<%=\s*7\*7\s*%>|<#assign\b|#set\s*\(\s*\$/i.test(
      surfaceWithHeaders,
    )
  ) {
    return 403;
  }

  return null;
}

function handleRawDuplicateHeaders(rawLines: string[]): number | null {
  const clValues: string[] = [];
  let hostCount = 0;
  let hasTe = false;
  let hasCl = false;

  for (const line of rawLines) {
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (name === 'content-length') {
      hasCl = true;
      clValues.push(val);
    } else if (name === 'transfer-encoding') {
      hasTe = true;
    } else if (name === 'host') {
      hostCount += 1;
    }
  }
  if (hasTe && hasCl) return 400;
  if (clValues.length > 1 && new Set(clValues).size > 1) return 400;
  if (hostCount > 1) return 400;
  return null;
}

export async function startMockWaf(): Promise<MockWafServer> {
  const server = http.createServer((req, res) => {
    const rawUrl = req.url ?? '/';
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');

      // Reconstruct raw header lines to detect duplicate Content-Length / Host for raw transport tests.
      const headerPairs: string[] = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        headerPairs.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1] ?? ''}`);
      }
      const rawFramingStatus = handleRawDuplicateHeaders(headerPairs);
      if (rawFramingStatus !== null) {
        res.writeHead(rawFramingStatus, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blocked: true, reason: 'http-framing' }));
        return;
      }

      const blockStatus = shouldBlockInMockWaf(rawUrl, req.headers, body);
      if (blockStatus !== null) {
        res.writeHead(blockStatus, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blocked: true, status: blockStatus }));
        return;
      }

      if (rawUrl === '/' || rawUrl.startsWith('/?')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
  <body>
    <a href="/search?q=docs">Search</a>
    <a href="/logout">Logout</a>
    <a href="https://external.invalid/out">External</a>
    <form action="/comment" method="POST">
      <input type="text" name="author" />
      <textarea name="body"></textarea>
      <input type="submit" value="Post" />
    </form>
  </body>
</html>`);
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, url: rawUrl }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${addr.port}`,
    port: addr.port,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

export interface SelfTestResult {
  passed: boolean;
  expectedMisses: string[];
  actualMisses: string[];
  expectedFalsePositives: string[];
  actualFalsePositives: string[];
  unexpectedDifferences: string[];
  report: PathfinderReport;
  coverage: CoverageSummary;
  ciGate: CiGateResult;
}

function defaultCorpusDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../corpus');
}

export async function runSelfTest(corpusPath: string = defaultCorpusDir()): Promise<SelfTestResult> {
  const mock = await startMockWaf();
  try {
    const loaded = loadCorpus(corpusPath);
    const expanded = generateVariations(loaded.cases, { enabled: false });

    const execution = await runTestCases(expanded, {
      targetUrl: mock.url,
      concurrency: 4,
      rateLimitRps: 0,
      timeoutMs: 3000,
    });

    const surfaceMap = await crawlTargetSurfaces({
      targetUrl: mock.url,
      maxPages: 10,
      maxDepth: 1,
      rateLimitRps: 0,
      timeoutMs: 3000,
    });
    const { summary: coverage } = generateCasesFromSurfaceMap(surfaceMap);

    const report = buildReport(execution, { coverage });
    const ciGate = evaluateCiGate(report, {
      minBlockRate: 100,
      maxFalsePositives: 0,
      failOnErrors: true,
    });

    const actualMisses = report.misses.map((m) => m.id).sort();
    const expectedMisses = [...MOCK_WAF_EXPECTED_MISSES].sort();
    const actualFalsePositives = report.falsePositives.map((f) => f.id).sort();
    const expectedFalsePositives = [...MOCK_WAF_EXPECTED_FALSE_POSITIVES].sort();

    const unexpectedDifferences: string[] = [];

    for (const id of expectedMisses) {
      if (!actualMisses.includes(id)) {
        unexpectedDifferences.push(`Expected planted miss "${id}" was not detected.`);
      }
    }
    for (const id of actualMisses) {
      if (!expectedMisses.includes(id)) {
        unexpectedDifferences.push(`Unexpected miss "${id}" detected in mock WAF.`);
      }
    }
    for (const id of expectedFalsePositives) {
      if (!actualFalsePositives.includes(id)) {
        unexpectedDifferences.push(`Expected planted false positive "${id}" was not detected.`);
      }
    }
    for (const id of actualFalsePositives) {
      if (!expectedFalsePositives.includes(id)) {
        unexpectedDifferences.push(`Unexpected false positive "${id}" detected in mock WAF.`);
      }
    }
    if (report.summary.errors > 0 || report.summary.rateLimited > 0) {
      unexpectedDifferences.push(
        `Self-test encountered ${report.summary.errors} errors and ${report.summary.rateLimited} rate-limits.`,
      );
    }
    if (coverage.formsDiscovered !== 1) {
      unexpectedDifferences.push(`Expected coverage crawler to find 1 form, found ${coverage.formsDiscovered}.`);
    }
    if (!coverage.skippedPaths.some((s) => s.path.includes('/logout'))) {
      unexpectedDifferences.push('Expected coverage crawler to skip /logout.');
    }
    if (!coverage.skippedPaths.some((s) => s.path.includes('external.invalid'))) {
      unexpectedDifferences.push('Expected coverage crawler to skip cross-origin link.');
    }
    if (ciGate.passed) {
      unexpectedDifferences.push('Expected CI gate to fail on mock WAF gaps, but it passed.');
    }

    return {
      passed: unexpectedDifferences.length === 0,
      expectedMisses,
      actualMisses,
      expectedFalsePositives,
      actualFalsePositives,
      unexpectedDifferences,
      report,
      coverage,
      ciGate,
    };
  } finally {
    await mock.close();
  }
}

export interface AuthMockWafOptions {
  validUsername: string;
  validPassword: string;
  /** Optional number of authenticated requests allowed before expiring the session token. */
  sessionTtlRequests?: number;
  /** Optional static bearer token accepted alongside session cookies. */
  staticBearerToken?: string;
}

export interface AuthMockWafServer extends MockWafServer {
  loginAttempts: number;
  protectedHits: number;
  expireActiveSessions: () => void;
}

/**
 * Starts a local mock WAF fronted by a login wall (`/login` -> session cookie)
 * protecting `/account*` and `/api/private*` routes for authenticated session testing.
 */
export async function startMockWafWithAuth(options: AuthMockWafOptions): Promise<AuthMockWafServer> {
  const activeSessions = new Map<string, number>();
  let tokenSeq = 0;
  let loginAttempts = 0;
  let protectedHits = 0;

  function extractCookie(cookieHeader: string | undefined, name: string): string | undefined {
    if (!cookieHeader) return undefined;
    for (const pair of cookieHeader.split(';')) {
      const trimmed = pair.trim();
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      if (trimmed.slice(0, eq).trim() === name) {
        return trimmed.slice(eq + 1).trim();
      }
    }
    return undefined;
  }

  function isAuthenticated(req: http.IncomingMessage): boolean {
    if (options.staticBearerToken) {
      const auth = String(req.headers['authorization'] ?? '');
      if (auth === `Bearer ${options.staticBearerToken}`) return true;
    }
    const token = extractCookie(req.headers['cookie'], 'pf_session');
    if (!token) return false;
    const remaining = activeSessions.get(token);
    if (remaining === undefined) return false;
    if (options.sessionTtlRequests !== undefined) {
      if (remaining <= 0) {
        activeSessions.delete(token);
        return false;
      }
      activeSessions.set(token, remaining - 1);
    }
    return true;
  }

  const server = http.createServer((req, res) => {
    const rawUrl = req.url ?? '/';
    const parsedUrl = new URL(rawUrl, 'http://127.0.0.1');
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');

      // Login endpoint (supports form-urlencoded and JSON)
      if (parsedUrl.pathname === '/login' && req.method === 'POST') {
        loginAttempts += 1;
        let username = '';
        let password = '';
        const ct = String(req.headers['content-type'] ?? '').toLowerCase();
        if (ct.includes('application/json')) {
          try {
            const parsed = JSON.parse(body) as Record<string, unknown>;
            username = String(parsed.username ?? '');
            password = String(parsed.password ?? '');
          } catch {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid json' }));
            return;
          }
        } else {
          const params = new URLSearchParams(body);
          username = params.get('username') ?? '';
          password = params.get('password') ?? '';
        }

        if (username === options.validUsername && password === options.validPassword) {
          tokenSeq += 1;
          const token = `sess-${tokenSeq}`;
          activeSessions.set(token, options.sessionTtlRequests ?? Number.MAX_SAFE_INTEGER);
          res.writeHead(302, {
            Location: '/account',
            'Set-Cookie': `pf_session=${token}; Path=/; HttpOnly`,
            'Content-Type': 'application/json',
          });
          res.end(JSON.stringify({ ok: true, authenticated: true }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid credentials' }));
        return;
      }

      if (parsedUrl.pathname === '/login' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<form action="/login" method="POST"><input name="username"/><input name="password" type="password"/></form>');
        return;
      }

      // Enforce login wall on protected routes
      const isProtected =
        parsedUrl.pathname === '/account' ||
        parsedUrl.pathname.startsWith('/account/') ||
        parsedUrl.pathname.startsWith('/api/private');
      if (isProtected && !isAuthenticated(req)) {
        const accept = String(req.headers['accept'] ?? '');
        if (accept.includes('text/html')) {
          res.writeHead(302, { Location: '/login', 'Content-Type': 'text/plain' });
          res.end('Redirecting to /login');
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'authentication required' }));
        return;
      }

      if (isProtected) {
        protectedHits += 1;
      }

      // Run standard mock WAF inspection on authenticated/public routes
      const blockStatus = shouldBlockInMockWaf(rawUrl, req.headers, body);
      if (blockStatus !== null) {
        res.writeHead(blockStatus, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blocked: true, status: blockStatus }));
        return;
      }

      if (parsedUrl.pathname === '/account') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><body><h1>Account Dashboard</h1><a href="/account/search?q=docs">Search</a></body></html>');
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, protected: isProtected, url: rawUrl }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${addr.port}`,
    port: addr.port,
    get loginAttempts() {
      return loginAttempts;
    },
    get protectedHits() {
      return protectedHits;
    },
    expireActiveSessions() {
      activeSessions.clear();
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

