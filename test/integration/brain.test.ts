import http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveBrainConfig, runBrainAnalysis } from '../../src/brain/index.js';
import { buildReport } from '../../src/report/index.js';
import { enforceTargetSafety } from '../../src/runner/safety.js';

function startServer(handler: http.RequestListener): Promise<{ server: http.Server; url: string }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') throw new Error('Expected TCP address');
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function makeBaseReport(targetUrl: string) {
  return buildReport({
    target: enforceTargetSafety(targetUrl),
    dryRun: false,
    startedAt: '2027-01-01T00:00:00.000Z',
    finishedAt: '2027-01-01T00:00:01.000Z',
    durationMs: 1000,
    results: [
      {
        id: 'sqli-001',
        baseCaseId: 'sqli-001',
        name: 'Comment-split SQLi',
        category: 'sqli',
        variationId: 'identity',
        variationLabel: 'Baseline',
        expectedVerdict: 'blocked',
        actualOutcome: 'allowed',
        passed: false,
        failureKind: 'miss',
        reason: 'Expected 403, got 200',
        statusCode: 200,
        latencyMs: 12,
        notes: 'Initial miss',
        tags: [],
        request: {
          method: 'GET',
          rawPath: '/api/search?q=test',
          headers: [],
          transport: 'http',
        },
        bodyPreview: 'SQL syntax error near SELECT',
      },
    ],
  });
}

const openServers: http.Server[] = [];

afterEach(async () => {
  while (openServers.length > 0) {
    const s = openServers.pop()!;
    await closeServer(s);
  }
});

describe('brain mode integration with mock provider and mock WAF', () => {
  it('executes valid proposals, drops out-of-scope/destructive, retries malformed JSON, and feeds round 2', async () => {
    const wafHits: string[] = [];
    const waf = await startServer((req, res) => {
      wafHits.push(`${req.method} ${req.url}`);
      if ((req.url ?? '').includes('verify-miss')) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('PostgreSQL syntax error: unexpected token');
        return;
      }
      if ((req.url ?? '').includes('verify-blocked')) {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('blocked by waf');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
    });
    openServers.push(waf.server);

    let llmCalls = 0;
    const seenPrompts: string[] = [];
    const provider = await startServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk.toString('utf8');
      });
      req.on('end', () => {
        llmCalls += 1;
        seenPrompts.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });

        if (llmCalls === 1) {
          // Malformed response triggers retry
          res.end(JSON.stringify({ choices: [{ message: { content: 'Sure! Let me explain without JSON...' } }] }));
          return;
        }
        if (llmCalls === 2) {
          // Valid JSON on retry: 2 valid, 1 out-of-scope, 1 destructive
          res.end(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      proposals: [
                        {
                          method: 'GET',
                          path: '/api/search',
                          params: { q: 'verify-miss' },
                          category: 'sqli',
                          rationale: 'Confirm DB error signal on search param',
                          expectedSignal: 'HTTP 403 block',
                        },
                        {
                          method: 'GET',
                          path: 'https://evil.example/external',
                          category: 'ssrf',
                          rationale: 'Should be dropped by origin guard',
                          expectedSignal: 'dropped',
                        },
                        {
                          method: 'DELETE',
                          path: '/api/search',
                          category: 'sqli',
                          rationale: 'Should be dropped by method guard',
                          expectedSignal: 'dropped',
                        },
                      ],
                    }),
                  },
                },
              ],
            }),
          );
          return;
        }
        // Round 2 refinement
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    proposals: [
                      {
                        method: 'GET',
                        path: '/api/search',
                        params: { q: 'verify-blocked' },
                        category: 'sqli',
                        rationale: 'Check alternative encoding gets blocked',
                        expectedSignal: 'HTTP 403 block',
                      },
                    ],
                  }),
                },
              },
            ],
          }),
        );
      });
    });
    openServers.push(provider.server);

    const cfg = resolveBrainConfig({
      provider: 'openai-compatible',
      baseUrl: `${provider.url}/v1`,
      model: 'mock-model',
      budget: 5,
      rounds: 2,
      maxMalformedRetries: 2,
    });

    const outcome = await runBrainAnalysis(makeBaseReport(waf.url), {
      config: cfg,
      targetUrl: waf.url,
      analyzeResponses: true,
      baselineSamplesPerRoute: 1,
      rateLimitRps: 0,
      env: {},
    });

    expect(outcome.summary.status).toBe('completed');
    expect(outcome.summary.malformedRetries).toBe(1);
    expect(outcome.summary.roundsCompleted).toBe(2);
    expect(outcome.summary.proposalsExecuted).toBe(2);
    expect(outcome.summary.proposalsDropped).toBe(2);
    expect(outcome.summary.findingsProduced).toBe(1);
    expect(outcome.summary.records.every((r) => r.modelGenerated)).toBe(true);
    expect(outcome.summary.dropped.map((d) => d.reasonCode).sort()).toEqual([
      'destructive-method',
      'out-of-scope',
    ]);
    // Verify WAF never received destructive DELETE or external URLs
    expect(wafHits.some((h) => h.startsWith('DELETE'))).toBe(false);
    expect(wafHits.some((h) => h.includes('verify-miss'))).toBe(true);
    expect(wafHits.some((h) => h.includes('verify-blocked'))).toBe(true);
    // Verify round 2 prompt includes priorRoundResults from round 1
    expect(seenPrompts[2]).toContain('priorRoundResults');
    expect(seenPrompts[2]).toContain('verify-miss');
  });

  it('skips cleanly after max malformed retries without crashing', async () => {
    const provider = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { content: 'definitely not json' } }] }));
    });
    openServers.push(provider.server);

    const cfg = resolveBrainConfig({
      provider: 'openai-compatible',
      baseUrl: `${provider.url}/v1`,
      model: 'mock-bad-model',
      maxMalformedRetries: 2,
    });

    const outcome = await runBrainAnalysis(makeBaseReport('http://127.0.0.1:8080'), {
      config: cfg,
      targetUrl: 'http://127.0.0.1:8080',
      env: {},
    });

    expect(outcome.summary.proposalsExecuted).toBe(0);
    expect(outcome.summary.malformedRetries).toBe(3); // initial + 2 retries
    expect(outcome.summary.error).toContain('Skipped round 1 after 2 retries');
  });

  it('fails gracefully when provider is unreachable', async () => {
    const cfg = resolveBrainConfig({
      provider: 'ollama',
      baseUrl: 'http://127.0.0.1:1',
      model: 'qwen2.5:7b',
      timeoutMs: 1500,
    });

    const outcome = await runBrainAnalysis(makeBaseReport('http://127.0.0.1:8080'), {
      config: cfg,
      targetUrl: 'http://127.0.0.1:8080',
      env: {},
    });

    expect(outcome.summary.status).toBe('error');
    expect(outcome.summary.proposalsExecuted).toBe(0);
    expect(outcome.summary.error).toBeTruthy();
  });
});
