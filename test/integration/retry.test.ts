import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { loadCorpus, type TestCase } from '../../src/corpus/index.js';
import { buildReport, renderMarkdownReport } from '../../src/report/index.js';
import { runTestCases } from '../../src/runner/index.js';
import { startMockWaf } from '../../src/selftest/index.js';
import { generateVariations } from '../../src/variations/index.js';

const openServers: http.Server[] = [];

afterAll(async () => {
  await Promise.all(
    openServers.map(
      (srv) =>
        new Promise<void>((resolve) => {
          srv.closeAllConnections?.();
          srv.close(() => resolve());
        }),
    ),
  );
});

async function startTestServer(handler: http.RequestListener): Promise<string> {
  const srv = http.createServer(handler);
  openServers.push(srv);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address() as AddressInfo;
  return `http://127.0.0.1:${addr.port}`;
}

function defaultCorpusDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../corpus');
}

describe('retry-with-transforms integration', () => {
  it('detects verdict flip on the built-in mock WAF when retrying planted false positive', async () => {
    const mock = await startMockWaf();
    try {
      const loaded = loadCorpus(defaultCorpusDir(), { ids: ['clean-search-select-coffee'] });
      const expanded = generateVariations(loaded.cases, { enabled: false });

      // Default behavior (off) does not retry or attach retry history.
      const defaultOut = await runTestCases(expanded, {
        targetUrl: mock.url,
        rateLimitRps: 0,
      });
      expect(defaultOut.results[0]!.failureKind).toBe('false-positive');
      expect(defaultOut.results[0]!.retry).toBeUndefined();

      // Enabled: retries the false positive and finds a transform chain that flips blocked -> allowed.
      const retryOut = await runTestCases(expanded, {
        targetUrl: mock.url,
        rateLimitRps: 0,
        retryWithTransforms: true,
        retryBudget: 20,
      });
      const result = retryOut.results[0]!;
      expect(result.actualOutcome).toBe('blocked');
      expect(result.retry).toBeDefined();
      expect(result.retry!.stoppedReason).toBe('verdict-flipped');
      expect(result.retry!.flippedOutcome).toBe('allowed');
      expect(result.retry!.flippedByChain).toBeTruthy();
      expect(result.retry!.attemptsSent).toBeLessThanOrEqual(20);

      const report = buildReport(retryOut);
      expect(report.retrySummary?.verdictsFlipped).toBe(1);
      const md = renderMarkdownReport(report);
      expect(md).toContain('## Transform Retry Analysis');
      expect(md).toContain(result.retry!.flippedByChain!);
    } finally {
      await mock.close();
    }
  });

  it('identifies a composed multi-step transform chain that flips an attack miss to blocked without duplicate wire requests', async () => {
    const seenUrls: string[] = [];
    const targetUrl = await startTestServer((req, res) => {
      const rawUrl = req.url ?? '/';
      seenUrls.push(rawUrl);
      // Only blocks once the query has BOTH URL-encoded apostrophe (%27, which encodeURIComponent leaves raw)
      // AND alternating-case "UnIoN" — requiring the 2-step composed chain case-toggle+url-encode.
      if (rawUrl.includes('%27') && rawUrl.includes('UnIoN')) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blocked: true }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    const tc: TestCase = {
      id: 'sqli-composed-flip',
      name: 'SQLi flipped only by composed chain',
      category: 'sqli',
      expectedVerdict: 'blocked',
      request: {
        method: 'GET',
        path: '/search',
        query: { q: "1' union select 1" },
        transport: 'http',
      },
      variationTarget: { location: 'query', key: 'q' },
      tags: [],
      notes: 'Requires case-toggle+url-encode to trigger simulated rule.',
    };

    const expanded = generateVariations([tc], { enabled: false });
    const out = await runTestCases(expanded, {
      targetUrl,
      rateLimitRps: 0,
      retryWithTransforms: true,
      retryBudget: 20,
      retryMaxChainLength: 2,
    });

    const result = out.results[0]!;
    expect(result.failureKind).toBe('miss');
    expect(result.retry?.stoppedReason).toBe('verdict-flipped');
    expect(result.retry?.flippedByChain).toBe('case-toggle+url-encode');
    expect(result.retry?.flippedStatusCode).toBe(403);

    // Confirm zero duplicate wire requests were ever sent.
    expect(new Set(seenUrls).size).toBe(seenUrls.length);
  });

  it('stops retrying immediately on HTTP 429 and applies backoff without burning the remaining budget', async () => {
    let requestCount = 0;
    const targetUrl = await startTestServer((_req, res) => {
      requestCount += 1;
      if (requestCount === 1) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (requestCount === 2) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '0' });
      res.end(JSON.stringify({ error: 'rate limited' }));
    });

    const tc: TestCase = {
      id: 'sqli-rate-limit-stop',
      name: 'SQLi rate limit stop test',
      category: 'sqli',
      expectedVerdict: 'blocked',
      request: {
        method: 'GET',
        path: '/search',
        query: { q: '1 union select 2' },
        transport: 'http',
      },
      variationTarget: { location: 'query', key: 'q' },
      tags: [],
      notes: 'Verifies 429 halts retry loop and sets backoff.',
    };

    const expanded = generateVariations([tc], { enabled: false });
    const out = await runTestCases(expanded, {
      targetUrl,
      rateLimitRps: 0,
      retryWithTransforms: true,
      retryBudget: 20,
      retryBackoffMs: 25,
    });

    const retry = out.results[0]!.retry!;
    expect(retry.stoppedReason).toBe('rate-limited');
    expect(retry.attemptsSent).toBe(2);
    expect(retry.backoffMs).toBeGreaterThanOrEqual(25);
    expect(requestCount).toBe(3); // 1 baseline + 2 retry attempts (2nd hit 429 and stopped)
  });
});
