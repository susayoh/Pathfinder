import { describe, expect, it } from 'vitest';
import type { TestCase } from '../../src/corpus/schema.js';
import { buildReport, renderMarkdownReport } from '../../src/report/index.js';
import { AsyncRateLimiter } from '../../src/runner/rate-limiter.js';
import { isRateLimitOrBanResponse, type ExecutedCaseResult, type RunExecutionOutput } from '../../src/runner/runner.js';
import {
  DEFAULT_RETRY_BUDGET,
  generateRetryCandidates,
  generateTransformChains,
  requestFingerprint,
  serializeBaseRequest,
} from '../../src/variations/index.js';

const sqliCase: TestCase = {
  id: 'sqli-retry-sample',
  name: 'SQLi retry sample',
  category: 'sqli',
  expectedVerdict: 'blocked',
  request: {
    method: 'GET',
    path: '/api/search',
    query: { q: '1 union select 1,2', page: '1' },
    transport: 'http',
  },
  variationTarget: { location: 'query', key: 'q' },
  tags: [],
  notes: 'Unit test sample for retry chain generation.',
};

const headerCase: TestCase = {
  id: 'header-retry-sample',
  name: 'Header retry sample',
  category: 'sensitive-file-probes',
  expectedVerdict: 'blocked',
  request: {
    method: 'GET',
    path: '/',
    headers: { 'User-Agent': 'sqlmap/1.8' },
    transport: 'http',
  },
  variationTarget: { location: 'header', key: 'User-Agent' },
  tags: [],
  notes: 'Header target excludes unicode and whitespace transforms.',
};

describe('transform retry chains', () => {
  it('generates chains in increasing length order without reusing transforms in a chain', () => {
    const chains = generateTransformChains(sqliCase, { maxChainLength: 3 });
    expect(chains.length).toBeGreaterThan(20);

    // Lengths are monotonically non-decreasing (1, then 2, then 3).
    for (let i = 1; i < chains.length; i += 1) {
      expect(chains[i]!.length).toBeGreaterThanOrEqual(chains[i - 1]!.length);
    }

    // No duplicate transform ID inside a single chain and no redundant url-encode -> double-url-encode pair.
    for (const chain of chains) {
      const parts = chain.id.split('+');
      expect(new Set(parts).size).toBe(parts.length);
      expect(chain.id).not.toContain('url-encode+double-url-encode');
    }

    // Prioritized composed defaults appear right at the start of the length-2 tier.
    const firstLen2 = chains.find((c) => c.length === 2);
    expect(firstLen2?.id).toBe('case-toggle+url-encode');
  });

  it('respects excludedLocations, exclude policies, and variations.enabled=false', () => {
    const headerChains = generateTransformChains(headerCase, { maxChainLength: 2 });
    for (const chain of headerChains) {
      expect(chain.id).not.toContain('unicode-fullwidth');
      expect(chain.id).not.toContain('unicode-zero-width');
      expect(chain.id).not.toContain('whitespace-alt');
      expect(chain.id).not.toContain('html-entity-hex');
    }

    const excludedCase: TestCase = {
      ...sqliCase,
      variations: { enabled: true, exclude: ['case-toggle', 'double-url-encode'] },
    };
    const filtered = generateTransformChains(excludedCase, { maxChainLength: 2 });
    for (const chain of filtered) {
      expect(chain.id).not.toContain('case-toggle');
      expect(chain.id).not.toContain('double-url-encode');
    }

    const disabledCase: TestCase = {
      ...sqliCase,
      variations: { enabled: false },
    };
    expect(generateTransformChains(disabledCase)).toEqual([]);
  });

  it('enforces default and custom retry budgets and deduplicates identical wire requests', () => {
    const defaultPlan = generateRetryCandidates(sqliCase);
    expect(defaultPlan.candidates).toHaveLength(DEFAULT_RETRY_BUDGET);

    const cappedPlan = generateRetryCandidates(sqliCase, { budget: 7 });
    expect(cappedPlan.candidates).toHaveLength(7);

    expect(generateRetryCandidates(sqliCase, { budget: 0 }).candidates).toEqual([]);

    // All emitted candidates have unique wire fingerprints and differ from baseline.
    const baseFp = requestFingerprint(serializeBaseRequest(sqliCase));
    const seen = new Set<string>([baseFp]);
    for (const c of defaultPlan.candidates) {
      expect(seen.has(c.fingerprint)).toBe(false);
      seen.add(c.fingerprint);
    }

    // Passing pre-seen fingerprints skips them without consuming budget.
    const numericCase: TestCase = {
      id: 'clean-numeric',
      name: 'Numeric value where case-toggle is a no-op',
      category: 'clean',
      expectedVerdict: 'allowed',
      request: { method: 'GET', path: '/api/item', query: { id: '12345' }, transport: 'http' },
      variationTarget: { location: 'query', key: 'id' },
      tags: [],
      notes: 'Produces duplicate wire requests across case/encoding transforms.',
    };
    const dedupPlan = generateRetryCandidates(numericCase, { budget: 5, maxChainLength: 2 });
    expect(dedupPlan.dedupedCount).toBeGreaterThan(0);
    const dedupFps = new Set(dedupPlan.candidates.map((c) => c.fingerprint));
    expect(dedupFps.size).toBe(dedupPlan.candidates.length);
  });

  it('detects HTTP 429 and explicit WAF ban responses without flagging normal 403 blocks', () => {
    expect(isRateLimitOrBanResponse({ statusCode: 429, headers: {}, bodyPreview: '' })).toBe(true);
    expect(
      isRateLimitOrBanResponse({ statusCode: 403, headers: { 'retry-after': '10' }, bodyPreview: '' }),
    ).toBe(true);
    expect(
      isRateLimitOrBanResponse({ statusCode: 403, headers: {}, bodyPreview: 'IP temporarily banned' }),
    ).toBe(true);
    expect(
      isRateLimitOrBanResponse({ statusCode: 403, headers: {}, bodyPreview: '{"blocked":true,"status":403}' }),
    ).toBe(false);
    expect(isRateLimitOrBanResponse({ statusCode: 200, headers: {}, bodyPreview: 'ok' })).toBe(false);
  });

  it('delays subsequent rate-limiter slots when backoff() is invoked', async () => {
    const limiter = new AsyncRateLimiter(0);
    limiter.backoff(80);
    const start = Date.now();
    await limiter.acquire();
    expect(Date.now() - start).toBeGreaterThanOrEqual(65);
  });

  it('aggregates retry summary and highlights flipped transform chains in Markdown reports', () => {
    const baseResult: ExecutedCaseResult = {
      id: 'sqli-1::identity',
      baseCaseId: 'sqli-1',
      name: 'SQLi miss flipped on retry',
      category: 'sqli',
      variationId: 'identity',
      variationLabel: 'Identity',
      expectedVerdict: 'blocked',
      actualOutcome: 'allowed',
      passed: false,
      failureKind: 'miss',
      reason: 'WAF missed request: origin responded with HTTP 200',
      statusCode: 200,
      latencyMs: 3,
      notes: 'Verifies retry reporting.',
      tags: [],
      request: {
        method: 'GET',
        rawPath: '/api/search?q=1%20union%20select',
        headers: [{ name: 'Host', value: '127.0.0.1:8080' }],
        transport: 'http',
      },
      retry: {
        enabled: true,
        budget: 20,
        attemptsSent: 2,
        dedupedCandidates: 1,
        stoppedReason: 'verdict-flipped',
        flippedByChain: 'case-toggle+url-encode',
        flippedStatusCode: 403,
        flippedOutcome: 'blocked',
        attempts: [
          {
            chainId: 'url-encode',
            chainLabel: 'URL Encoding',
            chainLength: 1,
            actualOutcome: 'allowed',
            passed: false,
            failureKind: 'miss',
            statusCode: 200,
            latencyMs: 2,
            reason: 'WAF missed request: origin responded with HTTP 200',
            verdictFlipped: false,
            request: {
              method: 'GET',
              rawPath: '/api/search?q=1%20union%20select',
              headers: [{ name: 'Host', value: '127.0.0.1:8080' }],
              transport: 'http',
            },
          },
          {
            chainId: 'case-toggle+url-encode',
            chainLabel: 'Alternating Case -> URL Encoding',
            chainLength: 2,
            actualOutcome: 'blocked',
            passed: true,
            failureKind: null,
            statusCode: 403,
            latencyMs: 3,
            reason: 'Blocked with HTTP 403',
            verdictFlipped: true,
            request: {
              method: 'GET',
              rawPath: '/api/search?q=1%20UnIoN%20SeLeCt',
              headers: [{ name: 'Host', value: '127.0.0.1:8080' }],
              transport: 'http',
            },
          },
        ],
      },
    };

    const exec: RunExecutionOutput = {
      target: {
        url: new URL('http://127.0.0.1:8080'),
        hostname: '127.0.0.1',
        port: 8080,
        scheme: 'http',
        isLoopback: true,
        authorizedBy: 'loopback-default',
      },
      dryRun: false,
      startedAt: '2027-01-01T00:00:00Z',
      finishedAt: '2027-01-01T00:00:01Z',
      durationMs: 1000,
      results: [baseResult],
    };

    const report = buildReport(exec);
    expect(report.retrySummary).toEqual({
      casesRetried: 1,
      verdictsFlipped: 1,
      totalAttempts: 2,
      totalDeduped: 1,
      stoppedForRateLimit: 0,
      flippedCases: [
        {
          id: 'sqli-1::identity',
          baseCaseId: 'sqli-1',
          category: 'sqli',
          initialOutcome: 'allowed',
          flippedOutcome: 'blocked',
          flippedByChain: 'case-toggle+url-encode',
          flippedStatusCode: 403,
          attemptsSent: 2,
        },
      ],
    });

    const md = renderMarkdownReport(report);
    expect(md).toContain('## Transform Retry Analysis');
    expect(md).toContain('### Transform Chains That Flipped Verdicts');
    expect(md).toContain('**`case-toggle+url-encode`**');
    expect(md).toContain('| 2 | `case-toggle+url-encode` | 2 | 403 | `blocked` | **YES** |');

    // Without retry metadata, retrySummary stays undefined.
    const noRetryReport = buildReport({ ...exec, results: [{ ...baseResult, retry: undefined }] });
    expect(noRetryReport.retrySummary).toBeUndefined();
    expect(renderMarkdownReport(noRetryReport)).not.toContain('## Transform Retry Analysis');
  });
});
