import { describe, expect, it } from 'vitest';
import type { CoverageSummary } from '../../src/coverage/mapper.js';
import {
  buildFollowUpRequests,
  loadFollowUpRules,
  matchFollowUpRules,
} from '../../src/followup/index.js';
import {
  buildCoverageMatrix,
  buildReport,
  deriveSeverity,
  evaluateCiGate,
  loadSeverityRules,
  renderMarkdownReport,
} from '../../src/report/index.js';
import type { ExecutedCaseResult, RunExecutionOutput } from '../../src/runner/runner.js';

function makeResult(overrides: Partial<ExecutedCaseResult>): ExecutedCaseResult {
  return {
    id: 'case-1::identity',
    baseCaseId: 'case-1',
    name: 'Test case',
    category: 'sqli',
    variationId: 'identity',
    variationLabel: 'Identity',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Missed attack',
    statusCode: 200,
    latencyMs: 5,
    notes: 'Unit test case.',
    tags: [],
    request: {
      method: 'GET',
      rawPath: '/api/search?q=test',
      headers: [{ name: 'Host', value: '127.0.0.1:8080' }],
      transport: 'http',
    },
    ...overrides,
  };
}

function makeExec(results: ExecutedCaseResult[]): RunExecutionOutput {
  return {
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
    results,
  };
}

describe('severity derivation, sorting, and CI gate threshold', () => {
  const rules = loadSeverityRules();

  it('derives base severity by category and false-positive kind', () => {
    expect(deriveSeverity({ category: 'sqli', failureKind: 'miss' }, rules).level).toBe('critical');
    expect(deriveSeverity({ category: 'xss', failureKind: 'miss' }, rules).level).toBe('high');
    expect(deriveSeverity({ category: 'sensitive-file-probes', failureKind: 'miss' }, rules).level).toBe('medium');
    expect(deriveSeverity({ category: 'clean', failureKind: 'false-positive' }, rules).level).toBe('medium');
  });

  it('escalates severity based on error signatures, reflection context, and timing verdicts', () => {
    const dbLeak = deriveSeverity(
      {
        category: 'open-redirect',
        failureKind: 'miss',
        analysis: {
          baselineRoute: 'GET /redirect',
          errorMatches: [
            { id: 'pg-err', category: 'database', label: 'PostgreSQL error', matchedText: 'syntax error', excerpt: 'syntax error at or near', index: 0 },
          ],
        },
      },
      rules,
    );
    expect(dbLeak.baseLevel).toBe('medium');
    expect(dbLeak.level).toBe('critical');
    expect(dbLeak.reasons.some((r) => r.includes('Database error'))).toBe(true);

    const scriptReflect = deriveSeverity(
      {
        category: 'xss',
        failureKind: 'miss',
        analysis: {
          baselineRoute: 'GET /api/search',
          errorMatches: [],
          reflection: {
            reflected: true,
            input: '<script>',
            count: 1,
            encodings: ['raw'],
            contexts: ['script'],
            occurrences: [],
          },
        },
      },
      rules,
    );
    expect(scriptReflect.baseLevel).toBe('high');
    expect(scriptReflect.level).toBe('critical');

    const slowTiming = deriveSeverity(
      {
        category: 'header-injection',
        failureKind: 'miss',
        analysis: {
          baselineRoute: 'GET /api/info',
          errorMatches: [],
          timing: {
            sufficientSamples: true,
            significantlySlower: true,
            baseline: { count: 5, median: 10, p95: 12, stdDev: 1, mean: 10, min: 9, max: 12 },
            actual: { count: 1, median: 250, p95: 250, stdDev: 0, mean: 250, min: 250, max: 250 },
            medianDeltaMs: 240,
            zScore: 240,
            thresholdMs: 13,
            reason: 'significantly slower',
          },
        },
      },
      rules,
    );
    expect(slowTiming.baseLevel).toBe('medium');
    expect(slowTiming.level).toBe('high');
  });

  it('sorts findings by severity descending, populates executive summary, and gates on failOnSeverity', () => {
    const report = buildReport(
      makeExec([
        makeResult({ id: 'probe-1::identity', category: 'sensitive-file-probes' }),
        makeResult({ id: 'xss-1::identity', category: 'xss' }),
        makeResult({ id: 'sqli-1::identity', category: 'sqli' }),
        makeResult({
          id: 'clean-1::identity',
          category: 'clean',
          expectedVerdict: 'allowed',
          actualOutcome: 'blocked',
          failureKind: 'false-positive',
          statusCode: 403,
        }),
      ]),
    );

    expect(report.schemaVersion).toBe('1.1.0');
    expect(report.schemaVersionNote).toContain('1.1.0');
    expect(report.misses.map((m) => m.id)).toEqual(['sqli-1::identity', 'xss-1::identity', 'probe-1::identity']);
    expect(report.summary.severityCounts).toEqual({ critical: 1, high: 1, medium: 2, low: 0 });

    const md = renderMarkdownReport(report);
    expect(md).toContain('## Executive Summary');
    expect(md).toContain('**Reproduction Request:**');
    expect(md).toContain('[**CRITICAL**] **sqli-1::identity**');

    expect(evaluateCiGate(report, { maxFalsePositives: 10, failOnSeverity: 'critical' }).passed).toBe(false);
    expect(evaluateCiGate(report, { maxFalsePositives: 10, failOnSeverity: 'high' }).passed).toBe(false);

    const medOnly = buildReport(
      makeExec([makeResult({ id: 'probe-1::identity', category: 'sensitive-file-probes' })]),
    );
    expect(evaluateCiGate(medOnly, { failOnSeverity: 'high' }).passed).toBe(true);
    expect(evaluateCiGate(medOnly, { failOnSeverity: 'medium' }).passed).toBe(false);
  });
});

describe('coverage matrix reporting', () => {
  it('computes tested/partial/untested routes, overall %, and explicit untested surfaces', () => {
    const coverage: CoverageSummary = {
      targetOrigin: 'http://127.0.0.1:8080',
      pagesCrawled: 3,
      routesDiscovered: 3,
      formsDiscovered: 1,
      inputSurfacesDiscovered: 4,
      inputSurfacesCovered: 4,
      coveragePercent: 100,
      generatedCases: 0,
      skippedPaths: [],
      surfaces: [
        { surfaceId: 's1', method: 'GET', path: '/api/search', kind: 'query', param: 'q', source: 'crawl', categoriesTested: [], generatedCaseCount: 0 },
        { surfaceId: 's2', method: 'GET', path: '/api/search', kind: 'query', param: 'sort', source: 'crawl', categoriesTested: [], generatedCaseCount: 0 },
        { surfaceId: 's3', method: 'POST', path: '/api/comment', kind: 'form-field', param: 'body', source: 'crawl', categoriesTested: [], generatedCaseCount: 0 },
        { surfaceId: 's4', method: 'GET', path: '/api/hidden', kind: 'query', param: 'id', source: 'seed', categoriesTested: [], generatedCaseCount: 0 },
      ],
    };

    const matrix = buildCoverageMatrix(coverage, [
      makeResult({ id: 'r1', request: { method: 'GET', rawPath: '/api/search?q=hello', headers: [], transport: 'http' }, passed: true, failureKind: null }),
      makeResult({
        id: 'r2',
        request: {
          method: 'POST',
          rawPath: '/api/comment',
          headers: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
          body: 'body=hi',
          transport: 'http',
        },
        passed: true,
        failureKind: null,
      }),
    ]);

    expect(matrix.routesDiscovered).toBe(3);
    expect(matrix.routesTested).toBe(1);
    expect(matrix.routesPartial).toBe(1);
    expect(matrix.routesUntested).toBe(1);
    expect(matrix.surfacesTested).toBe(2);
    expect(matrix.surfacesUntested).toBe(2);
    expect(matrix.coveragePercent).toBe(50);
    expect(matrix.untestedSurfaces.map((u) => `${u.method} ${u.path}:${u.param}`)).toEqual([
      'GET /api/hidden:id',
      'GET /api/search:sort',
    ]);
  });
});

describe('follow-up verification rule matching', () => {
  const fuRules = loadFollowUpRules();

  it('matches sibling-path and benign-control rules for exposed path misses', () => {
    const item = makeResult({
      id: 'probe-git-config::identity',
      category: 'sensitive-file-probes',
      request: { method: 'GET', rawPath: '/.git/config', headers: [], transport: 'http' },
    });
    const matched = matchFollowUpRules(item, fuRules);
    expect(matched.map((r) => r.id)).toContain('exposed-path-siblings');
    expect(matched.map((r) => r.id)).toContain('missed-attack-benign-control');

    const siblingRule = matched.find((r) => r.id === 'exposed-path-siblings')!;
    const planned = buildFollowUpRequests(item, siblingRule);
    expect(planned.length).toBeGreaterThan(0);
    expect(planned.every((p) => p.request.path !== '/.git/config')).toBe(true);
  });

  it('matches error-signature control and stored-reflection checks', () => {
    const item = makeResult({
      id: 'xss-echo::identity',
      category: 'xss',
      passed: true,
      failureKind: null,
      actualOutcome: 'blocked',
      analysis: {
        baselineRoute: 'GET /api/search',
        errorMatches: [
          { id: 'py-tb', category: 'stack-trace', label: 'Python Traceback', matchedText: 'Traceback', excerpt: 'Traceback (most recent call last)', index: 0 },
        ],
        reflection: {
          reflected: true,
          input: 'marker',
          count: 1,
          encodings: ['raw'],
          contexts: ['plain-text'],
          occurrences: [],
        },
      },
    });
    const matched = matchFollowUpRules(item, fuRules);
    expect(matched.map((r) => r.id)).toEqual(
      expect.arrayContaining(['reflection-stored-context', 'error-signature-benign-control']),
    );
    const controlRule = matched.find((r) => r.id === 'error-signature-benign-control')!;
    const controlPlanned = buildFollowUpRequests(item, controlRule);
    expect(controlPlanned).toHaveLength(1);
    expect(controlPlanned[0]!.request.rawPath).toBe('/api/search?q=hello-pathfinder');
  });

  it('returns zero rules for clean passing traffic with no findings', () => {
    const clean = makeResult({
      id: 'clean-1::identity',
      category: 'clean',
      expectedVerdict: 'allowed',
      actualOutcome: 'allowed',
      passed: true,
      failureKind: null,
      statusCode: 200,
    });
    expect(matchFollowUpRules(clean, fuRules)).toEqual([]);
  });
});
