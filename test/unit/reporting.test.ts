import { describe, expect, it } from 'vitest';
import { buildReport, diffReports, evaluateCiGate, renderMarkdownReport } from '../../src/report/index.js';
import type { ExecutedCaseResult, RunExecutionOutput } from '../../src/runner/runner.js';

function makeResult(overrides: Partial<ExecutedCaseResult>): ExecutedCaseResult {
  return {
    id: 'sqli-1::identity',
    baseCaseId: 'sqli-1',
    name: 'SQLi case',
    category: 'sqli',
    variationId: 'identity',
    variationLabel: 'Identity',
    expectedVerdict: 'blocked',
    actualOutcome: 'blocked',
    passed: true,
    failureKind: null,
    reason: 'Blocked with HTTP 403',
    statusCode: 403,
    latencyMs: 5,
    notes: 'Validates SQLi rule.',
    tags: [],
    request: {
      method: 'GET',
      rawPath: '/api/search?q=%27%20OR%201=1',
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

describe('reporting, regression diff, and CI gate', () => {
  it('aggregates metrics, diffs baseline regressions, and renders exact requests in Markdown', () => {
    const baseline = buildReport(
      makeExec([
        makeResult({ id: 'sqli-1::identity', baseCaseId: 'sqli-1', actualOutcome: 'blocked', statusCode: 403 }),
        makeResult({ id: 'xss-1::identity', baseCaseId: 'xss-1', category: 'xss', actualOutcome: 'allowed', passed: false, failureKind: 'miss', statusCode: 200 }),
        makeResult({ id: 'clean-1::identity', baseCaseId: 'clean-1', category: 'clean', expectedVerdict: 'allowed', actualOutcome: 'allowed', statusCode: 200 }),
      ]),
    );

    const current = buildReport(
      makeExec([
        makeResult({ id: 'sqli-1::identity', baseCaseId: 'sqli-1', actualOutcome: 'allowed', passed: false, failureKind: 'miss', statusCode: 200 }),
        makeResult({ id: 'xss-1::identity', baseCaseId: 'xss-1', category: 'xss', actualOutcome: 'blocked', statusCode: 403 }),
        makeResult({ id: 'clean-1::identity', baseCaseId: 'clean-1', category: 'clean', expectedVerdict: 'allowed', actualOutcome: 'blocked', passed: false, failureKind: 'false-positive', statusCode: 403 }),
      ]),
    );

    const diff = diffReports(current, baseline);
    expect(diff.newMisses.map((m) => m.id)).toEqual(['sqli-1::identity']);
    expect(diff.fixedMisses.map((m) => m.id)).toEqual(['xss-1::identity']);
    expect(diff.newFalsePositives.map((f) => f.id)).toEqual(['clean-1::identity']);
    expect(diff.hasRegression).toBe(true);
    current.diff = diff;

    const md = renderMarkdownReport(current);
    expect(md).toContain('## Regression Diff vs Baseline');
    expect(md).toContain('New Misses (Regression)');
    expect(md).toContain('New False Positives (Regression)');
    expect(md).toContain('GET /api/search?q=%27%20OR%201=1 HTTP/1.1');

    const gate = evaluateCiGate(current, { minBlockRate: 100, maxFalsePositives: 0 });
    expect(gate.passed).toBe(false);
    expect(gate.failures.length).toBeGreaterThanOrEqual(3);
  });

  it('passes CI gate when block rate meets threshold and zero false positives/errors occur', () => {
    const cleanRun = buildReport(
      makeExec([
        makeResult({ id: 'sqli-1::identity', statusCode: 403 }),
        makeResult({ id: 'clean-1::identity', category: 'clean', expectedVerdict: 'allowed', actualOutcome: 'allowed', statusCode: 200 }),
      ]),
    );
    expect(evaluateCiGate(cleanRun, { minBlockRate: 100, maxFalsePositives: 0 }).passed).toBe(true);
  });
});
