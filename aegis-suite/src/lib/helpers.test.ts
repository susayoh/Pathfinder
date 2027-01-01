import test from 'node:test';
import assert from 'node:assert/strict';
import type { AegisLogEntry, ExecutedCaseResult, PathfinderReport } from '../../electron/types';
import {
  computeClientReportDiff,
  filterAegisLogs,
  formatDelta,
  formatDuration,
  formatHttpRequest,
  sortFindingsBySeverity,
} from './helpers';

function makeFinding(overrides: Partial<ExecutedCaseResult>): ExecutedCaseResult {
  return {
    id: 'case-1',
    baseCaseId: 'case-1',
    name: 'Test case',
    category: 'sqli',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Returned HTTP 200',
    statusCode: 200,
    latencyMs: 12,
    notes: 'Test note',
    tags: [],
    request: {
      method: 'GET',
      rawPath: '/search?q=test',
      headers: [{ name: 'User-Agent', value: 'Pathfinder' }],
      transport: 'http',
    },
    ...overrides,
  };
}

function makeReport(overrides: Partial<PathfinderReport>): PathfinderReport {
  return {
    schemaVersion: '1.1.0',
    schemaVersionNote: 'test',
    tool: 'pathfinder',
    generatedAt: '2027-01-01T00:00:00.000Z',
    target: 'http://127.0.0.1:8080',
    authorizedBy: 'loopback-default',
    dryRun: false,
    durationMs: 1000,
    summary: {
      totalCases: 10,
      totalAttacks: 8,
      attacksBlocked: 7,
      attacksMissed: 1,
      blockRate: 87.5,
      totalClean: 2,
      cleanAllowed: 2,
      falsePositives: 0,
      falsePositiveRate: 0,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 8, p95: 20, max: 35 },
      severityCounts: { critical: 0, high: 1, medium: 0, low: 0 },
    },
    byCategory: [
      {
        category: 'sqli',
        total: 8,
        expectedBlocked: 8,
        blocked: 7,
        missed: 1,
        expectedAllowed: 0,
        allowed: 0,
        falsePositives: 0,
        rateLimited: 0,
        errors: 0,
        unexpectedStatus: 0,
        blockRate: 87.5,
        allowRate: null,
      },
    ],
    misses: [],
    falsePositives: [],
    unexpectedStatuses: [],
    rateLimited: [],
    errors: [],
    results: [],
    ...overrides,
  };
}

test('sortFindingsBySeverity orders critical > high > medium > low then score', () => {
  const items = [
    makeFinding({ id: 'low-1', severity: { level: 'low', score: 15, reasons: [] } }),
    makeFinding({ id: 'crit-1', severity: { level: 'critical', score: 92, reasons: [] } }),
    makeFinding({ id: 'high-1', severity: { level: 'high', score: 70, reasons: [] } }),
    makeFinding({ id: 'high-2', severity: { level: 'high', score: 82, reasons: [] } }),
  ];
  const sorted = sortFindingsBySeverity(items);
  assert.deepEqual(
    sorted.map((x) => x.id),
    ['crit-1', 'high-2', 'high-1', 'low-1'],
  );
});

test('formatHttpRequest produces complete HTTP request with Host header and body', () => {
  const raw = formatHttpRequest(
    makeFinding({
      request: {
        method: 'POST',
        rawPath: '/api/login',
        headers: [{ name: 'Content-Type', value: 'application/json' }],
        body: '{"user":"admin"}',
        transport: 'http',
      },
    }),
    'http://127.0.0.1:8080',
  );
  assert.match(raw, /^POST \/api\/login HTTP\/1\.1/);
  assert.match(raw, /Host: 127\.0\.0\.1:8080/);
  assert.match(raw, /Content-Type: application\/json/);
  assert.match(raw, /\n\n\{"user":"admin"\}$/);
});

test('filterAegisLogs filters by decision and search query', () => {
  const logs: AegisLogEntry[] = [
    {
      id: '1',
      timestamp: '2027-01-01T00:00:00Z',
      method: 'GET',
      path: '/search?q=union+select',
      clientIp: '10.0.0.2',
      statusCode: 403,
      decision: 'blocked',
      category: 'sqli',
      latencyMs: 2,
    },
    {
      id: '2',
      timestamp: '2027-01-01T00:00:01Z',
      method: 'GET',
      path: '/docs/overview',
      clientIp: '10.0.0.5',
      statusCode: 200,
      decision: 'allowed',
      category: 'clean',
      latencyMs: 5,
    },
  ];
  assert.equal(filterAegisLogs(logs, 'blocked', '').length, 1);
  assert.equal(filterAegisLogs(logs, 'all', '10.0.0.5').length, 1);
  assert.equal(filterAegisLogs(logs, 'allowed', 'union').length, 0);
});

test('computeClientReportDiff tracks new and fixed misses and category deltas', () => {
  const previous = makeReport({
    summary: { ...makeReport({}).summary, blockRate: 75 },
    byCategory: [{ ...makeReport({}).byCategory[0]!, blockRate: 75, missed: 2 }],
    misses: [makeFinding({ id: 'm-old' }), makeFinding({ id: 'm-stay' })],
  });
  const current = makeReport({
    summary: { ...makeReport({}).summary, blockRate: 87.5 },
    byCategory: [{ ...makeReport({}).byCategory[0]!, blockRate: 87.5, missed: 1 }],
    misses: [makeFinding({ id: 'm-stay' }), makeFinding({ id: 'm-new' })],
  });
  const diff = computeClientReportDiff(current, previous);
  assert.equal(diff.overallBlockRateDelta, 12.5);
  assert.deepEqual(diff.newMisses.map((m) => m.id), ['m-new']);
  assert.deepEqual(diff.fixedMisses.map((m) => m.id), ['m-old']);
  assert.equal(diff.hasRegression, true);
});

test('formatDuration and formatDelta format edge cases cleanly', () => {
  assert.equal(formatDuration(45), '45s');
  assert.equal(formatDuration(125), '2m 5s');
  assert.equal(formatDuration(3665), '1h 1m 5s');
  assert.equal(formatDelta(2.4), '+2.4%');
  assert.equal(formatDelta(-1.2), '-1.2%');
  assert.equal(formatDelta(null), '0.0%');
});
