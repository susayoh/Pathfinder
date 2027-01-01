import test from 'node:test';
import assert from 'node:assert/strict';
import type { CorpusCase, ExecutedCaseResult, PathfinderReport, StreamedCaseItem } from '../../electron/types';
import {
  computeReportDiff,
  computeRunningStats,
  computeThroughputAndEta,
  filterCorpusCases,
  formatCorpusCaseRequest,
  formatEta,
  formatHttpRequest,
  isLoopbackTarget,
  parseTargetInput,
  sortFindingsBySeverity,
} from './helpers';

test('isLoopbackTarget classifies localhost vs external targets accurately', () => {
  assert.equal(isLoopbackTarget('http://127.0.0.1:8080').isLoopback, true);
  assert.equal(isLoopbackTarget('http://localhost:3000').isLoopback, true);
  assert.equal(isLoopbackTarget('http://[::1]:8080').isLoopback, true);
  assert.equal(isLoopbackTarget('https://staging.example.com').isLoopback, false);
  assert.equal(isLoopbackTarget('https://staging.example.com').valid, true);
  assert.equal(isLoopbackTarget('ftp://127.0.0.1').valid, false);
  assert.equal(isLoopbackTarget('not-a-url').valid, false);
});

test('parseTargetInput accepts exact hosts/IPs and URLs while rejecting wildcards and credentials', () => {
  assert.deepEqual(parseTargetInput('10.10.10.10'), { valid: true, isLoopback: false, host: '10.10.10.10' });
  assert.deepEqual(parseTargetInput('http://127.0.0.1:8080'), { valid: true, isLoopback: true, host: '127.0.0.1' });
  assert.deepEqual(parseTargetInput('staging.example.com:8443'), { valid: true, isLoopback: false, host: 'staging.example.com' });
  assert.equal(parseTargetInput('*.example.com').valid, false);
  assert.equal(parseTargetInput('http://user:pass@10.10.10.10').valid, false);
  assert.equal(parseTargetInput('').valid, false);
});

test('computeRunningStats calculates running block rate excluding clean cases', () => {
  const items: StreamedCaseItem[] = [
    { id: '1', name: 'a', category: 'sqli', variationLabel: 'Base', expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null, statusCode: 403, latencyMs: 5 },
    { id: '2', name: 'b', category: 'sqli', variationLabel: 'Base', expectedVerdict: 'blocked', actualOutcome: 'blocked', passed: true, failureKind: null, statusCode: 403, latencyMs: 4 },
    { id: '3', name: 'c', category: 'xss', variationLabel: 'Base', expectedVerdict: 'blocked', actualOutcome: 'allowed', passed: false, failureKind: 'miss', statusCode: 200, latencyMs: 7 },
    { id: '4', name: 'd', category: 'clean', variationLabel: 'Base', expectedVerdict: 'allowed', actualOutcome: 'blocked', passed: false, failureKind: 'false-positive', statusCode: 403, latencyMs: 3 },
  ];
  const stats = computeRunningStats(items);
  assert.equal(stats.attacksTotal, 3);
  assert.equal(stats.attacksBlocked, 2);
  assert.equal(stats.attacksMissed, 1);
  assert.equal(stats.falsePositives, 1);
  assert.equal(stats.runningBlockRate, 66.67);
});

test('sortFindingsBySeverity orders critical > high > medium > low', () => {
  const make = (id: string, level: 'critical' | 'high' | 'medium' | 'low', score: number): ExecutedCaseResult => ({
    id,
    baseCaseId: id,
    name: id,
    category: 'sqli',
    variationId: 'base',
    variationLabel: 'Base',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'miss',
    latencyMs: 5,
    notes: 'note',
    tags: [],
    request: { method: 'GET', rawPath: '/', headers: [], transport: 'http' },
    severity: { level, score, reasons: [] },
  });
  const sorted = sortFindingsBySeverity([make('l', 'low', 10), make('c', 'critical', 95), make('h1', 'high', 70), make('h2', 'high', 85)]);
  assert.deepEqual(sorted.map((x) => x.id), ['c', 'h2', 'h1', 'l']);
});

test('filterCorpusCases matches category, path, tags, and notes', () => {
  const cases: CorpusCase[] = [
    {
      id: 'sqli-001',
      name: 'UNION SELECT query',
      category: 'sqli',
      expectedVerdict: 'blocked',
      tags: ['union'],
      notes: 'Classic SQL injection signature',
      request: { method: 'GET', path: '/search', query: { q: '1 UNION SELECT 1' } },
      variationTarget: { location: 'query', key: 'q' },
    },
    {
      id: 'clean-001',
      name: 'Normal blog post',
      category: 'clean',
      expectedVerdict: 'allowed',
      tags: ['prose'],
      notes: 'Contains words select and from',
      request: { method: 'POST', path: '/comments', contentType: 'application/json', body: '{"text":"hello"}' },
    },
  ];
  assert.equal(filterCorpusCases(cases, 'sqli', '').length, 1);
  assert.equal(filterCorpusCases(cases, 'all', 'union').length, 1);
  assert.equal(filterCorpusCases(cases, 'all', 'select').length, 2);
  assert.match(formatCorpusCaseRequest(cases[0]!), /^GET \/search\?q=/);
});

test('formatHttpRequest and computeReportDiff produce accurate output', () => {
  const finding: ExecutedCaseResult = {
    id: 'm-new',
    baseCaseId: 'm-new',
    name: 'New miss',
    category: 'sqli',
    variationId: 'base',
    variationLabel: 'Base',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Returned 200',
    latencyMs: 10,
    notes: 'Test',
    tags: [],
    request: { method: 'POST', rawPath: '/api', headers: [{ name: 'Content-Type', value: 'application/json' }], body: '{"a":1}', transport: 'http' },
  };
  assert.match(formatHttpRequest(finding, 'http://127.0.0.1:8080'), /Host: 127\.0\.0\.1:8080/);

  const baseReport = (rate: number, misses: ExecutedCaseResult[]): PathfinderReport => ({
    schemaVersion: '1.1.0',
    schemaVersionNote: 'note',
    tool: 'pathfinder',
    generatedAt: '2027-01-01T00:00:00Z',
    target: 'http://127.0.0.1:8080',
    authorizedBy: 'loopback-default',
    dryRun: false,
    durationMs: 100,
    summary: {
      totalCases: 10,
      totalAttacks: 8,
      attacksBlocked: 7,
      attacksMissed: misses.length,
      blockRate: rate,
      totalClean: 2,
      cleanAllowed: 2,
      falsePositives: 0,
      falsePositiveRate: 0,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 5, p95: 10, max: 12 },
      severityCounts: { critical: 0, high: 1, medium: 0, low: 0 },
    },
    byCategory: [{ category: 'sqli', total: 8, expectedBlocked: 8, blocked: 7, missed: misses.length, expectedAllowed: 0, allowed: 0, falsePositives: 0, rateLimited: 0, errors: 0, unexpectedStatus: 0, blockRate: rate, allowRate: null }],
    misses,
    falsePositives: [],
    unexpectedStatuses: [],
    rateLimited: [],
    errors: [],
    results: [],
  });

  const diff = computeReportDiff(baseReport(90, [finding]), baseReport(95, []));
  assert.equal(diff.overallBlockRateDelta, -5);
  assert.equal(diff.hasRegression, true);
  assert.equal(diff.newMisses.length, 1);
});

test('computeThroughputAndEta and formatEta calculate live pace and ETA strings', () => {
  const start = 1000;
  const pace = computeThroughputAndEta(50, 200, start, start + 2000);
  assert.equal(pace.rps, 25);
  assert.equal(pace.etaMs, 6000);
  assert.equal(formatEta(pace.etaMs), '6s');
  assert.equal(formatEta(65_000), '1m 05s');
  assert.equal(formatEta(400), '<1s');
  assert.equal(formatEta(0), '0s');
  assert.equal(formatEta(null), '—');
});

