import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildMemoryContext,
  deleteTargetMemory,
  exportMemoryJson,
  getKnownActiveCaseIds,
  getPrioritizedSurfaceKeys,
  listTargetTimelines,
  loadTargetMemory,
  recordRunToMemory,
} from '../../src/memory/index.js';
import { buildReport } from '../../src/report/builder.js';
import type { ExecutedCaseResult, RunExecutionOutput } from '../../src/runner/runner.js';

const tempDirs: string[] = [];
function makeStorePath(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-memory-'));
  tempDirs.push(dir);
  return path.join(dir, 'memory.json');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeReport(opts: {
  target?: string;
  generatedAt: string;
  results: ExecutedCaseResult[];
  routes?: Array<{ method: 'GET' | 'POST'; path: string; params: string[]; status: 'tested' | 'partial' | 'untested' }>;
}) {
  const exec: RunExecutionOutput = {
    target: {
      url: new URL(opts.target ?? 'http://127.0.0.1:8080'),
      hostname: '127.0.0.1',
      port: 8080,
      scheme: 'http',
      isLoopback: true,
      authorizedBy: 'loopback-default',
    },
    dryRun: false,
    startedAt: opts.generatedAt,
    finishedAt: opts.generatedAt,
    durationMs: 500,
    results: opts.results,
  };
  const report = buildReport(exec);
  if (opts.routes) {
    report.coverageMatrix = {
      routesDiscovered: opts.routes.length,
      routesTested: opts.routes.filter((r) => r.status === 'tested').length,
      routesPartial: opts.routes.filter((r) => r.status === 'partial').length,
      routesUntested: opts.routes.filter((r) => r.status === 'untested').length,
      surfacesDiscovered: opts.routes.reduce((s, r) => s + r.params.length, 0),
      surfacesTested: 0,
      surfacesUntested: 0,
      coveragePercent: 100,
      routes: opts.routes.map((r) => ({
        method: r.method,
        path: r.path,
        paramsDiscovered: r.params,
        paramsTested: r.params,
        paramsUntested: [],
        status: r.status,
        casesExecuted: 1,
        categoriesTested: ['sqli'],
      })),
      untestedSurfaces: [],
    };
  }
  return report;
}

function makeCase(overrides: Partial<ExecutedCaseResult>): ExecutedCaseResult {
  return {
    id: 'sqli-1::identity',
    baseCaseId: 'sqli-1',
    name: 'SQLi test',
    category: 'sqli',
    variationId: 'identity',
    variationLabel: 'Identity',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Returned 200',
    statusCode: 200,
    latencyMs: 10,
    notes: '',
    tags: [],
    request: {
      method: 'GET',
      rawPath: '/search?q=test',
      headers: [],
      transport: 'http',
    },
    ...overrides,
  };
}

describe('persistent target memory', () => {
  it('persists runs, transitions active findings to resolved, and detects changed surfaces', () => {
    const storePath = makeStorePath();

    const first = makeReport({
      generatedAt: '2027-01-01T10:00:00.000Z',
      results: [makeCase({})],
      routes: [{ method: 'GET', path: '/search', params: ['q'], status: 'tested' }],
    });
    const rec1 = recordRunToMemory(first, { storePath });
    expect(rec1.summary.previousRuns).toBe(0);
    expect(rec1.summary.knownActiveFindings).toBe(1);
    expect(rec1.summary.changedSurfaces).toBe(1);

    const loaded1 = loadTargetMemory('http://127.0.0.1:8080', { storePath });
    expect(loaded1?.runCount).toBe(1);
    expect([...getKnownActiveCaseIds(loaded1)]).toEqual(['sqli-1']);

    // Second run resolves sqli-1 and adds a new parameter to /search
    const second = makeReport({
      generatedAt: '2027-01-01T11:00:00.000Z',
      results: [
        makeCase({
          actualOutcome: 'blocked',
          passed: true,
          failureKind: null,
          statusCode: 403,
        }),
      ],
      routes: [{ method: 'GET', path: '/search', params: ['q', 'sort'], status: 'tested' }],
    });
    const rec2 = recordRunToMemory(second, { storePath });
    expect(rec2.summary.previousRuns).toBe(1);
    expect(rec2.summary.knownActiveFindings).toBe(0);
    expect(rec2.summary.resolvedFindings).toBe(1);
    expect(rec2.summary.changedSurfaces).toBe(1);

    const loaded2 = loadTargetMemory('http://127.0.0.1:8080', { storePath });
    expect(getKnownActiveCaseIds(loaded2).size).toBe(0);
    expect(getPrioritizedSurfaceKeys(loaded2)).toContain('GET /search');

    const ctx = buildMemoryContext(loaded2);
    expect(ctx?.previousRuns).toBe(2);
    expect(ctx?.resolvedFindings).toHaveLength(1);
    expect(ctx?.changedRoutes[0]).toContain('sort');
  });

  it('supports listing, exporting, and deleting target timelines', () => {
    const storePath = makeStorePath();
    recordRunToMemory(
      makeReport({ target: 'http://127.0.0.1:8080', generatedAt: '2027-01-01T09:00:00.000Z', results: [] }),
      { storePath },
    );
    recordRunToMemory(
      makeReport({ target: 'http://127.0.0.1:9090', generatedAt: '2027-01-01T12:00:00.000Z', results: [] }),
      { storePath },
    );

    const timelines = listTargetTimelines({ storePath });
    expect(timelines.map((t) => t.target)).toEqual([
      'http://127.0.0.1:9090',
      'http://127.0.0.1:8080',
    ]);

    const exported = JSON.parse(exportMemoryJson({ storePath })) as { targets: Record<string, unknown> };
    expect(Object.keys(exported.targets)).toHaveLength(2);

    deleteTargetMemory('http://127.0.0.1:8080', { storePath });
    expect(listTargetTimelines({ storePath })).toHaveLength(1);
  });
});
