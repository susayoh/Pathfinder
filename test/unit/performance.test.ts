import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeAdaptiveConnectTimeout,
  orderCasesByCategoryPriority,
  partitionPortsTwoPhase,
  planCorpusFromRecon,
  runRecon,
  runReconTwoPhase,
  TOP_100_PORTS,
  type ReconReport,
} from '../../src/recon/index.js';
import {
  defaultExecutionConfigForMode,
  HostRateLimiter,
  runTestCases,
  type PathfinderEvent,
} from '../../src/runner/index.js';
import { startMockWaf } from '../../src/selftest/mock-waf.js';
import type { ExpandedTestCase } from '../../src/variations/generator.js';

function makeExpandedCase(id: string, path: string, category: ExpandedTestCase['baseCase']['category'] = 'clean'): ExpandedTestCase {
  return {
    id,
    variationId: 'base',
    variationLabel: 'Base',
    baseCase: {
      id,
      name: `Case ${id}`,
      category,
      expectedVerdict: 'allowed',
      tags: [],
      notes: 'perf test',
      request: {
        method: 'GET',
        path,
        transport: 'http',
      },
      variations: { enabled: false },
    },
    request: {
      method: 'GET',
      path,
      rawQuery: '',
      rawPath: path,
      headers: [],
      transport: 'http',
    },
  };
}

function makeStubRecon(overrides: Partial<ReconReport> = {}): ReconReport {
  return {
    schemaVersion: '1.0.0',
    tool: 'pathfinder-recon',
    generatedAt: '2027-01-01T00:00:00.000Z',
    target: '127.0.0.1',
    host: '127.0.0.1',
    isLoopback: true,
    authorizedBy: 'loopback-default',
    preset: 'top-100',
    durationMs: 120,
    portsScanned: 100,
    openPorts: [],
    closedCount: 100,
    filteredCount: 0,
    services: [],
    httpUrls: [],
    exposures: [],
    excludedChecks: ['default-credentials', 'smb-share-enumeration'],
    summary: {
      openCount: 0,
      closedCount: 100,
      filteredCount: 0,
      servicesIdentified: 0,
      httpServices: 0,
      exposuresCount: 0,
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    },
    ...overrides,
  };
}

describe('Execution speed optimizations', () => {
  const servers: net.Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop()!;
      await new Promise<void>((res) => s.close(() => res()));
    }
  });

  it('uses aggressive defaults for lab mode and conservative defaults for local/owned', () => {
    const lab = defaultExecutionConfigForMode('lab');
    const local = defaultExecutionConfigForMode('local');
    const owned = defaultExecutionConfigForMode('owned');

    expect(lab.concurrency).toBe(32);
    expect(lab.rateLimitRps).toBe(150);
    expect(local.concurrency).toBe(4);
    expect(local.rateLimitRps).toBe(25);
    expect(owned.concurrency).toBe(4);
    expect(owned.rateLimitRps).toBe(25);
    expect(lab.reconFilteredTimeoutMs).toBeLessThan(local.reconFilteredTimeoutMs);
  });

  it('partitions ports into top-100 fast pass and disjoint remainder', () => {
    const mixed = [22, 80, 443, 12345, 54321, 80, 8080, 65000];
    const plan = partitionPortsTwoPhase(mixed);
    expect(plan.fastPorts).toEqual([22, 80, 443, 8080]);
    expect(plan.remainingPorts).toEqual([12345, 54321, 65000]);
    for (const p of plan.fastPorts) {
      expect(TOP_100_PORTS.includes(p)).toBe(true);
    }

    // Small custom list with no top-100 ports executes directly in phase 1
    const small = partitionPortsTwoPhase([41234, 41235]);
    expect(small.fastPorts).toEqual([41234, 41235]);
    expect(small.remainingPorts).toEqual([]);
  });

  it('shortens connect timeout adaptively when filtered probes dominate', () => {
    expect(
      computeAdaptiveConnectTimeout({
        baseTimeoutMs: 800,
        filteredTimeoutMs: 250,
        observedCompleted: 2,
        observedFiltered: 2,
        observedOpen: 0,
      }),
    ).toBe(800);

    expect(
      computeAdaptiveConnectTimeout({
        baseTimeoutMs: 800,
        filteredTimeoutMs: 250,
        observedCompleted: 20,
        observedFiltered: 16,
        observedOpen: 0,
      }),
    ).toBe(250);

    expect(
      computeAdaptiveConnectTimeout({
        baseTimeoutMs: 800,
        filteredTimeoutMs: 250,
        observedCompleted: 20,
        observedFiltered: 10,
        observedOpen: 5,
      }),
    ).toBeLessThan(800);
  });

  it('grabs banners in parallel across open TCP services', async () => {
    const ports: number[] = [];
    for (let i = 0; i < 6; i++) {
      const s = net.createServer((sock) => {
        sock.on('error', () => {});
        setTimeout(() => {
          if (!sock.destroyed) {
            sock.write(`SSH-2.0-OpenSSH_9.6p1 mock-${i}\r\n`);
            sock.end();
          }
        }, 150);
      });
      await new Promise<void>((res) => s.listen(0, '127.0.0.1', () => res()));
      servers.push(s);
      ports.push((s.address() as net.AddressInfo).port);
    }

    const t0 = performance.now();
    const report = await runRecon({
      target: '127.0.0.1',
      ports: ports.join(','),
      timeoutMs: 400,
      bannerConcurrency: 8,
      serviceChecks: false,
      tlsCheck: false,
      dnsCheck: false,
    });
    const elapsed = performance.now() - t0;

    expect(report.openPorts.length).toBe(6);
    expect(report.services.length).toBe(6);
    // Sequential would take ~900ms+; parallel banner grabbing finishes well below 650ms.
    expect(elapsed).toBeLessThan(650);
  });

  it('emits recon:phase events for fast and remainder passes in runReconTwoPhase', async () => {
    const s = net.createServer((sock) => {
      sock.on('error', () => {});
      sock.write('SSH-2.0-OpenSSH_9.0\r\n');
      sock.end();
    });
    await new Promise<void>((res) => s.listen(0, '127.0.0.1', () => res()));
    servers.push(s);
    const customPort = (s.address() as net.AddressInfo).port;

    const events: PathfinderEvent[] = [];
    const handle = await runReconTwoPhase({
      target: '127.0.0.1',
      ports: `22,${customPort}`,
      timeoutMs: 250,
      serviceChecks: false,
      onEvent: (ev) => events.push(ev),
    });
    expect(handle.phase1.portsScanned).toBe(1);
    const full = await handle.complete;
    expect(full.portsScanned).toBe(2);
    const phases = events.filter((e) => e.type === 'recon:phase').map((e) => (e.type === 'recon:phase' ? e.phase : ''));
    expect(phases).toContain('fast');
    expect(phases).toContain('remainder');
  });

  it('isolates rate limiting and backoff per host', async () => {
    const limiter = new HostRateLimiter(10);
    // Back off host-a by 400ms; host-b must not be blocked.
    limiter.backoff('host-a.local', 400);

    const tB = performance.now();
    await limiter.acquire('host-b.local');
    const hostBElapsed = performance.now() - tB;

    expect(hostBElapsed).toBeLessThan(150);
    expect(limiter.trackedHostCount).toBe(2);
  });

  it('skips web corpus planning when recon finds no HTTP service and prioritizes by stack when HTTP exists', () => {
    const cats = ['xss', 'sqli', 'nosql-injection', 'ssti', 'command-injection', 'header-injection', 'sensitive-file-probes', 'clean'] as const;

    const noHttp = makeStubRecon({
      openPorts: [{ port: 22, state: 'open', latencyMs: 1 }],
      httpUrls: [],
    });
    const skipped = planCorpusFromRecon(noHttp, cats);
    expect(skipped.skipWebCorpus).toBe(true);
    expect(skipped.prioritizedCategories).toEqual([]);
    expect(skipped.reason).toMatch(/No HTTP\/HTTPS service/i);

    const phpStack = makeStubRecon({
      openPorts: [
        { port: 80, state: 'open', latencyMs: 1 },
        { port: 3306, state: 'open', latencyMs: 1 },
      ],
      httpUrls: ['http://127.0.0.1:80'],
      services: [
        {
          port: 80,
          service: 'http',
          product: 'nginx',
          banner: 'nginx/1.24 PHP/8.2',
          confidence: 'high',
          tls: false,
          http: { url: 'http://127.0.0.1:80', statusCode: 200, server: 'nginx/1.24', poweredBy: 'PHP/8.2' },
        },
        {
          port: 3306,
          service: 'mysql',
          product: 'MySQL',
          banner: '8.0',
          confidence: 'high',
          tls: false,
        },
      ],
    });
    const planned = planCorpusFromRecon(phpStack, cats);
    expect(planned.skipWebCorpus).toBe(false);
    expect(planned.prioritizedCategories.indexOf('sqli')).toBeLessThan(
      planned.prioritizedCategories.indexOf('ssti'),
    );
    expect(planned.prioritizedCategories[planned.prioritizedCategories.length - 1]).toBe('clean');

    const cases = [
      makeExpandedCase('c1', '/a', 'clean'),
      makeExpandedCase('c2', '/b', 'ssti'),
      makeExpandedCase('c3', '/c', 'sqli'),
    ];
    const ordered = orderCasesByCategoryPriority(cases, planned.prioritizedCategories);
    expect(ordered[0]!.baseCase.category).toBe('sqli');
    expect(ordered[ordered.length - 1]!.baseCase.category).toBe('clean');
  });

  it('streams cases from an AsyncGenerator and emits live throughputRps and etaMs', async () => {
    const waf = await startMockWaf();
    try {
      const seenOrder: string[] = [];
      async function* streamCases(): AsyncGenerator<ExpandedTestCase> {
        for (let i = 0; i < 6; i++) {
          yield makeExpandedCase(`stream-${i}`, `/ping?i=${i}`, 'clean');
        }
      }

      const events: PathfinderEvent[] = [];
      const output = await runTestCases(streamCases(), {
        targetUrl: waf.url,
        concurrency: 4,
        rateLimitRps: 100,
        totalPlanned: 6,
        onEvent: (ev) => {
          events.push(ev);
          if (ev.type === 'case:result') seenOrder.push(ev.id);
        },
      });

      expect(output.results.length).toBe(6);
      expect(seenOrder.length).toBe(6);
      const caseResults = events.filter((e) => e.type === 'case:result');
      expect(caseResults.length).toBe(6);
      const firstResult = caseResults[0]!;
      if (firstResult.type === 'case:result') {
        expect(typeof firstResult.throughputRps).toBe('number');
        expect(firstResult.etaMs === null || typeof firstResult.etaMs === 'number').toBe(true);
      }
      const lastResult = caseResults[caseResults.length - 1]!;
      if (lastResult.type === 'case:result') {
        expect(lastResult.etaMs).toBe(0);
      }
    } finally {
      await waf.close();
    }
  });
});
