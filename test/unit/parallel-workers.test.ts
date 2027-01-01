import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PathfinderEvent } from '../../src/runner/events.js';
import { runTestCases } from '../../src/runner/runner.js';
import type { ExpandedTestCase } from '../../src/variations/generator.js';

let server: http.Server;
let baseUrl = '';
let inFlight = 0;
let peakInFlight = 0;

beforeAll(async () => {
  server = http.createServer((_req, res) => {
    inFlight += 1;
    if (inFlight > peakInFlight) peakInFlight = inFlight;
    setTimeout(() => {
      inFlight -= 1;
      res.writeHead(403, { 'content-type': 'text/plain' });
      res.end('blocked');
    }, 35);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind mock server');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve())),
  );
});

function makeCases(count: number): ExpandedTestCase[] {
  return Array.from({ length: count }, (_, idx) => {
    const id = `pw-${idx + 1}`;
    const rawPath = `/check?i=${idx + 1}`;
    return {
      id: `${id}::identity`,
      baseCase: {
        id,
        name: `Parallel case ${idx + 1}`,
        category: 'sqli',
        expectedVerdict: 'blocked',
        request: {
          method: 'GET',
          path: '/check',
          rawQuery: `i=${idx + 1}`,
          transport: 'http',
        },
        tags: [],
        notes: '',
      },
      variationId: 'identity',
      variationLabel: 'Identity',
      request: {
        method: 'GET',
        path: '/check',
        rawQuery: `i=${idx + 1}`,
        rawPath,
        headers: [],
        transport: 'http',
      },
    };
  });
}

describe('parallel worker pool', () => {
  it('executes concurrently across workers and emits per-worker events', async () => {
    inFlight = 0;
    peakInFlight = 0;
    const events: PathfinderEvent[] = [];

    const out = await runTestCases(makeCases(8), {
      targetUrl: baseUrl,
      workers: 4,
      rateLimitRps: 0,
      onEvent: (ev) => events.push(ev),
    });

    expect(out.workerCount).toBe(4);
    expect(out.results).toHaveLength(8);
    expect(peakInFlight).toBeGreaterThanOrEqual(2);

    const startEv = events.find((e) => e.type === 'run:start');
    expect(startEv?.type === 'run:start' && startEv.workerCount).toBe(4);

    const workerEvents = events.filter((e) => e.type === 'worker:status');
    expect(workerEvents.length).toBeGreaterThan(0);
    const seenWorkerIds = new Set(
      workerEvents
        .filter((e): e is Extract<PathfinderEvent, { type: 'worker:status' }> => e.type === 'worker:status')
        .map((e) => e.workerId),
    );
    expect(seenWorkerIds.size).toBeGreaterThanOrEqual(2);

    const caseResultsWithWorker = events.filter(
      (e): e is Extract<PathfinderEvent, { type: 'case:result' }> =>
        e.type === 'case:result' && typeof e.workerId === 'number',
    );
    expect(caseResultsWithWorker).toHaveLength(8);
  });

  it('preserves per-host rate limiting across workers', async () => {
    const start = Date.now();
    const out = await runTestCases(makeCases(4), {
      targetUrl: baseUrl,
      workers: 4,
      rateLimitRps: 10,
    });
    const elapsed = Date.now() - start;
    expect(out.results).toHaveLength(4);
    // 4 requests at 10 rps requires at least ~270ms spacing (allowing timer jitter)
    expect(elapsed).toBeGreaterThanOrEqual(220);
  });
});
