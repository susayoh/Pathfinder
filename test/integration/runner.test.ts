import { spawnSync } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { AsyncRateLimiter } from '../../src/runner/rate-limiter.js';
import { runTestCases } from '../../src/runner/runner.js';
import { generateVariations } from '../../src/variations/generator.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(here, '../../dist/cli.js');
const servers: net.Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (s) => new Promise<void>((resolve) => s.close(() => resolve())),
    ),
  );
});

describe('runner integration and CLI guards', () => {
  it('dry-run mode validates and plans requests without contacting any server', async () => {
    const expanded = generateVariations([
      {
        id: 'dry-1',
        name: 'Dry run test',
        category: 'sqli',
        expectedVerdict: 'blocked',
        request: { method: 'GET', path: '/api/search', query: { q: "' OR '1'='1" }, transport: 'http' },
        variationTarget: { location: 'query', key: 'q' },
        tags: [],
        notes: 'Ensures dry-run skips sockets.',
      },
    ]);
    const res = await runTestCases(expanded, {
      targetUrl: 'http://127.0.0.1:1', // Closed port; must never connect.
      dryRun: true,
      useXff: true,
    });
    expect(res.dryRun).toBe(true);
    expect(res.results.every((r) => r.actualOutcome === 'skipped' && r.passed)).toBe(true);
    expect(res.results[0]!.request.headers.some((h) => h.name === 'X-Forwarded-For')).toBe(true);
  });

  it('enforces async rate limiter spacing across concurrent callers', async () => {
    const limiter = new AsyncRateLimiter(20); // 50ms interval
    const timestamps: number[] = [];
    await Promise.all(
      Array.from({ length: 4 }, async () => {
        await limiter.acquire();
        timestamps.push(Date.now());
      }),
    );
    timestamps.sort((a, b) => a - b);
    const totalSpanMs = timestamps[timestamps.length - 1]! - timestamps[0]!;
    expect(totalSpanMs).toBeGreaterThanOrEqual(120);
  });

  it('sends raw duplicate headers faithfully over raw TCP transport', async () => {
    let capturedRaw = '';
    const tcpServer = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        capturedRaw += chunk.toString('utf8');
        if (capturedRaw.includes('\r\n\r\n')) {
          socket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
        }
      });
    });
    servers.push(tcpServer);
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const port = (tcpServer.address() as net.AddressInfo).port;

    const expanded = generateVariations(
      [
        {
          id: 'raw-hdr-dup',
          name: 'Raw duplicate Host header',
          category: 'header-injection',
          expectedVerdict: 'blocked',
          expectedStatuses: [400],
          request: {
            method: 'GET',
            path: '/api/info',
            transport: 'raw',
            rawHeaders: [
              { name: 'Host', value: `127.0.0.1:${port}` },
              { name: 'Host', value: 'internal.invalid' },
            ],
          },
          tags: [],
          notes: 'Verifies raw transport preserves duplicate headers.',
        },
      ],
      { enabled: false },
    );
    const out = await runTestCases(expanded, {
      targetUrl: `http://127.0.0.1:${port}`,
      rateLimitRps: 0,
    });
    expect(out.results[0]!.statusCode).toBe(400);
    expect(out.results[0]!.passed).toBe(true);
    expect((capturedRaw.match(/^Host:/gm) ?? []).length).toBe(2);
  });

  it('CLI refuses non-localhost targets with exit code 2 when unapproved', () => {
    const res = spawnSync(process.execPath, [cliPath, 'run', '--target', 'https://example.invalid', '--dry-run'], {
      encoding: 'utf8',
    });
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('Safety refusal');
  });
});
