import { describe, expect, it } from 'vitest';
import {
  clampTimeoutSeconds,
  formatLabSessionTranscript,
  hostsMatch,
  LAB_DEFAULT_TIMEOUT_SECONDS,
  LAB_MAX_COMMAND_BYTES,
  LAB_MAX_TIMEOUT_SECONDS,
  LAB_MIN_TIMEOUT_SECONDS,
  normalizeIpAddress,
  prepareCommandPayload,
  validateLabPort,
  type LabSessionRecord,
} from '../../src/lab/types.js';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import type { PathfinderReport } from '../../src/report/types.js';

describe('lab session pure helpers', () => {
  it('normalizes IPv4, IPv6, bracketed IPv6, zone IDs, and IPv4-mapped IPv6 addresses', () => {
    expect(normalizeIpAddress('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizeIpAddress('[::1]')).toBe('::1');
    expect(normalizeIpAddress('fe80::1%eth0')).toBe('fe80::1');
    expect(normalizeIpAddress('10.10.10.10')).toBe('10.10.10.10');
  });

  it('matches scoped lab host strictly while equating loopback aliases', () => {
    expect(hostsMatch('::ffff:127.0.0.1', '127.0.0.1')).toBe(true);
    expect(hostsMatch('127.0.0.1', 'localhost')).toBe(true);
    expect(hostsMatch('::1', '127.0.0.1')).toBe(true);
    expect(hostsMatch('10.10.10.5', '10.10.10.5')).toBe(true);
    expect(hostsMatch('10.10.10.6', '10.10.10.5')).toBe(false);
    expect(hostsMatch('192.168.1.1', '127.0.0.1')).toBe(false);
    expect(hostsMatch('', '127.0.0.1')).toBe(false);
  });

  it('clamps session timeout values to safe bounds', () => {
    expect(clampTimeoutSeconds(undefined)).toBe(LAB_DEFAULT_TIMEOUT_SECONDS);
    expect(clampTimeoutSeconds(1)).toBe(LAB_MIN_TIMEOUT_SECONDS);
    expect(clampTimeoutSeconds(99999)).toBe(LAB_MAX_TIMEOUT_SECONDS);
    expect(clampTimeoutSeconds(42.8)).toBe(42);
  });

  it('validates connect and listener ports accurately', () => {
    expect(validateLabPort('connect', 8080).valid).toBe(true);
    expect(validateLabPort('connect', 0).valid).toBe(false);
    expect(validateLabPort('connect', 70000).valid).toBe(false);
    expect(validateLabPort('listener', 0).valid).toBe(true);
    expect(validateLabPort('listener', 4444).valid).toBe(true);
    expect(validateLabPort('listener', -1).valid).toBe(false);
    expect(validateLabPort('connect', 80.5).valid).toBe(false);
  });

  it('prepares command payload with trailing newline and enforces byte cap', () => {
    const ok = prepareCommandPayload('status\r\n');
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.payload).toBe('status\n');
      expect(ok.bytes).toBe(7);
    }

    const tooLarge = prepareCommandPayload('a'.repeat(LAB_MAX_COMMAND_BYTES + 10));
    expect(tooLarge.ok).toBe(false);
  });

  it('formats plain-text transcripts and renders Lab Sessions section in Markdown reports', () => {
    const session: LabSessionRecord = {
      id: 'lab-test1234',
      mode: 'connect',
      status: 'ended',
      scopedHost: '127.0.0.1',
      target: 'http://127.0.0.1:9001',
      port: 9001,
      peerAddress: '127.0.0.1',
      peerPort: 9001,
      timeoutSeconds: 60,
      startedAt: '2027-01-01T12:00:00.000Z',
      endedAt: '2027-01-01T12:00:02.000Z',
      durationMs: 2000,
      terminationReason: 'kill-switch',
      bytesSent: 5,
      bytesReceived: 5,
      commandsSent: 1,
      rejectedConnections: 0,
      entries: [
        { seq: 1, ts: '2027-01-01T12:00:00.100Z', direction: 'system', text: 'Connected to 127.0.0.1:9001.' },
        { seq: 2, ts: '2027-01-01T12:00:00.500Z', direction: 'tx', text: 'ping', bytes: 5 },
        { seq: 3, ts: '2027-01-01T12:00:00.520Z', direction: 'rx', text: 'PONG', bytes: 5 },
      ],
    };

    const transcript = formatLabSessionTranscript(session);
    expect(transcript).toContain('Session: lab-test1234');
    expect(transcript).toContain('> ping');
    expect(transcript).toContain('< PONG');

    const report: PathfinderReport = {
      schemaVersion: '1.2.0',
      schemaVersionNote: 'test',
      tool: 'pathfinder',
      generatedAt: '2027-01-01T12:01:00.000Z',
      target: 'http://127.0.0.1:9001',
      authorizedBy: 'scope+allowlist',
      dryRun: false,
      durationMs: 100,
      summary: {
        totalCases: 0,
        totalAttacks: 0,
        attacksBlocked: 0,
        attacksMissed: 0,
        blockRate: null,
        totalClean: 0,
        cleanAllowed: 0,
        falsePositives: 0,
        falsePositiveRate: null,
        rateLimited: 0,
        errors: 0,
        unexpectedStatus: 0,
        latencyMs: { p50: 0, p95: 0, max: 0 },
        severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
      },
      byCategory: [],
      byVariation: [],
      labSessions: [session],
      misses: [],
      falsePositives: [],
      unexpectedStatuses: [],
      rateLimited: [],
      errors: [],
      results: [],
    };

    const md = renderMarkdownReport(report);
    expect(md).toContain('## Lab Sessions');
    expect(md).toContain('lab-test1234');
    expect(md).toContain('### Transcript: `lab-test1234`');
    expect(md).toContain('> ping');
    expect(md).toContain('< PONG');
  });
});
