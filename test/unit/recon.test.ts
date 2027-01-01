import { describe, expect, it } from 'vitest';
import { buildBrainSummary } from '../../src/brain/prompt.js';
import {
  classifyConnectError,
  enforceReconTargetSafety,
  parsePortSpec,
  parseServiceBanner,
  renderReconMarkdown,
  TOP_1000_PORTS,
  TOP_100_PORTS,
  type ReconReport,
} from '../../src/recon/index.js';
import { SafetyRefusalError } from '../../src/runner/safety.js';

describe('recon port specification and classification', () => {
  it('supports presets and explicit ranges with deduplication', () => {
    expect(TOP_100_PORTS.length).toBe(100);
    expect(TOP_1000_PORTS.length).toBe(1000);

    const def = parsePortSpec();
    expect(def.preset).toBe('top-1000');
    expect(def.ports.length).toBe(1000);

    const full = parsePortSpec('full');
    expect(full.preset).toBe('full');
    expect(full.ports.length).toBe(65535);
    expect(full.ports[0]).toBe(1);
    expect(full.ports[65534]).toBe(65535);

    const custom = parsePortSpec('80,22,80,8000-8002,443');
    expect(custom.ports).toEqual([22, 80, 443, 8000, 8001, 8002]);
  });

  it('rejects invalid port tokens and out-of-range specs', () => {
    expect(() => parsePortSpec('0')).toThrow();
    expect(() => parsePortSpec('70000')).toThrow();
    expect(() => parsePortSpec('9000-8000')).toThrow();
    expect(() => parsePortSpec('abc')).toThrow();
  });

  it('classifies socket errors into closed vs filtered', () => {
    expect(classifyConnectError('ECONNREFUSED')).toBe('closed');
    expect(classifyConnectError('ECONNRESET')).toBe('closed');
    expect(classifyConnectError('ETIMEDOUT')).toBe('filtered');
    expect(classifyConnectError('EHOSTUNREACH')).toBe('filtered');
    expect(classifyConnectError('ENETUNREACH')).toBe('filtered');
    expect(classifyConnectError(undefined)).toBe('filtered');
  });
});

describe('recon service banner parsers', () => {
  it('parses SSH, FTP, SMTP, and Telnet banners', () => {
    const ssh = parseServiceBanner(22, Buffer.from('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n'));
    expect(ssh.service).toBe('ssh');
    expect(ssh.product).toBe('OpenSSH');
    expect(ssh.version).toBe('9.6p1');

    const ftp = parseServiceBanner(21, Buffer.from('220 (vsFTPd 3.0.3)\r\n'));
    expect(ftp.service).toBe('ftp');
    expect(ftp.product).toBe('vsFTPd');
    expect(ftp.version).toBe('3.0.3');

    const smtp = parseServiceBanner(25, Buffer.from('220 mail.local ESMTP Postfix 3.7.9\r\n'));
    expect(smtp.service).toBe('smtp');
    expect(smtp.product).toBe('Postfix');
    expect(smtp.version).toBe('3.7.9');

    const telnet = parseServiceBanner(23, Buffer.from([0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01]));
    expect(telnet.service).toBe('telnet');
    expect(telnet.confidence).toBe('high');
  });

  it('parses HTTP, HTTPS, and Elasticsearch JSON responses', () => {
    const http = parseServiceBanner(
      8080,
      Buffer.from('HTTP/1.1 200 OK\r\nServer: nginx/1.25.4\r\n\r\n<html><title>Portal</title></html>'),
      { host: '127.0.0.1' },
    );
    expect(http.service).toBe('http');
    expect(http.product).toBe('nginx');
    expect(http.version).toBe('1.25.4');
    expect(http.http?.title).toBe('Portal');
    expect(http.http?.url).toBe('http://127.0.0.1:8080');

    const https = parseServiceBanner(443, Buffer.from('HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n'), {
      host: '127.0.0.1',
      tls: true,
    });
    expect(https.service).toBe('https');
    expect(https.http?.url).toBe('https://127.0.0.1');

    const es = parseServiceBanner(
      9200,
      Buffer.from(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n' +
          JSON.stringify({ cluster_name: 'lab-cluster', version: { number: '8.12.2' } }),
      ),
    );
    expect(es.service).toBe('elasticsearch');
    expect(es.version).toBe('8.12.2');
  });

  it('parses Redis, MongoDB, MySQL, PostgreSQL, SMB, and RDP signatures', () => {
    const redis = parseServiceBanner(6379, Buffer.from('+PONG\r\n'));
    expect(redis.service).toBe('redis');

    const redisInfo = parseServiceBanner(6379, Buffer.from('# Server\r\nredis_version:7.2.4\r\n'));
    expect(redisInfo.service).toBe('redis');
    expect(redisInfo.version).toBe('7.2.4');

    const mongo = parseServiceBanner(27017, Buffer.from('It looks like you are trying to access MongoDB over HTTP'));
    expect(mongo.service).toBe('mongodb');

    const mysqlPkt = Buffer.concat([
      Buffer.from([0x20, 0x00, 0x00, 0x00, 0x0a]),
      Buffer.from('8.0.36-0ubuntu0\0'),
      Buffer.alloc(8),
    ]);
    const mysql = parseServiceBanner(3306, mysqlPkt);
    expect(mysql.service).toBe('mysql');
    expect(mysql.product).toBe('MySQL');
    expect(mysql.version).toBe('8.0.36-0ubuntu0');

    const pg = parseServiceBanner(5432, Buffer.from('S'));
    expect(pg.service).toBe('postgresql');
    expect(pg.banner).toContain('SSL supported');

    const smb1 = parseServiceBanner(445, Buffer.from([0x00, 0x00, 0x00, 0x20, 0xff, 0x53, 0x4d, 0x42]));
    expect(smb1.service).toBe('smb');
    expect(smb1.version).toBe('SMBv1');

    const smb2 = parseServiceBanner(445, Buffer.from([0x00, 0x00, 0x00, 0x20, 0xfe, 0x53, 0x4d, 0x42]));
    expect(smb2.service).toBe('smb');
    expect(smb2.version).toBe('SMBv2/v3');

    const rdp = parseServiceBanner(3389, Buffer.from([0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00]));
    expect(rdp.service).toBe('rdp');
  });
});

describe('recon scope enforcement and reporting integration', () => {
  const futureDate = new Date(Date.now() + 86_400_000).toISOString();
  const pastDate = new Date(Date.now() - 86_400_000).toISOString();

  it('allows loopback by default and refuses unauthorized/expired/wildcard external targets', () => {
    expect(enforceReconTargetSafety('127.0.0.1').authorizedBy).toBe('loopback-default');
    expect(enforceReconTargetSafety('http://localhost:8080').host).toBe('localhost');
    expect(enforceReconTargetSafety('::1').isLoopback).toBe(true);

    expect(() => enforceReconTargetSafety('10.10.10.5')).toThrow(SafetyRefusalError);
    expect(() => enforceReconTargetSafety('*.example.com')).toThrow(SafetyRefusalError);

    const validScope = {
      schemaVersion: '1.0.0',
      ownershipConfirmed: true as const,
      owner: 'QA Lab',
      expiresAt: futureDate,
      authorizedTargets: [{ host: 'lab.example.invalid' }],
    };

    // Missing hard allowlist -> refused
    expect(() => enforceReconTargetSafety('lab.example.invalid', { scope: validScope })).toThrow(SafetyRefusalError);

    // Expired scope -> refused
    expect(() =>
      enforceReconTargetSafety('lab.example.invalid', {
        scope: { ...validScope, expiresAt: pastDate },
        hardAllowlist: ['lab.example.invalid'],
      }),
    ).toThrow(SafetyRefusalError);

    // Both valid scope and matching allowlist -> allowed
    const ok = enforceReconTargetSafety('lab.example.invalid', {
      scope: validScope,
      hardAllowlist: ['lab.example.invalid'],
    });
    expect(ok.authorizedBy).toBe('scope+allowlist');
    expect(ok.scopeOwner).toBe('QA Lab');
  });

  it('renders recon markdown and includes redacted recon summary in Brain prompt context', () => {
    const recon: ReconReport = {
      schemaVersion: '1.0.0',
      tool: 'pathfinder-recon',
      generatedAt: new Date().toISOString(),
      target: '127.0.0.1',
      host: '127.0.0.1',
      isLoopback: true,
      authorizedBy: 'loopback-default',
      preset: '22,6379',
      durationMs: 42,
      portsScanned: 2,
      openPorts: [{ port: 6379, state: 'open', latencyMs: 1 }],
      closedCount: 1,
      filteredCount: 0,
      services: [{ port: 6379, service: 'redis', product: 'Redis', version: '7.2.4', banner: 'Redis (+PONG)', confidence: 'high' }],
      httpUrls: [],
      exposures: [
        {
          id: 'recon-redis-unauth-6379',
          check: 'redis-unauth',
          port: 6379,
          service: 'redis',
          severity: 'critical',
          title: 'Unauthenticated Redis access on port 6379',
          evidence: '+PONG token=supersecret123',
          remediation: 'Enable ACL auth.',
        },
      ],
      excludedChecks: ['default-credentials', 'smb-share-enumeration'],
      summary: {
        openCount: 1,
        closedCount: 1,
        filteredCount: 0,
        servicesIdentified: 1,
        httpServices: 0,
        exposuresCount: 1,
        severityCounts: { critical: 1, high: 0, medium: 0, low: 0 },
      },
    };

    const md = renderReconMarkdown(recon);
    expect(md).toContain('Network Recon Report');
    expect(md).toContain('redis');
    expect(md).toContain('default-credentials');

    const brainSummary = buildBrainSummary({
      schemaVersion: '1.1.0',
      schemaVersionNote: '',
      tool: 'pathfinder',
      generatedAt: recon.generatedAt,
      target: 'http://127.0.0.1:8080',
      authorizedBy: 'loopback-default',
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
      recon,
      misses: [],
      falsePositives: [],
      unexpectedStatuses: [],
      rateLimited: [],
      errors: [],
      results: [],
    });

    expect(brainSummary.recon?.host).toBe('127.0.0.1');
    expect(brainSummary.recon?.services[0]?.service).toBe('redis');
    expect(brainSummary.recon?.exposures[0]?.evidence).not.toContain('supersecret123');
    expect(brainSummary.recon?.exposures[0]?.evidence).toContain('[REDACTED]');
  });
});
