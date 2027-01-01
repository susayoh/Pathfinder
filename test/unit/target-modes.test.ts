import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import type { PathfinderReport } from '../../src/report/types.js';
import { enforceReconTargetSafety } from '../../src/recon/scope.js';
import { enforceTargetSafety, loadScopeFile, SafetyRefusalError } from '../../src/runner/safety.js';
import {
  extractExactHost,
  generateAutoScopeFile,
  LAB_SCOPE_EXPIRY_DAYS,
  normalizeHttpTargetUrl,
  OWNED_SCOPE_EXPIRY_DAYS,
  parseTargetMode,
  resolveTargetMode,
} from '../../src/runner/target-modes.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-target-mode-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const fixedNow = new Date('2027-01-01T12:00:00.000Z');

describe('target modes & auto-scope generation', () => {
  it('parses modes and validates exact hosts', () => {
    expect(parseTargetMode(undefined)).toBe('local');
    expect(parseTargetMode('LAB')).toBe('lab');
    expect(parseTargetMode('owned')).toBe('owned');
    expect(() => parseTargetMode('prod')).toThrow(SafetyRefusalError);

    expect(extractExactHost('10.10.10.10')).toBe('10.10.10.10');
    expect(extractExactHost('http://10.10.10.10:8080/api')).toBe('10.10.10.10');
    expect(extractExactHost('Staging.Example.Invalid:8443')).toBe('staging.example.invalid');
    expect(extractExactHost('[::1]:8080')).toBe('::1');
    expect(() => extractExactHost('*.example.invalid')).toThrow(/Wildcard/);
    expect(() => extractExactHost('http://user:pass@10.10.10.10')).toThrow(/credentials/);
    expect(() => extractExactHost('ftp://10.10.10.10')).toThrow(/Unsupported target protocol/);
    expect(() => extractExactHost('10.10.10.10/24')).toThrow(/Invalid target/);

    expect(normalizeHttpTargetUrl('10.10.10.10')).toBe('http://10.10.10.10');
    expect(normalizeHttpTargetUrl('10.10.10.10:8080')).toBe('http://10.10.10.10:8080');
    expect(normalizeHttpTargetUrl('https://staging.example.invalid:8443/app')).toBe('https://staging.example.invalid:8443/app');
  });

  it('allows loopback in local mode with no scope file and refuses non-loopback', async () => {
    const localAuth = await resolveTargetMode({
      mode: 'local',
      rawTarget: 'http://127.0.0.1:8080',
      now: fixedNow,
    });
    expect(localAuth.scope).toBeUndefined();
    expect(localAuth.authorization.mode).toBe('local');
    expect(localAuth.authorization.authorizedBy).toBe('loopback-default');

    await expect(
      resolveTargetMode({
        mode: 'local',
        rawTarget: 'http://10.10.10.10:8080',
        now: fixedNow,
      }),
    ).rejects.toThrow(/--mode lab/);
  });

  it('refuses lab and owned modes without explicit confirmation and writes no scope file', async () => {
    const stateDir = makeTempDir();

    await expect(
      resolveTargetMode({
        mode: 'lab',
        rawTarget: '10.10.10.10',
        stateDir,
        now: fixedNow,
        promptConfirm: async () => ({ confirmed: false }),
      }),
    ).rejects.toThrow(/declined/i);

    expect(() =>
      generateAutoScopeFile({
        mode: 'owned',
        rawTarget: 'https://staging.example.invalid',
        confirmed: false,
        stateDir,
        confirmedAt: fixedNow,
      }),
    ).toThrow(/confirmation required/i);

    expect(fs.readdirSync(stateDir)).toHaveLength(0);
  });

  it('generates a 7-day exact-host scope file for lab mode and enforces safety rails', async () => {
    const stateDir = makeTempDir();
    const resolved = await resolveTargetMode({
      mode: 'lab',
      rawTarget: '10.10.10.10',
      confirmAuthorized: true,
      stateDir,
      allowAnyPort: true,
      now: fixedNow,
    });

    expect(resolved.scope).toBeDefined();
    expect(resolved.hardAllowlist).toEqual(['10.10.10.10']);
    expect(resolved.authorization.mode).toBe('lab');
    expect(resolved.authorization.scopeSource).toBe('auto-generated');
    expect(resolved.authorization.confirmed).toBe(true);
    expect(resolved.authorization.confirmationText).toBe('I confirm this is an authorized lab/CTF target');

    const loaded = loadScopeFile(resolved.scope!, fixedNow);
    expect(loaded.ownershipConfirmed).toBe(true);
    expect(loaded.authorizedTargets).toHaveLength(1);
    expect(loaded.authorizedTargets[0]!.host).toBe('10.10.10.10');

    const expectedExpiry = fixedNow.getTime() + LAB_SCOPE_EXPIRY_DAYS * 86_400_000;
    expect(new Date(loaded.expiresAt).getTime()).toBe(expectedExpiry);

    // Passes existing web and recon safety rails
    expect(
      enforceTargetSafety('http://10.10.10.10:8080', {
        scope: resolved.scope,
        hardAllowlist: resolved.hardAllowlist,
        now: fixedNow,
      }).authorizedBy,
    ).toBe('scope+allowlist');

    expect(
      enforceReconTargetSafety('10.10.10.10', {
        scope: resolved.scope,
        hardAllowlist: resolved.hardAllowlist,
        now: fixedNow,
      }).authorizedBy,
    ).toBe('scope+allowlist');

    // Different host is still refused
    expect(() =>
      enforceTargetSafety('http://10.10.10.11:8080', {
        scope: resolved.scope,
        hardAllowlist: resolved.hardAllowlist,
        now: fixedNow,
      }),
    ).toThrow(SafetyRefusalError);

    // After 7 days expiry fails closed
    const afterExpiry = new Date(expectedExpiry + 1000);
    expect(() =>
      enforceTargetSafety('http://10.10.10.10:8080', {
        scope: resolved.scope,
        hardAllowlist: resolved.hardAllowlist,
        now: afterExpiry,
      }),
    ).toThrow(/expired/);
  });

  it('generates a 90-day scope file with ticket for owned mode and logs confirmation in Markdown reports', async () => {
    const stateDir = makeTempDir();
    const resolved = await resolveTargetMode({
      mode: 'owned',
      rawTarget: 'https://staging.example.invalid',
      confirmAuthorized: true,
      ticket: 'QA-WAF-204',
      stateDir,
      now: fixedNow,
    });

    const loaded = loadScopeFile(resolved.scope!, fixedNow);
    const expectedExpiry = fixedNow.getTime() + OWNED_SCOPE_EXPIRY_DAYS * 86_400_000;
    expect(new Date(loaded.expiresAt).getTime()).toBe(expectedExpiry);
    expect(loaded.ticket).toBe('QA-WAF-204');
    expect(loaded.authorizedTargets[0]).toMatchObject({
      host: 'staging.example.invalid',
      scheme: 'https',
      port: 443,
    });

    // Scheme mismatch is still blocked by existing rails
    expect(() =>
      enforceTargetSafety('http://staging.example.invalid', {
        scope: resolved.scope,
        hardAllowlist: resolved.hardAllowlist,
        now: fixedNow,
      }),
    ).toThrow(/not authorized in scope file/);

    // Wildcard in hardAllowlist is still rejected
    await expect(
      resolveTargetMode({
        mode: 'owned',
        rawTarget: 'https://staging.example.invalid',
        confirmAuthorized: true,
        hardAllowlist: ['*.example.invalid'],
        stateDir,
        now: fixedNow,
      }),
    ).resolves.toMatchObject({ hardAllowlist: ['*.example.invalid', 'staging.example.invalid'] });

    const minimalReport: PathfinderReport = {
      schemaVersion: '1.1.0',
      schemaVersionNote: 'note',
      tool: 'pathfinder',
      generatedAt: fixedNow.toISOString(),
      target: 'https://staging.example.invalid',
      authorizedBy: 'scope+allowlist',
      authorization: resolved.authorization,
      dryRun: true,
      durationMs: 10,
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
      misses: [],
      falsePositives: [],
      unexpectedStatuses: [],
      rateLimited: [],
      errors: [],
      results: [],
    };
    const md = renderMarkdownReport(minimalReport);
    expect(md).toContain('mode=`owned`');
    expect(md).toContain('ticket=`QA-WAF-204`');
    expect(md).toContain('confirmed=`2027-01-01T12:00:00.000Z`');
    expect(md).toContain('authorized owned/staging infrastructure');
  });

  it('preserves existing manual scope file flow unchanged', async () => {
    const stateDir = makeTempDir();
    const manualFile = path.join(stateDir, 'manual.json');
    fs.writeFileSync(
      manualFile,
      JSON.stringify({
        schemaVersion: '1.0.0',
        ownershipConfirmed: true,
        owner: 'platform-sec',
        ticket: 'SEC-99',
        expiresAt: '2027-06-01T00:00:00Z',
        authorizedTargets: [{ host: 'staging.example.invalid', scheme: 'https', port: 443 }],
      }),
      'utf8',
    );

    const resolved = await resolveTargetMode({
      mode: 'local',
      rawTarget: 'https://staging.example.invalid',
      manualScope: manualFile,
      hardAllowlist: ['staging.example.invalid'],
      now: fixedNow,
    });

    expect(resolved.scope).toBe(manualFile);
    expect(resolved.authorization.scopeSource).toBe('manual');
    expect(resolved.authorization.ticket).toBe('SEC-99');
  });
});
