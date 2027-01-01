import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSameOrigin,
  enforceTargetSafety,
  isLoopbackHost,
  loadScopeFile,
  SafetyRefusalError,
  type ScopeFile,
} from '../../src/runner/safety.js';

const tempDirs: string[] = [];

function writeScopeFile(name: string, payload: unknown): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-scope-'));
  tempDirs.push(dir);
  const filePath = path.join(dir, name);
  fs.writeFileSync(filePath, JSON.stringify(payload), 'utf8');
  return filePath;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const fixedNow = new Date('2027-01-01T12:00:00Z');
const validScope: ScopeFile = {
  schemaVersion: '1.0.0',
  ownershipConfirmed: true,
  owner: 'susayoh',
  ticket: 'QA-1',
  expiresAt: '2027-02-01T00:00:00Z',
  authorizedTargets: [{ host: 'staging.example.invalid', scheme: 'https', port: 443 }],
};

describe('target safety enforcement', () => {
  it('allows loopback hosts by default', () => {
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('127.0.0.1.evil.invalid')).toBe(false);

    expect(enforceTargetSafety('http://127.0.0.1:8080').authorizedBy).toBe('loopback-default');
    expect(enforceTargetSafety('http://localhost:8080').authorizedBy).toBe('loopback-default');
    expect(enforceTargetSafety('http://[::1]:8080').authorizedBy).toBe('loopback-default');
  });

  it('refuses non-localhost targets unless both valid scope AND hard host allowlist match', () => {
    expect(() => enforceTargetSafety('https://staging.example.invalid')).toThrow(SafetyRefusalError);
    expect(() =>
      enforceTargetSafety('https://staging.example.invalid', { scope: validScope, now: fixedNow }),
    ).toThrow(/hard host allowlist/);
    expect(() =>
      enforceTargetSafety('https://staging.example.invalid', {
        hardAllowlist: ['staging.example.invalid'],
        now: fixedNow,
      }),
    ).toThrow(/ownership scope file/);

    const verified = enforceTargetSafety('https://staging.example.invalid', {
      scope: validScope,
      hardAllowlist: ['staging.example.invalid'],
      now: fixedNow,
    });
    expect(verified.authorizedBy).toBe('scope+allowlist');
    expect(verified.scopeOwner).toBe('susayoh');
  });

  it('refuses port/scheme mismatches, wildcards, expired scopes, and unconfirmed ownership', () => {
    expect(() =>
      enforceTargetSafety('http://staging.example.invalid', {
        scope: validScope,
        hardAllowlist: ['staging.example.invalid'],
        now: fixedNow,
      }),
    ).toThrow(/not authorized in scope file/);

    expect(() =>
      enforceTargetSafety('https://staging.example.invalid:8443', {
        scope: validScope,
        hardAllowlist: ['staging.example.invalid'],
        now: fixedNow,
      }),
    ).toThrow(/not authorized in scope file/);

    expect(() =>
      enforceTargetSafety('https://staging.example.invalid', {
        scope: validScope,
        hardAllowlist: ['*.example.invalid'],
        now: fixedNow,
      }),
    ).toThrow(/Wildcard entry/);

    const expiredFile = writeScopeFile('expired.json', {
      ...validScope,
      expiresAt: '2026-01-01T00:00:00Z',
    });
    expect(() => loadScopeFile(expiredFile, fixedNow)).toThrow(/expired/);

    const unconfirmedFile = writeScopeFile('unconfirmed.json', {
      ...validScope,
      ownershipConfirmed: false,
    });
    expect(() => loadScopeFile(unconfirmedFile, fixedNow)).toThrow(/ownershipConfirmed/);

    const wildcardFile = writeScopeFile('wildcard.json', {
      ...validScope,
      authorizedTargets: [{ host: '*.example.invalid' }],
    });
    expect(() => loadScopeFile(wildcardFile, fixedNow)).toThrow(/Wildcard hosts/);
  });

  it('rejects non-http protocols, embedded credentials, and cross-origin URLs', () => {
    expect(() => enforceTargetSafety('file:///etc/passwd')).toThrow(SafetyRefusalError);
    expect(() => enforceTargetSafety('http://user:pass@127.0.0.1:8080')).toThrow(SafetyRefusalError);
    expect(() =>
      assertSameOrigin(new URL('http://127.0.0.1:8080'), new URL('http://127.0.0.1:9090')),
    ).toThrow(/Cross-origin navigation refused/);
    expect(() =>
      assertSameOrigin(new URL('http://127.0.0.1:8080'), new URL('http://127.0.0.1:8080/api')),
    ).not.toThrow();
  });
});
