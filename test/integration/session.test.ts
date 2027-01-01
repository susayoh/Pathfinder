import { describe, expect, it } from 'vitest';
import type { TestCase } from '../../src/corpus/schema.js';
import { crawlTargetSurfaces } from '../../src/coverage/crawler.js';
import { buildReport } from '../../src/report/builder.js';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import { enforceTargetSafety } from '../../src/runner/safety.js';
import { runTestCases } from '../../src/runner/runner.js';
import { startMockWafWithAuth } from '../../src/selftest/mock-waf.js';
import { parseSessionConfig, SessionLoginError, SessionManager } from '../../src/session/index.js';
import { generateVariations } from '../../src/variations/generator.js';

const PROTECTED_CASES: TestCase[] = [
  {
    id: 'protected-clean-account',
    name: 'Protected account search',
    category: 'clean',
    expectedVerdict: 'allowed',
    request: { method: 'GET', path: '/account/search', query: { q: 'docs' }, transport: 'http' },
    tags: ['auth'],
    notes: 'Requires valid session cookie to return HTTP 200.',
  },
  {
    id: 'protected-clean-api',
    name: 'Protected private API',
    category: 'clean',
    expectedVerdict: 'allowed',
    request: { method: 'GET', path: '/api/private', query: { id: '42' }, transport: 'http' },
    tags: ['auth'],
    notes: 'Requires valid session cookie to return HTTP 200.',
  },
];

describe('authenticated session integration against mock WAF login wall', () => {
  it('unauthenticated run hits the login wall (401), authenticated run reaches protected routes and redacts secrets', async () => {
    const testUser = 'qa-user';
    const testPass = 's3cr3t-test-pass-xyz';
    const mock = await startMockWafWithAuth({ validUsername: testUser, validPassword: testPass });

    try {
      // 1. Unauthenticated run sees the 401 wall
      const expanded = generateVariations(PROTECTED_CASES, { enabled: false });
      const unauthExec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 1,
        rateLimitRps: 0,
      });
      expect(unauthExec.results.every((r) => r.statusCode === 401)).toBe(true);
      expect(mock.protectedHits).toBe(0);
      expect(buildReport(unauthExec).sessionSummary).toBeUndefined();

      // 2. Authenticated run logs in, reaches protected routes, crawls /account, and leaks no credentials
      const sessionCfg = parseSessionConfig({
        mode: 'login',
        login: {
          url: '/login',
          method: 'POST',
          contentType: 'form',
          credentialsEnv: { usernameVar: 'TEST_USER', passwordVar: 'TEST_PASS' },
          success: { statusCodes: [302], redirectTargetIncludes: '/account' },
        },
        expiryDetection: { statusCodes: [401], redirectTargetIncludes: '/login' },
      });
      const target = enforceTargetSafety(mock.url);
      const sessionManager = new SessionManager(sessionCfg, target, {
        env: { TEST_USER: testUser, TEST_PASS: testPass },
      });
      await sessionManager.login();

      const surfaceMap = await crawlTargetSurfaces({
        targetUrl: mock.url,
        seeds: ['/account'],
        maxPages: 5,
        maxDepth: 1,
        rateLimitRps: 0,
        sessionManager,
      });
      expect(surfaceMap.surfaces.some((s) => s.path === '/account/search' && s.param === 'q')).toBe(true);

      const authExec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 1,
        rateLimitRps: 0,
        sessionManager,
      });
      const report = buildReport(authExec);
      expect(report.results.every((r) => r.statusCode === 200 && r.passed)).toBe(true);
      expect(mock.protectedHits).toBeGreaterThanOrEqual(2);
      expect(report.sessionSummary).toMatchObject({
        mode: 'login',
        initialLoginSucceeded: true,
        reloginCount: 0,
      });

      const jsonStr = JSON.stringify(report);
      const mdStr = renderMarkdownReport(report);
      expect(jsonStr).not.toContain(testPass);
      expect(mdStr).not.toContain(testPass);
      expect(mdStr).toContain('## Session Summary');
    } finally {
      await mock.close();
    }
  });

  it('detects mid-run session expiry, re-logs in once, retries affected request, and marks report', async () => {
    const testUser = 'qa-user';
    const testPass = 'expiry-test-pass';
    const mock = await startMockWafWithAuth({
      validUsername: testUser,
      validPassword: testPass,
      sessionTtlRequests: 1, // First protected request passes; second triggers 401 expiry
    });

    try {
      const sessionCfg = parseSessionConfig({
        mode: 'login',
        login: {
          url: '/login',
          method: 'POST',
          contentType: 'json',
          credentialsEnv: { usernameVar: 'U', passwordVar: 'P' },
          success: { statusCodes: [302], redirectTargetIncludes: '/account' },
        },
        expiryDetection: { statusCodes: [401] },
      });
      const target = enforceTargetSafety(mock.url);
      const sessionManager = new SessionManager(sessionCfg, target, {
        env: { U: testUser, P: testPass },
      });
      await sessionManager.login();
      expect(mock.loginAttempts).toBe(1);

      const expanded = generateVariations(PROTECTED_CASES, { enabled: false });
      const exec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 1,
        rateLimitRps: 0,
        sessionManager,
      });
      const report = buildReport(exec);

      expect(mock.loginAttempts).toBe(2);
      expect(report.results.every((r) => r.statusCode === 200 && r.passed)).toBe(true);
      expect(report.sessionSummary).toMatchObject({
        mode: 'login',
        initialLoginSucceeded: true,
        reloginCount: 1,
        expiredCases: 1,
        reauthenticatedCases: 1,
      });
      const retried = report.results.find((r) => r.session?.expiredDetected);
      expect(retried).toBeDefined();
      expect(retried!.session!.reloginAttempted).toBe(true);
      expect(retried!.session!.reloginSucceeded).toBe(true);
    } finally {
      await mock.close();
    }
  });

  it('supports static bearer token sessions and fails clearly on invalid login credentials', async () => {
    const mock = await startMockWafWithAuth({
      validUsername: 'qa-user',
      validPassword: 'correct-password',
      staticBearerToken: 'static-test-token',
    });

    try {
      const target = enforceTargetSafety(mock.url);

      // Static Authorization header reaches protected routes and is redacted in reports
      const staticCfg = parseSessionConfig({
        mode: 'static',
        static: { authorizationEnv: 'PF_STATIC_AUTH' },
      });
      const staticManager = new SessionManager(staticCfg, target, {
        env: { PF_STATIC_AUTH: 'Bearer static-test-token' },
      });
      await staticManager.login();
      const staticExec = await runTestCases(generateVariations(PROTECTED_CASES, { enabled: false }), {
        targetUrl: mock.url,
        concurrency: 1,
        rateLimitRps: 0,
        sessionManager: staticManager,
      });
      const staticReport = buildReport(staticExec);
      expect(staticReport.results.every((r) => r.statusCode === 200)).toBe(true);
      expect(JSON.stringify(staticReport)).not.toContain('static-test-token');

      // Bad credentials fail clearly without leaking password
      const badCfg = parseSessionConfig({
        mode: 'login',
        login: {
          url: '/login',
          credentialsEnv: { usernameVar: 'U', passwordVar: 'P' },
          success: { statusCodes: [302] },
        },
      });
      const badManager = new SessionManager(badCfg, target, {
        env: { U: 'qa-user', P: 'wrong-secret-password' },
      });
      await expect(badManager.login()).rejects.toThrow(SessionLoginError);
      try {
        await badManager.login();
      } catch (err) {
        expect(String(err)).not.toContain('wrong-secret-password');
      }
    } finally {
      await mock.close();
    }
  });
});
