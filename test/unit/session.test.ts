import { describe, expect, it } from 'vitest';
import {
  CookieJar,
  parseSessionConfig,
  parseSetCookieHeader,
  redactRequestHeaders,
  redactResponseHeaders,
  resolveSessionSecrets,
} from '../../src/session/index.js';

describe('cookie jar', () => {
  it('stores cookies, respects path and domain scoping, and sorts longest path first', () => {
    const jar = new CookieJar();
    const baseUrl = new URL('http://app.example.invalid/account/profile');

    jar.setFromHeaders(
      [
        'sid=root-token; Path=/; HttpOnly',
        'scope=acct-token; Path=/account',
        'sub=shared; Domain=example.invalid; Path=/',
      ],
      baseUrl,
      1000,
    );

    // /account/settings matches /account and /, longest path first
    expect(jar.getCookieHeader(new URL('http://app.example.invalid/account/settings'), 1000)).toBe(
      'scope=acct-token; sid=root-token; sub=shared',
    );
    // /public only matches Path=/ cookies
    expect(jar.getCookieHeader(new URL('http://app.example.invalid/public'), 1000)).toBe(
      'sid=root-token; sub=shared',
    );
    // Subdomain receives Domain=example.invalid cookie but NOT host-only cookies
    expect(jar.getCookieHeader(new URL('http://other.example.invalid/'), 1000)).toBe('sub=shared');
    // Unrelated domain receives nothing
    expect(jar.getCookieHeader(new URL('http://unrelated.invalid/'), 1000)).toBeUndefined();
  });

  it('enforces Expires, Max-Age precedence, deletion via Max-Age=0, and Secure flag', () => {
    const jar = new CookieJar();
    const httpsUrl = new URL('https://secure.example.invalid/app/home');
    const now = Date.parse('2027-01-01T00:00:00Z');

    jar.setFromHeaders(
      [
        'sec=1; Path=/; Secure',
        'short=abc; Path=/; Max-Age=60; Expires=Wed, 01 Jan 2030 00:00:00 GMT',
        'dead=gone; Path=/; Max-Age=0',
      ],
      httpsUrl,
      now,
    );

    expect(jar.getCookieHeader(new URL('https://secure.example.invalid/app/home'), now + 1000)).toBe(
      'sec=1; short=abc',
    );
    // Secure cookie must not be sent over plain HTTP
    expect(jar.getCookieHeader(new URL('http://secure.example.invalid/app/home'), now + 1000)).toBe(
      'short=abc',
    );
    // Max-Age=60 overrides future Expires
    expect(jar.getCookieHeader(new URL('https://secure.example.invalid/app/home'), now + 61_000)).toBe(
      'sec=1',
    );
  });

  it('rejects cross-domain cookies and defaults path to request directory', () => {
    const url = new URL('http://app.example.invalid/admin/panel/view');
    expect(parseSetCookieHeader('evil=1; Domain=other.invalid', url)).toBeNull();
    expect(parseSetCookieHeader('evil=1; Domain=example.org', url)).toBeNull();

    const parsed = parseSetCookieHeader('local=yes', url);
    expect(parsed).not.toBeNull();
    expect(parsed!.path).toBe('/admin/panel');
    expect(parsed!.hostOnly).toBe(true);
  });

  it('loads static cookie header strings and does not let IP suffixes match', () => {
    const jar = new CookieJar();
    const ipUrl = new URL('http://127.0.0.1:8080/');
    jar.setStaticCookieHeader('a=1; b=2', ipUrl);
    expect(jar.getCookieHeader(ipUrl)).toBe('a=1; b=2');
    expect(jar.getCookieHeader(new URL('http://127.0.0.2:8080/'))).toBeUndefined();
  });
});

describe('session config parsing & secret handling', () => {
  it('parses valid login mode config with form or JSON template', () => {
    const formCfg = parseSessionConfig({
      mode: 'login',
      login: {
        url: '/login',
        method: 'POST',
        contentType: 'form',
        usernameField: 'user',
        passwordField: 'pass',
        credentialsEnv: { usernameVar: 'APP_USER', passwordVar: 'APP_PASS' },
        success: { statusCodes: [302], redirectTargetIncludes: '/account' },
      },
    });
    expect(formCfg.mode).toBe('login');
    expect(formCfg.login?.usernameField).toBe('user');

    const jsonCfg = parseSessionConfig({
      mode: 'login',
      login: {
        url: '/api/login',
        contentType: 'json',
        jsonTemplate: '{"auth":{"u":"{{username}}","p":"{{password}}"}}',
        success: { statusCodes: [200], bodyContains: 'ok' },
      },
    });
    expect(jsonCfg.login?.jsonTemplate).toBeDefined();
  });

  it('rejects embedded literal credentials and invalid configs', () => {
    expect(() =>
      parseSessionConfig({
        mode: 'login',
        login: {
          url: '/login',
          password: 'secret-should-not-be-here',
          success: { statusCodes: [200] },
        },
      }),
    ).toThrow(/Invalid session configuration/);

    expect(() =>
      parseSessionConfig({
        mode: 'static',
        static: { cookie: 'sid=abc' },
      }),
    ).toThrow(/Invalid session configuration/);

    expect(() =>
      parseSessionConfig({
        mode: 'login',
        login: {
          url: '/login',
          success: {},
        },
      }),
    ).toThrow(/Invalid session configuration/);
  });

  it('reads credentials exclusively from env vars and omits secret values from errors', () => {
    const cfg = parseSessionConfig({
      mode: 'login',
      login: {
        url: '/login',
        credentialsEnv: { usernameVar: 'PF_TEST_USER', passwordVar: 'PF_TEST_PASS' },
        success: { statusCodes: [302] },
      },
    });

    expect(() => resolveSessionSecrets(cfg, { PF_TEST_USER: 'demo' })).toThrow(/PF_TEST_PASS/);
    expect(resolveSessionSecrets(cfg, { PF_TEST_USER: 'demo', PF_TEST_PASS: 'pw-value' })).toEqual({
      username: 'demo',
      password: 'pw-value',
    });

    const staticCfg = parseSessionConfig({
      mode: 'static',
      static: { authorizationEnv: 'PF_AUTH' },
    });
    expect(resolveSessionSecrets(staticCfg, { PF_AUTH: 'Bearer tok' })).toEqual({
      cookieHeader: undefined,
      authorizationHeader: 'Bearer tok',
    });
  });

  it('redacts sensitive request and response headers', () => {
    expect(
      redactRequestHeaders([
        { name: 'Accept', value: 'application/json' },
        { name: 'Cookie', value: 'pf_session=secret' },
        { name: 'Authorization', value: 'Bearer secret' },
      ]),
    ).toEqual([
      { name: 'Accept', value: 'application/json' },
      { name: 'Cookie', value: '[REDACTED]' },
      { name: 'Authorization', value: '[REDACTED]' },
    ]);

    expect(
      redactResponseHeaders({
        'content-type': 'application/json',
        'set-cookie': 'pf_session=secret; HttpOnly',
      }),
    ).toEqual({
      'content-type': 'application/json',
      'set-cookie': '[REDACTED]',
    });
  });
});
