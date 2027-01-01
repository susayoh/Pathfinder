import type { RawHeader } from '../corpus/schema.js';
import { sendRequest, type HttpSendResult } from '../runner/http-client.js';
import { assertSameOrigin, type VerifiedTarget } from '../runner/safety.js';
import type { ResolvedRequest } from '../variations/generator.js';
import {
  resolveSessionSecrets,
  type LoginConfig,
  type ResolvedSessionSecrets,
  type SessionConfig,
} from './config.js';
import { CookieJar } from './cookie-jar.js';

export class SessionLoginError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SessionLoginError';
  }
}

const SENSITIVE_REQUEST_HEADERS = new Set([
  'cookie',
  'authorization',
  'proxy-authorization',
  'x-auth-token',
]);

const SENSITIVE_RESPONSE_HEADERS = new Set(['set-cookie']);

/**
 * Redacts sensitive authentication headers before persisting request data in reports.
 */
export function redactRequestHeaders(headers: readonly RawHeader[]): RawHeader[] {
  return headers.map((h) =>
    SENSITIVE_REQUEST_HEADERS.has(h.name.toLowerCase())
      ? { name: h.name, value: '[REDACTED]' }
      : { name: h.name, value: h.value },
  );
}

/**
 * Redacts Set-Cookie response headers before persisting response headers in reports.
 */
export function redactResponseHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> | undefined {
  if (!headers) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_RESPONSE_HEADERS.has(k.toLowerCase()) ? '[REDACTED]' : v;
  }
  return out;
}

function replaceTemplatePlaceholders(value: unknown, username: string, password: string): unknown {
  if (typeof value === 'string') {
    return value.replaceAll('{{username}}', username).replaceAll('{{password}}', password);
  }
  if (Array.isArray(value)) {
    return value.map((item) => replaceTemplatePlaceholders(item, username, password));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = replaceTemplatePlaceholders(v, username, password);
    }
    return out;
  }
  return value;
}

function buildLoginRequest(
  login: LoginConfig,
  target: VerifiedTarget,
  secrets: ResolvedSessionSecrets,
): { url: URL; request: ResolvedRequest } {
  let loginUrl: URL;
  try {
    loginUrl = new URL(login.url, target.url);
  } catch {
    throw new SessionLoginError(`Invalid login URL "${login.url}".`);
  }
  // Never send credentials to a different origin than the verified target.
  assertSameOrigin(target.url, loginUrl);

  const username = secrets.username ?? '';
  const password = secrets.password ?? '';
  const headers: RawHeader[] = Object.entries(login.headers ?? {}).map(([name, value]) => ({
    name,
    value,
  }));

  if (login.method === 'GET') {
    const params = new URLSearchParams(loginUrl.search);
    if (login.extraFields) {
      for (const [k, v] of Object.entries(login.extraFields)) {
        params.set(k, v);
      }
    }
    params.set(login.usernameField, username);
    params.set(login.passwordField, password);
    const rawQuery = params.toString();
    const pathPart = loginUrl.pathname || '/';
    return {
      url: loginUrl,
      request: {
        method: 'GET',
        path: pathPart,
        rawQuery,
        rawPath: rawQuery ? `${pathPart}?${rawQuery}` : pathPart,
        headers,
        transport: 'http',
      },
    };
  }

  let body: string;
  let contentType: string;
  if (login.contentType === 'json') {
    contentType = 'application/json';
    if (login.jsonTemplate) {
      const parsed = JSON.parse(login.jsonTemplate) as unknown;
      body = JSON.stringify(replaceTemplatePlaceholders(parsed, username, password));
    } else {
      body = JSON.stringify({
        ...(login.extraFields ?? {}),
        [login.usernameField]: username,
        [login.passwordField]: password,
      });
    }
  } else {
    contentType = 'application/x-www-form-urlencoded';
    const params = new URLSearchParams();
    if (login.extraFields) {
      for (const [k, v] of Object.entries(login.extraFields)) {
        params.set(k, v);
      }
    }
    params.set(login.usernameField, username);
    params.set(login.passwordField, password);
    body = params.toString();
  }

  if (!headers.some((h) => h.name.toLowerCase() === 'content-type')) {
    headers.push({ name: 'Content-Type', value: contentType });
  }

  const pathPart = loginUrl.pathname || '/';
  const rawQuery = loginUrl.search ? loginUrl.search.slice(1) : '';
  return {
    url: loginUrl,
    request: {
      method: login.method,
      path: pathPart,
      rawQuery,
      rawPath: rawQuery ? `${pathPart}?${rawQuery}` : pathPart,
      headers,
      body,
      contentType,
      transport: 'http',
    },
  };
}

function checkLoginSuccess(login: LoginConfig, response: HttpSendResult): { ok: boolean; reason: string } {
  if (response.error || response.timedOut || response.statusCode === undefined) {
    return {
      ok: false,
      reason: response.timedOut
        ? 'Login request timed out.'
        : `Login request failed: ${response.error ?? 'no HTTP status returned'}.`,
    };
  }

  const { statusCodes, redirectTargetIncludes, bodyContains } = login.success;
  if (statusCodes && !statusCodes.includes(response.statusCode)) {
    return {
      ok: false,
      reason: `Login returned HTTP ${response.statusCode}, expected one of [${statusCodes.join(', ')}].`,
    };
  }

  if (redirectTargetIncludes) {
    const location = response.headers['location'] ?? '';
    if (!location.includes(redirectTargetIncludes)) {
      return {
        ok: false,
        reason: `Login redirect Location did not include expected target "${redirectTargetIncludes}".`,
      };
    }
  }

  if (bodyContains && !response.bodyPreview.includes(bodyContains)) {
    return {
      ok: false,
      reason: `Login response body did not contain expected success marker.`,
    };
  }

  return { ok: true, reason: 'Login succeeded.' };
}

export interface SessionManagerStats {
  mode: SessionConfig['mode'];
  initialLoginSucceeded: boolean;
  reloginCount: number;
  maxReloginsPerExpiry: number;
}

/**
 * Manages authenticated session cookies/headers, initial login, expiry detection,
 * single-flight re-login on expiry, and secret redaction.
 */
export class SessionManager {
  readonly config: SessionConfig;
  readonly target: VerifiedTarget;
  readonly cookieJar: CookieJar;
  private readonly secrets: ResolvedSessionSecrets;
  private readonly staticHeaders: RawHeader[] = [];
  private readonly timeoutMs: number;
  private readonly defaultLoginRedirectPath?: string;

  private generation = 0;
  private reloginCount = 0;
  private initialLoginSucceeded = false;
  private inflightRelogin: Promise<boolean> | null = null;

  constructor(
    config: SessionConfig,
    target: VerifiedTarget,
    options: { env?: NodeJS.ProcessEnv; timeoutMs?: number; cookieJar?: CookieJar } = {},
  ) {
    this.config = config;
    this.target = target;
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.cookieJar = options.cookieJar ?? new CookieJar();
    this.secrets = resolveSessionSecrets(config, options.env);

    if (config.mode === 'static') {
      if (this.secrets.cookieHeader) {
        this.cookieJar.setStaticCookieHeader(this.secrets.cookieHeader, target.url);
      }
      if (this.secrets.authorizationHeader) {
        this.staticHeaders.push({
          name: 'Authorization',
          value: this.secrets.authorizationHeader,
        });
      }
      this.initialLoginSucceeded = true;
    } else if (config.login) {
      const loginUrl = new URL(config.login.url, target.url);
      assertSameOrigin(target.url, loginUrl);
      this.defaultLoginRedirectPath = loginUrl.pathname;
    }
  }

  get mode(): SessionConfig['mode'] {
    return this.config.mode;
  }

  getGeneration(): number {
    return this.generation;
  }

  getStats(): SessionManagerStats {
    return {
      mode: this.config.mode,
      initialLoginSucceeded: this.initialLoginSucceeded,
      reloginCount: this.reloginCount,
      maxReloginsPerExpiry: 1,
    };
  }

  /**
   * Performs the configured login request (no-op in static mode).
   * Throws `SessionLoginError` without leaking secrets if login fails.
   */
  async login(): Promise<void> {
    if (this.config.mode === 'static') {
      this.initialLoginSucceeded = true;
      return;
    }

    const loginCfg = this.config.login!;
    const { url, request } = buildLoginRequest(loginCfg, this.target, this.secrets);
    const response = await sendRequest(this.target, request, { timeoutMs: this.timeoutMs });

    const check = checkLoginSuccess(loginCfg, response);
    if (!check.ok) {
      throw new SessionLoginError(this.redactSecrets(check.reason));
    }

    if (response.setCookies && response.setCookies.length > 0) {
      this.cookieJar.setFromHeaders(response.setCookies, url);
    }

    this.generation += 1;
    this.initialLoginSucceeded = true;
  }

  /**
   * Returns Cookie and/or Authorization headers applicable to `requestUrl`.
   */
  getRequestHeaders(requestUrl: URL): RawHeader[] {
    const out: RawHeader[] = [...this.staticHeaders];
    const cookieHeader = this.cookieJar.getCookieHeader(requestUrl);
    if (cookieHeader) {
      out.push({ name: 'Cookie', value: cookieHeader });
    }
    return out;
  }

  /**
   * Stores any Set-Cookie headers returned by `requestUrl`.
   */
  captureResponse(response: Pick<HttpSendResult, 'setCookies'>, requestUrl: URL): void {
    if (response.setCookies && response.setCookies.length > 0) {
      this.cookieJar.setFromHeaders(response.setCookies, requestUrl);
    }
  }

  /**
   * Detects whether a response indicates the authenticated session has expired.
   */
  isSessionExpired(response: Pick<HttpSendResult, 'statusCode' | 'headers' | 'bodyPreview'>): boolean {
    const expiry = this.config.expiryDetection;
    const statusCodes = expiry?.statusCodes ?? [401];
    if (response.statusCode !== undefined && statusCodes.includes(response.statusCode)) {
      return true;
    }

    const redirectNeedle = expiry?.redirectTargetIncludes ?? this.defaultLoginRedirectPath;
    if (
      redirectNeedle &&
      response.statusCode !== undefined &&
      response.statusCode >= 300 &&
      response.statusCode < 400
    ) {
      const location = response.headers['location'] ?? '';
      if (location.includes(redirectNeedle)) {
        return true;
      }
    }

    if (expiry?.bodyContains && response.bodyPreview.includes(expiry.bodyContains)) {
      return true;
    }

    return false;
  }

  /**
   * Single-flight re-login when a request observes expiry on `observedGeneration`.
   * If another worker already refreshed the session, returns true without re-logging in.
   */
  async reloginIfExpired(observedGeneration: number): Promise<boolean> {
    if (this.config.mode !== 'login') return false;
    if (this.generation > observedGeneration) {
      return true;
    }
    if (!this.inflightRelogin) {
      this.inflightRelogin = (async () => {
        try {
          this.cookieJar.clear();
          await this.login();
          this.reloginCount += 1;
          return true;
        } catch {
          return false;
        } finally {
          this.inflightRelogin = null;
        }
      })();
    }
    return this.inflightRelogin;
  }

  /**
   * Scrubs known secret values from arbitrary strings (errors/logs).
   */
  redactSecrets(text: string): string {
    let out = text;
    const values = [
      this.secrets.password,
      this.secrets.cookieHeader,
      this.secrets.authorizationHeader,
    ];
    for (const secret of values) {
      if (secret && secret.length > 0) {
        out = out.replaceAll(secret, '[REDACTED]');
      }
    }
    return out;
  }
}
