export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  expiresAt?: number;
  secure: boolean;
  httpOnly: boolean;
  createdAt: number;
}

function defaultCookiePath(urlPathname: string): string {
  if (!urlPathname || !urlPathname.startsWith('/')) return '/';
  const lastSlash = urlPathname.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  return urlPathname.slice(0, lastSlash);
}

function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/^\.+/, '');
}

/**
 * RFC 6265 §5.1.3 domain matching.
 */
function domainMatches(hostname: string, cookieDomain: string): boolean {
  const host = hostname.toLowerCase();
  const domain = normalizeDomain(cookieDomain);
  if (host === domain) return true;
  if (!host.endsWith(`.${domain}`)) return false;
  // IP addresses must match exactly, never via suffix.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return false;
  return true;
}

/**
 * RFC 6265 §5.1.4 path matching.
 */
function pathMatches(requestPath: string, cookiePath: string): boolean {
  const reqPath = requestPath || '/';
  if (reqPath === cookiePath) return true;
  if (reqPath.startsWith(cookiePath)) {
    if (cookiePath.endsWith('/')) return true;
    if (reqPath[cookiePath.length] === '/') return true;
  }
  return false;
}

/**
 * Parses a single Set-Cookie response header relative to `requestUrl`.
 * Returns null if malformed or rejected for cross-domain scoping.
 */
export function parseSetCookieHeader(
  header: string,
  requestUrl: URL,
  now: number = Date.now(),
): StoredCookie | null {
  const parts = header.split(';');
  const first = parts.shift()?.trim();
  if (!first) return null;

  const eqIdx = first.indexOf('=');
  if (eqIdx <= 0) return null;
  const name = first.slice(0, eqIdx).trim();
  const value = first.slice(eqIdx + 1).trim();
  if (!name) return null;

  const reqHost = requestUrl.hostname.toLowerCase();
  let domain = reqHost;
  let hostOnly = true;
  let cookiePath = defaultCookiePath(requestUrl.pathname);
  let expiresAt: number | undefined;
  let hasMaxAge = false;
  let secure = false;
  let httpOnly = false;

  for (const rawAttr of parts) {
    const attr = rawAttr.trim();
    if (!attr) continue;
    const attrEq = attr.indexOf('=');
    const attrName = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const attrVal = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

    if (attrName === 'domain' && attrVal) {
      const normalized = normalizeDomain(attrVal);
      if (!normalized || !domainMatches(reqHost, normalized)) {
        // Reject cookies attempting to scope outside the responding host.
        return null;
      }
      domain = normalized;
      hostOnly = false;
    } else if (attrName === 'path' && attrVal.startsWith('/')) {
      cookiePath = attrVal;
    } else if (attrName === 'max-age') {
      const parsed = Number.parseInt(attrVal, 10);
      if (Number.isFinite(parsed) && /^-?\d+$/.test(attrVal)) {
        hasMaxAge = true;
        expiresAt = parsed <= 0 ? now - 1 : now + parsed * 1000;
      }
    } else if (attrName === 'expires' && !hasMaxAge) {
      const parsedMs = Date.parse(attrVal);
      if (Number.isFinite(parsedMs)) {
        expiresAt = parsedMs;
      }
    } else if (attrName === 'secure') {
      secure = true;
    } else if (attrName === 'httponly') {
      httpOnly = true;
    }
  }

  return {
    name,
    value,
    domain,
    hostOnly,
    path: cookiePath,
    expiresAt,
    secure,
    httpOnly,
    createdAt: now,
  };
}

/**
 * In-memory RFC 6265-style cookie jar with expiry, domain/host-only,
 * path, and Secure-attribute scoping.
 */
export class CookieJar {
  private readonly cookies = new Map<string, StoredCookie>();
  private seq = 0;

  private keyFor(cookie: Pick<StoredCookie, 'name' | 'domain' | 'path'>): string {
    return `${cookie.domain}\t${cookie.path}\t${cookie.name}`;
  }

  setCookie(cookie: StoredCookie, now: number = Date.now()): void {
    const key = this.keyFor(cookie);
    if (cookie.expiresAt !== undefined && cookie.expiresAt <= now) {
      this.cookies.delete(key);
      return;
    }
    this.seq += 1;
    const existing = this.cookies.get(key);
    this.cookies.set(key, {
      ...cookie,
      createdAt: existing ? existing.createdAt : this.seq,
    });
  }

  setFromHeaders(setCookieHeaders: readonly string[], requestUrl: URL, now: number = Date.now()): void {
    for (const raw of setCookieHeaders) {
      const parsed = parseSetCookieHeader(raw, requestUrl, now);
      if (!parsed) continue;
      this.setCookie(parsed, now);
    }
  }

  /**
   * Loads static `name=value; name2=value2` cookies scoped to the given target URL.
   */
  setStaticCookieHeader(cookieHeader: string, targetUrl: URL, now: number = Date.now()): void {
    const pairs = cookieHeader.split(';');
    for (const pair of pairs) {
      const trimmed = pair.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const name = trimmed.slice(0, eq).trim();
      const value = trimmed.slice(eq + 1).trim();
      if (!name) continue;
      this.setCookie(
        {
          name,
          value,
          domain: targetUrl.hostname.toLowerCase(),
          hostOnly: true,
          path: '/',
          secure: targetUrl.protocol === 'https:',
          httpOnly: true,
          createdAt: now,
        },
        now,
      );
    }
  }

  pruneExpired(now: number = Date.now()): void {
    for (const [key, cookie] of this.cookies.entries()) {
      if (cookie.expiresAt !== undefined && cookie.expiresAt <= now) {
        this.cookies.delete(key);
      }
    }
  }

  getMatchingCookies(requestUrl: URL, now: number = Date.now()): StoredCookie[] {
    this.pruneExpired(now);
    const reqHost = requestUrl.hostname.toLowerCase();
    const reqPath = requestUrl.pathname || '/';
    const isHttps = requestUrl.protocol === 'https:';

    const matches: StoredCookie[] = [];
    for (const cookie of this.cookies.values()) {
      if (cookie.hostOnly) {
        if (reqHost !== cookie.domain) continue;
      } else if (!domainMatches(reqHost, cookie.domain)) {
        continue;
      }
      if (!pathMatches(reqPath, cookie.path)) continue;
      if (cookie.secure && !isHttps) continue;
      matches.push({ ...cookie });
    }

    matches.sort((a, b) => b.path.length - a.path.length || a.createdAt - b.createdAt);
    return matches;
  }

  getCookieHeader(requestUrl: URL, now: number = Date.now()): string | undefined {
    const matching = this.getMatchingCookies(requestUrl, now);
    if (matching.length === 0) return undefined;
    return matching.map((c) => `${c.name}=${c.value}`).join('; ');
  }

  getAll(now: number = Date.now()): StoredCookie[] {
    this.pruneExpired(now);
    return Array.from(this.cookies.values()).map((c) => ({ ...c }));
  }

  size(now: number = Date.now()): number {
    this.pruneExpired(now);
    return this.cookies.size;
  }

  clear(): void {
    this.cookies.clear();
  }
}
