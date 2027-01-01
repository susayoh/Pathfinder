import { nowEventTs, type PathfinderEventSink } from '../runner/events.js';
import { sendRequest } from '../runner/http-client.js';
import { AsyncRateLimiter } from '../runner/rate-limiter.js';
import { assertSameOrigin, enforceTargetSafety, type TargetSafetyOptions } from '../runner/safety.js';
import type { SessionManager } from '../session/manager.js';
import { parseHtmlDocument } from './html-parser.js';

export type SurfaceKind = 'query' | 'form-field' | 'json-field';

export interface DiscoveredSurface {
  id: string;
  method: 'GET' | 'POST';
  path: string;
  kind: SurfaceKind;
  param: string;
  enctype?: string;
  source: 'crawl' | 'seed';
}

export interface SkippedPath {
  path: string;
  reason: string;
}

export interface SurfaceMap {
  targetOrigin: string;
  pagesCrawled: number;
  routes: string[];
  formsFound: number;
  surfaces: DiscoveredSurface[];
  skipped: SkippedPath[];
}

export interface CrawlOptions {
  targetUrl: string;
  safety?: TargetSafetyOptions;
  /** Additional seed URLs or paths (e.g. ["/api/search?q=test"]) for API-only apps. */
  seeds?: string[];
  maxPages?: number;
  maxDepth?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  /** Patterns of paths skipped during crawling to avoid side effects. */
  skipPatterns?: RegExp[];
  /** When true, avoids opening network sockets and maps only explicit seeds. */
  seedsOnly?: boolean;
  /** Optional authenticated session manager providing cookies/Authorization headers. */
  sessionManager?: SessionManager;
  /** Optional structured event sink for live exploration graphs (--events). */
  onEvent?: PathfinderEventSink;
}

const DEFAULT_SKIP_PATTERNS: readonly RegExp[] = [
  /\/logout\b/i,
  /\/sign[-_]?out\b/i,
  /\/delete\b/i,
  /\/remove\b/i,
  /\/destroy\b/i,
  /\/reset\b/i,
  /^\/_aegis(\/|$)/i,
  /\.(png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|css|map|pdf|zip)$/i,
];

function shouldSkipPath(pathname: string, patterns: readonly RegExp[]): string | null {
  for (const re of patterns) {
    if (re.test(pathname)) {
      return `Matches skip pattern ${re.toString()}`;
    }
  }
  return null;
}

function surfaceKey(method: 'GET' | 'POST', pathname: string, kind: SurfaceKind, param: string): string {
  return `${method} ${pathname} [${kind}:${param}]`;
}

export async function crawlTargetSurfaces(options: CrawlOptions): Promise<SurfaceMap> {
  const target = enforceTargetSafety(options.targetUrl, options.safety);
  const maxPages = Math.max(1, Math.min(200, options.maxPages ?? 25));
  const maxDepth = Math.max(0, Math.min(5, options.maxDepth ?? 2));
  const rateLimitRps = options.rateLimitRps ?? 15;
  const timeoutMs = options.timeoutMs ?? 5000;
  const skipPatterns = options.skipPatterns ?? [...DEFAULT_SKIP_PATTERNS];

  const limiter = new AsyncRateLimiter(rateLimitRps);
  const visitedPages = new Set<string>();
  const routesSet = new Set<string>();
  const surfaceMap = new Map<string, DiscoveredSurface>();
  const skippedMap = new Map<string, SkippedPath>();
  let formsFound = 0;

  const queue: Array<{ url: URL; depth: number }> = [];

  const emit = options.onEvent;

  const enqueue = (rawRef: string, base: URL, depth: number, source: 'crawl' | 'seed', parentRoute?: string) => {
    let resolved: URL;
    try {
      resolved = new URL(rawRef, base);
    } catch {
      return;
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
    if (resolved.origin !== target.url.origin) {
      const reason = 'Cross-origin URL ignored by same-origin guard';
      skippedMap.set(resolved.href, {
        path: resolved.href,
        reason,
      });
      emit?.({
        type: 'route:discovered',
        ts: nowEventTs(),
        method: 'GET',
        path: resolved.href,
        source,
        parentRoute,
        skipped: true,
        skipReason: reason,
      });
      return;
    }
    assertSameOrigin(target.url, resolved);

    const pathname = resolved.pathname || '/';
    const skipReason = shouldSkipPath(pathname, skipPatterns);
    if (skipReason) {
      skippedMap.set(pathname, { path: pathname, reason: skipReason });
      emit?.({
        type: 'route:discovered',
        ts: nowEventTs(),
        method: 'GET',
        path: pathname,
        source,
        parentRoute,
        skipped: true,
        skipReason,
      });
      return;
    }

    const isNewRoute = !routesSet.has(pathname);
    routesSet.add(pathname);
    const params: string[] = [];
    for (const key of resolved.searchParams.keys()) {
      params.push(key);
      const id = surfaceKey('GET', pathname, 'query', key);
      if (!surfaceMap.has(id)) {
        surfaceMap.set(id, { id, method: 'GET', path: pathname, kind: 'query', param: key, source });
      }
    }
    if (isNewRoute) {
      emit?.({
        type: 'route:discovered',
        ts: nowEventTs(),
        method: 'GET',
        path: pathname,
        source,
        parentRoute,
        params: params.length > 0 ? params : undefined,
      });
    }

    const pageKey = `${pathname}${resolved.search}`;
    if (!visitedPages.has(pageKey) && depth <= maxDepth) {
      queue.push({ url: resolved, depth });
    }
  };

  enqueue(target.url.pathname + target.url.search, target.url, 0, 'seed');
  for (const seed of options.seeds ?? []) {
    enqueue(seed, target.url, 0, 'seed');
  }

  let pagesCrawled = 0;
  if (!options.seedsOnly) {
    while (queue.length > 0 && pagesCrawled < maxPages) {
      const next = queue.shift()!;
      const pageKey = `${next.url.pathname}${next.url.search}`;
      if (visitedPages.has(pageKey)) continue;
      visitedPages.add(pageKey);

      assertSameOrigin(target.url, next.url);
      await limiter.acquire();

      const session = options.sessionManager;
      const reqHeaders = [
        { name: 'Accept', value: 'text/html,application/json;q=0.9,*/*;q=0.5' },
        ...(session ? session.getRequestHeaders(next.url) : []),
      ];
      const observedGen = session?.getGeneration() ?? 0;

      let res = await sendRequest(
        target,
        {
          method: 'GET',
          path: next.url.pathname || '/',
          rawQuery: next.url.search ? next.url.search.slice(1) : '',
          rawPath: `${next.url.pathname || '/'}${next.url.search}`,
          headers: reqHeaders,
          transport: 'http',
        },
        { timeoutMs, maxBodyBytes: 256 * 1024 },
      );
      if (session) {
        session.captureResponse(res, next.url);
        if (session.isSessionExpired(res) && session.mode === 'login') {
          const refreshed = await session.reloginIfExpired(observedGen);
          if (refreshed) {
            await limiter.acquire();
            const retryHeaders = [
              { name: 'Accept', value: 'text/html,application/json;q=0.9,*/*;q=0.5' },
              ...session.getRequestHeaders(next.url),
            ];
            res = await sendRequest(
              target,
              {
                method: 'GET',
                path: next.url.pathname || '/',
                rawQuery: next.url.search ? next.url.search.slice(1) : '',
                rawPath: `${next.url.pathname || '/'}${next.url.search}`,
                headers: retryHeaders,
                transport: 'http',
              },
              { timeoutMs, maxBodyBytes: 256 * 1024 },
            );
            session.captureResponse(res, next.url);
          }
        }
      }

      pagesCrawled += 1;

      if (res.headers.location) {
        enqueue(res.headers.location, next.url, next.depth + 1, 'crawl', next.url.pathname || '/');
      }

      const contentType = (res.headers['content-type'] ?? '').toLowerCase();
      if (!contentType.includes('text/html') && !res.bodyPreview.includes('<form') && !res.bodyPreview.includes('<a ')) {
        continue;
      }

      const parsed = parseHtmlDocument(res.bodyPreview);
      for (const link of parsed.links) {
        if (link.href.startsWith('#') || link.href.startsWith('mailto:') || link.href.startsWith('tel:') || link.href.startsWith('javascript:')) {
          continue;
        }
        enqueue(link.href, next.url, next.depth + 1, 'crawl', next.url.pathname || '/');
      }

      for (const form of parsed.forms) {
        let actionUrl: URL;
        try {
          actionUrl = new URL(form.action || next.url.pathname, next.url);
        } catch {
          continue;
        }
        if (actionUrl.origin !== target.url.origin) {
          skippedMap.set(actionUrl.href, {
            path: actionUrl.href,
            reason: 'Cross-origin form action ignored',
          });
          continue;
        }
        assertSameOrigin(target.url, actionUrl);
        const actionPath = actionUrl.pathname || '/';
        const skipReason = shouldSkipPath(actionPath, skipPatterns);
        if (skipReason) {
          skippedMap.set(actionPath, { path: actionPath, reason: skipReason });
          continue;
        }

        formsFound += 1;
        routesSet.add(actionPath);

        for (const field of form.fields) {
          const kind: SurfaceKind =
            form.method === 'GET'
              ? 'query'
              : form.enctype.includes('json')
                ? 'json-field'
                : 'form-field';
          const id = surfaceKey(form.method, actionPath, kind, field.name);
          if (!surfaceMap.has(id)) {
            surfaceMap.set(id, {
              id,
              method: form.method,
              path: actionPath,
              kind,
              param: field.name,
              enctype: form.enctype,
              source: 'crawl',
            });
          }
        }
      }
    }
  }

  return {
    targetOrigin: target.url.origin,
    pagesCrawled,
    routes: Array.from(routesSet).sort(),
    formsFound,
    surfaces: Array.from(surfaceMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
    skipped: Array.from(skippedMap.values()).sort((a, b) => a.path.localeCompare(b.path)),
  };
}
