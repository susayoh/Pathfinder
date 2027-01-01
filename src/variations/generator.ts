import type { RawHeader, TestCase } from '../corpus/schema.js';
import {
  BUILTIN_TRANSFORMS,
  DEFAULT_COMPOSED_SPECS,
  identityTransform,
  resolveTransform,
  type VariationLocation,
  type VariationTransform,
} from './transforms.js';

export interface ResolvedRequest {
  method: TestCase['request']['method'];
  path: string;
  rawQuery: string;
  /** Exact request-target sent on the wire (path + optional "?rawQuery"). */
  rawPath: string;
  headers: RawHeader[];
  body?: string;
  contentType?: string;
  transport: 'http' | 'raw';
}

export interface ExpandedTestCase {
  id: string;
  baseCase: TestCase;
  variationId: string;
  variationLabel: string;
  request: ResolvedRequest;
}

export interface GenerateVariationsOptions {
  /** Whether to generate non-identity variations at all (default true). */
  enabled?: boolean;
  /** Explicit list of transform IDs or composed expressions (e.g. "case-toggle+url-encode"). */
  transforms?: string[];
  /** Include default composed transform pipelines (default true when transforms not overridden). */
  includeComposed?: boolean;
  /** Whether to generate variations for clean-traffic cases (default false). */
  includeCleanVariations?: boolean;
  /** Cap total variations (including identity) generated per base case. */
  maxPerCase?: number;
}

function encodeQueryComponent(value: string, preEncoded: boolean): string {
  if (!preEncoded) {
    return encodeURIComponent(value);
  }
  // Keep valid percent triplets verbatim while UTF-8 percent-encoding any raw non-ASCII or unsafe chars.
  let out = '';
  let i = 0;
  while (i < value.length) {
    if (value[i] === '%' && /^[0-9A-Fa-f]{2}$/.test(value.slice(i + 1, i + 3))) {
      out += value.slice(i, i + 3);
      i += 3;
      continue;
    }
    const cp = value.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    if (/[A-Za-z0-9\-_.~%!*'();:@&=+$,/?#[\]]/.test(ch) && ch !== '%') {
      // Encode control/whitespace/angle/quote/non-ASCII even when preEncoded is true so the wire target stays valid HTTP/1.1.
      out += ch === ' ' ? '%20' : ch;
    } else {
      out += encodeURIComponent(ch);
    }
    i += ch.length;
  }
  return out;
}

function encodePathSegmentValue(value: string, preEncoded: boolean): string {
  if (preEncoded) {
    return encodeQueryComponent(value, true);
  }
  let out = '';
  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    // Preserve raw path delimiters (/ and \) and already-encoded triplets while escaping non-ASCII/space/controls.
    if (ch === '%' && /^[0-9A-Fa-f]{2}$/.test(value.slice(i + 1, i + 3))) {
      out += value.slice(i, i + 3);
      i += 3;
      continue;
    }
    if (cp >= 0x21 && cp <= 0x7e && ch !== ' ' && ch !== '"' && ch !== '<' && ch !== '>') {
      out += ch;
    } else {
      out += encodeURIComponent(ch);
    }
    i += ch.length;
  }
  return out;
}

function buildHeaders(tc: TestCase, override?: { name: string; value: string }): RawHeader[] {
  const headers: RawHeader[] = [];
  if (tc.request.rawHeaders) {
    for (const h of tc.request.rawHeaders) {
      if (override && h.name.toLowerCase() === override.name.toLowerCase()) {
        headers.push({ name: h.name, value: override.value });
      } else {
        headers.push({ name: h.name, value: h.value });
      }
    }
  } else if (tc.request.headers) {
    for (const [name, value] of Object.entries(tc.request.headers)) {
      if (override && name.toLowerCase() === override.name.toLowerCase()) {
        headers.push({ name, value: override.value });
      } else {
        headers.push({ name, value });
      }
    }
  }
  if (tc.request.contentType) {
    const hasCt = headers.some((h) => h.name.toLowerCase() === 'content-type');
    if (!hasCt) {
      headers.push({ name: 'Content-Type', value: tc.request.contentType });
    }
  }
  return headers;
}

function serializeQueryRecord(
  query: Record<string, string>,
  override?: { key: string; value: string; preEncoded: boolean },
): string {
  const parts: string[] = [];
  for (const [key, val] of Object.entries(query)) {
    const encodedKey = encodeURIComponent(key);
    if (override && key === override.key) {
      parts.push(`${encodedKey}=${encodeQueryComponent(override.value, override.preEncoded)}`);
    } else {
      parts.push(`${encodedKey}=${encodeURIComponent(val)}`);
    }
  }
  return parts.join('&');
}

function buildRawPath(pathPart: string, rawQuery: string): string {
  return rawQuery.length > 0 ? `${pathPart}?${rawQuery}` : pathPart;
}

function hasInvalidHeaderChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 && code !== 0x09) return true;
    if (code > 0x7e) return true;
  }
  return false;
}

export function serializeBaseRequest(tc: TestCase): ResolvedRequest {
  const pathPart = encodePathSegmentValue(tc.request.path, false);
  const rawQuery =
    tc.request.rawQuery !== undefined
      ? tc.request.rawQuery
      : tc.request.query
        ? serializeQueryRecord(tc.request.query)
        : '';

  return {
    method: tc.request.method,
    path: pathPart,
    rawQuery,
    rawPath: buildRawPath(pathPart, rawQuery),
    headers: buildHeaders(tc),
    body: tc.request.body,
    contentType: tc.request.contentType,
    transport: tc.request.transport,
  };
}

export function requestFingerprint(req: ResolvedRequest): string {
  return JSON.stringify({
    m: req.method,
    p: req.rawPath,
    h: req.headers,
    b: req.body ?? '',
    t: req.transport,
  });
}

function applyToFormField(
  rawBody: string,
  targetKey: string,
  transform: VariationTransform,
  ctx: { category: TestCase['category']; location: VariationLocation },
): string | null {
  const pairs = rawBody.split('&');
  let found = false;
  const out = pairs.map((pair) => {
    const eq = pair.indexOf('=');
    if (eq === -1) return pair;
    const rawKey = pair.slice(0, eq);
    const decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
    if (decodedKey !== targetKey) return pair;
    found = true;
    const rawVal = pair.slice(eq + 1);
    const decodedVal = decodeURIComponent(rawVal.replace(/\+/g, ' '));
    const mutated = transform.apply(decodedVal, ctx);
    const encoded = encodeQueryComponent(mutated, transform.preEncoded === true);
    return `${rawKey}=${encoded}`;
  });
  return found ? out.join('&') : null;
}

function setNestedJsonField(obj: unknown, pathKey: string, updater: (val: string) => string): boolean {
  if (!obj || typeof obj !== 'object') return false;
  const parts = pathKey.split('.');
  let cursor: Record<string, unknown> = obj as Record<string, unknown>;
  for (let i = 0; i < parts.length - 1; i++) {
    const next = cursor[parts[i]!];
    if (!next || typeof next !== 'object') return false;
    cursor = next as Record<string, unknown>;
  }
  const leaf = parts[parts.length - 1]!;
  if (typeof cursor[leaf] !== 'string') return false;
  cursor[leaf] = updater(cursor[leaf] as string);
  return true;
}

export function applyVariationToCase(
  tc: TestCase,
  transform: VariationTransform,
): ResolvedRequest | null {
  if (transform.id === 'identity') {
    return serializeBaseRequest(tc);
  }

  const target = tc.variationTarget;
  if (!target || target.location === 'none') {
    return null;
  }

  const ctx = { category: tc.category, location: target.location };
  const preEncoded = transform.preEncoded === true;
  const base = serializeBaseRequest(tc);

  switch (target.location) {
    case 'query': {
      if (!target.key || !tc.request.query || !(target.key in tc.request.query)) return null;
      const original = tc.request.query[target.key]!;
      const mutated = transform.apply(original, ctx);
      const rawQuery = serializeQueryRecord(tc.request.query, {
        key: target.key,
        value: mutated,
        preEncoded,
      });
      return {
        ...base,
        rawQuery,
        rawPath: buildRawPath(base.path, rawQuery),
      };
    }

    case 'path': {
      const seg = target.segment;
      if (seg) {
        const idx = tc.request.path.indexOf(seg);
        if (idx === -1) return null;
        const mutated = transform.apply(seg, ctx);
        const encodedMutated = encodePathSegmentValue(mutated, preEncoded);
        const prefix = encodePathSegmentValue(tc.request.path.slice(0, idx), false);
        const suffix = encodePathSegmentValue(tc.request.path.slice(idx + seg.length), false);
        const nextPath = `${prefix}${encodedMutated}${suffix}`;
        return {
          ...base,
          path: nextPath,
          rawPath: buildRawPath(nextPath, base.rawQuery),
        };
      }
      const bodyPath = tc.request.path.slice(1);
      if (!bodyPath) return null;
      const mutated = transform.apply(bodyPath, ctx);
      const nextPath = `/${encodePathSegmentValue(mutated, preEncoded)}`;
      return {
        ...base,
        path: nextPath,
        rawPath: buildRawPath(nextPath, base.rawQuery),
      };
    }

    case 'header': {
      if (!target.key) return null;
      const headerEntry = base.headers.find((h) => h.name.toLowerCase() === target.key!.toLowerCase());
      if (!headerEntry) return null;
      const mutated = transform.apply(headerEntry.value, ctx);
      if (tc.request.transport === 'http' && hasInvalidHeaderChars(mutated)) {
        return null;
      }
      return {
        ...base,
        headers: buildHeaders(tc, { name: headerEntry.name, value: mutated }),
      };
    }

    case 'json-field': {
      if (!target.key || !tc.request.body) return null;
      let parsed: unknown;
      try {
        parsed = JSON.parse(tc.request.body) as unknown;
      } catch {
        return null;
      }
      const updated = setNestedJsonField(parsed, target.key, (val) => transform.apply(val, ctx));
      if (!updated) return null;
      return {
        ...base,
        body: JSON.stringify(parsed),
      };
    }

    case 'form-field': {
      if (!target.key || !tc.request.body) return null;
      const nextBody = applyToFormField(tc.request.body, target.key, transform, ctx);
      if (nextBody === null) return null;
      return {
        ...base,
        body: nextBody,
      };
    }

    case 'body': {
      if (!tc.request.body) return null;
      if (target.segment) {
        const idx = tc.request.body.indexOf(target.segment);
        if (idx === -1) return null;
        const mutated = transform.apply(target.segment, ctx);
        return {
          ...base,
          body: `${tc.request.body.slice(0, idx)}${mutated}${tc.request.body.slice(idx + target.segment.length)}`,
        };
      }
      return {
        ...base,
        body: transform.apply(tc.request.body, ctx),
      };
    }
  }
}

function selectTransformsForCase(
  tc: TestCase,
  options: GenerateVariationsOptions,
): VariationTransform[] {
  const globalEnabled = options.enabled ?? true;
  if (!globalEnabled) return [];
  if (tc.variations?.enabled === false) return [];
  if (!tc.variationTarget || tc.variationTarget.location === 'none') return [];
  if (tc.category === 'clean' && !options.includeCleanVariations) return [];

  const location = tc.variationTarget.location;
  const excludeSet = new Set(tc.variations?.exclude ?? []);

  let candidates: VariationTransform[];
  if (options.transforms && options.transforms.length > 0) {
    candidates = options.transforms.map((spec) => resolveTransform(spec));
  } else if (tc.variations?.include && tc.variations.include.length > 0) {
    candidates = tc.variations.include.map((spec) => resolveTransform(spec));
  } else {
    candidates = BUILTIN_TRANSFORMS.filter((t) => t.id !== 'identity');
    if (options.includeComposed ?? true) {
      candidates = [...candidates, ...DEFAULT_COMPOSED_SPECS.map((s) => resolveTransform(s))];
    }
  }

  return candidates.filter((t) => {
    if (t.id === 'identity') return false;
    if (excludeSet.has(t.id)) return false;
    if (t.excludedLocations?.includes(location)) return false;
    if (!options.transforms && !tc.variations?.include && t.defaultCategories) {
      if (!t.defaultCategories.includes(tc.category)) return false;
    }
    return true;
  });
}

export function generateVariations(
  cases: readonly TestCase[],
  options: GenerateVariationsOptions = {},
): ExpandedTestCase[] {
  const expanded: ExpandedTestCase[] = [];
  const maxPerCase = options.maxPerCase && options.maxPerCase >= 1 ? options.maxPerCase : Number.POSITIVE_INFINITY;

  for (const tc of cases) {
    const seenFingerprints = new Set<string>();
    const baselineReq = serializeBaseRequest(tc);
    seenFingerprints.add(requestFingerprint(baselineReq));

    expanded.push({
      id: `${tc.id}::identity`,
      baseCase: tc,
      variationId: identityTransform.id,
      variationLabel: identityTransform.name,
      request: baselineReq,
    });

    if (maxPerCase <= 1) continue;

    let countForCase = 1;
    const transforms = selectTransformsForCase(tc, options);
    for (const transform of transforms) {
      if (countForCase >= maxPerCase) break;
      const mutatedReq = applyVariationToCase(tc, transform);
      if (!mutatedReq) continue;
      const fp = requestFingerprint(mutatedReq);
      if (seenFingerprints.has(fp)) continue;
      seenFingerprints.add(fp);

      expanded.push({
        id: `${tc.id}::${transform.id}`,
        baseCase: tc,
        variationId: transform.id,
        variationLabel: transform.name,
        request: mutatedReq,
      });
      countForCase += 1;
    }
  }

  return expanded;
}
