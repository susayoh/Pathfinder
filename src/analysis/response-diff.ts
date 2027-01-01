export interface HttpResponseSnapshot {
  statusCode?: number;
  headers: Record<string, string>;
  body: string;
}

export interface HeaderChange {
  name: string;
  kind: 'added' | 'removed' | 'changed';
  baselineValue?: string;
  actualValue?: string;
}

export interface MarkerChange {
  marker: string;
  inBaseline: boolean;
  inActual: boolean;
  change: 'appeared' | 'disappeared' | 'unchanged-present' | 'unchanged-absent';
}

export interface ResponseDiffOptions {
  /** Key markers to check for appearance/disappearance between baseline and actual bodies. */
  markers?: readonly string[];
  /** Header names (case-insensitive) to exclude from header diffing and similarity. */
  ignoreHeaders?: readonly string[];
}

export interface ResponseDiffResult {
  /** Overall weighted similarity score in [0, 1]. */
  similarity: number;
  statusChanged: boolean;
  baselineStatus?: number;
  actualStatus?: number;
  headerChanges: HeaderChange[];
  headerSimilarity: number;
  bodyLengthDelta: number;
  bodySimilarity: number;
  markerChanges: MarkerChange[];
  markersAppeared: string[];
  markersDisappeared: string[];
}

export const DEFAULT_RESPONSE_MARKERS: readonly string[] = [
  'blocked',
  'forbidden',
  'access denied',
  'unauthorized',
  'rate limit',
  'too many requests',
  'bad request',
  'not found',
  'internal server error',
  'exception',
  'stack trace',
  'traceback',
  'syntax error',
  'debug',
];

const STATUS_WEIGHT = 0.25;
const HEADER_WEIGHT = 0.15;
const BODY_WEIGHT = 0.6;

function round4(value: number): number {
  return Math.round(value * 10000) / 10000;
}

function normalizeHeaders(
  headers: Record<string, string>,
  ignoreSet: Set<string>,
): Map<string, string> {
  const out = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase();
    if (ignoreSet.has(key)) continue;
    out.set(key, v);
  }
  return out;
}

function computeStatusSimilarity(baseline?: number, actual?: number): number {
  if (baseline === actual) return 1;
  if (baseline === undefined || actual === undefined) return 0;
  if (Math.floor(baseline / 100) === Math.floor(actual / 100)) return 0.5;
  return 0;
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  const [smaller, larger] = a.size <= b.size ? [a, b] : [b, a];
  for (const item of smaller) {
    if (larger.has(item)) intersection += 1;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 1 : intersection / union;
}

function tokenizeBody(body: string): Set<string> {
  const tokens = new Set<string>();
  const matches = body.toLowerCase().match(/[a-z0-9_]+/g);
  if (matches) {
    for (const token of matches) {
      tokens.add(token);
    }
  }
  return tokens;
}

/**
 * Pure HTTP response differ comparing status, headers, body length delta,
 * word-token Jaccard similarity, and key marker presence changes.
 */
export function diffResponses(
  baseline: HttpResponseSnapshot,
  actual: HttpResponseSnapshot,
  options: ResponseDiffOptions = {},
): ResponseDiffResult {
  const ignoreSet = new Set((options.ignoreHeaders ?? []).map((h) => h.toLowerCase()));
  const markers = options.markers ?? DEFAULT_RESPONSE_MARKERS;

  const statusChanged = baseline.statusCode !== actual.statusCode;
  const statusSimilarity = computeStatusSimilarity(baseline.statusCode, actual.statusCode);

  const baseHeaders = normalizeHeaders(baseline.headers, ignoreSet);
  const actualHeaders = normalizeHeaders(actual.headers, ignoreSet);
  const allHeaderNames = Array.from(new Set([...baseHeaders.keys(), ...actualHeaders.keys()])).sort();

  const headerChanges: HeaderChange[] = [];
  const baseHeaderPairs = new Set<string>();
  const actualHeaderPairs = new Set<string>();

  for (const name of allHeaderNames) {
    const baseVal = baseHeaders.get(name);
    const actualVal = actualHeaders.get(name);
    if (baseVal !== undefined) baseHeaderPairs.add(`${name}:${baseVal}`);
    if (actualVal !== undefined) actualHeaderPairs.add(`${name}:${actualVal}`);

    if (baseVal === undefined && actualVal !== undefined) {
      headerChanges.push({ name, kind: 'added', actualValue: actualVal });
    } else if (baseVal !== undefined && actualVal === undefined) {
      headerChanges.push({ name, kind: 'removed', baselineValue: baseVal });
    } else if (baseVal !== actualVal) {
      headerChanges.push({ name, kind: 'changed', baselineValue: baseVal, actualValue: actualVal });
    }
  }

  const headerSimilarity = jaccardSimilarity(baseHeaderPairs, actualHeaderPairs);

  const bodyLengthDelta = actual.body.length - baseline.body.length;
  let bodySimilarity: number;
  if (baseline.body === actual.body) {
    bodySimilarity = 1;
  } else {
    const baseTokens = tokenizeBody(baseline.body);
    const actualTokens = tokenizeBody(actual.body);
    if (baseTokens.size === 0 && actualTokens.size === 0) {
      // Both bodies contain only whitespace/punctuation but are not identical.
      bodySimilarity = 0;
    } else {
      bodySimilarity = jaccardSimilarity(baseTokens, actualTokens);
    }
  }

  const baseLower = baseline.body.toLowerCase();
  const actualLower = actual.body.toLowerCase();
  const markerChanges: MarkerChange[] = [];
  const markersAppeared: string[] = [];
  const markersDisappeared: string[] = [];

  for (const marker of markers) {
    const needle = marker.toLowerCase();
    const inBaseline = baseLower.includes(needle);
    const inActual = actualLower.includes(needle);
    let change: MarkerChange['change'];
    if (!inBaseline && inActual) {
      change = 'appeared';
      markersAppeared.push(marker);
    } else if (inBaseline && !inActual) {
      change = 'disappeared';
      markersDisappeared.push(marker);
    } else if (inBaseline && inActual) {
      change = 'unchanged-present';
    } else {
      change = 'unchanged-absent';
    }
    markerChanges.push({ marker, inBaseline, inActual, change });
  }

  const similarity = round4(
    STATUS_WEIGHT * statusSimilarity + HEADER_WEIGHT * headerSimilarity + BODY_WEIGHT * bodySimilarity,
  );

  return {
    similarity,
    statusChanged,
    baselineStatus: baseline.statusCode,
    actualStatus: actual.statusCode,
    headerChanges,
    headerSimilarity: round4(headerSimilarity),
    bodyLengthDelta,
    bodySimilarity: round4(bodySimilarity),
    markerChanges,
    markersAppeared,
    markersDisappeared,
  };
}
