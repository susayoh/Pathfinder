import type { TestCase } from './schema.js';
import type { LoadedCorpus } from './loader.js';

export interface DuplicateGroup {
  signature: string;
  caseIds: string[];
}

export interface CorpusAnalysisReport {
  sourceCount: number;
  totalCases: number;
  totalAttacks: number;
  totalClean: number;
  byCategory: Record<string, number>;
  duplicateIds: string[];
  exactDuplicates: DuplicateGroup[];
  normalizedDuplicates: DuplicateGroup[];
  injectionPoints: Record<string, number>;
  headerTargets: Record<string, number>;
  missingNotes: string[];
}

function canonicalizeObject(record: Record<string, string> | undefined, normalize: boolean): string {
  if (!record) return '';
  const entries = Object.entries(record)
    .map(([k, v]) =>
      normalize
        ? [k.toLowerCase().trim(), v.toLowerCase().replace(/\s+/g, ' ').trim()] as const
        : [k, v] as const,
    )
    .sort(([a], [b]) => a.localeCompare(b));
  return JSON.stringify(entries);
}

function canonicalizeRawHeaders(
  headers: ReadonlyArray<{ name: string; value: string }> | undefined,
  normalize: boolean,
): string {
  if (!headers) return '';
  const entries = headers.map((h) =>
    normalize
      ? [h.name.toLowerCase().trim(), h.value.toLowerCase().replace(/\s+/g, ' ').trim()] as const
      : [h.name, h.value] as const,
  );
  if (normalize) {
    entries.sort(([a, av], [b, bv]) => a.localeCompare(b) || av.localeCompare(bv));
  }
  return JSON.stringify(entries);
}

function requestSignature(tc: TestCase, normalize: boolean): string {
  const r = tc.request;
  const method = r.method.toUpperCase();
  const pathStr = normalize ? r.path.toLowerCase().trim() : r.path;
  const queryStr =
    r.rawQuery !== undefined
      ? normalize
        ? r.rawQuery.toLowerCase().replace(/\s+/g, ' ').trim()
        : r.rawQuery
      : canonicalizeObject(r.query, normalize);
  const headersStr = r.rawHeaders
    ? canonicalizeRawHeaders(r.rawHeaders, normalize)
    : canonicalizeObject(r.headers, normalize);
  const bodyStr = r.body
    ? normalize
      ? r.body.toLowerCase().replace(/\s+/g, ' ').trim()
      : r.body
    : '';
  return `${method}|${pathStr}|${queryStr}|${headersStr}|${bodyStr}|${r.transport}`;
}

function findDuplicateGroups(cases: readonly TestCase[], normalize: boolean): DuplicateGroup[] {
  const map = new Map<string, string[]>();
  for (const tc of cases) {
    const sig = requestSignature(tc, normalize);
    const list = map.get(sig) ?? [];
    list.push(tc.id);
    map.set(sig, list);
  }
  const groups: DuplicateGroup[] = [];
  for (const [signature, caseIds] of map.entries()) {
    if (caseIds.length > 1) {
      groups.push({ signature, caseIds });
    }
  }
  groups.sort((a, b) => a.caseIds[0]!.localeCompare(b.caseIds[0]!));
  return groups;
}

/**
 * Computes per-category counts, exact/normalized request duplicates, and injection
 * point coverage statistics over a loaded corpus.
 */
export function analyzeCorpus(loaded: LoadedCorpus): CorpusAnalysisReport {
  const byCategory: Record<string, number> = {};
  const seenIds = new Set<string>();
  const duplicateIds = new Set<string>();
  const injectionPoints: Record<string, number> = {};
  const headerTargets: Record<string, number> = {};
  const missingNotes: string[] = [];

  let totalAttacks = 0;
  let totalClean = 0;

  for (const tc of loaded.cases) {
    byCategory[tc.category] = (byCategory[tc.category] ?? 0) + 1;
    if (tc.category === 'clean') totalClean += 1;
    else totalAttacks += 1;

    if (seenIds.has(tc.id)) duplicateIds.add(tc.id);
    seenIds.add(tc.id);

    if (!tc.notes || tc.notes.trim().length < 4) {
      missingNotes.push(tc.id);
    }

    // Track injection point coverage from variationTarget or inferred request structure.
    const target = tc.variationTarget;
    if (target) {
      if (target.location === 'json-field' && target.key?.includes('.')) {
        injectionPoints['json-nested'] = (injectionPoints['json-nested'] ?? 0) + 1;
      } else {
        injectionPoints[target.location] = (injectionPoints[target.location] ?? 0) + 1;
      }
      if (target.location === 'header' && target.key) {
        const key = target.key.toLowerCase();
        headerTargets[key] = (headerTargets[key] ?? 0) + 1;
      }
    } else if (tc.request.rawQuery !== undefined) {
      injectionPoints['rawQuery'] = (injectionPoints['rawQuery'] ?? 0) + 1;
    } else if (tc.request.query && Object.keys(tc.request.query).length > 0) {
      injectionPoints['query'] = (injectionPoints['query'] ?? 0) + 1;
    } else if (tc.request.body && (tc.request.contentType ?? '').includes('json')) {
      injectionPoints['json-body'] = (injectionPoints['json-body'] ?? 0) + 1;
    } else if (tc.request.body && (tc.request.contentType ?? '').includes('form')) {
      injectionPoints['form-body'] = (injectionPoints['form-body'] ?? 0) + 1;
    } else if (tc.request.body) {
      injectionPoints['body'] = (injectionPoints['body'] ?? 0) + 1;
    } else {
      injectionPoints['path-only'] = (injectionPoints['path-only'] ?? 0) + 1;
    }
  }

  return {
    sourceCount: loaded.sources.length,
    totalCases: loaded.cases.length,
    totalAttacks,
    totalClean,
    byCategory,
    duplicateIds: Array.from(duplicateIds).sort(),
    exactDuplicates: findDuplicateGroups(loaded.cases, false),
    normalizedDuplicates: findDuplicateGroups(loaded.cases, true),
    injectionPoints,
    headerTargets,
    missingNotes,
  };
}
