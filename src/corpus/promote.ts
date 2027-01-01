import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { resolveStateDir } from '../runner/target-modes.js';
import { loadCorpus, type LoadedCorpus, type LoadCorpusOptions } from './loader.js';
import {
  CorpusFileSchema,
  TestCaseSchema,
  type CorpusFile,
  type HttpMethod,
  type TestCase,
  type TestCategory,
  type Verdict,
} from './schema.js';

export type PromotionSource = 'brain' | 'followup' | 'finding';

export interface PromotionCandidate {
  id?: string;
  name: string;
  category: TestCategory;
  expectedVerdict: Verdict;
  method: string;
  rawPath: string;
  headers?: Array<{ name: string; value: string }>;
  body?: string;
  contentType?: string;
  notes?: string;
  tags?: string[];
  source: PromotionSource;
  sourceRef?: string;
}

export interface PromotionResult {
  filePath: string;
  promoted: TestCase[];
  skippedDuplicates: number;
  invalid: Array<{ candidate: PromotionCandidate; error: string }>;
  totalPromotedInStore: number;
}

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
  'x-goog-api-key',
  'x-forwarded-for',
  'host',
]);

export function defaultCorpusExtensionPath(): string {
  return path.join(resolveStateDir(), 'corpus-ext', 'promoted.yaml');
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'case';
}

export function corpusRequestFingerprint(input: {
  method: string;
  path: string;
  rawQuery?: string;
  body?: string;
  category: string;
}): string {
  return [
    input.category.toLowerCase(),
    input.method.toUpperCase(),
    input.path,
    input.rawQuery ?? '',
    input.body ?? '',
  ].join('|');
}

function testCaseFingerprint(tc: TestCase): string {
  const query =
    tc.request.rawQuery ??
    (tc.request.query ? new URLSearchParams(tc.request.query).toString() : '');
  return corpusRequestFingerprint({
    category: tc.category,
    method: tc.request.method,
    path: tc.request.path,
    rawQuery: query,
    body: tc.request.body,
  });
}

function normalizeMethod(method: string): HttpMethod {
  const upper = method.toUpperCase();
  if (
    upper === 'GET' ||
    upper === 'POST' ||
    upper === 'PUT' ||
    upper === 'DELETE' ||
    upper === 'PATCH' ||
    upper === 'HEAD' ||
    upper === 'OPTIONS'
  ) {
    return upper;
  }
  return 'GET';
}

/**
 * Converts a confirmed finding, brain proposal, or follow-up check into a
 * strictly Zod-validated TestCase safe for local regression-corpus storage.
 * Strips sensitive/hop headers and marks origin clearly via tags.
 */
export function buildPromotedCase(candidate: PromotionCandidate): TestCase {
  const qIdx = candidate.rawPath.indexOf('?');
  const rawPathOnly = (qIdx === -1 ? candidate.rawPath : candidate.rawPath.slice(0, qIdx)) || '/';
  const normalizedPath = rawPathOnly.startsWith('/') ? rawPathOnly : `/${rawPathOnly}`;
  const rawQuery = qIdx === -1 ? undefined : candidate.rawPath.slice(qIdx + 1) || undefined;

  const safeHeaders = (candidate.headers ?? []).filter(
    (h) => h.name && !SENSITIVE_HEADER_NAMES.has(h.name.toLowerCase()),
  );

  const idSeed = candidate.id
    ? slugify(candidate.id)
    : slugify(`${candidate.category}-${candidate.method}-${normalizedPath}`);
  const id = idSeed.startsWith('promoted-') ? idSeed : `promoted-${idSeed}`;

  const baseTags = new Set<string>([
    ...(candidate.tags ?? []).filter(Boolean),
    'promoted',
    `source:${candidate.source}`,
  ]);

  const rawCase = {
    id,
    name: candidate.name.slice(0, 120) || `Promoted ${candidate.category} check`,
    category: candidate.category,
    expectedVerdict: candidate.expectedVerdict,
    request: {
      method: normalizeMethod(candidate.method),
      path: normalizedPath,
      ...(rawQuery ? { rawQuery } : {}),
      ...(safeHeaders.length > 0 ? { rawHeaders: safeHeaders } : {}),
      ...(candidate.body !== undefined && candidate.body.length > 0 ? { body: candidate.body } : {}),
      ...(candidate.contentType ? { contentType: candidate.contentType } : {}),
      transport: 'http' as const,
    },
    variationTarget: { location: 'none' as const },
    tags: [...baseTags],
    notes:
      candidate.notes?.trim() ||
      `Promoted from confirmed ${candidate.source}${candidate.sourceRef ? ` (${candidate.sourceRef})` : ''} finding.`,
  };

  return TestCaseSchema.parse(rawCase);
}

export function loadPromotedCorpusFile(filePath: string = defaultCorpusExtensionPath()): CorpusFile {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return {
      schemaVersion: '1.0.0',
      name: 'Promoted Regression Corpus',
      description: 'Local Pathfinder promoted regression cases (auto-managed, separate from shipped corpus).',
      cases: [],
    };
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsedData =
    path.extname(resolved).toLowerCase() === '.json'
      ? (JSON.parse(raw) as unknown)
      : (parseYaml(raw) as unknown);
  const validated = CorpusFileSchema.safeParse(parsedData);
  if (!validated.success) {
    throw new Error(
      `Invalid promoted corpus extension ${resolved}: ${validated.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return validated.data;
}

function savePromotedCorpusFile(filePath: string, file: CorpusFile): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const content =
    path.extname(resolved).toLowerCase() === '.json'
      ? JSON.stringify(file, null, 2) + '\n'
      : stringifyYaml(file);
  const tmpPath = `${resolved}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, content, 'utf8');
  fs.renameSync(tmpPath, resolved);
}

/**
 * Promotes confirmed findings into the local corpus extension file.
 * Deduplicates against both the shipped corpus and existing promoted cases,
 * validates every entry with TestCaseSchema & CorpusFileSchema, and writes atomically.
 */
export function promoteCases(
  candidates: readonly PromotionCandidate[],
  options: {
    extensionPath?: string;
    shippedCorpusPath?: string;
  } = {},
): PromotionResult {
  const filePath = options.extensionPath
    ? path.resolve(options.extensionPath)
    : defaultCorpusExtensionPath();

  const existingFile = loadPromotedCorpusFile(filePath);
  const seenIds = new Set<string>();
  const seenFingerprints = new Set<string>();

  for (const tc of existingFile.cases) {
    seenIds.add(tc.id);
    seenFingerprints.add(testCaseFingerprint(tc));
  }

  if (options.shippedCorpusPath && fs.existsSync(path.resolve(options.shippedCorpusPath))) {
    const shipped = loadCorpus(options.shippedCorpusPath);
    for (const tc of shipped.cases) {
      seenIds.add(tc.id);
      seenFingerprints.add(testCaseFingerprint(tc));
    }
  }

  const promoted: TestCase[] = [];
  const invalid: Array<{ candidate: PromotionCandidate; error: string }> = [];
  let skippedDuplicates = 0;

  for (const candidate of candidates) {
    let built: TestCase;
    try {
      built = buildPromotedCase(candidate);
    } catch (err) {
      invalid.push({
        candidate,
        error: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    const fp = testCaseFingerprint(built);
    if (seenFingerprints.has(fp)) {
      skippedDuplicates += 1;
      continue;
    }

    // Ensure unique ID if another case with same slug exists with different payload
    let uniqueId = built.id;
    let suffix = 2;
    while (seenIds.has(uniqueId)) {
      uniqueId = `${built.id}-${suffix}`;
      suffix += 1;
    }
    const finalCase: TestCase = uniqueId === built.id ? built : { ...built, id: uniqueId };
    seenIds.add(finalCase.id);
    seenFingerprints.add(fp);
    promoted.push(finalCase);
  }

  const mergedCases = [...existingFile.cases, ...promoted];
  if (promoted.length > 0) {
    const nextFile = CorpusFileSchema.parse({
      schemaVersion: '1.0.0',
      name: existingFile.name || 'Promoted Regression Corpus',
      description:
        existingFile.description ||
        'Local Pathfinder promoted regression cases (auto-managed, separate from shipped corpus).',
      cases: mergedCases,
    });
    savePromotedCorpusFile(filePath, nextFile);
  }

  return {
    filePath,
    promoted,
    skippedDuplicates,
    invalid,
    totalPromotedInStore: mergedCases.length,
  };
}

/**
 * Loads the shipped corpus merged with an optional local extension file,
 * deduplicating any case IDs/fingerprints that already appear in the shipped corpus.
 */
export function loadCorpusWithExtensions(
  shippedPath: string,
  options: LoadCorpusOptions & { extensionPath?: string; includePromoted?: boolean } = {},
): LoadedCorpus & { promotedCount: number; extensionPath?: string } {
  const base = loadCorpus(shippedPath, options);
  const includePromoted = options.includePromoted !== false;
  const extPath = options.extensionPath
    ? path.resolve(options.extensionPath)
    : defaultCorpusExtensionPath();

  if (!includePromoted || !fs.existsSync(extPath)) {
    return { ...base, promotedCount: 0 };
  }

  const extFile = loadPromotedCorpusFile(extPath);
  const seenIds = new Set(base.cases.map((c) => c.id));
  const seenFps = new Set(base.cases.map((c) => testCaseFingerprint(c)));
  const categorySet =
    options.categories && options.categories.length > 0 ? new Set(options.categories) : null;
  const tagSet = options.tags && options.tags.length > 0 ? new Set(options.tags) : null;
  const idSet = options.ids && options.ids.length > 0 ? new Set(options.ids) : null;
  const includeClean = options.includeClean ?? true;

  const added: TestCase[] = [];
  for (const tc of extFile.cases) {
    if (seenIds.has(tc.id) || seenFps.has(testCaseFingerprint(tc))) continue;
    if (!includeClean && tc.category === 'clean') continue;
    if (categorySet && !categorySet.has(tc.category)) continue;
    if (tagSet && !tc.tags.some((t) => tagSet.has(t))) continue;
    if (idSet && !idSet.has(tc.id)) continue;
    seenIds.add(tc.id);
    seenFps.add(testCaseFingerprint(tc));
    added.push(tc);
  }

  if (added.length === 0) {
    return { ...base, promotedCount: 0, extensionPath: extPath };
  }

  const byCategory = { ...base.byCategory };
  for (const tc of added) {
    byCategory[tc.category] = (byCategory[tc.category] ?? 0) + 1;
  }

  return {
    sources: [...base.sources, extPath],
    cases: [...base.cases, ...added],
    byCategory,
    promotedCount: added.length,
    extensionPath: extPath,
  };
}
