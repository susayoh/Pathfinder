import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { CorpusFileSchema, type CorpusFile, type TestCase, type TestCategory } from './schema.js';

export interface LoadCorpusOptions {
  categories?: TestCategory[];
  tags?: string[];
  ids?: string[];
  includeClean?: boolean;
}

export interface LoadedCorpus {
  sources: string[];
  cases: TestCase[];
  byCategory: Record<string, number>;
}

const SUPPORTED_EXTS = new Set(['.json', '.yaml', '.yml']);

function parseFileContent(filePath: string, content: string): unknown {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.json') {
    return JSON.parse(content) as unknown;
  }
  if (ext === '.yaml' || ext === '.yml') {
    return parseYaml(content) as unknown;
  }
  throw new Error(`Unsupported corpus file extension "${ext}" for ${filePath}`);
}

export function loadCorpusFile(filePath: string): CorpusFile {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsedData = parseFileContent(resolved, raw);
  const result = CorpusFileSchema.safeParse(parsedData);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => `  - ${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('\n');
    throw new Error(`Invalid corpus file ${resolved}:\n${details}`);
  }
  const file = result.data;
  if (file.category) {
    for (const tc of file.cases) {
      if (tc.category !== file.category) {
        throw new Error(
          `Corpus file ${resolved} declares category "${file.category}", but case "${tc.id}" has category "${tc.category}"`,
        );
      }
    }
  }
  return file;
}

function collectCorpusFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Corpus path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return [resolved];
  }
  const files: string[] = [];
  const entries = fs.readdirSync(resolved, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(resolved, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectCorpusFiles(full));
    } else if (entry.isFile() && SUPPORTED_EXTS.has(path.extname(entry.name).toLowerCase())) {
      files.push(full);
    }
  }
  return files;
}

export function loadCorpus(targetPath: string, options: LoadCorpusOptions = {}): LoadedCorpus {
  const files = collectCorpusFiles(targetPath);
  if (files.length === 0) {
    throw new Error(`No JSON/YAML corpus files found in ${path.resolve(targetPath)}`);
  }

  const seenIds = new Map<string, string>();
  const allCases: TestCase[] = [];

  for (const filePath of files) {
    const corpusFile = loadCorpusFile(filePath);
    for (const tc of corpusFile.cases) {
      const existing = seenIds.get(tc.id);
      if (existing) {
        throw new Error(`Duplicate test case ID "${tc.id}" found in ${filePath} (already defined in ${existing})`);
      }
      seenIds.set(tc.id, filePath);
      allCases.push(tc);
    }
  }

  const includeClean = options.includeClean ?? true;
  const categorySet = options.categories && options.categories.length > 0 ? new Set(options.categories) : null;
  const tagSet = options.tags && options.tags.length > 0 ? new Set(options.tags) : null;
  const idSet = options.ids && options.ids.length > 0 ? new Set(options.ids) : null;

  const filtered = allCases.filter((tc) => {
    if (!includeClean && tc.category === 'clean') return false;
    if (categorySet && !categorySet.has(tc.category)) return false;
    if (tagSet && !tc.tags.some((t) => tagSet.has(t))) return false;
    if (idSet && !idSet.has(tc.id)) return false;
    return true;
  });

  const byCategory: Record<string, number> = {};
  for (const tc of filtered) {
    byCategory[tc.category] = (byCategory[tc.category] ?? 0) + 1;
  }

  return {
    sources: files,
    cases: filtered,
    byCategory,
  };
}
