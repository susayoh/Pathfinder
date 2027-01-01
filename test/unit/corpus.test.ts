import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { ATTACK_CATEGORIES, analyzeCorpus, loadCorpus, loadCorpusFile } from '../../src/corpus/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const corpusDir = path.resolve(here, '../../corpus');
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-corpus-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('corpus loading and validation', () => {
  it('loads the bundled JSON and YAML corpus with all OWASP categories and clean traffic', () => {
    const loaded = loadCorpus(corpusDir);
    expect(loaded.sources.length).toBeGreaterThanOrEqual(14);
    expect(loaded.cases.length).toBeGreaterThanOrEqual(300);

    for (const cat of ATTACK_CATEGORIES) {
      expect(loaded.byCategory[cat], `Missing cases for category ${cat}`).toBeGreaterThanOrEqual(10);
    }
    expect(loaded.byCategory.clean).toBeGreaterThanOrEqual(120);

    const ids = new Set(loaded.cases.map((c) => c.id));
    expect(ids.size).toBe(loaded.cases.length);

    const report = analyzeCorpus(loaded);
    expect(report.duplicateIds).toHaveLength(0);
    expect(report.exactDuplicates).toHaveLength(0);
    expect(report.normalizedDuplicates).toHaveLength(0);
    expect(report.missingNotes).toHaveLength(0);
    expect(report.injectionPoints['json-nested']).toBeGreaterThanOrEqual(5);
    expect(report.headerTargets.cookie ?? 0).toBeGreaterThanOrEqual(3);
    expect(report.headerTargets.referer ?? 0).toBeGreaterThanOrEqual(3);
  });

  it('filters by category, tags, and includeClean', () => {
    const onlySqli = loadCorpus(corpusDir, { categories: ['sqli'] });
    expect(onlySqli.cases.length).toBeGreaterThan(0);
    expect(onlySqli.cases.every((c) => c.category === 'sqli')).toBe(true);

    const noClean = loadCorpus(corpusDir, { includeClean: false });
    expect(noClean.cases.some((c) => c.category === 'clean')).toBe(false);

    const unicodeClean = loadCorpus(corpusDir, { categories: ['clean'], tags: ['unicode'] });
    expect(unicodeClean.cases.length).toBeGreaterThanOrEqual(5);
    expect(unicodeClean.cases.every((c) => c.tags.includes('unicode'))).toBe(true);
  });

  it('rejects duplicate test case IDs across corpus files', () => {
    const dir = makeTempDir();
    const doc = {
      name: 'Dup Test',
      cases: [
        {
          id: 'dup-case-1',
          name: 'First copy',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/api/a', query: { q: "' OR '1'='1" } },
          notes: 'Duplicate ID check case.',
        },
      ],
    };
    fs.writeFileSync(path.join(dir, 'a.json'), JSON.stringify(doc));
    fs.writeFileSync(path.join(dir, 'b.json'), JSON.stringify(doc));
    expect(() => loadCorpus(dir)).toThrow(/Duplicate test case ID "dup-case-1"/);
  });

  it('rejects attack cases expecting allowed or clean cases expecting blocked', () => {
    const dir = makeTempDir();
    const badFile = path.join(dir, 'bad.json');
    fs.writeFileSync(
      badFile,
      JSON.stringify({
        name: 'Bad verdict mapping',
        cases: [
          {
            id: 'bad-clean',
            name: 'Clean expecting blocked',
            category: 'clean',
            expectedVerdict: 'blocked',
            request: { method: 'GET', path: '/' },
            notes: 'Should fail schema validation.',
          },
        ],
      }),
    );
    expect(() => loadCorpusFile(badFile)).toThrow(/must expect verdict "allowed"/);

    fs.writeFileSync(
      badFile,
      JSON.stringify({
        name: 'Bad attack mapping',
        cases: [
          {
            id: 'bad-attack',
            name: 'Attack expecting allowed',
            category: 'xss',
            expectedVerdict: 'allowed',
            request: { method: 'GET', path: '/', query: { q: '<script>alert(1)</script>' } },
            notes: 'Should fail schema validation.',
          },
        ],
      }),
    );
    expect(() => loadCorpusFile(badFile)).toThrow(/must expect verdict "blocked"/);
  });

  it('rejects variationTarget.key missing from query or headers', () => {
    const dir = makeTempDir();
    const badFile = path.join(dir, 'bad-target.yaml');
    fs.writeFileSync(
      badFile,
      `
name: Bad Target
cases:
  - id: bad-query-target
    name: Missing target key
    category: sqli
    expectedVerdict: blocked
    request:
      method: GET
      path: /api/search
      query:
        q: "' OR '1'='1"
    variationTarget:
      location: query
      key: nonexistent
    notes: Schema must reject missing variation key.
`,
    );
    expect(() => loadCorpusFile(badFile)).toThrow(/not found in request\.query/);
  });

  it('rejects category mismatch against file-level declared category', () => {
    const dir = makeTempDir();
    const badFile = path.join(dir, 'mismatch.json');
    fs.writeFileSync(
      badFile,
      JSON.stringify({
        name: 'Mismatch',
        category: 'sqli',
        cases: [
          {
            id: 'mismatch-1',
            name: 'Wrong category',
            category: 'xss',
            expectedVerdict: 'blocked',
            request: { method: 'GET', path: '/api/search', query: { q: '<script>alert(1)</script>' } },
            notes: 'Should fail file-level category check.',
          },
        ],
      }),
    );
    expect(() => loadCorpusFile(badFile)).toThrow(/declares category "sqli"/);
  });

  it('detects exact and normalized duplicate requests and counts injection points in analyzeCorpus', () => {
    const dir = makeTempDir();
    const doc = {
      name: 'Analyzer Test',
      cases: [
        {
          id: 'dup-exact-a',
          name: 'Exact copy A',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/api/search', query: { q: "' OR '1'='1" } },
          variationTarget: { location: 'query', key: 'q' },
          notes: 'First exact request.',
        },
        {
          id: 'dup-exact-b',
          name: 'Exact copy B',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/api/search', query: { q: "' OR '1'='1" } },
          variationTarget: { location: 'query', key: 'q' },
          notes: 'Second exact request.',
        },
        {
          id: 'dup-norm-a',
          name: 'Normalized variant',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/api/search', query: { q: "'  or  '1'='1" } },
          variationTarget: { location: 'query', key: 'q' },
          notes: 'Differs only by casing and whitespace.',
        },
        {
          id: 'nested-json-case',
          name: 'Nested JSON field',
          category: 'xss',
          expectedVerdict: 'blocked',
          request: {
            method: 'POST',
            path: '/api/profile',
            contentType: 'application/json',
            body: '{"user":{"bio":"<script>alert(1)</script>"}}',
          },
          variationTarget: { location: 'json-field', key: 'user.bio' },
          notes: 'Checks json-nested counting.',
        },
        {
          id: 'cookie-header-case',
          name: 'Cookie header target',
          category: 'xss',
          expectedVerdict: 'blocked',
          request: {
            method: 'GET',
            path: '/api/home',
            headers: { Cookie: 'prefs=<script>alert(1)</script>' },
          },
          variationTarget: { location: 'header', key: 'Cookie' },
          notes: 'Checks headerTargets counting.',
        },
      ],
    };
    fs.writeFileSync(path.join(dir, 'analyzer.json'), JSON.stringify(doc));
    const loaded = loadCorpus(dir);
    const analysis = analyzeCorpus(loaded);

    expect(analysis.totalCases).toBe(5);
    expect(analysis.totalAttacks).toBe(5);
    expect(analysis.totalClean).toBe(0);
    expect(analysis.exactDuplicates.length).toBe(1);
    expect(analysis.exactDuplicates[0]?.caseIds).toEqual(['dup-exact-a', 'dup-exact-b']);
    expect(analysis.normalizedDuplicates.length).toBe(1);
    expect(analysis.normalizedDuplicates[0]?.caseIds).toEqual(['dup-exact-a', 'dup-exact-b', 'dup-norm-a']);
    expect(analysis.injectionPoints['json-nested']).toBe(1);
    expect(analysis.headerTargets.cookie).toBe(1);
  });
});
