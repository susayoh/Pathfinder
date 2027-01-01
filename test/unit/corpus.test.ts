import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { ATTACK_CATEGORIES, loadCorpus, loadCorpusFile } from '../../src/corpus/index.js';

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
    expect(loaded.sources.length).toBeGreaterThanOrEqual(8);
    expect(loaded.cases.length).toBeGreaterThanOrEqual(100);

    for (const cat of ATTACK_CATEGORIES) {
      expect(loaded.byCategory[cat], `Missing cases for category ${cat}`).toBeGreaterThanOrEqual(8);
    }
    expect(loaded.byCategory.clean).toBeGreaterThanOrEqual(40);

    const ids = new Set(loaded.cases.map((c) => c.id));
    expect(ids.size).toBe(loaded.cases.length);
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
});
