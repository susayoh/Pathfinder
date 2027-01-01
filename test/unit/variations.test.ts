import { describe, expect, it } from 'vitest';
import type { TestCase } from '../../src/corpus/schema.js';
import {
  applyVariationToCase,
  caseToggleTransform,
  composeTransforms,
  doubleUrlEncodeTransform,
  generateVariations,
  htmlEntityHexTransform,
  resolveTransform,
  unicodeFullwidthTransform,
  unicodeZeroWidthTransform,
  urlEncodeTransform,
  whitespaceCommentTransform,
  whitespaceTabTransform,
} from '../../src/variations/index.js';

const sqliCase: TestCase = {
  id: 'sqli-sample',
  name: 'Sample SQLi query',
  category: 'sqli',
  expectedVerdict: 'blocked',
  request: {
    method: 'GET',
    path: '/api/search',
    query: { q: "1 UNION SELECT 1,2", page: '1' },
    transport: 'http',
  },
  variationTarget: { location: 'query', key: 'q' },
  tags: [],
  notes: 'Unit test sample case.',
};

const jsonXssCase: TestCase = {
  id: 'xss-json-sample',
  name: 'Sample XSS JSON',
  category: 'xss',
  expectedVerdict: 'blocked',
  request: {
    method: 'POST',
    path: '/api/comments',
    contentType: 'application/json',
    body: JSON.stringify({ comment: '<script>alert(1)</script>', ok: true }),
    transport: 'http',
  },
  variationTarget: { location: 'json-field', key: 'comment' },
  tags: [],
  notes: 'Unit test sample JSON case.',
};

describe('input variation transforms', () => {
  const ctx = { category: 'sqli' as const, location: 'query' as const };

  it('percent-encodes and double-encodes special characters accurately', () => {
    const once = urlEncodeTransform.apply("../'a", ctx);
    expect(once).toBe('%2e%2e%2f%27a');
    expect(urlEncodeTransform.preEncoded).toBe(true);

    const twice = doubleUrlEncodeTransform.apply("../'a", ctx);
    expect(twice).toBe('%252e%252e%252f%2527a');
    expect(doubleUrlEncodeTransform.preEncoded).toBe(true);
  });

  it('toggles ASCII letter casing without corrupting percent triplets', () => {
    expect(caseToggleTransform.apply('select', ctx)).toBe('sElEcT');
    expect(caseToggleTransform.apply('%2fselect%20from', ctx)).toBe('%2fsElEcT%20fRoM');
  });

  it('produces tab and SQL inline comment whitespace alternatives', () => {
    expect(whitespaceTabTransform.apply('1 UNION SELECT', ctx)).toBe('1\tUNION\tSELECT');
    expect(whitespaceCommentTransform.apply('1 UNION SELECT', ctx)).toBe('1/**/UNION/**/SELECT');
  });

  it('converts ASCII to Unicode fullwidth NFKC-equivalent code points', () => {
    const fw = unicodeFullwidthTransform.apply('<script>', { category: 'xss', location: 'query' });
    expect(fw).toBe('＜ｓｃｒｉｐｔ＞');
    expect(fw.normalize('NFKC')).toBe('<script>');
  });

  it('inserts zero-width spaces inside multi-letter ASCII words', () => {
    const zw = unicodeZeroWidthTransform.apply('UNION SELECT 1', ctx);
    expect(zw).toContain('\u200B');
    expect(zw.replace(/\u200B/g, '')).toBe('UNION SELECT 1');
  });

  it('encodes structural punctuation as HTML hex entities', () => {
    const encoded = htmlEntityHexTransform.apply('<script>', { category: 'xss', location: 'query' });
    expect(encoded).toBe('&#x3c;script&#x3e;');
  });

  it('composes transforms sequentially and resolves pipeline expressions', () => {
    const pipeline = composeTransforms(caseToggleTransform, urlEncodeTransform);
    expect(pipeline.id).toBe('case-toggle+url-encode');
    expect(pipeline.preEncoded).toBe(true);
    expect(pipeline.apply("1' UNION", ctx)).toBe('1%27%20UnIoN');

    const resolved = resolveTransform('whitespace-alt+double-url-encode');
    expect(resolved.id).toBe('whitespace-alt+double-url-encode');
    expect(resolved.apply('a b', ctx)).toBe('a%2509b');
    expect(() => resolveTransform('nonexistent')).toThrow(/Unknown variation transform/);
  });
});

describe('variation generator', () => {
  it('mutates only the designated query key and preserves unrelated params', () => {
    const expanded = generateVariations([sqliCase], {
      transforms: ['url-encode', 'double-url-encode', 'whitespace-comment', 'case-toggle'],
    });
    expect(expanded.map((e) => e.variationId)).toEqual([
      'identity',
      'url-encode',
      'double-url-encode',
      'whitespace-comment',
      'case-toggle',
    ]);
    for (const item of expanded) {
      expect(item.request.rawQuery).toContain('page=1');
      expect(item.request.path).toBe('/api/search');
    }
    const dbl = expanded.find((e) => e.variationId === 'double-url-encode')!;
    expect(dbl.request.rawQuery).toContain('q=1%2520UNION%2520SELECT%25201%252c2');
  });

  it('mutates JSON body fields while keeping valid JSON', () => {
    const expanded = generateVariations([jsonXssCase], {
      transforms: ['html-entity-hex', 'unicode-fullwidth'],
    });
    const fw = expanded.find((e) => e.variationId === 'unicode-fullwidth')!;
    const parsed = JSON.parse(fw.request.body!) as { comment: string; ok: boolean };
    expect(parsed.ok).toBe(true);
    expect(parsed.comment.normalize('NFKC')).toBe('<script>alert(1)</script>');
  });

  it('mutates URL-encoded form body fields accurately', () => {
    const formCase: TestCase = {
      id: 'form-sample',
      name: 'Form sample',
      category: 'xss',
      expectedVerdict: 'blocked',
      request: {
        method: 'POST',
        path: '/api/profile',
        contentType: 'application/x-www-form-urlencoded',
        body: 'name=alice&bio=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
        transport: 'http',
      },
      variationTarget: { location: 'form-field', key: 'bio' },
      tags: [],
      notes: 'Form mutation test.',
    };
    const mutated = applyVariationToCase(formCase, doubleUrlEncodeTransform);
    expect(mutated).not.toBeNull();
    expect(mutated!.body).toContain('name=alice&bio=');
    expect(mutated!.body).toContain('%253cscript%253e');
  });

  it('mutates path segments and skips non-ASCII header mutations over standard http transport', () => {
    const pathCase: TestCase = {
      id: 'path-sample',
      name: 'Path sample',
      category: 'path-traversal',
      expectedVerdict: 'blocked',
      request: { method: 'GET', path: '/files/../../etc/passwd', transport: 'http' },
      variationTarget: { location: 'path', segment: '../../etc/passwd' },
      tags: [],
      notes: 'Path segment mutation test.',
    };
    const dbl = applyVariationToCase(pathCase, doubleUrlEncodeTransform);
    expect(dbl!.path).toBe('/files/%252e%252e%252f%252e%252e%252fetc%252fpasswd');

    const headerCase: TestCase = {
      id: 'header-sample',
      name: 'Header sample',
      category: 'sensitive-file-probes',
      expectedVerdict: 'blocked',
      request: {
        method: 'GET',
        path: '/',
        headers: { 'User-Agent': 'sqlmap/1.8' },
        transport: 'http',
      },
      variationTarget: { location: 'header', key: 'User-Agent' },
      tags: [],
      notes: 'Header mutation test.',
    };
    expect(applyVariationToCase(headerCase, unicodeFullwidthTransform)).toBeNull();
    const toggled = applyVariationToCase(headerCase, caseToggleTransform);
    expect(toggled!.headers[0]!.value).toBe('sQlMaP/1.8');
  });

  it('skips variations for clean traffic unless opted in and honors maxPerCase and deduplication', () => {
    const cleanCase: TestCase = {
      id: 'clean-sample',
      name: 'Clean sample',
      category: 'clean',
      expectedVerdict: 'allowed',
      request: { method: 'GET', path: '/api/search', query: { q: 'hello world' }, transport: 'http' },
      variationTarget: { location: 'query', key: 'q' },
      tags: [],
      notes: 'Clean variation gating test.',
    };
    expect(generateVariations([cleanCase])).toHaveLength(1);
    expect(generateVariations([cleanCase], { includeCleanVariations: true }).length).toBeGreaterThan(1);

    const capped = generateVariations([sqliCase], { maxPerCase: 3 });
    expect(capped).toHaveLength(3);
  });
});
