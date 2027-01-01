import { describe, expect, it } from 'vitest';
import {
  analyzeReflection,
  classifyReflectionContext,
  compareTimingSamples,
  compileErrorSignatures,
  computeTimingStats,
  diffResponses,
  encodeCandidateForms,
  loadErrorSignatures,
  matchErrorSignatures,
  parseErrorSignatures,
} from '../../src/analysis/index.js';

describe('response differ (diffResponses)', () => {
  it('scores identical responses as 1.0 with no changes', () => {
    const resp = {
      statusCode: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-App': 'demo' },
      body: '<html><body>Welcome to the search page</body></html>',
    };
    const diff = diffResponses(resp, resp);
    expect(diff.similarity).toBe(1);
    expect(diff.bodySimilarity).toBe(1);
    expect(diff.headerSimilarity).toBe(1);
    expect(diff.statusChanged).toBe(false);
    expect(diff.headerChanges).toEqual([]);
    expect(diff.bodyLengthDelta).toBe(0);
    expect(diff.markersAppeared).toEqual([]);
    expect(diff.markersDisappeared).toEqual([]);
  });

  it('scores completely different responses near 0 and reports status, header, length, and marker diffs', () => {
    const baseline = {
      statusCode: 200,
      headers: { 'content-type': 'text/html', 'x-cache': 'hit' },
      body: 'alpha beta gamma search results ready',
    };
    const actual = {
      statusCode: 403,
      headers: { 'x-waf': 'aegis', 'content-type': 'application/json' },
      body: '{"message":"Request blocked: Access Denied"}',
    };
    const diff = diffResponses(baseline, actual, {
      markers: ['blocked', 'access denied', 'results'],
    });
    expect(diff.similarity).toBeLessThan(0.15);
    expect(diff.statusChanged).toBe(true);
    expect(diff.baselineStatus).toBe(200);
    expect(diff.actualStatus).toBe(403);
    expect(diff.bodyLengthDelta).toBe(actual.body.length - baseline.body.length);
    expect(diff.headerChanges).toEqual([
      { name: 'content-type', kind: 'changed', baselineValue: 'text/html', actualValue: 'application/json' },
      { name: 'x-cache', kind: 'removed', baselineValue: 'hit' },
      { name: 'x-waf', kind: 'added', actualValue: 'aegis' },
    ]);
    expect(diff.markersAppeared).toEqual(['blocked', 'access denied']);
    expect(diff.markersDisappeared).toEqual(['results']);
  });

  it('supports ignoreHeaders and partial status-class similarity', () => {
    const base = {
      statusCode: 200,
      headers: { date: 'Mon, 01 Jan 2027 00:00:00 GMT', 'content-type': 'text/plain' },
      body: 'hello world',
    };
    const actual = {
      statusCode: 201,
      headers: { date: 'Mon, 01 Jan 2027 00:00:05 GMT', 'content-type': 'text/plain' },
      body: 'hello world',
    };
    const diff = diffResponses(base, actual, { ignoreHeaders: ['date'] });
    expect(diff.headerChanges).toEqual([]);
    expect(diff.headerSimilarity).toBe(1);
    expect(diff.statusChanged).toBe(true);
    expect(diff.similarity).toBe(0.875); // 0.25 * 0.5 + 0.15 * 1 + 0.6 * 1
  });

  it('handles empty bodies cleanly', () => {
    const empty = { statusCode: 204, headers: {}, body: '' };
    expect(diffResponses(empty, empty).bodySimilarity).toBe(1);
    expect(diffResponses(empty, { statusCode: 204, headers: {}, body: 'content' }).bodySimilarity).toBe(0);
  });
});

describe('timing analysis', () => {
  it('computes accurate median, p95, mean, min, max, and sample stdDev', () => {
    const stats = computeTimingStats([10, 20, 30, 40, 50]);
    expect(stats.count).toBe(5);
    expect(stats.min).toBe(10);
    expect(stats.max).toBe(50);
    expect(stats.mean).toBe(30);
    expect(stats.median).toBe(30);
    expect(stats.p95).toBe(50);
    expect(stats.stdDev).toBeCloseTo(15.81, 2);

    const evenStats = computeTimingStats([10, 20, 30, 40]);
    expect(evenStats.median).toBe(25);
  });

  it('flags significantly slower actual samples beyond k sigma and respects minDeltaMs', () => {
    const baseline = [10, 12, 11, 9, 10, 11, 12, 10];
    const normalActual = [11, 12, 10];
    const slowActual = [250, 260, 255];

    const normal = compareTimingSamples(baseline, normalActual, { sigmaThreshold: 3, minBaselineSamples: 5 });
    expect(normal.sufficientSamples).toBe(true);
    expect(normal.significantlySlower).toBe(false);

    const slow = compareTimingSamples(baseline, slowActual, { sigmaThreshold: 3, minBaselineSamples: 5 });
    expect(slow.sufficientSamples).toBe(true);
    expect(slow.significantlySlower).toBe(true);
    expect(slow.zScore).not.toBeNull();
    expect(slow.zScore!).toBeGreaterThan(100);
  });

  it('handles zero variance baselines and insufficient samples safely', () => {
    const flatBaseline = [5, 5, 5, 5, 5];
    expect(compareTimingSamples(flatBaseline, [8], { minDeltaMs: 10 }).significantlySlower).toBe(false);
    expect(compareTimingSamples(flatBaseline, [40], { minDeltaMs: 10 }).significantlySlower).toBe(true);

    const tooFew = compareTimingSamples([10, 12], [500], { minBaselineSamples: 5 });
    expect(tooFew.sufficientSamples).toBe(false);
    expect(tooFew.significantlySlower).toBe(false);
    expect(tooFew.thresholdMs).toBeNull();
  });
});

describe('error signature matcher', () => {
  it('loads bundled YAML signatures covering all required categories', () => {
    const sigs = loadErrorSignatures();
    const categories = new Set(sigs.map((s) => s.category));
    expect(categories.has('database')).toBe(true);
    expect(categories.has('stack-trace')).toBe(true);
    expect(categories.has('template')).toBe(true);
    expect(categories.has('framework-debug')).toBe(true);
  });

  it('detects database errors, stack traces, template errors, and framework debug pages with excerpts', () => {
    const samples = [
      { body: "Error: You have an error in your SQL syntax; check the manual near '1=1'", category: 'database' },
      { body: 'ERROR: syntax error at or near "SELECT"\nSQLSTATE[42601]', category: 'database' },
      { body: 'TypeError: Cannot read properties of undefined\n    at handle (/app/routes/search.js:42:13)', category: 'stack-trace' },
      { body: 'Traceback (most recent call last):\n  File "app.py", line 10, in index', category: 'stack-trace' },
      { body: 'jinja2.exceptions.TemplateSyntaxError: unexpected end of template', category: 'template' },
      { body: "<h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p>", category: 'framework-debug' },
    ];

    for (const sample of samples) {
      const hits = matchErrorSignatures(sample.body);
      expect(hits.length).toBeGreaterThan(0);
      expect(hits.some((h) => h.category === sample.category)).toBe(true);
      expect(hits[0]!.excerpt.length).toBeGreaterThan(0);
    }
  });

  it('returns no hits for benign response bodies and supports custom signatures', () => {
    const benign = '{"ok":true,"results":["coffee","espresso","tea"]}';
    expect(matchErrorSignatures(benign)).toEqual([]);

    const custom = compileErrorSignatures([
      { id: 'custom-leak', category: 'custom', label: 'Custom Leak', pattern: 'SECRET_TOKEN_LEAK', flags: '' },
    ]);
    const hits = matchErrorSignatures('prefix SECRET_TOKEN_LEAK suffix', custom);
    expect(hits).toHaveLength(1);
    expect(hits[0]!.id).toBe('custom-leak');
    expect(hits[0]!.excerpt).toContain('SECRET_TOKEN_LEAK');

    expect(() => parseErrorSignatures({ name: 'bad', signatures: [] })).toThrow(/Invalid error signatures/);
  });
});

describe('reflection analysis', () => {
  it('classifies raw reflections across all syntactic contexts', () => {
    const plain = analyzeReflection('pfMarker', '<div>Hello pfMarker world</div>');
    expect(plain.reflected).toBe(true);
    expect(plain.encodings).toEqual(['raw']);
    expect(plain.contexts).toEqual(['plain-text']);

    const attr = analyzeReflection('pfMarker', '<input type="text" value="pfMarker" />');
    expect(attr.contexts).toEqual(['html-attribute']);

    const tag = analyzeReflection('pfMarker', '<div pfMarker>hi</div>');
    expect(tag.contexts).toEqual(['html-tag']);

    const script = analyzeReflection('pfMarker', '<script>const q = "pfMarker";</script>');
    expect(script.contexts).toEqual(['script']);

    const json = analyzeReflection('pfMarker', '{"echo":"pfMarker","ok":true}', {
      contentType: 'application/json',
    });
    expect(json.contexts).toEqual(['json-string']);
  });

  it('detects HTML-entity, URL-encoded, double-URL-encoded, JSON-escaped, and Unicode-escaped forms', () => {
    const payload = '<script>"x"</script>';
    const forms = encodeCandidateForms(payload);
    expect(forms.some((f) => f.encoding === 'html-entity')).toBe(true);
    expect(forms.some((f) => f.encoding === 'url-encoded')).toBe(true);

    const htmlEscapedBody = '<p>&lt;script&gt;&quot;x&quot;&lt;/script&gt;</p>';
    const htmlRes = analyzeReflection(payload, htmlEscapedBody);
    expect(htmlRes.reflected).toBe(true);
    expect(htmlRes.encodings).toContain('html-entity');
    expect(htmlRes.contexts).toContain('plain-text');

    const urlBody = '<a href="/s?q=' + encodeURIComponent(payload) + '">link</a>';
    const urlRes = analyzeReflection(payload, urlBody);
    expect(urlRes.reflected).toBe(true);
    expect(urlRes.encodings).toContain('url-encoded');
    expect(urlRes.contexts).toContain('html-attribute');

    const jsonBody = JSON.stringify({ q: payload });
    const jsonRes = analyzeReflection(payload, jsonBody, { contentType: 'application/json' });
    expect(jsonRes.reflected).toBe(true);
    expect(jsonRes.encodings).toContain('json-escaped');
    expect(jsonRes.contexts).toContain('json-string');

    const hexBody = '<div>&#x3c;script&#x3e;&#x22;x&#x22;&#x3c;/script&#x3e;</div>';
    const hexRes = analyzeReflection(payload, hexBody);
    expect(hexRes.reflected).toBe(true);
    expect(hexRes.encodings).toContain('html-entity-hex');
  });

  it('reports non-reflected and empty inputs accurately', () => {
    expect(analyzeReflection('not-here', '<div>unrelated text</div>')).toMatchObject({
      reflected: false,
      count: 0,
      occurrences: [],
    });
    expect(analyzeReflection('', '<div>text</div>').reflected).toBe(false);
    expect(classifyReflectionContext('<p>abc</p>', 3, 3)).toBe('plain-text');
  });
});
