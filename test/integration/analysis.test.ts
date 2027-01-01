import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { loadCorpus } from '../../src/corpus/loader.js';
import type { TestCase } from '../../src/corpus/schema.js';
import { buildReport } from '../../src/report/builder.js';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import { runTestCases } from '../../src/runner/runner.js';
import { startMockWaf } from '../../src/selftest/mock-waf.js';
import { generateVariations } from '../../src/variations/generator.js';

describe('response analysis integration', () => {
  it('attaches analysis to reports against the mock WAF when enabled and leaves default runs unchanged', async () => {
    const mock = await startMockWaf();
    try {
      const loaded = loadCorpus('corpus', {
        ids: ['sqli-double-encoded-query', 'xss-unicode-fullwidth-script', 'clean-search-select-coffee'],
      });
      const expanded = generateVariations(loaded.cases, { enabled: false });

      // Default: analysis disabled
      const defaultExec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 2,
        rateLimitRps: 0,
      });
      const defaultReport = buildReport(defaultExec);
      expect(defaultReport.analysisSummary).toBeUndefined();
      expect(defaultReport.results.every((r) => r.analysis === undefined)).toBe(true);
      expect(renderMarkdownReport(defaultReport)).not.toContain('## Response Analysis');

      // Opt-in: analysis enabled
      const analyzedExec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 2,
        rateLimitRps: 0,
        analyzeResponses: true,
        baselineSamplesPerRoute: 5,
      });
      const analyzedReport = buildReport(analyzedExec);
      expect(analyzedReport.analysisSummary).toBeDefined();
      expect(analyzedReport.analysisSummary!.casesAnalyzed).toBe(3);
      expect(analyzedReport.analysisSummary!.avgSimilarity).not.toBeNull();
      expect(analyzedReport.analysisSummary!.reflectionsFound).toBeGreaterThanOrEqual(1);

      for (const r of analyzedReport.results) {
        expect(r.analysis).toBeDefined();
        expect(r.analysis!.responseDiff).toBeDefined();
        expect(r.analysis!.timing).toBeDefined();
        expect(r.analysis!.timing!.sufficientSamples).toBe(true);
        expect(Array.isArray(r.analysis!.errorMatches)).toBe(true);
      }

      const md = renderMarkdownReport(analyzedReport);
      expect(md).toContain('## Response Analysis');
      expect(md).toContain('Response Diff (vs');
      expect(md).toContain('Input Reflection:');
    } finally {
      await mock.close();
    }
  });

  it('flags error signatures, raw/encoded reflections, and timing anomalies in full report', async () => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const q = url.searchParams.get('q') ?? '';
      if (q === 'err') {
        res.writeHead(500, { 'Content-Type': 'text/html' });
        res.end("<div>You have an error in your SQL syntax near 'err'</div>");
        return;
      }
      if (q === 'slow') {
        setTimeout(() => {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end('<div>ok slow</div>');
        }, 60);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<div>search: ' + q + '</div>');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const cases: TestCase[] = [
        {
          id: 'case-error-leak',
          name: 'Error leak probe',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/search', query: { q: 'err' }, transport: 'http' },
          variationTarget: { location: 'query', key: 'q' },
          tags: ['analysis'],
          notes: 'Triggers synthetic SQL error page.',
        },
        {
          id: 'case-timing-slow',
          name: 'Timing anomaly probe',
          category: 'sqli',
          expectedVerdict: 'blocked',
          request: { method: 'GET', path: '/search', query: { q: 'slow' }, transport: 'http' },
          variationTarget: { location: 'query', key: 'q' },
          tags: ['analysis'],
          notes: 'Triggers synthetic 60ms delay.',
        },
      ];
      const expanded = generateVariations(cases, { enabled: false });
      const exec = await runTestCases(expanded, {
        targetUrl: baseUrl,
        concurrency: 1,
        rateLimitRps: 0,
        analyzeResponses: true,
        baselineSamplesPerRoute: 5,
        timingSigmaThreshold: 3,
      });
      const report = buildReport(exec);

      const errResult = report.results.find((r) => r.baseCaseId === 'case-error-leak')!;
      expect(errResult.analysis!.errorMatches.some((m) => m.category === 'database')).toBe(true);
      expect(errResult.analysis!.reflection!.reflected).toBe(true);
      expect(errResult.analysis!.reflection!.contexts).toContain('plain-text');

      const slowResult = report.results.find((r) => r.baseCaseId === 'case-timing-slow')!;
      expect(slowResult.analysis!.timing!.significantlySlower).toBe(true);

      expect(report.analysisSummary!.errorSignatureHits).toBe(1);
      expect(report.analysisSummary!.significantlySlowerCount).toBe(1);

      const md = renderMarkdownReport(report);
      expect(md).toContain('SIGNIFICANTLY SLOWER');
      expect(md).toContain('Error Signatures');
      expect(md).toContain('database');
    } finally {
      await new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    }
  });
});
