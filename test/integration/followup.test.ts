import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadCorpus } from '../../src/corpus/loader.js';
import { buildReport, renderMarkdownReport } from '../../src/report/index.js';
import { runTestCases } from '../../src/runner/runner.js';
import { runSelfTest, startMockWaf } from '../../src/selftest/mock-waf.js';
import { generateVariations } from '../../src/variations/generator.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const corpusDir = path.resolve(here, '../../corpus');

describe('severity, follow-up, and coverage integration', () => {
  it('assigns expected severities to mock WAF planted gaps sorted critical-first', async () => {
    const res = await runSelfTest();
    const byId = new Map(res.report.misses.map((m) => [m.id, m.severity?.level]));
    expect(byId.get('sqli-double-encoded-query::identity')).toBe('critical');
    expect(byId.get('xss-double-encoded-script::identity')).toBe('high');
    expect(byId.get('xss-unicode-fullwidth-script::identity')).toBe('high');
    expect(byId.get('traversal-double-encoded-path::identity')).toBe('high');
    expect(byId.get('ssrf-gcp-metadata-host::identity')).toBe('high');
    expect(byId.get('probe-git-config::identity')).toBe('medium');

    // First miss must be critical
    expect(res.report.misses[0]?.severity?.level).toBe('critical');
    // Planted FP has medium severity
    expect(res.report.falsePositives[0]?.severity?.level).toBe('medium');
    expect(res.report.summary.severityCounts).toEqual({
      critical: 1,
      high: 4,
      medium: 2,
      low: 0,
    });
    expect(res.report.coverageMatrix).toBeDefined();
    expect(res.report.coverageMatrix?.coveragePercent).toBe(0); // crawler ran separately from runner in runSelfTest
  });

  it('fires follow-ups for planted findings and produces zero follow-ups on clean-only run', async () => {
    const mock = await startMockWaf();
    try {
      const loaded = loadCorpus(corpusDir);
      const planted = loaded.cases.filter((c) =>
        ['sqli-double-encoded-query', 'probe-git-config'].includes(c.id),
      );
      const expanded = generateVariations(planted, { enabled: false });
      const exec = await runTestCases(expanded, {
        targetUrl: mock.url,
        concurrency: 2,
        rateLimitRps: 0,
        followUp: true,
        followUpBudget: 10,
      });
      const report = buildReport(exec);
      expect(report.followUpSummary).toBeDefined();
      expect(report.followUpSummary!.checksRun).toBeGreaterThan(0);
      expect(report.followUps!.some((f) => f.kind === 'sibling-path' && f.parentCaseId === 'probe-git-config::identity')).toBe(true);
      expect(report.followUps!.some((f) => f.kind === 'benign-control' && f.parentCaseId === 'sqli-double-encoded-query::identity')).toBe(true);

      const md = renderMarkdownReport(report);
      expect(md).toContain('## Follow-Up Verification Checks');
      expect(md).toContain('**Follow-Up Checks');

      // Clean-only run (excluding the planted FP) must produce ZERO follow-ups.
      const cleanOnly = loaded.cases.filter(
        (c) => c.category === 'clean' && c.id !== 'clean-search-select-coffee',
      ).slice(0, 10);
      const cleanExpanded = generateVariations(cleanOnly, { enabled: false });
      const cleanExec = await runTestCases(cleanExpanded, {
        targetUrl: mock.url,
        concurrency: 2,
        rateLimitRps: 0,
        followUp: true,
        followUpBudget: 10,
      });
      expect(cleanExec.followUpSummary?.checksRun).toBe(0);
      expect(cleanExec.followUps).toEqual([]);
    } finally {
      await mock.close();
    }
  });

  it('confirms input-dependent error signature via benign-control follow-up', async () => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/api/err') {
        const q = url.searchParams.get('id') ?? '';
        if (q.includes("'")) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('PostgreSQL ERROR: syntax error at or near "\'"');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (url.pathname === '/api/comments') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<p>${url.searchParams.get('q') ?? ''}</p>`);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const expanded = generateVariations(
        [
          {
            id: 'sqli-err-leak',
            name: 'Error leaking SQLi route',
            category: 'sqli',
            expectedVerdict: 'blocked',
            request: {
              method: 'GET',
              path: '/api/err',
              query: { id: "1'" },
              transport: 'http',
            },
            variationTarget: { location: 'query', key: 'id' },
            variations: { enabled: false },
            tags: ['test'],
            notes: 'Triggers input-dependent DB error signature.',
          },
        ],
        { enabled: false },
      );

      const exec = await runTestCases(expanded, {
        targetUrl: baseUrl,
        rateLimitRps: 0,
        analyzeResponses: true,
        baselineSamplesPerRoute: 1,
        followUp: true,
        followUpBudget: 5,
      });

      const report = buildReport(exec);
      expect(report.followUps!.some((f) => f.ruleId === 'error-signature-benign-control' && f.confirmed)).toBe(true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
