import { describe, expect, it, vi } from 'vitest';
import {
  createBudgetTracker,
  resolveBrainRouter,
  runBrainAnalysis,
  selectExpertForTask,
  summarizeExpertBudgets,
} from '../../src/brain/index.js';
import { buildReport } from '../../src/report/builder.js';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import type { ExecutedCaseResult, RunExecutionOutput } from '../../src/runner/runner.js';

function makeFindingReport() {
  const miss: ExecutedCaseResult = {
    id: 'sqli-1::identity',
    baseCaseId: 'sqli-1',
    name: 'SQLi probe',
    category: 'sqli',
    variationId: 'identity',
    variationLabel: 'Identity',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: false,
    failureKind: 'miss',
    reason: 'Attack returned 200',
    statusCode: 200,
    latencyMs: 12,
    notes: '',
    tags: [],
    request: {
      method: 'GET',
      rawPath: '/api/search?q=%27+OR+1%3D1--',
      headers: [],
      transport: 'http',
    },
  };

  const exec: RunExecutionOutput = {
    target: {
      url: new URL('http://127.0.0.1:8080'),
      hostname: '127.0.0.1',
      port: 8080,
      scheme: 'http',
      isLoopback: true,
      authorizedBy: 'loopback-default',
    },
    dryRun: true,
    startedAt: '2027-01-01T00:00:00.000Z',
    finishedAt: '2027-01-01T00:00:01.000Z',
    durationMs: 1000,
    results: [miss],
  };

  return buildReport(exec);
}

describe('multi-model brain router', () => {
  it('wraps legacy single-provider configs without breaking defaults', () => {
    const router = resolveBrainRouter({
      provider: 'ollama',
      model: 'qwen2.5:7b',
      budget: 15,
    });
    expect(router.isMultiExpert).toBe(false);
    expect(router.experts).toHaveLength(1);
    expect(router.routing.routineProposals).toBe(router.experts[0]?.name);
    expect(router.routing.deepAnalysis).toBe(router.experts[0]?.name);
    expect(router.routing.criticalSecondOpinion).toBeUndefined();
    expect(router.totalBudget).toBe(15);
  });

  it('infers role-based routing defaults across fast, strong, and cloud experts', () => {
    const router = resolveBrainRouter({
      experts: [
        { name: 'fast-local', role: 'fast', preset: 'ollama', model: 'qwen2.5:3b', budget: 10 },
        { name: 'strong-local', role: 'strong', preset: 'ollama', model: 'qwen2.5:32b', budget: 8 },
        { name: 'cloud-reviewer', role: 'cloud', preset: 'openrouter', model: 'meta-llama/llama-3.3-70b-instruct:free', budget: 4 },
      ],
    });
    expect(router.isMultiExpert).toBe(true);
    expect(router.routing.routineProposals).toBe('fast-local');
    expect(router.routing.deepAnalysis).toBe('strong-local');
    expect(router.routing.criticalSecondOpinion).toBe('cloud-reviewer');
    expect(router.totalBudget).toBe(22);
  });

  it('honors explicit routing overrides and rejects duplicates or unknown targets', () => {
    const router = resolveBrainRouter({
      experts: [
        { name: 'a', role: 'general', preset: 'ollama', model: 'm1', budget: 5 },
        { name: 'b', role: 'general', preset: 'ollama', model: 'm2', budget: 5 },
      ],
      routing: {
        routineProposals: 'b',
        deepAnalysis: 'a',
        criticalSecondOpinion: 'b',
      },
    });
    expect(router.routing).toEqual({
      routineProposals: 'b',
      deepAnalysis: 'a',
      criticalSecondOpinion: 'b',
    });

    expect(() =>
      resolveBrainRouter({
        experts: [
          { name: 'dup', preset: 'ollama', model: 'm1' },
          { name: 'dup', preset: 'ollama', model: 'm2' },
        ],
      }),
    ).toThrow(/Duplicate brain expert name/i);

    expect(() =>
      resolveBrainRouter({
        experts: [{ name: 'only', preset: 'ollama', model: 'm1' }],
        routing: { deepAnalysis: 'missing' },
      }),
    ).toThrow(/unknown expert/i);
  });

  it('tracks per-expert budgets, skips missing API keys, and falls back cleanly', () => {
    const router = resolveBrainRouter({
      experts: [
        { name: 'fast-local', role: 'fast', preset: 'ollama', model: 'qwen2.5:3b', budget: 1 },
        { name: 'cloud-opt', role: 'cloud', preset: 'openrouter', model: 'test', budget: 2 },
      ],
    });
    const { states } = createBudgetTracker(router, {});
    expect(states.get('cloud-opt')?.skippedReason).toMatch(/OPENROUTER_API_KEY/i);
    expect(selectExpertForTask(router, 'critical-second-opinion', states, { allowFallback: false })).toBeUndefined();
    expect(selectExpertForTask(router, 'critical-second-opinion', states, { allowFallback: true })?.name).toBe('fast-local');

    const fast = states.get('fast-local')!;
    fast.used = 1;
    fast.remaining = 0;
    expect(selectExpertForTask(router, 'routine-proposals', states)).toBeUndefined();

    const summary = summarizeExpertBudgets(states);
    expect(summary.find((s) => s.name === 'fast-local')?.budgetUsed).toBe(1);
    expect(summary.find((s) => s.name === 'cloud-opt')?.skippedReason).toBeTruthy();
  });

  it('attributes proposals to the routed expert and renders the expert table in Markdown', async () => {
    const router = resolveBrainRouter({
      experts: [
        { name: 'fast-local', role: 'fast', preset: 'ollama', model: 'qwen2.5:3b', budget: 3 },
        { name: 'strong-local', role: 'strong', preset: 'ollama', model: 'qwen2.5:14b', budget: 3 },
      ],
    });

    const calledModels: string[] = [];
    const mockFetch = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as { model?: string };
      const model = body.model ?? 'unknown';
      calledModels.push(model);
      const isStrong = model.includes('14b');
      const payload = {
        message: {
          content: JSON.stringify({
            proposals: [
              {
                method: 'GET',
                path: isStrong ? '/api/search?q=1%20UNION%20SELECT%201' : '/api/items?id=1%27',
                category: 'sqli',
                expectedVerdict: 'blocked',
                rationale: isStrong ? 'Verify deep SQLi variant' : 'Check routine item endpoint',
                expectedSignal: '403 blocked',
              },
            ],
          }),
        },
      };
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as unknown as typeof fetch;

    const report = makeFindingReport();
    const { summary: brainSummary } = await runBrainAnalysis(report, {
      config: router.experts[0]!,
      router,
      targetUrl: 'http://127.0.0.1:8080',
      dryRun: true,
      fetchImpl: mockFetch,
    });

    expect(brainSummary.status).toBe('completed');
    expect(brainSummary.experts?.length).toBe(2);
    expect(brainSummary.records.some((r) => r.expertName === 'fast-local')).toBe(true);
    expect(brainSummary.records.some((r) => r.expertName === 'strong-local')).toBe(true);
    expect(calledModels.some((m) => m.includes('3b'))).toBe(true);
    expect(calledModels.some((m) => m.includes('14b'))).toBe(true);

    const md = renderMarkdownReport({ ...report, brainSummary });
    expect(md).toContain('Routed Brain Experts');
    expect(md).toContain('fast-local');
    expect(md).toContain('strong-local');
  });
});
