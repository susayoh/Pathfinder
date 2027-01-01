import { describe, expect, it } from 'vitest';
import { formatChainPlanMarkdown, renderMarkdownReport } from '../../src/report/markdown.js';
import type { ChainPlan } from '../../src/lab/chain-planner.js';
import type { PathfinderReport } from '../../src/report/types.js';

function makePlan(): ChainPlan {
  return {
    id: 'plan-12345678-abcd',
    sessionId: 'lab-session-1',
    objective: 'read user flag',
    createdAt: '2027-01-01T12:00:00.000Z',
    budget: 10,
    executedCount: 1,
    steps: [
      {
        id: 'step-1',
        title: 'Check current user',
        command: 'whoami',
        rationale: 'Identify privilege level',
        expectedSignal: 'username printed',
        risk: 'read-only',
        status: 'executed',
        proposedAt: '2027-01-01T12:00:00.000Z',
        decidedAt: '2027-01-01T12:00:02.000Z',
        executedAt: '2027-01-01T12:00:03.000Z',
        output: 'ctfuser',
      },
      {
        id: 'step-2',
        title: 'Modify config',
        command: 'echo x > /etc/test.conf',
        rationale: 'Test write permission',
        expectedSignal: 'file written',
        risk: 'state-changing',
        status: 'rejected',
        proposedAt: '2027-01-01T12:00:00.000Z',
        decidedAt: '2027-01-01T12:00:04.000Z',
        error: 'Rejected by operator.',
      },
    ],
  };
}

function makeMinimalReport(chainPlans: ChainPlan[]): PathfinderReport {
  return {
    schemaVersion: '1.2.0',
    schemaVersionNote: 'test',
    tool: 'pathfinder',
    generatedAt: '2027-01-01T12:00:00.000Z',
    target: 'http://127.0.0.1:8080',
    authorizedBy: 'loopback-default',
    dryRun: false,
    durationMs: 120,
    summary: {
      totalCases: 1,
      totalAttacks: 1,
      attacksBlocked: 1,
      attacksMissed: 0,
      blockRate: 100,
      totalClean: 0,
      cleanAllowed: 0,
      falsePositives: 0,
      falsePositiveRate: null,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 10, p95: 10, max: 10 },
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    },
    byCategory: [],
    byVariation: [],
    chainPlans,
    misses: [],
    falsePositives: [],
    unexpectedStatuses: [],
    rateLimited: [],
    errors: [],
    results: [],
  };
}

describe('Chain Planner report export', () => {
  it('formats a chain plan section with budget, risk, statuses, output, and errors', () => {
    const md = formatChainPlanMarkdown(makePlan()).join('\n');
    expect(md).toContain('read user flag');
    expect(md).toContain('1/10 executed');
    expect(md).toContain('`read-only`');
    expect(md).toContain('`state-changing`');
    expect(md).toContain('`executed`');
    expect(md).toContain('`rejected`');
    expect(md).toContain('ctfuser');
    expect(md).toContain('Rejected by operator.');
  });

  it('includes ## Lab Chain Plans in renderMarkdownReport when chainPlans are attached', () => {
    const md = renderMarkdownReport(makeMinimalReport([makePlan()]));
    expect(md).toContain('## Lab Chain Plans');
    expect(md).toContain('Check current user');
    expect(md).toContain('whoami');
    expect(md).toContain('ctfuser');
  });

  it('omits ## Lab Chain Plans when report has no chainPlans', () => {
    const md = renderMarkdownReport(makeMinimalReport([]));
    expect(md).not.toContain('## Lab Chain Plans');
  });
});
