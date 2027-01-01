import crypto from 'node:crypto';
import { z } from 'zod';
import { extractMarkerOutput } from './host-audit.js';
import type { LabSessionManager } from './manager.js';
import type { LabSessionRecord } from './types.js';

/**
 * Lab chain planner (lab mode only).
 *
 * Takes confirmed findings + recon + host-audit context, asks the configured
 * brain model to propose an ordered next-steps plan toward the lab objective,
 * and executes steps one at a time through an existing Lab Session — but only
 * after explicit per-step user approval. Every proposal, approval, rejection,
 * command, and output is recorded on the plan for the report/graph.
 *
 * Safety rails:
 * - Lab sessions only (the session itself enforces lab mode + scoped host).
 * - No step executes without approval; approval is per step, never blanket.
 * - Destructive commands are refused outright, even if approved.
 * - Step budget caps total executed steps per plan.
 * - No persistence, no lateral movement: commands run only in the scoped
 *   session the user already established.
 */

export type ChainStepRisk = 'read-only' | 'state-changing';
export type ChainStepStatus =
  | 'proposed'
  | 'approved'
  | 'rejected'
  | 'executed'
  | 'failed'
  | 'skipped';

export interface ChainStep {
  id: string;
  title: string;
  command: string;
  rationale: string;
  expectedSignal: string;
  risk: ChainStepRisk;
  status: ChainStepStatus;
  proposedAt: string;
  decidedAt?: string;
  executedAt?: string;
  output?: string;
  error?: string;
}

export interface ChainPlan {
  id: string;
  sessionId: string;
  objective: string;
  createdAt: string;
  budget: number;
  executedCount: number;
  steps: ChainStep[];
}

export interface ChainContext {
  objective: string;
  /** Confirmed findings summary (free text, redacted by caller). */
  findingsSummary?: string;
  /** Recon summary: open ports, services, versions. */
  reconSummary?: string;
  /** Host-audit summary from the lab session, if run. */
  hostAuditSummary?: string;
  /** Outputs of previously executed steps, for replanning. */
  priorStepOutputs?: string;
}

/** Brain call injected by the caller (provider-agnostic). */
export type ChainBrainFn = (prompt: string) => Promise<string>;

export const CHAIN_DEFAULT_BUDGET = 20;
export const CHAIN_MAX_BUDGET = 50;
export const CHAIN_MAX_STEPS_PER_PROPOSAL = 10;
export const CHAIN_STEP_TIMEOUT_MS = 30_000;

/** Commands refused even with approval: destructive or persistence-oriented. */
const DESTRUCTIVE_PATTERNS: RegExp[] = [
  /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b/i,
  /\bmkfs\b/i,
  /\bdd\s+.*\bof=\/dev\//i,
  /\b(shutdown|reboot|halt|poweroff)\b/i,
  /\b(useradd|usermod|passwd)\b/i,
  />>?\s*\/etc\/(passwd|shadow|sudoers)/i,
  /\bcrontab\s+-/i,
  /\bsystemctl\s+(enable|disable|mask)\b/i,
  /\b(iptables|nft)\s+.*-F\b/i,
  /:\(\)\s*\{\s*:\|:&\s*\}\s*;/, // fork bomb
];

export function isDestructiveCommand(command: string): boolean {
  return DESTRUCTIVE_PATTERNS.some((p) => p.test(command));
}

const RawChainStepSchema = z
  .object({
    title: z.string().trim().min(3).max(120),
    command: z.string().trim().min(1).max(1024),
    rationale: z.string().trim().min(4).max(600),
    expectedSignal: z.string().trim().min(2).max(300).optional(),
    expected_signal: z.string().trim().min(2).max(300).optional(),
    risk: z.enum(['read-only', 'state-changing']).default('read-only'),
  })
  .strict();

export function buildChainPrompt(context: ChainContext, maxSteps: number): string {
  const sections = [
    'You are assisting with an authorized lab/CTF exercise inside Pathfinder lab mode.',
    `Objective: ${context.objective}`,
  ];
  if (context.reconSummary) sections.push(`Recon:\n${context.reconSummary}`);
  if (context.findingsSummary) sections.push(`Confirmed findings:\n${context.findingsSummary}`);
  if (context.hostAuditSummary) sections.push(`Host audit:\n${context.hostAuditSummary}`);
  if (context.priorStepOutputs) sections.push(`Prior step outputs:\n${context.priorStepOutputs}`);
  sections.push(
    [
      `Propose at most ${maxSteps} ordered next steps to run in the existing lab shell session toward the objective.`,
      'Each step is ONE shell command. Prefer read-only enumeration before state-changing actions.',
      'Never propose destructive commands, persistence, or anything targeting hosts other than this lab session.',
      'Respond with ONLY a JSON array, no prose, each element:',
      '{"title": string, "command": string, "rationale": string, "expectedSignal": string, "risk": "read-only" | "state-changing"}',
    ].join('\n'),
  );
  return sections.join('\n\n');
}

export function parseChainSteps(rawText: string): Omit<ChainStep, 'id' | 'status' | 'proposedAt'>[] {
  const fence = rawText.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fence?.[1] ?? rawText).trim();
  const start = candidate.indexOf('[');
  const end = candidate.lastIndexOf(']');
  if (start === -1 || end <= start) {
    throw new Error('Brain response contained no JSON array of chain steps.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(candidate.slice(start, end + 1));
  } catch {
    throw new Error('Brain response JSON array could not be parsed.');
  }
  if (!Array.isArray(parsed)) {
    throw new Error('Brain response was not a JSON array.');
  }
  const steps: Omit<ChainStep, 'id' | 'status' | 'proposedAt'>[] = [];
  for (const item of parsed.slice(0, CHAIN_MAX_STEPS_PER_PROPOSAL)) {
    const result = RawChainStepSchema.safeParse(item);
    if (!result.success) continue;
    const s = result.data;
    steps.push({
      title: s.title,
      command: s.command,
      rationale: s.rationale,
      expectedSignal: s.expectedSignal ?? s.expected_signal ?? '',
      risk: s.risk,
    });
  }
  if (steps.length === 0) {
    throw new Error('Brain proposed no valid chain steps.');
  }
  return steps;
}

export class LabChainPlanner {
  private readonly plans = new Map<string, ChainPlan>();

  constructor(
    private readonly sessions: LabSessionManager,
    private readonly brain: ChainBrainFn,
  ) {}

  listPlans(): ChainPlan[] {
    return [...this.plans.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getPlan(id: string): ChainPlan | null {
    return this.plans.get(id) ?? null;
  }

  async proposePlan(
    sessionId: string,
    context: ChainContext,
    options: { budget?: number } = {},
  ): Promise<ChainPlan> {
    const session = this.requireConnectedSession(sessionId);
    const budget = Math.min(
      CHAIN_MAX_BUDGET,
      Math.max(1, Math.floor(options.budget ?? CHAIN_DEFAULT_BUDGET)),
    );
    const raw = await this.brain(buildChainPrompt(context, CHAIN_MAX_STEPS_PER_PROPOSAL));
    const proposed = parseChainSteps(raw);
    const now = new Date().toISOString();
    const plan: ChainPlan = {
      id: crypto.randomUUID(),
      sessionId: session.id,
      objective: context.objective,
      createdAt: now,
      budget,
      executedCount: 0,
      steps: proposed.map((s) => ({
        ...s,
        id: crypto.randomUUID(),
        status: 'proposed' as const,
        proposedAt: now,
      })),
    };
    this.plans.set(plan.id, plan);
    return plan;
  }

  approveStep(planId: string, stepId: string): ChainPlan {
    const { plan, step } = this.requireStep(planId, stepId);
    if (step.status !== 'proposed') {
      throw new Error(`Step is ${step.status}, only proposed steps can be approved.`);
    }
    if (isDestructiveCommand(step.command)) {
      step.status = 'rejected';
      step.decidedAt = new Date().toISOString();
      step.error = 'Refused: destructive command pattern.';
      throw new Error('Refused: destructive commands cannot be approved.');
    }
    step.status = 'approved';
    step.decidedAt = new Date().toISOString();
    return plan;
  }

  rejectStep(planId: string, stepId: string): ChainPlan {
    const { plan, step } = this.requireStep(planId, stepId);
    if (step.status !== 'proposed' && step.status !== 'approved') {
      throw new Error(`Step is ${step.status}, cannot be rejected now.`);
    }
    step.status = 'rejected';
    step.decidedAt = new Date().toISOString();
    return plan;
  }

  async executeStep(
    planId: string,
    stepId: string,
    options: { timeoutMs?: number; pollMs?: number } = {},
  ): Promise<ChainPlan> {
    const { plan, step } = this.requireStep(planId, stepId);
    if (step.status !== 'approved') {
      throw new Error(`Step is ${step.status}; only approved steps execute.`);
    }
    if (plan.executedCount >= plan.budget) {
      step.status = 'skipped';
      step.error = `Plan budget of ${plan.budget} executed steps reached.`;
      return plan;
    }
    if (isDestructiveCommand(step.command)) {
      step.status = 'rejected';
      step.error = 'Refused: destructive command pattern.';
      throw new Error('Refused: destructive commands cannot execute.');
    }
    this.requireConnectedSession(plan.sessionId);

    const nonce = crypto.randomBytes(6).toString('hex');
    const startMarker = `__PF_CHAIN_START_${nonce}__`;
    const endMarker = `__PF_CHAIN_END_${nonce}__`;
    const wrapped = `echo ${startMarker}; ${step.command}; echo ${endMarker}`;
    step.executedAt = new Date().toISOString();
    try {
      this.sessions.sendCommand(plan.sessionId, wrapped);
    } catch (err) {
      step.status = 'failed';
      step.error = err instanceof Error ? err.message : String(err);
      return plan;
    }
    plan.executedCount += 1;

    const timeoutMs = options.timeoutMs ?? CHAIN_STEP_TIMEOUT_MS;
    const pollMs = options.pollMs ?? 250;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const session = this.sessions.getSession(plan.sessionId);
      if (!session) break;
      const stream = session.entries
        .filter((e) => e.direction === 'rx')
        .map((e) => e.text)
        .join('\n');
      const { complete, output } = extractMarkerOutput(stream, startMarker, endMarker);
      if (complete) {
        step.status = 'executed';
        step.output = output.trim();
        return plan;
      }
      await new Promise((r) => setTimeout(r, pollMs));
    }
    step.status = 'failed';
    step.error = `No complete output within ${timeoutMs}ms (command may still be running in session).`;
    return plan;
  }

  private requireConnectedSession(sessionId: string): LabSessionRecord {
    const session = this.sessions.getSession(sessionId);
    if (!session) throw new Error(`Lab session "${sessionId}" not found.`);
    if (session.status !== 'connected') {
      throw new Error(`Lab session "${sessionId}" is not connected (status: ${session.status}).`);
    }
    return session;
  }

  private requireStep(planId: string, stepId: string): { plan: ChainPlan; step: ChainStep } {
    const plan = this.plans.get(planId);
    if (!plan) throw new Error(`Chain plan "${planId}" not found.`);
    const step = plan.steps.find((s) => s.id === stepId);
    if (!step) throw new Error(`Chain step "${stepId}" not found in plan.`);
    return { plan, step };
  }
}
