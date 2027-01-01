import type { CompiledErrorSignature } from '../analysis/index.js';
import type { TestCase, TestCategory } from '../corpus/schema.js';
import { deriveSeverity, type SeverityLevel, type SeverityRulesConfig } from '../report/severity.js';
import type { PathfinderReport } from '../report/types.js';
import { nowEventTs, type PathfinderEventSink } from '../runner/events.js';
import { runTestCases, type ExecutedCaseResult } from '../runner/runner.js';
import { enforceTargetSafety, loadScopeFile, type ScopeFile, type TargetSafetyOptions, type VerifiedTarget } from '../runner/safety.js';
import type { VerdictOptions } from '../runner/verdict.js';
import type { SessionManager } from '../session/manager.js';
import type { ExpandedTestCase } from '../variations/generator.js';
import {
  BRAIN_SYSTEM_PROMPT,
  buildBrainRetryPrompt,
  buildBrainSummary,
  buildBrainUserPrompt,
  redactPromptText,
  type BrainPriorRoundEntry,
  type BrainSummaryMemoryContext,
} from './prompt.js';
import {
  callBrainProvider,
  redactSecretValue,
  sanitizeEndpointForReport,
  type BrainMessage,
  type BrainProvider,
  type ResolvedBrainConfig,
} from './providers.js';
import {
  createBudgetTracker,
  resolveBrainRouter,
  selectExpertForTask,
  summarizeExpertBudgets,
  type BrainExpertRole,
  type BrainExpertSummary,
  type BrainRoutingMap,
  type BrainTaskType,
  type ResolvedBrainExpert,
  type ResolvedBrainRouter,
} from './router.js';
import { filterProposals, type ApprovedProposal, type ProposalSafetyReason } from './safety.js';
import { parseBrainProposals } from './schema.js';

export type BrainRunStatus = 'completed' | 'skipped' | 'error';

export interface BrainProposalRecord {
  id: string;
  round: number;
  method: string;
  path: string;
  category: TestCategory;
  expectedVerdict: 'blocked' | 'allowed';
  rationale: string;
  expectedSignal: string;
  statusCode?: number;
  actualOutcome: ExecutedCaseResult['actualOutcome'];
  passed: boolean;
  failureKind: ExecutedCaseResult['failureKind'];
  severityLevel?: SeverityLevel;
  modelGenerated: true;
  expertName?: string;
  expertRole?: BrainExpertRole;
  taskType?: BrainTaskType;
  errorSignatures?: string[];
  reflectionContexts?: string[];
  timingSlower?: boolean;
  request: ExecutedCaseResult['request'];
}

export interface BrainDroppedRecord {
  round: number;
  method: string;
  path: string;
  category: TestCategory;
  rationale: string;
  reasonCode: ProposalSafetyReason;
  reason: string;
  expertName?: string;
  taskType?: BrainTaskType;
}

export interface BrainReportSummary {
  enabled: true;
  status: BrainRunStatus;
  provider: BrainProvider;
  preset?: string;
  model: string;
  endpoint: string;
  budget: number;
  roundsConfigured: number;
  roundsCompleted: number;
  proposalsGenerated: number;
  proposalsApproved: number;
  proposalsExecuted: number;
  proposalsDropped: number;
  malformedRetries: number;
  findingsProduced: number;
  budgetExhausted: boolean;
  error?: string;
  records: BrainProposalRecord[];
  dropped: BrainDroppedRecord[];
  /** Present when running with one or more routed experts. */
  experts?: BrainExpertSummary[];
  /** Active task-to-expert routing map. */
  routing?: BrainRoutingMap;
}

export interface BrainExecutionOptions {
  config: ResolvedBrainConfig;
  router?: ResolvedBrainRouter;
  memoryContext?: BrainSummaryMemoryContext;
  targetUrl: string;
  safety?: TargetSafetyOptions;
  concurrency?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  dryRun?: boolean;
  useXff?: boolean;
  analyzeResponses?: boolean;
  errorSignatures?: CompiledErrorSignature[];
  baselineSamplesPerRoute?: number;
  timingSigmaThreshold?: number;
  sessionManager?: SessionManager;
  severityRules?: SeverityRulesConfig;
  verdictOptions?: VerdictOptions;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  onEvent?: PathfinderEventSink;
  /** Extra secret strings to redact from prompts (e.g., session passwords/tokens). */
  extraSecrets?: readonly string[];
}

function toExpandedTestCase(
  approved: ApprovedProposal,
  id: string,
  round: number,
  expert: ResolvedBrainExpert,
  taskType: BrainTaskType,
): ExpandedTestCase {
  const { proposal, normalizedPath, rawPath, sanitizedHeaders } = approved;
  const qIdx = rawPath.indexOf('?');
  const rawQuery = qIdx === -1 ? '' : rawPath.slice(qIdx + 1);

  const baseCase: TestCase = {
    id,
    name: `[Brain R${round}:${expert.name}] ${proposal.rationale.slice(0, 64)}`,
    category: proposal.category,
    expectedVerdict: proposal.expectedVerdict,
    request: {
      method: proposal.method,
      path: normalizedPath,
      rawQuery: rawQuery || undefined,
      rawHeaders: sanitizedHeaders,
      body: proposal.body,
      contentType: proposal.contentType,
      transport: 'http',
    },
    tags: ['brain-generated', `brain-round-${round}`, `brain-expert-${expert.name}`, `brain-task-${taskType}`],
    notes: `Model-generated follow-up check (${expert.name}/${taskType}). Rationale: ${proposal.rationale} | Expected signal: ${proposal.expectedSignal}`,
  };

  return {
    id,
    baseCase,
    variationId: 'brain',
    variationLabel: `Brain (${expert.name})`,
    request: {
      method: proposal.method,
      path: normalizedPath,
      rawQuery,
      rawPath,
      headers: sanitizedHeaders,
      body: proposal.body,
      contentType: proposal.contentType,
      transport: 'http',
    },
  };
}

function resolveLoadedScope(safety?: TargetSafetyOptions): ScopeFile | undefined {
  if (!safety?.scope) return undefined;
  if (typeof safety.scope === 'string') {
    return loadScopeFile(safety.scope, safety.now);
  }
  return safety.scope;
}

function routerFromLegacyConfig(config: ResolvedBrainConfig): ResolvedBrainRouter {
  return resolveBrainRouter({
    provider: config.provider,
    preset: config.preset,
    baseUrl: config.baseUrl,
    model: config.model,
    apiKeyEnv: config.apiKeyEnv,
    budget: config.budget,
    rounds: config.rounds,
    timeoutMs: config.timeoutMs,
    temperature: config.temperature,
    maxTokens: config.maxTokens,
    allowDestructive: config.allowDestructive,
    maxMalformedRetries: config.maxMalformedRetries,
    extraHeaders: config.extraHeaders,
  });
}

function taskNoteFor(taskType: BrainTaskType): string | undefined {
  if (taskType === 'deep-analysis') {
    return 'Task focus: DEEP ANALYSIS. Prioritize high/critical findings, error signatures, reflection contexts, and subtle bypasses with concise confirmation checks.';
  }
  if (taskType === 'critical-second-opinion') {
    return 'Task focus: CRITICAL SECOND OPINION. Independently verify the most severe reported findings and flag any likely blind spots or missed edge cases.';
  }
  return 'Task focus: ROUTINE PROPOSALS. Focus on untested surfaces, mild anomalies, and targeted regression verification checks.';
}

/**
 * Executes optional multi-round, optionally multi-expert (MoE) LLM brain analysis
 * over a completed PathfinderReport. Never throws on unreachable providers or malformed
 * model output — returns a structured summary with status 'error' or 'skipped'.
 */
export async function runBrainAnalysis(
  report: PathfinderReport,
  options: BrainExecutionOptions,
): Promise<{ summary: BrainReportSummary; executedResults: ExecutedCaseResult[] }> {
  const { config } = options;
  const router = options.router ?? routerFromLegacyConfig(config);
  const primaryExpert = router.experts[0]!;
  const endpoint = sanitizeEndpointForReport(primaryExpert.baseUrl);
  const env = options.env ?? process.env;
  const emit = options.onEvent;

  const baseSummary: BrainReportSummary = {
    enabled: true,
    status: 'completed',
    provider: primaryExpert.provider,
    preset: primaryExpert.preset,
    model: primaryExpert.model,
    endpoint,
    budget: router.totalBudget,
    roundsConfigured: config.rounds,
    roundsCompleted: 0,
    proposalsGenerated: 0,
    proposalsApproved: 0,
    proposalsExecuted: 0,
    proposalsDropped: 0,
    malformedRetries: 0,
    findingsProduced: 0,
    budgetExhausted: false,
    records: [],
    dropped: [],
    ...(router.isMultiExpert ? { routing: router.routing } : {}),
  };

  const { states: budgetStates, apiKeys } = createBudgetTracker(router, env);
  const readyExperts = router.experts.filter((e) => !budgetStates.get(e.name)?.skippedReason);

  if (readyExperts.length === 0) {
    const firstErr = budgetStates.get(primaryExpert.name)?.skippedReason ?? 'No brain experts available.';
    return {
      summary: {
        ...baseSummary,
        status: 'skipped',
        error: redactPromptText(firstErr, options.extraSecrets),
        ...(router.isMultiExpert ? { experts: summarizeExpertBudgets(budgetStates) } : {}),
      },
      executedResults: [],
    };
  }

  let verifiedTarget: VerifiedTarget;
  try {
    verifiedTarget = enforceTargetSafety(options.targetUrl, options.safety);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const firstKey = apiKeys.values().next().value as string | undefined;
    return {
      summary: {
        ...baseSummary,
        status: 'skipped',
        error: redactSecretValue(msg, firstKey),
        ...(router.isMultiExpert ? { experts: summarizeExpertBudgets(budgetStates) } : {}),
      },
      executedResults: [],
    };
  }

  const loadedScope = resolveLoadedScope(options.safety);
  const secretList: string[] = [...(options.extraSecrets ?? [])];
  for (const key of apiKeys.values()) {
    if (key) secretList.push(key);
  }

  const seenFingerprints = new Set<string>();
  const priorRoundResults: BrainPriorRoundEntry[] = [];
  const allExecutedResults: ExecutedCaseResult[] = [];
  let proposalSeq = 0;

  async function executeExpertPass(
    expert: ResolvedBrainExpert,
    taskType: BrainTaskType,
    round: number,
    maxRounds: number,
  ): Promise<{ providerFailed: boolean; generatedCount: number }> {
    const state = budgetStates.get(expert.name)!;
    const apiKey = apiKeys.get(expert.name);
    if (state.remaining <= 0) {
      baseSummary.budgetExhausted = true;
      return { providerFailed: false, generatedCount: 0 };
    }

    const summaryPayload = buildBrainSummary(report, {
      extraSecrets: secretList,
      priorRoundResults,
      memoryContext: options.memoryContext,
    });
    const messages: BrainMessage[] = [
      { role: 'system', content: BRAIN_SYSTEM_PROMPT },
      {
        role: 'user',
        content: buildBrainUserPrompt(summaryPayload, {
          remainingBudget: state.remaining,
          round,
          maxRounds,
          taskNote: router.isMultiExpert ? taskNoteFor(taskType) : undefined,
        }),
      },
    ];

    let parsedProposals: ReturnType<typeof parseBrainProposals> | null = null;
    let providerFailed = false;
    state.calls += 1;

    for (let attempt = 0; attempt <= expert.maxMalformedRetries; attempt++) {
      let rawText: string;
      try {
        rawText = await callBrainProvider(expert, messages, {
          apiKey,
          fetchImpl: options.fetchImpl,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        state.errors += 1;
        baseSummary.status = baseSummary.roundsCompleted > 0 || baseSummary.proposalsExecuted > 0 ? 'completed' : 'error';
        baseSummary.error = redactSecretValue(redactPromptText(msg, secretList), apiKey);
        providerFailed = true;
        break;
      }

      const parsed = parseBrainProposals(rawText);
      if (parsed.ok) {
        parsedProposals = parsed;
        break;
      }

      if (attempt < expert.maxMalformedRetries) {
        baseSummary.malformedRetries += 1;
        messages.push({ role: 'assistant', content: rawText.slice(0, 2000) });
        messages.push({ role: 'user', content: buildBrainRetryPrompt(parsed.error) });
      } else {
        baseSummary.malformedRetries += 1;
        baseSummary.error = `Skipped round ${round} after ${expert.maxMalformedRetries} retries (${expert.name}): ${parsed.error}`;
        parsedProposals = { ok: false, error: parsed.error };
      }
    }

    if (providerFailed || !parsedProposals || !parsedProposals.ok) {
      return { providerFailed, generatedCount: 0 };
    }

    const generatedCount = parsedProposals.proposals.length;
    state.proposalsGenerated += generatedCount;
    baseSummary.proposalsGenerated += generatedCount;
    if (generatedCount === 0) {
      return { providerFailed: false, generatedCount: 0 };
    }

    const filtered = filterProposals(parsedProposals.proposals, verifiedTarget, {
      allowDestructive: router.allowDestructive,
      scope: loadedScope,
      remainingBudget: state.remaining,
      seenFingerprints,
    });

    for (const d of filtered.dropped) {
      state.proposalsDropped += 1;
      baseSummary.proposalsDropped += 1;
      if (d.reasonCode === 'budget-exhausted') {
        baseSummary.budgetExhausted = true;
      }
      baseSummary.dropped.push({
        round,
        method: d.proposal.method,
        path: d.proposal.path,
        category: d.proposal.category,
        rationale: d.proposal.rationale,
        reasonCode: d.reasonCode,
        reason: d.reason,
        ...(router.isMultiExpert ? { expertName: expert.name, taskType } : {}),
      });
      emit?.({
        type: 'brain:proposal',
        ts: nowEventTs(),
        id: `brain-drop-r${round}-${baseSummary.proposalsDropped}`,
        category: d.proposal.category,
        title: d.proposal.rationale.slice(0, 80),
        rationale: d.reason,
        route: d.proposal.path,
        status: d.reasonCode === 'budget-exhausted' ? 'budget-exhausted' : 'rejected',
      });
    }

    if (filtered.approved.length === 0) {
      if (state.remaining <= 0) baseSummary.budgetExhausted = true;
      return { providerFailed: false, generatedCount };
    }

    state.proposalsApproved += filtered.approved.length;
    state.used += filtered.approved.length;
    state.remaining = Math.max(0, state.allocated - state.used);
    baseSummary.proposalsApproved += filtered.approved.length;

    const expandedCases = filtered.approved.map((item) => {
      proposalSeq += 1;
      const id = router.isMultiExpert ? `brain-r${round}-${expert.name}-p${proposalSeq}` : `brain-r${round}-p${proposalSeq}`;
      return toExpandedTestCase(item, id, round, expert, taskType);
    });

    const metaById = new Map<string, ApprovedProposal>();
    expandedCases.forEach((tc, idx) => {
      const approvedItem = filtered.approved[idx]!;
      metaById.set(tc.id, approvedItem);
      emit?.({
        type: 'brain:proposal',
        ts: nowEventTs(),
        id: tc.id,
        category: approvedItem.proposal.category,
        title: approvedItem.proposal.rationale.slice(0, 80),
        rationale: approvedItem.proposal.rationale,
        route: approvedItem.normalizedPath,
        status: 'proposed',
        request: {
          method: tc.request.method,
          rawPath: tc.request.rawPath,
          headers: tc.request.headers,
          body: tc.request.body,
          transport: tc.request.transport,
        },
      });
    });

    const roundRun = await runTestCases(expandedCases, {
      targetUrl: options.targetUrl,
      safety: options.safety,
      concurrency: options.concurrency ?? 2,
      rateLimitRps: options.rateLimitRps ?? 15,
      timeoutMs: options.timeoutMs ?? 5000,
      dryRun: options.dryRun ?? false,
      useXff: options.useXff ?? false,
      analyzeResponses: options.analyzeResponses ?? false,
      errorSignatures: options.errorSignatures,
      baselineSamplesPerRoute: options.baselineSamplesPerRoute,
      timingSigmaThreshold: options.timingSigmaThreshold,
      sessionManager: options.sessionManager,
      verdictOptions: options.verdictOptions,
      onEvent: emit,
    });

    for (const res of roundRun.results) {
      const approved = metaById.get(res.id);
      if (!approved) continue;

      const isFinding = res.failureKind === 'miss' || res.failureKind === 'false-positive';
      const severity = isFinding ? deriveSeverity(res, options.severityRules) : undefined;
      if (severity) {
        res.severity = severity;
      }
      if (isFinding) {
        state.findingsProduced += 1;
        baseSummary.findingsProduced += 1;
      }

      state.proposalsExecuted += 1;
      baseSummary.proposalsExecuted += 1;
      allExecutedResults.push(res);

      const errorSignatures = (res.analysis?.errorMatches ?? []).map((m) => `${m.category}: ${m.label}`);
      const reflectionContexts = res.analysis?.reflection?.reflected
        ? res.analysis.reflection.contexts
        : undefined;
      const timingSlower = res.analysis?.timing?.significantlySlower === true;

      const record: BrainProposalRecord = {
        id: res.id,
        round,
        method: res.request.method,
        path: res.request.rawPath,
        category: res.category,
        expectedVerdict: res.expectedVerdict,
        rationale: approved.proposal.rationale,
        expectedSignal: approved.proposal.expectedSignal,
        statusCode: res.statusCode,
        actualOutcome: res.actualOutcome,
        passed: res.passed,
        failureKind: res.failureKind,
        severityLevel: severity?.level,
        modelGenerated: true,
        ...(router.isMultiExpert ? { expertName: expert.name, expertRole: expert.role, taskType } : {}),
        errorSignatures: errorSignatures.length > 0 ? errorSignatures : undefined,
        reflectionContexts,
        timingSlower: timingSlower || undefined,
        request: res.request,
      };
      baseSummary.records.push(record);

      priorRoundResults.push({
        id: res.id,
        round,
        method: res.request.method,
        path: res.request.rawPath,
        category: res.category,
        statusCode: res.statusCode,
        outcome: res.actualOutcome,
        passed: res.passed,
        rationale: approved.proposal.rationale,
        expectedSignal: approved.proposal.expectedSignal,
        errorSignatures: errorSignatures.length > 0 ? errorSignatures : undefined,
        reflectionContexts,
      });

      emit?.({
        type: 'brain:proposal',
        ts: nowEventTs(),
        id: res.id,
        category: res.category,
        title: approved.proposal.rationale.slice(0, 80),
        rationale: `${approved.proposal.rationale} (outcome: ${res.actualOutcome}, HTTP ${res.statusCode ?? 'ERR'})`,
        route: approved.normalizedPath,
        status: 'accepted',
        request: {
          method: res.request.method,
          rawPath: res.request.rawPath,
          headers: res.request.headers,
          body: res.request.body,
          transport: res.request.transport,
        },
      });
    }

    if (state.remaining <= 0) {
      baseSummary.budgetExhausted = true;
    }

    return { providerFailed: false, generatedCount };
  }

  // Primary routine proposal rounds
  for (let round = 1; round <= config.rounds; round++) {
    const expert = selectExpertForTask(router, 'routine-proposals', budgetStates);
    if (!expert) {
      baseSummary.budgetExhausted = true;
      break;
    }

    const res = await executeExpertPass(expert, 'routine-proposals', round, config.rounds);
    if (res.providerFailed) break;
    baseSummary.roundsCompleted = round;
    if (res.generatedCount === 0) break;
  }

  // Multi-expert routed follow-up passes when distinct experts are configured
  if (router.isMultiExpert) {
    const allFindings = [
      ...report.misses,
      ...report.falsePositives,
      ...allExecutedResults.filter((r) => r.failureKind === 'miss' || r.failureKind === 'false-positive'),
    ];
    const hasHighOrCritical = allFindings.some(
      (f) => f.severity?.level === 'high' || f.severity?.level === 'critical',
    );
    const hasCritical = allFindings.some((f) => f.severity?.level === 'critical');

    const routineName = router.routing.routineProposals;
    if (hasHighOrCritical && router.routing.deepAnalysis !== routineName) {
      const deepExpert = selectExpertForTask(router, 'deep-analysis', budgetStates, {
        allowFallback: false,
      });
      if (deepExpert) {
        await executeExpertPass(deepExpert, 'deep-analysis', baseSummary.roundsCompleted + 1, baseSummary.roundsCompleted + 1);
      }
    }

    const secondOpinionName = router.routing.criticalSecondOpinion;
    if (
      hasCritical &&
      secondOpinionName &&
      secondOpinionName !== routineName &&
      secondOpinionName !== router.routing.deepAnalysis
    ) {
      const cloudExpert = selectExpertForTask(router, 'critical-second-opinion', budgetStates, {
        allowFallback: false,
      });
      if (cloudExpert) {
        await executeExpertPass(
          cloudExpert,
          'critical-second-opinion',
          baseSummary.roundsCompleted + 1,
          baseSummary.roundsCompleted + 1,
        );
      }
    }

    baseSummary.experts = summarizeExpertBudgets(budgetStates);
    baseSummary.routing = router.routing;
  }

  return {
    summary: baseSummary,
    executedResults: allExecutedResults,
  };
}
