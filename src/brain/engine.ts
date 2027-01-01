import type { CompiledErrorSignature } from '../analysis/index.js';
import type { TestCase, TestCategory } from '../corpus/schema.js';
import { deriveSeverity, type SeverityLevel, type SeverityRulesConfig } from '../report/severity.js';
import type { PathfinderReport } from '../report/types.js';
import { nowEventTs, type PathfinderEventSink } from '../runner/events.js';
import { runTestCases, type ExecutedCaseResult } from '../runner/runner.js';
import { enforceTargetSafety, loadScopeFile, type ScopeFile, type TargetSafetyOptions } from '../runner/safety.js';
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
} from './prompt.js';
import {
  callBrainProvider,
  redactSecretValue,
  resolveBrainApiKey,
  sanitizeEndpointForReport,
  type BrainMessage,
  type BrainProvider,
  type ResolvedBrainConfig,
} from './providers.js';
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
}

export interface BrainExecutionOptions {
  config: ResolvedBrainConfig;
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

function toExpandedTestCase(approved: ApprovedProposal, id: string, round: number): ExpandedTestCase {
  const { proposal, normalizedPath, rawPath, sanitizedHeaders } = approved;
  const qIdx = rawPath.indexOf('?');
  const rawQuery = qIdx === -1 ? '' : rawPath.slice(qIdx + 1);

  const baseCase: TestCase = {
    id,
    name: `[Brain R${round}] ${proposal.rationale.slice(0, 72)}`,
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
    tags: ['brain-generated', `brain-round-${round}`],
    notes: `Model-generated follow-up check. Rationale: ${proposal.rationale} | Expected signal: ${proposal.expectedSignal}`,
  };

  return {
    id,
    baseCase,
    variationId: 'brain',
    variationLabel: 'Brain Proposal',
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

/**
 * Executes optional multi-round LLM brain analysis over a completed PathfinderReport.
 * Never throws on unreachable providers or malformed model output — returns a structured
 * summary with status 'error' or 'skipped' so the primary run always completes cleanly.
 */
export async function runBrainAnalysis(
  report: PathfinderReport,
  options: BrainExecutionOptions,
): Promise<{ summary: BrainReportSummary; executedResults: ExecutedCaseResult[] }> {
  const { config } = options;
  const endpoint = sanitizeEndpointForReport(config.baseUrl);
  const env = options.env ?? process.env;
  const emit = options.onEvent;

  const baseSummary: BrainReportSummary = {
    enabled: true,
    status: 'completed',
    provider: config.provider,
    preset: config.preset,
    model: config.model,
    endpoint,
    budget: config.budget,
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
  };

  let apiKey: string | undefined;
  try {
    apiKey = resolveBrainApiKey(config, env);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      summary: {
        ...baseSummary,
        status: 'skipped',
        error: redactPromptText(msg, options.extraSecrets),
      },
      executedResults: [],
    };
  }

  let verifiedTarget;
  try {
    verifiedTarget = enforceTargetSafety(options.targetUrl, options.safety);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      summary: {
        ...baseSummary,
        status: 'skipped',
        error: redactSecretValue(msg, apiKey),
      },
      executedResults: [],
    };
  }

  const loadedScope = resolveLoadedScope(options.safety);
  const secretList: string[] = [...(options.extraSecrets ?? [])];
  if (apiKey) secretList.push(apiKey);

  const seenFingerprints = new Set<string>();
  const priorRoundResults: BrainPriorRoundEntry[] = [];
  const allExecutedResults: ExecutedCaseResult[] = [];
  let remainingBudget = config.budget;

  for (let round = 1; round <= config.rounds; round++) {
    if (remainingBudget <= 0) {
      baseSummary.budgetExhausted = true;
      break;
    }

    const summaryPayload = buildBrainSummary(report, {
      extraSecrets: secretList,
      priorRoundResults,
    });
    const messages: BrainMessage[] = [
      { role: 'system', content: BRAIN_SYSTEM_PROMPT },
      {
        role: 'user',
        content: buildBrainUserPrompt(summaryPayload, {
          remainingBudget,
          round,
          maxRounds: config.rounds,
        }),
      },
    ];

    let parsedProposals: ReturnType<typeof parseBrainProposals> | null = null;
    let providerFailed = false;

    for (let attempt = 0; attempt <= config.maxMalformedRetries; attempt++) {
      let rawText: string;
      try {
        rawText = await callBrainProvider(config, messages, {
          apiKey,
          fetchImpl: options.fetchImpl,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        baseSummary.status = baseSummary.roundsCompleted > 0 ? 'completed' : 'error';
        baseSummary.error = redactSecretValue(redactPromptText(msg, secretList), apiKey);
        providerFailed = true;
        break;
      }

      const parsed = parseBrainProposals(rawText);
      if (parsed.ok) {
        parsedProposals = parsed;
        break;
      }

      if (attempt < config.maxMalformedRetries) {
        baseSummary.malformedRetries += 1;
        messages.push({ role: 'assistant', content: rawText.slice(0, 2000) });
        messages.push({ role: 'user', content: buildBrainRetryPrompt(parsed.error) });
      } else {
        baseSummary.malformedRetries += 1;
        baseSummary.error = `Skipped round ${round} after ${config.maxMalformedRetries} retries: ${parsed.error}`;
        parsedProposals = { ok: false, error: parsed.error };
      }
    }

    if (providerFailed) {
      break;
    }

    baseSummary.roundsCompleted = round;

    if (!parsedProposals || !parsedProposals.ok) {
      continue;
    }

    baseSummary.proposalsGenerated += parsedProposals.proposals.length;
    if (parsedProposals.proposals.length === 0) {
      break;
    }

    const filtered = filterProposals(parsedProposals.proposals, verifiedTarget, {
      allowDestructive: config.allowDestructive,
      scope: loadedScope,
      remainingBudget,
      seenFingerprints,
    });

    for (const d of filtered.dropped) {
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
      if (baseSummary.budgetExhausted) break;
      continue;
    }

    baseSummary.proposalsApproved += filtered.approved.length;
    remainingBudget -= filtered.approved.length;

    const expandedCases = filtered.approved.map((item, idx) =>
      toExpandedTestCase(item, `brain-r${round}-p${idx + 1}`, round),
    );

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
        baseSummary.findingsProduced += 1;
      }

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

    if (remainingBudget <= 0) {
      baseSummary.budgetExhausted = true;
    }
  }

  return {
    summary: baseSummary,
    executedResults: allExecutedResults,
  };
}
