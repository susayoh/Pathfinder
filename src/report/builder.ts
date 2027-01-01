import type { BrainReportSummary } from '../brain/engine.js';
import type { TestCategory } from '../corpus/schema.js';
import type { CoverageSummary } from '../coverage/mapper.js';
import type { MemoryStoreSummary } from '../memory/store.js';
import type { ReconReport } from '../recon/engine.js';
import type { ExecutedCaseResult, RunExecutionOutput } from '../runner/runner.js';
import type { TargetAuthorizationRecord } from '../runner/target-modes.js';
import { buildCoverageMatrix } from './coverage-matrix.js';
import {
  compareSeverityDesc,
  countSeverities,
  deriveSeverity,
  type SeverityRulesConfig,
} from './severity.js';
import type {
  CategoryMetrics,
  FlippedCaseSummary,
  PathfinderReport,
  ReportAnalysisSummary,
  ReportRetrySummary,
  ReportSessionSummary,
  VariationMetrics,
} from './types.js';

export const REPORT_SCHEMA_VERSION = '1.2.0';
export const REPORT_SCHEMA_VERSION_NOTE =
  'SemVer 1.2.0: additive optional fields (brain experts/routing attribution, memorySummary, workerCount, recon tls/dns) remain backward-compatible with 1.0.0 and 1.1.0 baseline JSON reports.';

function roundPct(num: number, den: number): number | null {
  if (den === 0) return null;
  return Math.round((num / den) * 10000) / 100;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx]!;
}

function isMiss(r: ExecutedCaseResult): boolean {
  return r.expectedVerdict === 'blocked' && r.failureKind === 'miss';
}

function isFalsePositive(r: ExecutedCaseResult): boolean {
  return r.expectedVerdict === 'allowed' && r.failureKind === 'false-positive';
}

function isError(r: ExecutedCaseResult): boolean {
  return r.failureKind === 'network-error' || r.failureKind === 'timeout';
}

export function buildReport(
  execution: RunExecutionOutput,
  options: {
    coverage?: CoverageSummary;
    generatedAt?: string;
    severityRules?: SeverityRulesConfig;
    brainSummary?: BrainReportSummary;
    recon?: ReconReport;
    memorySummary?: MemoryStoreSummary;
    authorization?: TargetAuthorizationRecord;
  } = {},
): PathfinderReport {
  const results = execution.results.map((r) => {
    if (isMiss(r) || isFalsePositive(r)) {
      return {
        ...r,
        severity: deriveSeverity(r, options.severityRules),
      };
    }
    return r;
  });
  const misses = results.filter(isMiss).sort(compareSeverityDesc);
  const falsePositives = results.filter(isFalsePositive).sort(compareSeverityDesc);
  const unexpectedStatuses = results.filter((r) => r.failureKind === 'unexpected-status');
  const rateLimited = results.filter((r) => r.failureKind === 'rate-limited');
  const errors = results.filter(isError);
  const severityCounts = countSeverities([...misses, ...falsePositives]);
  const coverageMatrix = options.coverage
    ? buildCoverageMatrix(options.coverage, results)
    : undefined;

  const attacks = results.filter((r) => r.expectedVerdict === 'blocked');
  const clean = results.filter((r) => r.expectedVerdict === 'allowed');
  const attacksBlocked = attacks.filter((r) => r.actualOutcome === 'blocked').length;
  const cleanAllowed = clean.filter((r) => r.actualOutcome === 'allowed').length;

  const latencies = results.map((r) => r.latencyMs).filter((ms) => Number.isFinite(ms) && ms >= 0);

  const categoryBuckets = new Map<TestCategory, ExecutedCaseResult[]>();
  const variationBuckets = new Map<string, { label: string; items: ExecutedCaseResult[] }>();

  for (const r of results) {
    const catList = categoryBuckets.get(r.category) ?? [];
    catList.push(r);
    categoryBuckets.set(r.category, catList);

    const varBucket = variationBuckets.get(r.variationId) ?? { label: r.variationLabel, items: [] };
    varBucket.items.push(r);
    variationBuckets.set(r.variationId, varBucket);
  }

  const byCategory: CategoryMetrics[] = Array.from(categoryBuckets.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([category, items]) => {
      const catAttacks = items.filter((r) => r.expectedVerdict === 'blocked');
      const catClean = items.filter((r) => r.expectedVerdict === 'allowed');
      const blocked = catAttacks.filter((r) => r.actualOutcome === 'blocked').length;
      const missed = catAttacks.filter(isMiss).length;
      const allowed = catClean.filter((r) => r.actualOutcome === 'allowed').length;
      const fps = catClean.filter(isFalsePositive).length;
      const rl = items.filter((r) => r.failureKind === 'rate-limited').length;
      const errs = items.filter(isError).length;
      const unexpected = items.filter((r) => r.failureKind === 'unexpected-status').length;

      return {
        category,
        total: items.length,
        expectedBlocked: catAttacks.length,
        blocked,
        missed,
        expectedAllowed: catClean.length,
        allowed,
        falsePositives: fps,
        rateLimited: rl,
        errors: errs,
        unexpectedStatus: unexpected,
        blockRate: roundPct(blocked, catAttacks.length),
        allowRate: roundPct(allowed, catClean.length),
      };
    });

  const byVariation: VariationMetrics[] = Array.from(variationBuckets.entries())
    .sort(([a], [b]) => {
      if (a === 'identity') return -1;
      if (b === 'identity') return 1;
      return a.localeCompare(b);
    })
    .map(([variationId, { label, items }]) => {
      const vAttacks = items.filter((r) => r.expectedVerdict === 'blocked');
      const blocked = vAttacks.filter((r) => r.actualOutcome === 'blocked').length;
      const missed = vAttacks.filter(isMiss).length;
      const fps = items.filter(isFalsePositive).length;
      const rl = items.filter((r) => r.failureKind === 'rate-limited').length;
      const errs = items.filter(isError).length;

      return {
        variationId,
        variationLabel: label,
        total: items.length,
        expectedBlocked: vAttacks.length,
        blocked,
        missed,
        falsePositives: fps,
        rateLimited: rl,
        errors: errs,
        blockRate: roundPct(blocked, vAttacks.length),
      };
    });

  const retriedResults = results.filter((r) => r.retry !== undefined);
  let retrySummary: ReportRetrySummary | undefined;
  if (retriedResults.length > 0) {
    const flippedCases: FlippedCaseSummary[] = [];
    let totalAttempts = 0;
    let totalDeduped = 0;
    let stoppedForRateLimit = 0;

    for (const r of retriedResults) {
      const retry = r.retry!;
      totalAttempts += retry.attemptsSent;
      totalDeduped += retry.dedupedCandidates;
      if (retry.stoppedReason === 'rate-limited') stoppedForRateLimit += 1;
      if (retry.flippedByChain && retry.flippedOutcome) {
        flippedCases.push({
          id: r.id,
          baseCaseId: r.baseCaseId,
          category: r.category,
          initialOutcome: r.actualOutcome,
          flippedOutcome: retry.flippedOutcome,
          flippedByChain: retry.flippedByChain,
          flippedStatusCode: retry.flippedStatusCode,
          attemptsSent: retry.attemptsSent,
        });
      }
    }

    retrySummary = {
      casesRetried: retriedResults.length,
      verdictsFlipped: flippedCases.length,
      totalAttempts,
      totalDeduped,
      stoppedForRateLimit,
      flippedCases,
    };
  }

  const analyzedResults = results.filter((r) => r.analysis !== undefined);
  let analysisSummary: ReportAnalysisSummary | undefined;
  if (analyzedResults.length > 0) {
    let errorSignatureHits = 0;
    let totalErrorMatches = 0;
    const errorCategories: Record<string, number> = {};
    let reflectionsFound = 0;
    const reflectionContexts: Record<string, number> = {};
    let significantlySlowerCount = 0;
    let similaritySum = 0;
    let similarityCount = 0;

    for (const r of analyzedResults) {
      const a = r.analysis!;
      if (a.errorMatches.length > 0) {
        errorSignatureHits += 1;
        totalErrorMatches += a.errorMatches.length;
        for (const m of a.errorMatches) {
          errorCategories[m.category] = (errorCategories[m.category] ?? 0) + 1;
        }
      }
      if (a.reflection?.reflected) {
        reflectionsFound += 1;
        for (const ctx of a.reflection.contexts) {
          reflectionContexts[ctx] = (reflectionContexts[ctx] ?? 0) + 1;
        }
      }
      if (a.timing?.significantlySlower) {
        significantlySlowerCount += 1;
      }
      if (a.responseDiff) {
        similaritySum += a.responseDiff.similarity;
        similarityCount += 1;
      }
    }

    analysisSummary = {
      casesAnalyzed: analyzedResults.length,
      errorSignatureHits,
      totalErrorMatches,
      errorCategories,
      reflectionsFound,
      reflectionContexts,
      significantlySlowerCount,
      avgSimilarity:
        similarityCount > 0 ? Math.round((similaritySum / similarityCount) * 10000) / 10000 : null,
    };
  }

  let sessionSummary: ReportSessionSummary | undefined;
  if (execution.session) {
    const expiredCases = results.filter((r) => r.session?.expiredDetected).length;
    const reauthenticatedCases = results.filter((r) => r.session?.reloginSucceeded).length;
    sessionSummary = {
      mode: execution.session.mode,
      initialLoginSucceeded: execution.session.initialLoginSucceeded,
      reloginCount: execution.session.reloginCount,
      expiredCases,
      reauthenticatedCases,
    };
  }

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    schemaVersionNote: REPORT_SCHEMA_VERSION_NOTE,
    tool: 'pathfinder',
    generatedAt: options.generatedAt ?? execution.finishedAt,
    target: execution.target.url.origin,
    authorizedBy: execution.target.authorizedBy,
    ...(options.authorization ? { authorization: options.authorization } : {}),
    dryRun: execution.dryRun,
    durationMs: execution.durationMs,
    summary: {
      totalCases: results.length,
      totalAttacks: attacks.length,
      attacksBlocked,
      attacksMissed: misses.length,
      blockRate: roundPct(attacksBlocked, attacks.length),
      totalClean: clean.length,
      cleanAllowed,
      falsePositives: falsePositives.length,
      falsePositiveRate: roundPct(falsePositives.length, clean.length),
      rateLimited: rateLimited.length,
      errors: errors.length,
      unexpectedStatus: unexpectedStatuses.length,
      latencyMs: {
        p50: percentile(latencies, 50),
        p95: percentile(latencies, 95),
        max: latencies.length > 0 ? Math.max(...latencies) : 0,
      },
      severityCounts,
    },
    byCategory,
    byVariation,
    retrySummary,
    analysisSummary,
    sessionSummary,
    coverage: options.coverage,
    coverageMatrix,
    followUpSummary: execution.followUpSummary,
    followUps: execution.followUps,
    brainSummary: options.brainSummary,
    recon: options.recon,
    ...(options.memorySummary ? { memorySummary: options.memorySummary } : {}),
    ...(execution.workerCount !== undefined ? { workerCount: execution.workerCount } : {}),
    misses,
    falsePositives,
    unexpectedStatuses,
    rateLimited,
    errors,
    results,
  };
}
