import type { BrainReportSummary } from '../brain/engine.js';
import type { TestCategory } from '../corpus/schema.js';
import type { CoverageSummary } from '../coverage/mapper.js';
import type { FollowUpResult } from '../followup/rules.js';
import type { ChainPlan } from '../lab/chain-planner.js';
import type { LabSessionRecord } from '../lab/types.js';
import type { MemoryStoreSummary } from '../memory/store.js';
import type { ReconReport } from '../recon/engine.js';
import type { SmartCorpusPlan } from '../recon/planner.js';
import type { ExecutedCaseResult } from '../runner/runner.js';
import type { TargetAuthorizationRecord } from '../runner/target-modes.js';
import type { CoverageMatrix } from './coverage-matrix.js';
import type { SeverityLevel } from './severity.js';

export interface CategoryMetrics {
  category: TestCategory;
  total: number;
  expectedBlocked: number;
  blocked: number;
  missed: number;
  expectedAllowed: number;
  allowed: number;
  falsePositives: number;
  rateLimited: number;
  errors: number;
  unexpectedStatus: number;
  /** Percentage of expected-blocked requests that were blocked (null when expectedBlocked === 0). */
  blockRate: number | null;
  /** Percentage of expected-allowed requests that were allowed (null when expectedAllowed === 0). */
  allowRate: number | null;
}

export interface VariationMetrics {
  variationId: string;
  variationLabel: string;
  total: number;
  expectedBlocked: number;
  blocked: number;
  missed: number;
  falsePositives: number;
  rateLimited: number;
  errors: number;
  blockRate: number | null;
}

export interface ReportSummary {
  totalCases: number;
  totalAttacks: number;
  attacksBlocked: number;
  attacksMissed: number;
  blockRate: number | null;
  totalClean: number;
  cleanAllowed: number;
  falsePositives: number;
  falsePositiveRate: number | null;
  rateLimited: number;
  errors: number;
  unexpectedStatus: number;
  latencyMs: {
    p50: number;
    p95: number;
    max: number;
  };
  severityCounts: Record<SeverityLevel, number>;
}

export interface CategoryDelta {
  category: TestCategory;
  previousBlockRate: number | null;
  currentBlockRate: number | null;
  delta: number | null;
  previousMissed: number;
  currentMissed: number;
  previousFalsePositives: number;
  currentFalsePositives: number;
}

export interface RegressionDiff {
  baselineGeneratedAt: string;
  baselineTarget: string;
  overallBlockRateDelta: number | null;
  previousBlockRate: number | null;
  currentBlockRate: number | null;
  newMisses: ExecutedCaseResult[];
  fixedMisses: ExecutedCaseResult[];
  newFalsePositives: ExecutedCaseResult[];
  fixedFalsePositives: ExecutedCaseResult[];
  categoryDeltas: CategoryDelta[];
  hasRegression: boolean;
}

export interface FlippedCaseSummary {
  id: string;
  baseCaseId: string;
  category: TestCategory;
  initialOutcome: ExecutedCaseResult['actualOutcome'];
  flippedOutcome: ExecutedCaseResult['actualOutcome'];
  flippedByChain: string;
  flippedStatusCode?: number;
  attemptsSent: number;
}

export interface ReportRetrySummary {
  casesRetried: number;
  verdictsFlipped: number;
  totalAttempts: number;
  totalDeduped: number;
  stoppedForRateLimit: number;
  flippedCases: FlippedCaseSummary[];
}

export interface ReportAnalysisSummary {
  casesAnalyzed: number;
  errorSignatureHits: number;
  totalErrorMatches: number;
  errorCategories: Record<string, number>;
  reflectionsFound: number;
  reflectionContexts: Record<string, number>;
  significantlySlowerCount: number;
  avgSimilarity: number | null;
}

export interface ReportSessionSummary {
  mode: 'login' | 'static';
  initialLoginSucceeded: boolean;
  reloginCount: number;
  expiredCases: number;
  reauthenticatedCases: number;
}

export interface ReportFollowUpSummary {
  enabled: boolean;
  budget: number;
  checksRun: number;
  confirmedFindings: number;
  dedupedChecks: number;
  budgetExhausted: boolean;
  byKind: Record<string, number>;
}

export interface PathfinderReport {
  schemaVersion: string;
  schemaVersionNote: string;
  tool: string;
  generatedAt: string;
  target: string;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  authorization?: TargetAuthorizationRecord;
  dryRun: boolean;
  durationMs: number;
  summary: ReportSummary;
  byCategory: CategoryMetrics[];
  byVariation: VariationMetrics[];
  retrySummary?: ReportRetrySummary;
  analysisSummary?: ReportAnalysisSummary;
  sessionSummary?: ReportSessionSummary;
  coverage?: CoverageSummary;
  coverageMatrix?: CoverageMatrix;
  followUpSummary?: ReportFollowUpSummary;
  followUps?: FollowUpResult[];
  brainSummary?: BrainReportSummary;
  recon?: ReconReport;
  smartPlan?: SmartCorpusPlan;
  memorySummary?: MemoryStoreSummary;
  labSessions?: LabSessionRecord[];
  chainPlans?: ChainPlan[];
  workerCount?: number;
  misses: ExecutedCaseResult[];
  falsePositives: ExecutedCaseResult[];
  unexpectedStatuses: ExecutedCaseResult[];
  rateLimited: ExecutedCaseResult[];
  errors: ExecutedCaseResult[];
  diff?: RegressionDiff;
  results: ExecutedCaseResult[];
}
