export const ALL_CATEGORIES = [
  'sqli',
  'xss',
  'path-traversal',
  'command-injection',
  'ssrf',
  'header-injection',
  'sensitive-file-probes',
  'open-redirect',
  'crlf-injection',
  'xxe',
  'ldap-injection',
  'nosql-injection',
  'ssti',
  'clean',
] as const;

export type TestCategory = (typeof ALL_CATEGORIES)[number];
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';
export type RunMode = 'mock-waf' | 'live' | 'dry-run' | 'demo';

export interface RawHeader {
  name: string;
  value: string;
}

export interface CorpusCase {
  id: string;
  name: string;
  category: TestCategory;
  expectedVerdict: 'blocked' | 'allowed';
  tags: string[];
  notes: string;
  variationTarget?: {
    location: 'query' | 'body' | 'json-field' | 'form-field' | 'path' | 'header' | 'none';
    key?: string;
    segment?: string;
  };
  request: {
    method: string;
    path: string;
    query?: Record<string, string>;
    rawQuery?: string;
    headers?: Record<string, string>;
    rawHeaders?: RawHeader[];
    body?: string;
    contentType?: string;
    transport?: 'http' | 'raw';
  };
}

export interface CorpusPayload {
  sourceCount: number;
  totalCases: number;
  totalAttacks: number;
  totalClean: number;
  byCategory: Record<string, number>;
  injectionPoints: Record<string, number>;
  headerTargets: Record<string, number>;
  duplicateIds: string[];
  exactDuplicateCount: number;
  normalizedDuplicateCount: number;
  cases: CorpusCase[];
  isDemo?: boolean;
}

export interface SeverityRating {
  level: SeverityLevel;
  score: number;
  reasons: string[];
}

export interface ErrorSignatureMatch {
  id: string;
  category: string;
  label: string;
  excerpt: string;
}

export interface ReflectionAnalysisResult {
  reflected: boolean;
  count: number;
  contexts: string[];
  encodedForms?: string[];
}

export interface CaseAnalysis {
  baselineRoute: string;
  responseDiff?: {
    similarity: number;
    statusChanged: boolean;
    lengthDelta: number;
    baselineStatus: number;
    actualStatus: number;
  };
  timing?: {
    significantlySlower: boolean;
    baselineMedianMs?: number;
    sampleMedianMs?: number;
    zScore?: number;
  };
  errorMatches: ErrorSignatureMatch[];
  reflection?: ReflectionAnalysisResult;
}

export interface FollowUpResult {
  id: string;
  parentCaseId: string;
  ruleId: string;
  ruleLabel: string;
  kind: 'stored-reflection' | 'sibling-path' | 'benign-control';
  reason: string;
  description: string;
  statusCode?: number;
  latencyMs: number;
  confirmed: boolean;
  summary: string;
  request: {
    method: string;
    rawPath: string;
    headers: RawHeader[];
    body?: string;
    transport: string;
  };
}

export interface ExecutedCaseResult {
  id: string;
  baseCaseId: string;
  name: string;
  category: TestCategory;
  variationId: string;
  variationLabel: string;
  expectedVerdict: 'blocked' | 'allowed';
  actualOutcome: 'blocked' | 'allowed' | 'rate-limited' | 'error' | 'unexpected-status';
  passed: boolean;
  failureKind: string | null;
  reason: string;
  statusCode?: number;
  latencyMs: number;
  notes: string;
  tags: string[];
  request: {
    method: string;
    rawPath: string;
    headers: RawHeader[];
    body?: string;
    transport: string;
  };
  bodyPreview?: string;
  analysis?: CaseAnalysis;
  severity?: SeverityRating;
  followUps?: FollowUpResult[];
}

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
  blockRate: number | null;
  allowRate: number | null;
}

export interface RouteCoverageRow {
  method: 'GET' | 'POST';
  path: string;
  paramsDiscovered: string[];
  paramsTested: string[];
  paramsUntested: string[];
  status: 'tested' | 'partial' | 'untested';
  casesExecuted: number;
  categoriesTested: string[];
}

export interface UntestedSurfaceEntry {
  method: 'GET' | 'POST';
  path: string;
  kind: string;
  param: string;
  source: string;
}

export interface CoverageMatrix {
  routesDiscovered: number;
  routesTested: number;
  routesPartial: number;
  routesUntested: number;
  surfacesDiscovered: number;
  surfacesTested: number;
  surfacesUntested: number;
  coveragePercent: number;
  routes: RouteCoverageRow[];
  untestedSurfaces: UntestedSurfaceEntry[];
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

export interface PathfinderReport {
  schemaVersion: string;
  schemaVersionNote: string;
  tool: string;
  generatedAt: string;
  target: string;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  dryRun: boolean;
  durationMs: number;
  summary: {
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
    latencyMs: { p50: number; p95: number; max: number };
    severityCounts: Record<SeverityLevel, number>;
  };
  byCategory: CategoryMetrics[];
  coverage?: {
    inputSurfacesDiscovered: number;
    inputSurfacesCovered: number;
    formsDiscovered: number;
    skippedPaths: string[];
  };
  coverageMatrix?: CoverageMatrix;
  followUpSummary?: {
    enabled: boolean;
    budget: number;
    checksRun: number;
    confirmedFindings: number;
    dedupedChecks: number;
    budgetExhausted: boolean;
    byKind: Record<string, number>;
  };
  followUps?: FollowUpResult[];
  misses: ExecutedCaseResult[];
  falsePositives: ExecutedCaseResult[];
  unexpectedStatuses: ExecutedCaseResult[];
  rateLimited: ExecutedCaseResult[];
  errors: ExecutedCaseResult[];
  diff?: RegressionDiff;
  results: ExecutedCaseResult[];
}

export interface RunConfig {
  mode: RunMode;
  targetUrl: string;
  categories: TestCategory[];
  variations: boolean;
  retryWithTransforms: boolean;
  retryBudget: number;
  analysis: boolean;
  followUp: boolean;
  followUpBudget: number;
  crawl: boolean;
  useXff: boolean;
  concurrency: number;
  rateLimitRps: number;
  failOnSeverity: SeverityLevel | 'none';
  sessionConfigPath: string;
  scopeFilePath: string;
  allowHost: string;
}

export interface StreamedCaseItem {
  id: string;
  name: string;
  category: TestCategory;
  variationLabel: string;
  expectedVerdict: 'blocked' | 'allowed';
  actualOutcome: 'blocked' | 'allowed' | 'rate-limited' | 'error' | 'unexpected-status';
  passed: boolean;
  failureKind: string | null;
  statusCode?: number;
  latencyMs: number;
}

export interface LiveRunEvent {
  type: 'phase' | 'case' | 'complete' | 'error';
  runId: string;
  phase?: 'starting' | 'crawling' | 'running' | 'followup' | 'completed' | 'failed';
  message?: string;
  completed?: number;
  total?: number;
  item?: StreamedCaseItem;
  entry?: RunHistoryEntry;
}

export interface RunHistoryEntry {
  id: string;
  label: string;
  source: RunMode;
  savedAt: string;
  report: PathfinderReport;
}

export interface DesktopSettings {
  pathfinderRepoPath: string;
  defaultConfig: RunConfig;
}

export interface PathfinderDesktopApi {
  getSettings(): Promise<DesktopSettings>;
  saveSettings(settings: DesktopSettings): Promise<DesktopSettings>;
  loadCorpus(): Promise<CorpusPayload>;
  pickFile(title: string, filters: Array<{ name: string; extensions: string[] }>): Promise<string | null>;
  startRun(config: RunConfig): Promise<RunHistoryEntry>;
  cancelRun(): Promise<boolean>;
  getHistory(): Promise<RunHistoryEntry[]>;
  deleteHistory(id: string): Promise<RunHistoryEntry[]>;
  clearHistory(): Promise<RunHistoryEntry[]>;
  diffReports(current: PathfinderReport, previous: PathfinderReport): Promise<RegressionDiff>;
  onRunEvent(callback: (event: LiveRunEvent) => void): () => void;
}

declare global {
  interface Window {
    pathfinderDesktop?: PathfinderDesktopApi;
  }
}
