export const ALL_PATHFINDER_CATEGORIES = [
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

export type TestCategory = (typeof ALL_PATHFINDER_CATEGORIES)[number];
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';
export type RuntimeMode = 'electron' | 'bridge' | 'demo';

export interface AegisRuleToggle {
  category: Exclude<TestCategory, 'clean'>;
  label: string;
  enabled: boolean;
  action: 'block' | 'log';
  description: string;
}

export interface AegisRateLimitConfig {
  enabled: boolean;
  requestsPerMinute: number;
  burstLimit: number;
  banThreshold: number;
  banDurationMinutes: number;
  trustProxy: boolean;
}

export interface AegisConfig {
  upstreamUrl: string;
  listenPort: number;
  listenHost: string;
  adminApiUrl: string;
  rules: AegisRuleToggle[];
  rateLimit: AegisRateLimitConfig;
}

export interface AegisLogEntry {
  id: string;
  timestamp: string;
  method: string;
  path: string;
  clientIp: string;
  statusCode: number;
  decision: 'allowed' | 'blocked';
  category: string;
  ruleId?: string;
  latencyMs: number;
  reason?: string;
}

export interface AegisTrafficPoint {
  time: string;
  allowed: number;
  blocked: number;
  rpm: number;
}

export interface BannedIpEntry {
  ip: string;
  reason: string;
  hits: number;
  bannedAt: string;
  expiresAt: string;
}

export interface AegisStats {
  requestsPerMin: number;
  totalRequests: number;
  allowedCount: number;
  blockedCount: number;
  blockRate: number;
  bannedIpCount: number;
  uptimeSeconds: number;
}

export interface AegisSnapshot {
  running: boolean;
  mode: 'live' | 'demo' | 'stopped';
  pid: number | null;
  startedAt: string | null;
  lastError: string | null;
  config: AegisConfig;
  stats: AegisStats;
  timeline: AegisTrafficPoint[];
  logs: AegisLogEntry[];
  bannedIps: BannedIpEntry[];
}

export interface RawHeader {
  name: string;
  value: string;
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
  analysisSummary?: {
    casesAnalyzed: number;
    errorSignatureHits: number;
    totalErrorMatches: number;
    errorCategories: Record<string, number>;
    reflectionsFound: number;
    reflectionContexts: Record<string, number>;
    significantlySlowerCount: number;
    avgSimilarity: number | null;
  };
  misses: ExecutedCaseResult[];
  falsePositives: ExecutedCaseResult[];
  unexpectedStatuses: ExecutedCaseResult[];
  rateLimited: ExecutedCaseResult[];
  errors: ExecutedCaseResult[];
  diff?: RegressionDiff;
  results: ExecutedCaseResult[];
}

export type PathfinderTargetMode = 'mock-waf' | 'local-target' | 'demo';

export interface PathfinderRunConfig {
  targetMode: PathfinderTargetMode;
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
}

export interface PathfinderProgressEvent {
  runId: string;
  phase: 'starting' | 'crawling' | 'running' | 'followup' | 'completed' | 'failed';
  completed: number;
  total: number;
  message: string;
  latestCategory?: string;
  latestOutcome?: string;
}

export interface ReportHistoryEntry {
  id: string;
  label: string;
  source: 'live' | 'mock-waf' | 'demo';
  savedAt: string;
  report: PathfinderReport;
}

export interface AppSettings {
  demoModeDefault: boolean;
  aegisRepoPath: string;
  aegisStartCommand: string;
  aegisAdminApiUrl: string;
  pathfinderRepoPath: string;
  aegis: AegisConfig;
  pathfinderDefaults: PathfinderRunConfig;
}

export interface AegisSuiteApi {
  getSettings(): Promise<AppSettings>;
  saveSettings(settings: AppSettings): Promise<AppSettings>;
  getAegisSnapshot(): Promise<AegisSnapshot>;
  startAegis(config?: Partial<AegisConfig>): Promise<AegisSnapshot>;
  stopAegis(): Promise<AegisSnapshot>;
  updateAegisConfig(config: Partial<AegisConfig>): Promise<AegisSnapshot>;
  unbanIp(ip: string): Promise<AegisSnapshot>;
  runPathfinder(config: PathfinderRunConfig): Promise<ReportHistoryEntry>;
  cancelPathfinder(): Promise<boolean>;
  getReportHistory(): Promise<ReportHistoryEntry[]>;
  deleteReportHistory(id: string): Promise<ReportHistoryEntry[]>;
  clearReportHistory(): Promise<ReportHistoryEntry[]>;
  diffReports(current: PathfinderReport, previous: PathfinderReport): Promise<RegressionDiff>;
  onAegisSnapshot(callback: (snapshot: AegisSnapshot) => void): () => void;
  onPathfinderProgress(callback: (event: PathfinderProgressEvent) => void): () => void;
}

declare global {
  interface Window {
    aegisSuite?: AegisSuiteApi;
  }
}
