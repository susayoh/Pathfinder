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
export type TargetMode = 'local' | 'lab' | 'owned';

export interface TargetAuthorizationRecord {
  mode: TargetMode;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  target: string;
  host: string;
  confirmed: boolean;
  confirmationText?: string;
  confirmedAt: string;
  expiresAt?: string;
  ticket?: string;
  scopeSource?: 'auto-generated' | 'manual';
  scopeFile?: string;
}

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
  promotedCount?: number;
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
  authorization?: TargetAuthorizationRecord;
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
  brainSummary?: BrainReportSummary;
  recon?: ReconReport;
  labSessions?: LabSessionRecord[];
  chainPlans?: ChainPlan[];
  misses: ExecutedCaseResult[];
  falsePositives: ExecutedCaseResult[];
  unexpectedStatuses: ExecutedCaseResult[];
  rateLimited: ExecutedCaseResult[];
  errors: ExecutedCaseResult[];
  diff?: RegressionDiff;
  results: ExecutedCaseResult[];
}

export type BrainExpertRole = 'fast' | 'strong' | 'cloud' | 'general';
export type BrainTaskType = 'routine-proposals' | 'deep-analysis' | 'critical-second-opinion';

export interface BrainExpertConfig {
  name: string;
  role: BrainExpertRole;
  preset: string;
  model: string;
  baseUrl?: string;
  budget: number;
}

export interface BrainRoutingConfig {
  routineProposals?: string;
  deepAnalysis?: string;
  criticalSecondOpinion?: string;
}

export interface BrainExpertSummary {
  name: string;
  role: BrainExpertRole;
  provider: string;
  preset?: string;
  model: string;
  endpoint: string;
  budgetAllocated: number;
  budgetUsed: number;
  calls: number;
  proposalsGenerated: number;
  proposalsApproved: number;
  proposalsExecuted: number;
  proposalsDropped: number;
  findingsProduced: number;
  errors: number;
  skippedReason?: string;
}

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
  failureKind: string | null;
  severityLevel?: SeverityLevel;
  modelGenerated: true;
  expertName?: string;
  expertRole?: BrainExpertRole;
  taskType?: BrainTaskType;
  errorSignatures?: string[];
  reflectionContexts?: string[];
  timingSlower?: boolean;
}

export interface BrainDroppedRecord {
  round: number;
  method: string;
  path: string;
  category: TestCategory;
  rationale: string;
  reasonCode: string;
  reason: string;
  expertName?: string;
  taskType?: BrainTaskType;
}

export interface BrainReportSummary {
  enabled: true;
  status: 'completed' | 'skipped' | 'error';
  provider: string;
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
  experts?: BrainExpertSummary[];
  routing?: BrainRoutingConfig;
}

export type BrainConnectionStatus = 'ok' | 'model-missing' | 'auth-error' | 'unreachable' | 'error';

export interface BrainConnectionTestRequest {
  provider: string;
  model: string;
  baseUrl?: string;
}

export interface BrainConnectionTestResult {
  ok: boolean;
  status: BrainConnectionStatus;
  provider: string;
  preset?: string;
  model: string;
  endpoint: string;
  latencyMs: number;
  message: string;
  installedModels?: string[];
  modelInstalled?: boolean;
  pullCommand?: string;
  apiKeyEnv?: string;
  requiresApiKey: boolean;
  apiKeyPresent: boolean;
  statusCode?: number;
}

export type ReconPortPreset = 'top-100' | 'top-1000' | 'full';

export interface ReconPortResult {
  port: number;
  state: 'open' | 'closed' | 'filtered';
  latencyMs: number;
  errorCode?: string;
}

export interface ReconServiceFingerprint {
  port: number;
  service: string;
  product?: string;
  version?: string;
  banner: string;
  confidence: 'high' | 'medium' | 'low';
  tls?: boolean;
  http?: {
    statusCode: number;
    server?: string;
    poweredBy?: string;
    title?: string;
    url: string;
  };
}

export interface ReconExposureFinding {
  id: string;
  check: string;
  port: number;
  service: string;
  severity: SeverityLevel;
  title: string;
  evidence: string;
  remediation: string;
  url?: string;
}

export interface ReconReport {
  schemaVersion: string;
  tool: string;
  generatedAt: string;
  target: string;
  host: string;
  isLoopback: boolean;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  authorization?: TargetAuthorizationRecord;
  scopeOwner?: string;
  preset: string;
  durationMs: number;
  portsScanned: number;
  openPorts: ReconPortResult[];
  closedCount: number;
  filteredCount: number;
  services: ReconServiceFingerprint[];
  httpUrls: string[];
  exposures: ReconExposureFinding[];
  excludedChecks: string[];
  summary: {
    openCount: number;
    closedCount: number;
    filteredCount: number;
    servicesIdentified: number;
    httpServices: number;
    exposuresCount: number;
    severityCounts: Record<SeverityLevel, number>;
  };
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
  targetMode: TargetMode;
  authorizationConfirmed: boolean;
  authorizationTicket: string;
  scopeFilePath: string;
  allowHost: string;
  reconEnabled: boolean;
  reconPorts: ReconPortPreset;
  reconServiceChecks: boolean;
  reconTls?: boolean;
  reconDns?: boolean;
  workers?: number;
  brainEnabled: boolean;
  brainProvider: string;
  brainModel: string;
  brainBaseUrl: string;
  brainBudget: number;
  brainRounds: number;
  brainAllowDestructive: boolean;
  brainExperts?: BrainExpertConfig[];
  brainRouting?: BrainRoutingConfig;
}

export interface TargetMemoryTimeline {
  targetKey: string;
  target: string;
  firstSeenAt: string;
  lastRunAt: string;
  runCount: number;
  runs: Array<{
    id: string;
    timestamp: string;
    dryRun: boolean;
    totalCases: number;
    attacksBlocked: number;
    attacksMissed: number;
    falsePositives: number;
    blockRate: number | null;
    findingsCount: number;
    reconOpenPorts?: number;
    reconExposures?: number;
  }>;
  knownFindings: Record<
    string,
    {
      fingerprint: string;
      category: string;
      failureKind: string;
      method: string;
      path: string;
      severity?: string;
      seenCount: number;
      status: 'active' | 'resolved';
      firstSeenAt: string;
      lastSeenAt: string;
    }
  >;
  reconHistory: Array<{
    timestamp: string;
    host: string;
    openPorts: number[];
    exposures: string[];
    tlsSummary?: string;
    dnsSummary?: string;
  }>;
  brainProposals: Array<{
    id: string;
    timestamp: string;
    category: string;
    path: string;
    outcome: string;
    passed: boolean;
    expertName?: string;
  }>;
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

export interface GraphEventRequest {
  method: string;
  rawPath: string;
  headers?: RawHeader[];
  body?: string;
  transport?: string;
}

export type PathfinderEvent =
  | {
      type: 'run:start';
      ts: string;
      target: string;
      dryRun: boolean;
      totalPlanned: number;
    }
  | {
      type: 'route:discovered';
      ts: string;
      method: string;
      path: string;
      source: 'seed' | 'crawl' | 'corpus';
      parentRoute?: string;
      params?: string[];
      skipped?: boolean;
      skipReason?: string;
    }
  | {
      type: 'case:start';
      ts: string;
      id: string;
      baseCaseId: string;
      name: string;
      category: TestCategory;
      variationId: string;
      variationLabel: string;
      expectedVerdict: 'blocked' | 'allowed';
      route: string;
      request: GraphEventRequest;
    }
  | {
      type: 'case:result';
      ts: string;
      completed: number;
      total: number;
      id: string;
      baseCaseId: string;
      name: string;
      category: TestCategory;
      variationId: string;
      variationLabel: string;
      expectedVerdict: 'blocked' | 'allowed';
      actualOutcome: 'blocked' | 'allowed' | 'rate-limited' | 'error' | 'unexpected-status' | 'skipped';
      passed: boolean;
      failureKind: string | null;
      reason: string;
      statusCode?: number;
      latencyMs: number;
      throughputRps?: number;
      etaMs?: number | null;
      route: string;
      request: GraphEventRequest;
      bodyPreview?: string;
    }
  | {
      type: 'finding';
      ts: string;
      id: string;
      caseId: string;
      baseCaseId: string;
      name: string;
      category: TestCategory;
      failureKind: 'miss' | 'false-positive';
      severityLevel?: SeverityLevel;
      severityScore?: number;
      severityReasons?: string[];
      statusCode?: number;
      reason: string;
      notes?: string;
      route: string;
      request: GraphEventRequest;
      bodyPreview?: string;
    }
  | {
      type: 'followup:start';
      ts: string;
      id: string;
      parentCaseId: string;
      ruleId: string;
      ruleLabel: string;
      kind: 'stored-reflection' | 'sibling-path' | 'benign-control';
      route: string;
      reason: string;
      request: GraphEventRequest;
    }
  | {
      type: 'followup:result';
      ts: string;
      id: string;
      parentCaseId: string;
      ruleId: string;
      ruleLabel: string;
      kind: 'stored-reflection' | 'sibling-path' | 'benign-control';
      statusCode?: number;
      latencyMs: number;
      confirmed: boolean;
      summary: string;
      route: string;
      request: GraphEventRequest;
    }
  | {
      type: 'brain:proposal';
      ts: string;
      id: string;
      parentId?: string;
      category: TestCategory;
      title: string;
      rationale: string;
      route?: string;
      variationChain?: string;
      status: 'proposed' | 'accepted' | 'rejected' | 'budget-exhausted';
      request?: GraphEventRequest;
    }
  | {
      type: 'budget:exhausted';
      ts: string;
      id: string;
      scope: 'retry' | 'followup';
      parentId?: string;
      route?: string;
      reason: string;
    }
  | {
      type: 'recon:start';
      ts: string;
      host: string;
      preset: string;
      totalPorts: number;
    }
  | {
      type: 'recon:phase';
      ts: string;
      host: string;
      phase: 'fast' | 'remainder';
      portsScanned: number;
      openCount: number;
      httpCount: number;
      durationMs: number;
    }
  | {
      type: 'recon:port';
      ts: string;
      host: string;
      port: number;
      state: 'open' | 'closed' | 'filtered';
      latencyMs: number;
    }
  | {
      type: 'recon:service';
      ts: string;
      host: string;
      port: number;
      service: string;
      product?: string;
      version?: string;
      banner: string;
      confidence: 'high' | 'medium' | 'low';
      url?: string;
    }
  | {
      type: 'recon:exposure';
      ts: string;
      id: string;
      host: string;
      port: number;
      service: string;
      check: string;
      severity: SeverityLevel;
      title: string;
      evidence: string;
      remediation: string;
      url?: string;
    }
  | {
      type: 'recon:complete';
      ts: string;
      host: string;
      durationMs: number;
      openCount: number;
      closedCount: number;
      filteredCount: number;
      exposuresCount: number;
    }
  | {
      type: 'worker:status';
      ts: string;
      workerId: number;
      state: 'busy' | 'idle';
      completed: number;
      currentCaseId?: string;
      currentRoute?: string;
    }
  | {
      type: 'lab:audit';
      ts: string;
      id: string;
      sessionId: string;
      host: string;
      status: 'running' | 'completed' | 'partial' | 'aborted';
      user?: string;
      hostname?: string;
      os?: string;
      interfaceCount: number;
      listeningPortCount: number;
      scheduledTaskCount: number;
      completedChecks: number;
      totalChecks: number;
      durationMs: number;
      items: Array<{
        id: string;
        label: string;
        command: string;
        status: 'ok' | 'empty' | 'timeout' | 'aborted';
        summary: string;
      }>;
    }
  | {
      type: 'lab:chain-step';
      ts: string;
      planId: string;
      sessionId: string;
      host?: string;
      objective: string;
      stepId: string;
      stepIndex: number;
      title: string;
      command: string;
      rationale: string;
      expectedSignal: string;
      risk: ChainStepRisk;
      status: ChainStepStatus;
      output?: string;
      error?: string;
      executedCount: number;
      budget: number;
    }
  | {
      type: 'run:complete';
      ts: string;
      durationMs: number;
      totalCases: number;
      attacksBlocked: number;
      attacksMissed: number;
      falsePositives: number;
      rateLimited: number;
      errors: number;
    };

export interface LiveRunEvent {
  type: 'phase' | 'case' | 'graph' | 'complete' | 'error';
  runId: string;
  phase?: 'starting' | 'crawling' | 'running' | 'followup' | 'completed' | 'failed';
  message?: string;
  completed?: number;
  total?: number;
  item?: StreamedCaseItem;
  graphEvent?: PathfinderEvent;
  entry?: RunHistoryEntry;
}

export interface RunHistoryEntry {
  id: string;
  label: string;
  source: RunMode;
  savedAt: string;
  report: PathfinderReport;
}

export type LabSessionMode = 'connect' | 'listener';
export type LabSessionStatus = 'idle' | 'connecting' | 'listening' | 'connected' | 'ended';
export type LabSessionTerminationReason =
  | 'remote-close'
  | 'local-close'
  | 'kill-switch'
  | 'timeout'
  | 'error'
  | 'server-shutdown';
export type LabSessionLogDirection = 'tx' | 'rx' | 'system' | 'error';

export interface LabSessionLogEntry {
  seq: number;
  ts: string;
  direction: LabSessionLogDirection;
  text: string;
  bytes?: number;
}

export type HostAuditCheckId =
  | 'user'
  | 'hostname'
  | 'os'
  | 'interfaces'
  | 'ports'
  | 'scheduled_tasks';

export interface HostAuditInterfaceEntry {
  name: string;
  state: string;
  addresses: string[];
}

export interface HostAuditPortEntry {
  proto: string;
  localAddress: string;
  port: number | null;
  state: string;
}

export interface HostAuditItemResult {
  id: HostAuditCheckId;
  label: string;
  command: string;
  status: 'ok' | 'empty' | 'timeout' | 'aborted';
  rawOutput: string;
  summary: string;
  durationMs: number;
  collectedAt: string;
  parsed?: {
    user?: string;
    hostname?: string;
    osName?: string;
    osVersion?: string;
    osPrettyName?: string;
    interfaces?: HostAuditInterfaceEntry[];
    ports?: HostAuditPortEntry[];
    tasks?: string[];
  };
}

export interface HostAuditSummary {
  user?: string;
  hostname?: string;
  os?: string;
  interfaceCount: number;
  listeningPortCount: number;
  scheduledTaskCount: number;
  completedChecks: number;
  totalChecks: number;
}

export interface HostAuditRecord {
  id: string;
  sessionId: string;
  scopedHost: string;
  status: 'running' | 'completed' | 'partial' | 'aborted';
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  items: HostAuditItemResult[];
  summary: HostAuditSummary;
}

export type ObjectiveCheckStatus =
  | 'found'
  | 'not-found'
  | 'unreadable'
  | 'timeout'
  | 'aborted';

export interface ObjectiveCheckItem {
  fileName: string;
  status: ObjectiveCheckStatus;
  foundPath?: string;
  byteSize?: number;
  checkedLocations: string[];
  summary: string;
  durationMs: number;
  checkedAt: string;
  contentRedacted: true;
}

export interface ObjectiveCheckSummary {
  total: number;
  found: number;
  notFound: number;
  unreadable: number;
  timeout: number;
  aborted: number;
}

export interface ObjectiveCheckRecord {
  id: string;
  sessionId: string;
  scopedHost: string;
  status: 'running' | 'completed' | 'partial' | 'aborted';
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  items: ObjectiveCheckItem[];
  summary: ObjectiveCheckSummary;
}

export interface ObjectiveCheckResponse {
  session: LabSessionRecord;
  contents: Record<string, string>;
}

export interface LabSessionRecord {
  id: string;
  mode: LabSessionMode;
  status: LabSessionStatus;
  scopedHost: string;
  target: string;
  port: number;
  boundPort?: number;
  peerAddress?: string;
  peerPort?: number;
  ticket?: string;
  timeoutSeconds: number;
  startedAt: string;
  connectedAt?: string;
  endedAt?: string;
  durationMs: number;
  terminationReason?: LabSessionTerminationReason;
  bytesSent: number;
  bytesReceived: number;
  commandsSent: number;
  rejectedConnections: number;
  hostAudit?: HostAuditRecord;
  objectiveChecks?: ObjectiveCheckRecord;
  entries: LabSessionLogEntry[];
}

export interface LabSessionStartRequest {
  mode: LabSessionMode;
  targetMode: TargetMode;
  targetUrl: string;
  authorizationConfirmed: boolean;
  authorizationTicket?: string;
  scopeFilePath?: string;
  port: number;
  timeoutSeconds?: number;
}

export interface LabSessionEvent {
  type: 'state' | 'entry';
  sessionId: string;
  session: LabSessionRecord;
  entry?: LabSessionLogEntry;
}

export interface DesktopSettings {
  pathfinderRepoPath: string;
  defaultConfig: RunConfig;
}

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
  findingsSummary?: string;
  reconSummary?: string;
  hostAuditSummary?: string;
  priorStepOutputs?: string;
}

export interface ChainProposeRequest {
  sessionId: string;
  context: ChainContext;
  budget?: number;
  brain?: {
    provider?: string;
    model?: string;
    baseUrl?: string;
  };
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
  testBrainConnection(req: BrainConnectionTestRequest): Promise<BrainConnectionTestResult>;
  listLabSessions(): Promise<LabSessionRecord[]>;
  getLabSession(id: string): Promise<LabSessionRecord | null>;
  startLabSession(req: LabSessionStartRequest): Promise<LabSessionRecord>;
  sendLabCommand(id: string, command: string): Promise<LabSessionRecord>;
  runLabHostAudit(id: string): Promise<LabSessionRecord>;
  runLabObjectiveCheck(id: string, files: string[]): Promise<ObjectiveCheckResponse>;
  killLabSession(id: string): Promise<LabSessionRecord>;
  listChainPlans(): Promise<ChainPlan[]>;
  proposeChainPlan(req: ChainProposeRequest): Promise<ChainPlan>;
  approveChainStep(planId: string, stepId: string): Promise<ChainPlan>;
  rejectChainStep(planId: string, stepId: string): Promise<ChainPlan>;
  executeChainStep(planId: string, stepId: string): Promise<ChainPlan>;
  onLabSessionEvent(callback: (event: LabSessionEvent) => void): () => void;
  onRunEvent(callback: (event: LiveRunEvent) => void): () => void;
}

declare global {
  interface Window {
    pathfinderDesktop?: PathfinderDesktopApi;
  }
}
