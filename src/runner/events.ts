import type { RawHeader, TestCategory, Verdict } from '../corpus/schema.js';
import type { SeverityLevel } from '../report/severity.js';
import type { ActualOutcome, FailureKind } from './verdict.js';

export type PathfinderEventType =
  | 'run:start'
  | 'route:discovered'
  | 'case:start'
  | 'case:result'
  | 'finding'
  | 'followup:start'
  | 'followup:result'
  | 'brain:proposal'
  | 'budget:exhausted'
  | 'recon:start'
  | 'recon:phase'
  | 'recon:port'
  | 'recon:service'
  | 'recon:exposure'
  | 'recon:complete'
  | 'lab:audit'
  | 'worker:status'
  | 'run:complete';

export interface EventRequestSnapshot {
  method: string;
  rawPath: string;
  headers?: RawHeader[];
  body?: string;
  transport?: string;
}

export interface RunStartEvent {
  type: 'run:start';
  ts: string;
  target: string;
  dryRun: boolean;
  totalPlanned: number;
  workerCount?: number;
}

export interface RouteDiscoveredEvent {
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

export interface CaseStartEvent {
  type: 'case:start';
  ts: string;
  id: string;
  baseCaseId: string;
  name: string;
  category: TestCategory;
  variationId: string;
  variationLabel: string;
  expectedVerdict: Verdict;
  route: string;
  workerId?: number;
  request: EventRequestSnapshot;
}

export interface CaseResultEvent {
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
  expectedVerdict: Verdict;
  actualOutcome: ActualOutcome;
  passed: boolean;
  failureKind: FailureKind;
  reason: string;
  statusCode?: number;
  latencyMs: number;
  throughputRps?: number;
  etaMs?: number | null;
  route: string;
  workerId?: number;
  request: EventRequestSnapshot;
  bodyPreview?: string;
}

export interface FindingEvent {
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
  request: EventRequestSnapshot;
  bodyPreview?: string;
}

export interface FollowUpStartEvent {
  type: 'followup:start';
  ts: string;
  id: string;
  parentCaseId: string;
  ruleId: string;
  ruleLabel: string;
  kind: 'stored-reflection' | 'sibling-path' | 'benign-control';
  route: string;
  reason: string;
  request: EventRequestSnapshot;
}

export interface FollowUpResultEvent {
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
  request: EventRequestSnapshot;
}

export interface BrainProposalEvent {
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
  request?: EventRequestSnapshot;
}

export interface BudgetExhaustedEvent {
  type: 'budget:exhausted';
  ts: string;
  id: string;
  scope: 'retry' | 'followup';
  parentId?: string;
  route?: string;
  reason: string;
}

export interface RunCompleteEvent {
  type: 'run:complete';
  ts: string;
  durationMs: number;
  totalCases: number;
  attacksBlocked: number;
  attacksMissed: number;
  falsePositives: number;
  rateLimited: number;
  errors: number;
}

export interface ReconStartEvent {
  type: 'recon:start';
  ts: string;
  host: string;
  preset: string;
  totalPorts: number;
}

export interface ReconPhaseEvent {
  type: 'recon:phase';
  ts: string;
  host: string;
  phase: 'fast' | 'remainder';
  portsScanned: number;
  openCount: number;
  httpCount: number;
  durationMs: number;
}

export interface ReconPortEvent {
  type: 'recon:port';
  ts: string;
  host: string;
  port: number;
  state: 'open' | 'closed' | 'filtered';
  latencyMs: number;
}

export interface ReconServiceEvent {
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

export interface ReconExposureEvent {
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

export interface ReconCompleteEvent {
  type: 'recon:complete';
  ts: string;
  host: string;
  durationMs: number;
  openCount: number;
  closedCount: number;
  filteredCount: number;
  exposuresCount: number;
}

export interface WorkerStatusEvent {
  type: 'worker:status';
  ts: string;
  workerId: number;
  state: 'busy' | 'idle';
  completed: number;
  currentCaseId?: string;
  currentRoute?: string;
}

export interface LabAuditEvent {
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

export interface LabChainStepEvent {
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
  risk: 'read-only' | 'state-changing';
  status: 'proposed' | 'approved' | 'rejected' | 'executed' | 'failed' | 'skipped';
  output?: string;
  error?: string;
  executedCount: number;
  budget: number;
}

export type PathfinderEvent =
  | RunStartEvent
  | RouteDiscoveredEvent
  | CaseStartEvent
  | CaseResultEvent
  | FindingEvent
  | FollowUpStartEvent
  | FollowUpResultEvent
  | BrainProposalEvent
  | BudgetExhaustedEvent
  | ReconStartEvent
  | ReconPhaseEvent
  | ReconPortEvent
  | ReconServiceEvent
  | ReconExposureEvent
  | ReconCompleteEvent
  | LabAuditEvent
  | LabChainStepEvent
  | WorkerStatusEvent
  | RunCompleteEvent;

export type PathfinderEventSink = (event: PathfinderEvent) => void;

export function nowEventTs(): string {
  return new Date().toISOString();
}

export function serializeEventLine(event: PathfinderEvent): string {
  return JSON.stringify(event) + '\n';
}

export function parseEventLine(line: string): PathfinderEvent | null {
  const trimmed = line.trim();
  if (!trimmed || !trimmed.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(trimmed) as Partial<PathfinderEvent>;
    if (!parsed || typeof parsed.type !== 'string' || typeof parsed.ts !== 'string') {
      return null;
    }
    return parsed as PathfinderEvent;
  } catch {
    return null;
  }
}

export function normalizeRouteFromPath(rawPath: string): string {
  const qIdx = rawPath.indexOf('?');
  const pathOnly = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
  return pathOnly || '/';
}
