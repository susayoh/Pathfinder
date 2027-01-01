import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { redactPromptText } from '../brain/prompt.js';
import type { BrainSummaryMemoryContext } from '../brain/prompt.js';
import type { PathfinderReport } from '../report/types.js';
import type { ReconReport } from '../recon/engine.js';
import { resolveStateDir } from '../runner/target-modes.js';

export const MEMORY_SCHEMA_VERSION = '1.0.0';

const MemoryRunRecordSchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  target: z.string(),
  dryRun: z.boolean(),
  totalCases: z.number(),
  attacksBlocked: z.number(),
  attacksMissed: z.number(),
  falsePositives: z.number(),
  blockRate: z.number().nullable(),
  findingsCount: z.number(),
  skippedKnownCount: z.number().optional(),
  brainProposalsExecuted: z.number().optional(),
  reconOpenPorts: z.number().optional(),
  reconExposures: z.number().optional(),
});

const MemoryFindingRecordSchema = z.object({
  fingerprint: z.string(),
  id: z.string(),
  baseCaseId: z.string(),
  category: z.string(),
  failureKind: z.string(),
  method: z.string(),
  path: z.string(),
  severity: z.string().optional(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  seenCount: z.number(),
  status: z.enum(['active', 'resolved']),
  reason: z.string(),
});

const MemorySurfaceRecordSchema = z.object({
  key: z.string(),
  method: z.string(),
  path: z.string(),
  params: z.array(z.string()),
  signatureHash: z.string(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  changedAt: z.string().optional(),
  lastStatus: z.string(),
});

const MemoryReconSnapshotSchema = z.object({
  timestamp: z.string(),
  host: z.string(),
  preset: z.string(),
  openPorts: z.array(z.number()),
  services: z.array(z.string()),
  exposures: z.array(z.string()),
  tlsSummary: z.string().optional(),
  dnsSummary: z.string().optional(),
});

const MemoryBrainProposalSchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  round: z.number(),
  method: z.string(),
  path: z.string(),
  category: z.string(),
  outcome: z.string(),
  passed: z.boolean(),
  expertName: z.string().optional(),
  taskType: z.string().optional(),
  rationale: z.string(),
});

const TargetMemorySchema = z.object({
  targetKey: z.string(),
  target: z.string(),
  firstSeenAt: z.string(),
  lastRunAt: z.string(),
  runCount: z.number(),
  runs: z.array(MemoryRunRecordSchema),
  knownFindings: z.record(z.string(), MemoryFindingRecordSchema),
  surfaces: z.record(z.string(), MemorySurfaceRecordSchema),
  reconHistory: z.array(MemoryReconSnapshotSchema),
  brainProposals: z.array(MemoryBrainProposalSchema),
});

export const MemoryStoreSchema = z.object({
  schemaVersion: z.string().default(MEMORY_SCHEMA_VERSION),
  updatedAt: z.string(),
  targets: z.record(z.string(), TargetMemorySchema),
});

export type MemoryRunRecord = z.infer<typeof MemoryRunRecordSchema>;
export type MemoryFindingRecord = z.infer<typeof MemoryFindingRecordSchema>;
export type MemorySurfaceRecord = z.infer<typeof MemorySurfaceRecordSchema>;
export type MemoryReconSnapshot = z.infer<typeof MemoryReconSnapshotSchema>;
export type MemoryBrainProposal = z.infer<typeof MemoryBrainProposalSchema>;
export type TargetMemory = z.infer<typeof TargetMemorySchema>;
export type MemoryStore = z.infer<typeof MemoryStoreSchema>;

export interface MemoryStoreSummary {
  enabled: boolean;
  storePath: string;
  targetKey: string;
  previousRuns: number;
  knownActiveFindings: number;
  resolvedFindings: number;
  changedSurfaces: number;
  skippedKnownFindings: number;
}

export interface MemoryOptions {
  storePath?: string;
}

const MAX_RUNS_PER_TARGET = 50;
const MAX_RECON_PER_TARGET = 25;
const MAX_PROPOSALS_PER_TARGET = 120;

export function defaultMemoryStorePath(): string {
  return path.join(resolveStateDir(), 'memory.json');
}

export function normalizeTargetKey(target: string): string {
  try {
    const parsed = new URL(target);
    const portPart = parsed.port ? `:${parsed.port}` : '';
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${portPart}`;
  } catch {
    return target.trim().toLowerCase().replace(/\/+$/, '');
  }
}

function stripQuery(rawPath: string): string {
  const idx = rawPath.indexOf('?');
  return idx === -1 ? rawPath : rawPath.slice(0, idx);
}

export function findingFingerprint(input: {
  category: string;
  failureKind: string | null;
  method: string;
  rawPath: string;
  baseCaseId: string;
}): string {
  const route = stripQuery(input.rawPath) || '/';
  return `${input.category}|${input.failureKind ?? 'unknown'}|${input.method.toUpperCase()}|${route}|${input.baseCaseId}`;
}

function emptyStore(): MemoryStore {
  return {
    schemaVersion: MEMORY_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    targets: {},
  };
}

export function loadMemoryStore(options: MemoryOptions = {}): MemoryStore {
  const filePath = options.storePath ? path.resolve(options.storePath) : defaultMemoryStorePath();
  if (!fs.existsSync(filePath)) {
    return emptyStore();
  }
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    const parsed = MemoryStoreSchema.safeParse(raw);
    if (parsed.success) {
      return parsed.data;
    }
    return emptyStore();
  } catch {
    return emptyStore();
  }
}

export function saveMemoryStore(store: MemoryStore, options: MemoryOptions = {}): string {
  const filePath = options.storePath ? path.resolve(options.storePath) : defaultMemoryStorePath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const next: MemoryStore = {
    ...store,
    schemaVersion: MEMORY_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
  };
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(next, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
  return filePath;
}

export function loadTargetMemory(target: string, options: MemoryOptions = {}): TargetMemory | null {
  const store = loadMemoryStore(options);
  const key = normalizeTargetKey(target);
  return store.targets[key] ?? null;
}

function summarizeReconForMemory(recon: ReconReport, timestamp: string): MemoryReconSnapshot {
  const tlsSummary = recon.tls
    ? `${recon.tls.results.length} TLS endpoint(s), ${recon.tls.issuesCount} issue(s)`
    : undefined;
  const dnsSummary = recon.dns
    ? `${recon.dns.records.length} DNS record(s), ${recon.dns.advisories.length} advisory(ies)`
    : undefined;

  return {
    timestamp,
    host: recon.host,
    preset: recon.preset,
    openPorts: recon.openPorts.map((p) => p.port).sort((a, b) => a - b),
    services: recon.services.map((s) => `${s.port}/${s.service}${s.product ? `:${s.product}` : ''}`),
    exposures: recon.exposures.map((e) => `${e.severity}:${e.check}:${e.port}`),
    ...(tlsSummary ? { tlsSummary } : {}),
    ...(dnsSummary ? { dnsSummary } : {}),
  };
}

/**
 * Records a completed Pathfinder report into the persistent per-target memory store.
 * Transitions previously active findings that no longer reproduce to `resolved`,
 * detects changed surfaces (new routes or changed params), and logs brain proposal outcomes.
 */
export function recordRunToMemory(
  report: PathfinderReport,
  options: MemoryOptions & { skippedKnownCount?: number } = {},
): { targetMemory: TargetMemory; storePath: string; summary: MemoryStoreSummary } {
  const store = loadMemoryStore(options);
  const targetKey = normalizeTargetKey(report.target);
  const now = report.generatedAt || new Date().toISOString();

  const existing: TargetMemory = store.targets[targetKey] ?? {
    targetKey,
    target: report.target,
    firstSeenAt: now,
    lastRunAt: now,
    runCount: 0,
    runs: [],
    knownFindings: {},
    surfaces: {},
    reconHistory: [],
    brainProposals: [],
  };

  const previousRuns = existing.runCount;
  const activeFingerprintsThisRun = new Set<string>();
  const combinedFindings = [...report.misses, ...report.falsePositives];

  for (const f of combinedFindings) {
    const fp = findingFingerprint({
      category: f.category,
      failureKind: f.failureKind,
      method: f.request.method,
      rawPath: f.request.rawPath,
      baseCaseId: f.baseCaseId,
    });
    activeFingerprintsThisRun.add(fp);

    const prev = existing.knownFindings[fp];
    existing.knownFindings[fp] = {
      fingerprint: fp,
      id: f.id,
      baseCaseId: f.baseCaseId,
      category: f.category,
      failureKind: f.failureKind ?? 'unknown',
      method: f.request.method,
      path: stripQuery(f.request.rawPath) || '/',
      severity: f.severity?.level,
      firstSeenAt: prev?.firstSeenAt ?? now,
      lastSeenAt: now,
      seenCount: (prev?.seenCount ?? 0) + 1,
      status: 'active',
      reason: redactPromptText(f.reason.slice(0, 220)),
    };
  }

  // Mark prior active findings that were not reproduced in this non-dry run as resolved
  if (!report.dryRun) {
    for (const [fp, rec] of Object.entries(existing.knownFindings)) {
      if (rec.status === 'active' && !activeFingerprintsThisRun.has(fp)) {
        const executedMatchingCase = report.results.some((r) => r.baseCaseId === rec.baseCaseId);
        if (executedMatchingCase) {
          existing.knownFindings[fp] = {
            ...rec,
            status: 'resolved',
            lastSeenAt: now,
          };
        }
      }
    }
  }

  // Track discovered/tested surfaces and detect changes
  let changedSurfaces = 0;
  for (const row of report.coverageMatrix?.routes ?? []) {
    const key = `${row.method} ${row.path}`;
    const sortedParams = [...row.paramsDiscovered].sort();
    const signatureHash = `${row.status}|${sortedParams.join(',')}`;
    const prev = existing.surfaces[key];
    const changed = !prev || prev.signatureHash !== signatureHash;
    if (changed) changedSurfaces += 1;

    existing.surfaces[key] = {
      key,
      method: row.method,
      path: row.path,
      params: sortedParams,
      signatureHash,
      firstSeenAt: prev?.firstSeenAt ?? now,
      lastSeenAt: now,
      changedAt: changed ? now : prev?.changedAt,
      lastStatus: row.status,
    };
  }

  if (report.recon) {
    existing.reconHistory.unshift(summarizeReconForMemory(report.recon, now));
    if (existing.reconHistory.length > MAX_RECON_PER_TARGET) {
      existing.reconHistory.length = MAX_RECON_PER_TARGET;
    }
  }

  if (report.brainSummary?.records.length) {
    const added: MemoryBrainProposal[] = report.brainSummary.records.map((rec) => ({
      id: rec.id,
      timestamp: now,
      round: rec.round,
      method: rec.method,
      path: stripQuery(rec.path) || '/',
      category: rec.category,
      outcome: rec.actualOutcome,
      passed: rec.passed,
      expertName: rec.expertName,
      taskType: rec.taskType,
      rationale: redactPromptText(rec.rationale.slice(0, 180)),
    }));
    existing.brainProposals.unshift(...added);
    if (existing.brainProposals.length > MAX_PROPOSALS_PER_TARGET) {
      existing.brainProposals.length = MAX_PROPOSALS_PER_TARGET;
    }
  }

  const runRecord: MemoryRunRecord = {
    id: `run-${Date.now()}-${existing.runCount + 1}`,
    timestamp: now,
    target: report.target,
    dryRun: report.dryRun,
    totalCases: report.summary.totalCases,
    attacksBlocked: report.summary.attacksBlocked,
    attacksMissed: report.summary.attacksMissed,
    falsePositives: report.summary.falsePositives,
    blockRate: report.summary.blockRate,
    findingsCount: combinedFindings.length,
    ...(options.skippedKnownCount ? { skippedKnownCount: options.skippedKnownCount } : {}),
    ...(report.brainSummary ? { brainProposalsExecuted: report.brainSummary.proposalsExecuted } : {}),
    ...(report.recon
      ? {
          reconOpenPorts: report.recon.summary.openCount,
          reconExposures: report.recon.summary.exposuresCount,
        }
      : {}),
  };

  existing.runs.unshift(runRecord);
  if (existing.runs.length > MAX_RUNS_PER_TARGET) {
    existing.runs.length = MAX_RUNS_PER_TARGET;
  }
  existing.runCount += 1;
  existing.lastRunAt = now;
  existing.target = report.target;

  store.targets[targetKey] = existing;
  const storePath = saveMemoryStore(store, options);

  const findingValues = Object.values(existing.knownFindings);
  const summary: MemoryStoreSummary = {
    enabled: true,
    storePath,
    targetKey,
    previousRuns,
    knownActiveFindings: findingValues.filter((f) => f.status === 'active').length,
    resolvedFindings: findingValues.filter((f) => f.status === 'resolved').length,
    changedSurfaces,
    skippedKnownFindings: options.skippedKnownCount ?? 0,
  };

  return { targetMemory: existing, storePath, summary };
}

/**
 * Extracts compact redacted context from prior target memory for Brain prompts
 * and finding deduplication across runs.
 */
export function buildMemoryContext(memory: TargetMemory | null): BrainSummaryMemoryContext | undefined {
  if (!memory || memory.runCount === 0) return undefined;

  const findings = Object.values(memory.knownFindings);
  const active = findings
    .filter((f) => f.status === 'active')
    .sort((a, b) => b.seenCount - a.seenCount)
    .slice(0, 20)
    .map((f) => `${f.category}:${f.failureKind} ${f.method} ${f.path} (seen ${f.seenCount}x)`);

  const resolved = findings
    .filter((f) => f.status === 'resolved')
    .slice(0, 15)
    .map((f) => `${f.category}:${f.failureKind} ${f.method} ${f.path}`);

  const changedRoutes = Object.values(memory.surfaces)
    .filter((s) => Boolean(s.changedAt))
    .sort((a, b) => (b.changedAt ?? '').localeCompare(a.changedAt ?? ''))
    .slice(0, 15)
    .map((s) => `${s.method} ${s.path} (${s.params.join(', ') || 'no-params'})`);

  const priorBrainOutcomes = memory.brainProposals.slice(0, 20).map((p) => ({
    path: p.path,
    category: p.category,
    outcome: p.outcome,
    passed: p.passed,
    ...(p.expertName ? { expertName: p.expertName } : {}),
  }));

  return {
    previousRuns: memory.runCount,
    lastRunAt: memory.lastRunAt,
    knownActiveFindings: active,
    resolvedFindings: resolved,
    changedRoutes,
    priorBrainOutcomes,
  };
}

/**
 * Returns the set of baseCaseIds for active known findings so subsequent runs
 * can optionally skip re-proving them when `--skip-known-findings` is enabled.
 */
export function getKnownActiveCaseIds(memory: TargetMemory | null): Set<string> {
  const ids = new Set<string>();
  if (!memory) return ids;
  for (const f of Object.values(memory.knownFindings)) {
    if (f.status === 'active') {
      ids.add(f.baseCaseId);
    }
  }
  return ids;
}

/**
 * Returns routes ordered so newly discovered or changed surfaces run first.
 */
export function getPrioritizedSurfaceKeys(memory: TargetMemory | null): string[] {
  if (!memory) return [];
  return Object.values(memory.surfaces)
    .filter((s) => Boolean(s.changedAt))
    .sort((a, b) => (b.changedAt ?? '').localeCompare(a.changedAt ?? ''))
    .map((s) => s.key);
}

export function deleteTargetMemory(targetOrKey: string, options: MemoryOptions = {}): MemoryStore {
  const store = loadMemoryStore(options);
  const key = normalizeTargetKey(targetOrKey);
  delete store.targets[key];
  delete store.targets[targetOrKey];
  saveMemoryStore(store, options);
  return store;
}

export function exportMemoryJson(options: MemoryOptions = {}): string {
  return JSON.stringify(loadMemoryStore(options), null, 2);
}

export function listTargetTimelines(options: MemoryOptions = {}): TargetMemory[] {
  const store = loadMemoryStore(options);
  return Object.values(store.targets).sort((a, b) => b.lastRunAt.localeCompare(a.lastRunAt));
}
