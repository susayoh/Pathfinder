import type {
  BrainConnectionTestRequest,
  BrainConnectionTestResult,
  ChainPlan,
  ChainProposeRequest,
  CorpusPayload,
  DesktopSettings,
  LabSessionEvent,
  LabSessionRecord,
  LabSessionStartRequest,
  LiveRunEvent,
  ObjectiveCheckResponse,
  PathfinderReport,
  RegressionDiff,
  RunConfig,
  RunHistoryEntry,
  TargetMemoryTimeline,
  TestCategory,
} from '../../electron/types';
import {
  buildDemoStreamItems,
  createDemoHistory,
  createFallbackCorpus,
  DEFAULT_DESKTOP_SETTINGS,
} from './demo-data';
import { createDemoGraphEvents } from './demo-graph';
import { reportToEvents } from './graph';
import { computeReportDiff } from './helpers';

const SETTINGS_KEY = 'pathfinder.desktop.settings.v1';
const HISTORY_KEY = 'pathfinder.desktop.history.v1';

export function isElectronRuntime(): boolean {
  return typeof window !== 'undefined' && Boolean(window.pathfinderDesktop);
}

export async function loadSettings(): Promise<DesktopSettings> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.getSettings();
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return structuredClone(DEFAULT_DESKTOP_SETTINGS);
    const parsed = JSON.parse(raw) as Partial<DesktopSettings>;
    return {
      pathfinderRepoPath: parsed.pathfinderRepoPath || DEFAULT_DESKTOP_SETTINGS.pathfinderRepoPath,
      defaultConfig: {
        ...DEFAULT_DESKTOP_SETTINGS.defaultConfig,
        ...(parsed.defaultConfig ?? {}),
      },
    };
  } catch {
    return structuredClone(DEFAULT_DESKTOP_SETTINGS);
  }
}

export async function saveSettings(settings: DesktopSettings): Promise<DesktopSettings> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.saveSettings(settings);
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    // Ignore storage quota issues
  }
  return settings;
}

export async function loadCorpus(): Promise<CorpusPayload> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.loadCorpus();
  try {
    const res = await fetch('/api/corpus', { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      return (await res.json()) as CorpusPayload;
    }
  } catch {
    // Fall back to demo corpus
  }
  return createFallbackCorpus();
}

export async function pickConfigFile(
  title: string,
  filters: Array<{ name: string; extensions: string[] }>,
): Promise<string | null> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.pickFile(title, filters);
  }
  return null;
}

export async function loadHistory(): Promise<RunHistoryEntry[]> {
  if (window.pathfinderDesktop) {
    const items = await window.pathfinderDesktop.getHistory();
    return items.length > 0 ? items : createDemoHistory();
  }
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) {
      const seeded = createDemoHistory();
      localStorage.setItem(HISTORY_KEY, JSON.stringify(seeded));
      return seeded;
    }
    const parsed = JSON.parse(raw) as RunHistoryEntry[];
    if (Array.isArray(parsed) && parsed.length > 0) {
      const demoLatest = createDemoHistory()[0];
      return parsed.map((entry) =>
        entry.id === 'demo-latest' && !entry.report.brainSummary && demoLatest?.report.brainSummary
          ? { ...entry, report: { ...entry.report, brainSummary: demoLatest.report.brainSummary } }
          : entry,
      );
    }
    return createDemoHistory();
  } catch {
    return createDemoHistory();
  }
}

export function saveLocalHistory(entries: RunHistoryEntry[]): RunHistoryEntry[] {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, 25)));
  } catch {
    // Ignore quota issues
  }
  return entries;
}

export async function deleteHistoryEntry(id: string): Promise<RunHistoryEntry[]> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.deleteHistory(id);
  const next = (await loadHistory()).filter((e) => e.id !== id);
  return saveLocalHistory(next);
}

export async function clearHistoryEntries(): Promise<RunHistoryEntry[]> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.clearHistory();
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore
  }
  return [];
}

export async function diffReports(
  current: PathfinderReport,
  previous: PathfinderReport,
): Promise<RegressionDiff> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.diffReports(current, previous);
  }
  try {
    const res = await fetch('/api/diff', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ current, previous }),
    });
    if (res.ok) return (await res.json()) as RegressionDiff;
  } catch {
    // Pure fallback
  }
  return computeReportDiff(current, previous);
}

export async function executeRun(
  config: RunConfig,
  onEvent: (event: LiveRunEvent) => void,
  signal?: AbortSignal,
): Promise<RunHistoryEntry> {
  if (config.mode === 'demo') {
    const runId = `demo-${Date.now()}`;
    const streamItems = buildDemoStreamItems();
    const demoGraphEvents = createDemoGraphEvents();
    onEvent({ type: 'phase', runId, phase: 'starting', completed: 0, total: streamItems.length, message: 'Initializing demo regression run...' });

    for (const gev of demoGraphEvents) {
      if (gev.type === 'run:start' || gev.type === 'route:discovered') {
        onEvent({ type: 'graph', runId, graphEvent: gev });
      }
    }

    for (let i = 0; i < streamItems.length; i++) {
      if (signal?.aborted) throw new Error('Run cancelled');
      await new Promise((r) => setTimeout(r, 75));
      onEvent({
        type: 'case',
        runId,
        completed: i + 1,
        total: streamItems.length,
        item: streamItems[i]!,
      });
      const gev = demoGraphEvents[Math.min(demoGraphEvents.length - 1, 10 + i)];
      if (gev) {
        onEvent({ type: 'graph', runId, graphEvent: gev });
      }
    }
    for (const gev of demoGraphEvents.slice(10)) {
      onEvent({ type: 'graph', runId, graphEvent: gev });
    }

    const seeded = createDemoHistory()[0]!;
    const entry: RunHistoryEntry = {
      ...seeded,
      id: runId,
      label: `Demo Run · ${new Date().toTimeString().slice(0, 8)}`,
      source: 'demo',
      savedAt: new Date().toISOString(),
      report: { ...seeded.report, generatedAt: new Date().toISOString() },
    };
    const history = await loadHistory();
    if (history[0]) {
      entry.report.diff = await diffReports(entry.report, history[0].report);
    }
    if (!window.pathfinderDesktop) {
      saveLocalHistory([entry, ...history]);
    }
    onEvent({ type: 'complete', runId, phase: 'completed', completed: streamItems.length, total: streamItems.length, entry });
    return entry;
  }

  if (window.pathfinderDesktop) {
    const off = window.pathfinderDesktop.onRunEvent(onEvent);
    try {
      return await window.pathfinderDesktop.startRun(config);
    } finally {
      off();
    }
  }

  // Web preview bridge mode: execute real Pathfinder engine and stream NDJSON events
  const runId = `pf-${Date.now()}`;
  onEvent({
    type: 'phase',
    runId,
    phase: 'starting',
    completed: 0,
    total: 330,
    message: config.mode === 'mock-waf' ? 'Starting real Pathfinder Mock-WAF self-test...' : `Running Pathfinder against ${config.targetUrl}...`,
  });

  const res = await fetch('/api/run', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(config),
    signal,
  });

  if (!res.ok) {
    const errText = await res.text();
    let msg = `HTTP ${res.status}`;
    try {
      msg = (JSON.parse(errText) as { error?: string }).error || msg;
    } catch {
      if (errText) msg = errText;
    }
    throw new Error(msg);
  }

  const data = (await res.json()) as { label: string; source: RunConfig['mode']; report: PathfinderReport };
  const results = data.report.results ?? [];
  const step = Math.max(1, Math.floor(results.length / 25));
  for (let i = 0; i < results.length; i++) {
    const r = results[i]!;
    if (i % step === 0 || !r.passed || i === results.length - 1) {
      onEvent({
        type: 'case',
        runId,
        completed: i + 1,
        total: results.length,
        item: {
          id: r.id,
          name: r.name,
          category: r.category,
          variationLabel: r.variationLabel,
          expectedVerdict: r.expectedVerdict,
          actualOutcome: r.actualOutcome,
          passed: r.passed,
          failureKind: r.failureKind,
          statusCode: r.statusCode,
          latencyMs: r.latencyMs,
        },
      });
    }
  }
  for (const gev of reportToEvents(data.report)) {
    onEvent({ type: 'graph', runId, graphEvent: gev });
  }

  const history = await loadHistory();
  if (history[0]) {
    data.report.diff = await diffReports(data.report, history[0].report);
  }
  const entry: RunHistoryEntry = {
    id: runId,
    label: data.label,
    source: data.source,
    savedAt: new Date().toISOString(),
    report: data.report,
  };
  saveLocalHistory([entry, ...history]);
  onEvent({
    type: 'complete',
    runId,
    phase: 'completed',
    completed: data.report.summary.totalCases,
    total: data.report.summary.totalCases,
    entry,
  });
  return entry;
}

export async function cancelActiveRun(): Promise<boolean> {
  if (window.pathfinderDesktop) return window.pathfinderDesktop.cancelRun();
  return false;
}

export async function testBrainConnection(
  req: BrainConnectionTestRequest,
): Promise<BrainConnectionTestResult> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.testBrainConnection(req);
  }
  try {
    const res = await fetch('/api/brain/test', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(req),
      signal: AbortSignal.timeout(12_000),
    });
    if (!res.ok) {
      return {
        ok: false,
        status: 'error',
        provider: req.provider,
        model: req.model,
        endpoint: req.baseUrl || '',
        latencyMs: 0,
        message: `Connection test endpoint returned HTTP ${res.status}.`,
        requiresApiKey: false,
        apiKeyPresent: false,
      };
    }
    return (await res.json()) as BrainConnectionTestResult;
  } catch (err) {
    return {
      ok: false,
      status: 'unreachable',
      provider: req.provider,
      model: req.model,
      endpoint: req.baseUrl || '',
      latencyMs: 0,
      message: err instanceof Error ? err.message : String(err),
      requiresApiKey: false,
      apiKeyPresent: false,
    };
  }
}

export async function loadMemoryTimelines(): Promise<TargetMemoryTimeline[]> {
  try {
    const res = await fetch('/api/memory', { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const data = (await res.json()) as { timelines?: TargetMemoryTimeline[] };
      return Array.isArray(data.timelines) ? data.timelines : [];
    }
  } catch {
    // Non-fatal in offline preview
  }
  return [];
}

export async function deleteMemoryTimeline(targetKey: string): Promise<TargetMemoryTimeline[]> {
  const res = await fetch(`/api/memory/${encodeURIComponent(targetKey)}`, {
    method: 'DELETE',
  });
  if (!res.ok) throw new Error(`Failed to clear target memory (HTTP ${res.status})`);
  const data = (await res.json()) as { timelines?: TargetMemoryTimeline[] };
  return Array.isArray(data.timelines) ? data.timelines : [];
}

export async function promoteFindingToCorpus(candidate: {
  id?: string;
  name: string;
  category: TestCategory;
  expectedVerdict: 'blocked' | 'allowed';
  method: string;
  rawPath: string;
  headers?: Array<{ name: string; value: string }>;
  body?: string;
  notes?: string;
  source: 'brain' | 'followup' | 'finding';
  sourceRef?: string;
}): Promise<{ promotedCount: number; skippedDuplicates: number; totalPromotedInStore: number }> {
  const res = await fetch('/api/corpus/promote', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ candidate }),
  });
  if (!res.ok) {
    const errText = await res.text();
    let msg = `Promotion failed (HTTP ${res.status})`;
    try {
      msg = (JSON.parse(errText) as { error?: string }).error || msg;
    } catch {
      if (errText) msg = errText;
    }
    throw new Error(msg);
  }
  return (await res.json()) as {
    promotedCount: number;
    skippedDuplicates: number;
    totalPromotedInStore: number;
  };
}

export async function listLabSessions(): Promise<LabSessionRecord[]> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.listLabSessions();
  }
  try {
    const res = await fetch('/api/lab/sessions', { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const data = (await res.json()) as { sessions?: LabSessionRecord[] };
      return Array.isArray(data.sessions) ? data.sessions : [];
    }
  } catch {
    // Non-fatal
  }
  return [];
}

export async function startLabSession(req: LabSessionStartRequest): Promise<LabSessionRecord> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.startLabSession(req);
  }
  const res = await fetch('/api/lab/sessions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(req),
  });
  const data = (await res.json().catch(() => ({}))) as { session?: LabSessionRecord; error?: string };
  if (!res.ok || !data.session) {
    throw new Error(data.error || `Failed to start lab session (HTTP ${res.status}).`);
  }
  return data.session;
}

export async function sendLabCommand(id: string, command: string): Promise<LabSessionRecord> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.sendLabCommand(id, command);
  }
  const res = await fetch(`/api/lab/sessions/${encodeURIComponent(id)}/send`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ command }),
  });
  const data = (await res.json().catch(() => ({}))) as { session?: LabSessionRecord; error?: string };
  if (!res.ok || !data.session) {
    throw new Error(data.error || `Failed to send command (HTTP ${res.status}).`);
  }
  return data.session;
}

export async function runLabHostAudit(id: string): Promise<LabSessionRecord> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.runLabHostAudit(id);
  }
  const res = await fetch(`/api/lab/sessions/${encodeURIComponent(id)}/audit`, {
    method: 'POST',
  });
  const data = (await res.json().catch(() => ({}))) as { session?: LabSessionRecord; error?: string };
  if (!res.ok || !data.session) {
    throw new Error(data.error || `Failed to run host-audit checklist (HTTP ${res.status}).`);
  }
  return data.session;
}

export async function runLabObjectiveCheck(
  id: string,
  files: string[],
): Promise<ObjectiveCheckResponse> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.runLabObjectiveCheck(id, files);
  }
  const res = await fetch(`/api/lab/sessions/${encodeURIComponent(id)}/objectives`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ files }),
  });
  const data = (await res.json().catch(() => ({}))) as Partial<ObjectiveCheckResponse> & {
    error?: string;
  };
  if (!res.ok || !data.session) {
    throw new Error(data.error || `Failed to check objective files (HTTP ${res.status}).`);
  }
  return {
    session: data.session,
    contents: data.contents ?? {},
  };
}

export async function killLabSession(id: string): Promise<LabSessionRecord> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.killLabSession(id);
  }
  const res = await fetch(`/api/lab/sessions/${encodeURIComponent(id)}/kill`, {
    method: 'POST',
  });
  const data = (await res.json().catch(() => ({}))) as { session?: LabSessionRecord; error?: string };
  if (!res.ok || !data.session) {
    throw new Error(data.error || `Failed to kill session (HTTP ${res.status}).`);
  }
  return data.session;
}

export async function listChainPlans(): Promise<ChainPlan[]> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.listChainPlans();
  }
  try {
    const res = await fetch('/api/lab/chain/plans', { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const data = (await res.json()) as { plans?: ChainPlan[] };
      return Array.isArray(data.plans) ? data.plans : [];
    }
  } catch {
    // Non-fatal
  }
  return [];
}

export async function proposeChainPlan(req: ChainProposeRequest): Promise<ChainPlan> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.proposeChainPlan(req);
  }
  const res = await fetch('/api/lab/chain/propose', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(req),
  });
  const data = (await res.json().catch(() => ({}))) as { plan?: ChainPlan; error?: string };
  if (!res.ok || !data.plan) {
    throw new Error(data.error || `Failed to propose chain plan (HTTP ${res.status}).`);
  }
  return data.plan;
}

export async function approveChainStep(planId: string, stepId: string): Promise<ChainPlan> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.approveChainStep(planId, stepId);
  }
  const res = await fetch(
    `/api/lab/chain/plans/${encodeURIComponent(planId)}/steps/${encodeURIComponent(stepId)}/approve`,
    { method: 'POST' },
  );
  const data = (await res.json().catch(() => ({}))) as { plan?: ChainPlan; error?: string };
  if (!res.ok || !data.plan) {
    throw new Error(data.error || `Failed to approve step (HTTP ${res.status}).`);
  }
  return data.plan;
}

export async function rejectChainStep(planId: string, stepId: string): Promise<ChainPlan> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.rejectChainStep(planId, stepId);
  }
  const res = await fetch(
    `/api/lab/chain/plans/${encodeURIComponent(planId)}/steps/${encodeURIComponent(stepId)}/reject`,
    { method: 'POST' },
  );
  const data = (await res.json().catch(() => ({}))) as { plan?: ChainPlan; error?: string };
  if (!res.ok || !data.plan) {
    throw new Error(data.error || `Failed to reject step (HTTP ${res.status}).`);
  }
  return data.plan;
}

export async function executeChainStep(planId: string, stepId: string): Promise<ChainPlan> {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.executeChainStep(planId, stepId);
  }
  const res = await fetch(
    `/api/lab/chain/plans/${encodeURIComponent(planId)}/steps/${encodeURIComponent(stepId)}/execute`,
    { method: 'POST' },
  );
  const data = (await res.json().catch(() => ({}))) as { plan?: ChainPlan; error?: string };
  if (!res.ok || !data.plan) {
    throw new Error(data.error || `Failed to execute step (HTTP ${res.status}).`);
  }
  return data.plan;
}

export function subscribeLabSession(
  id: string,
  onEvent: (event: LabSessionEvent) => void,
): () => void {
  if (window.pathfinderDesktop) {
    return window.pathfinderDesktop.onLabSessionEvent((event) => {
      if (event.sessionId === id) onEvent(event);
    });
  }
  const source = new EventSource(`/api/lab/sessions/${encodeURIComponent(id)}/stream`);
  source.onmessage = (msg) => {
    try {
      const parsed = JSON.parse(msg.data) as LabSessionEvent;
      if (parsed && parsed.sessionId === id) {
        onEvent(parsed);
      }
    } catch {
      // Ignore malformed SSE payload
    }
  };
  return () => {
    source.close();
  };
}


