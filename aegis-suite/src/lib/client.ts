import type {
  AegisConfig,
  AegisSnapshot,
  AppSettings,
  PathfinderProgressEvent,
  PathfinderReport,
  PathfinderRunConfig,
  RegressionDiff,
  ReportHistoryEntry,
  RuntimeMode,
} from '../../electron/types';
import {
  advanceDemoAegisSnapshot,
  createDemoAegisSnapshot,
  createDemoHistory,
  DEFAULT_APP_SETTINGS,
} from './demo-data';
import { computeClientReportDiff } from './helpers';

const SETTINGS_STORAGE_KEY = 'aegis-suite.settings.v1';
const HISTORY_STORAGE_KEY = 'aegis-suite.history.v1';

export function detectRuntimeMode(): RuntimeMode {
  if (typeof window !== 'undefined' && window.aegisSuite) {
    return 'electron';
  }
  return 'bridge';
}

function readLocalSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return structuredClone(DEFAULT_APP_SETTINGS);
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      ...DEFAULT_APP_SETTINGS,
      ...parsed,
      aegis: {
        ...DEFAULT_APP_SETTINGS.aegis,
        ...(parsed.aegis ?? {}),
        rateLimit: {
          ...DEFAULT_APP_SETTINGS.aegis.rateLimit,
          ...(parsed.aegis?.rateLimit ?? {}),
        },
        rules: parsed.aegis?.rules ?? DEFAULT_APP_SETTINGS.aegis.rules,
      },
      pathfinderDefaults: {
        ...DEFAULT_APP_SETTINGS.pathfinderDefaults,
        ...(parsed.pathfinderDefaults ?? {}),
      },
    };
  } catch {
    return structuredClone(DEFAULT_APP_SETTINGS);
  }
}

function writeLocalSettings(settings: AppSettings): AppSettings {
  try {
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // Ignore quota errors
  }
  return settings;
}

function readLocalHistory(): ReportHistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) {
      const seeded = createDemoHistory();
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(seeded));
      return seeded;
    }
    const parsed = JSON.parse(raw) as ReportHistoryEntry[];
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : createDemoHistory();
  } catch {
    return createDemoHistory();
  }
}

function writeLocalHistory(entries: ReportHistoryEntry[]): ReportHistoryEntry[] {
  try {
    localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(entries.slice(0, 20)));
  } catch {
    // Ignore quota errors
  }
  return entries;
}

export async function loadSettings(): Promise<AppSettings> {
  if (window.aegisSuite) {
    return window.aegisSuite.getSettings();
  }
  return readLocalSettings();
}

export async function saveSettings(settings: AppSettings): Promise<AppSettings> {
  if (window.aegisSuite) {
    return window.aegisSuite.saveSettings(settings);
  }
  return writeLocalSettings(settings);
}

export async function loadReportHistory(): Promise<ReportHistoryEntry[]> {
  if (window.aegisSuite) {
    const items = await window.aegisSuite.getReportHistory();
    return items.length > 0 ? items : readLocalHistory();
  }
  return readLocalHistory();
}

export async function deleteReportHistory(id: string): Promise<ReportHistoryEntry[]> {
  if (window.aegisSuite) {
    return window.aegisSuite.deleteReportHistory(id);
  }
  const next = readLocalHistory().filter((item) => item.id !== id);
  return writeLocalHistory(next);
}

export async function clearReportHistory(): Promise<ReportHistoryEntry[]> {
  if (window.aegisSuite) {
    return window.aegisSuite.clearReportHistory();
  }
  try {
    localStorage.removeItem(HISTORY_STORAGE_KEY);
  } catch {
    // Ignore
  }
  return [];
}

export async function diffReports(
  current: PathfinderReport,
  previous: PathfinderReport,
): Promise<RegressionDiff> {
  if (window.aegisSuite) {
    return window.aegisSuite.diffReports(current, previous);
  }
  try {
    const res = await fetch('/api/pathfinder/diff', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ current, previous }),
    });
    if (res.ok) {
      return (await res.json()) as RegressionDiff;
    }
  } catch {
    // Fall back to pure client diff
  }
  return computeClientReportDiff(current, previous);
}

export async function checkBridgeHealth(): Promise<{ ok: boolean; pathfinderReady: boolean; corpusCount: number }> {
  if (window.aegisSuite) {
    return { ok: true, pathfinderReady: true, corpusCount: 330 };
  }
  try {
    const res = await fetch('/api/health', { signal: AbortSignal.timeout(2000) });
    if (!res.ok) return { ok: false, pathfinderReady: false, corpusCount: 0 };
    const data = (await res.json()) as { pathfinderReady?: boolean; corpusCount?: number };
    return {
      ok: true,
      pathfinderReady: Boolean(data.pathfinderReady),
      corpusCount: Number(data.corpusCount ?? 330),
    };
  } catch {
    return { ok: false, pathfinderReady: false, corpusCount: 0 };
  }
}

export async function runPathfinderScan(
  config: PathfinderRunConfig,
  onProgress: (event: PathfinderProgressEvent) => void,
): Promise<ReportHistoryEntry> {
  if (config.targetMode === 'demo') {
    const runId = `demo-${Date.now()}`;
    const steps = [
      { completed: 60, total: 330, phase: 'crawling' as const, message: 'Simulating route discovery across 8 routes...' },
      { completed: 190, total: 330, phase: 'running' as const, message: 'Evaluating sqli, xss, ssrf, and traversal cases...' },
      { completed: 330, total: 330, phase: 'followup' as const, message: 'Running follow-up confirmation checks...' },
    ];
    for (const step of steps) {
      onProgress({ runId, ...step });
      await new Promise((r) => setTimeout(r, 320));
    }
    const seeded = createDemoHistory()[0]!;
    const entry: ReportHistoryEntry = {
      ...seeded,
      id: runId,
      label: 'Demo Scan (Sample Data)',
      savedAt: new Date().toISOString(),
      report: { ...seeded.report, generatedAt: new Date().toISOString() },
    };
    const history = readLocalHistory();
    if (history.length > 0) {
      entry.report.diff = await diffReports(entry.report, history[0]!.report);
    }
    writeLocalHistory([entry, ...history]);
    onProgress({ runId, phase: 'completed', completed: 330, total: 330, message: 'Completed demo scan (330 cases)' });
    return entry;
  }

  if (window.aegisSuite) {
    const off = window.aegisSuite.onPathfinderProgress(onProgress);
    try {
      return await window.aegisSuite.runPathfinder(config);
    } finally {
      off();
    }
  }

  const runId = `pf-${Date.now()}`;
  onProgress({
    runId,
    phase: 'starting',
    completed: 0,
    total: 330,
    message: config.targetMode === 'mock-waf' ? 'Starting Pathfinder against built-in Mock WAF...' : `Running Pathfinder against ${config.targetUrl}...`,
  });

  const ticker = setInterval(() => {
    onProgress({
      runId,
      phase: 'running',
      completed: Math.min(280, Math.floor((Date.now() - Number(runId.slice(3))) / 18)),
      total: 330,
      message: 'Executing Pathfinder regression suite and building report...',
    });
  }, 450);

  try {
    const res = await fetch('/api/pathfinder/run', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(config),
    });
    const data = (await res.json()) as { error?: string; report?: PathfinderReport; label?: string; source?: 'live' | 'mock-waf' };
    if (!res.ok || !data.report) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    const history = readLocalHistory();
    if (history.length > 0) {
      data.report.diff = await diffReports(data.report, history[0]!.report);
    }

    const entry: ReportHistoryEntry = {
      id: runId,
      label: data.label ?? (config.targetMode === 'mock-waf' ? 'Mock WAF Self-Test' : config.targetUrl),
      source: data.source ?? (config.targetMode === 'mock-waf' ? 'mock-waf' : 'live'),
      savedAt: new Date().toISOString(),
      report: data.report,
    };
    writeLocalHistory([entry, ...history]);
    onProgress({
      runId,
      phase: 'completed',
      completed: entry.report.summary.totalCases,
      total: entry.report.summary.totalCases,
      message: `Completed ${entry.report.summary.totalCases} cases`,
    });
    return entry;
  } catch (err) {
    onProgress({
      runId,
      phase: 'failed',
      completed: 0,
      total: 0,
      message: err instanceof Error ? err.message : String(err),
    });
    throw err;
  } finally {
    clearInterval(ticker);
  }
}

export function createAegisController(initialConfig: AegisConfig) {
  return {
    getInitial(): Promise<AegisSnapshot> {
      if (window.aegisSuite) return window.aegisSuite.getAegisSnapshot();
      return Promise.resolve(createDemoAegisSnapshot(initialConfig));
    },
    start(config: Partial<AegisConfig>): Promise<AegisSnapshot> {
      if (window.aegisSuite) return window.aegisSuite.startAegis(config);
      return Promise.resolve(createDemoAegisSnapshot({ ...initialConfig, ...config }));
    },
    stop(prev: AegisSnapshot): Promise<AegisSnapshot> {
      if (window.aegisSuite) return window.aegisSuite.stopAegis();
      return Promise.resolve({ ...prev, running: false, mode: 'stopped' });
    },
    updateConfig(prev: AegisSnapshot, partial: Partial<AegisConfig>): Promise<AegisSnapshot> {
      if (window.aegisSuite) return window.aegisSuite.updateAegisConfig(partial);
      return Promise.resolve({
        ...prev,
        config: {
          ...prev.config,
          ...partial,
          rateLimit: partial.rateLimit ? { ...prev.config.rateLimit, ...partial.rateLimit } : prev.config.rateLimit,
          rules: partial.rules ?? prev.config.rules,
        },
      });
    },
    unban(prev: AegisSnapshot, ip: string): Promise<AegisSnapshot> {
      if (window.aegisSuite) return window.aegisSuite.unbanIp(ip);
      const bannedIps = prev.bannedIps.filter((b) => b.ip !== ip);
      return Promise.resolve({
        ...prev,
        bannedIps,
        stats: { ...prev.stats, bannedIpCount: bannedIps.length },
      });
    },
    tickDemo(prev: AegisSnapshot): AegisSnapshot {
      return advanceDemoAegisSnapshot(prev);
    },
  };
}
