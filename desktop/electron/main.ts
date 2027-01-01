import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { app, BrowserWindow, dialog, ipcMain } from 'electron';
import {
  ALL_CATEGORIES,
  type CorpusPayload,
  type DesktopSettings,
  type LiveRunEvent,
  type PathfinderReport,
  type RegressionDiff,
  type RunConfig,
  type RunHistoryEntry,
  type TestCategory,
} from './types';

const DEFAULT_SETTINGS: DesktopSettings = {
  pathfinderRepoPath: path.resolve(__dirname, '..', '..'),
  defaultConfig: {
    mode: 'demo',
    targetUrl: 'http://127.0.0.1:8080',
    categories: [...ALL_CATEGORIES],
    variations: true,
    retryWithTransforms: false,
    retryBudget: 20,
    analysis: true,
    followUp: true,
    followUpBudget: 15,
    crawl: true,
    useXff: true,
    concurrency: 4,
    rateLimitRps: 25,
    failOnSeverity: 'high',
    sessionConfigPath: '',
    scopeFilePath: '',
    allowHost: '',
  },
};

let mainWindow: BrowserWindow | null = null;
let activeChild: ChildProcess | null = null;

function userDataPath(...segments: string[]): string {
  return path.join(app.getPath('userData'), ...segments);
}

function settingsFilePath(): string {
  return userDataPath('settings.json');
}

function historyDirPath(): string {
  return userDataPath('history');
}

function loadSettings(): DesktopSettings {
  try {
    const file = settingsFilePath();
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<DesktopSettings>;
      return {
        pathfinderRepoPath: parsed.pathfinderRepoPath || DEFAULT_SETTINGS.pathfinderRepoPath,
        defaultConfig: {
          ...DEFAULT_SETTINGS.defaultConfig,
          ...(parsed.defaultConfig ?? {}),
        },
      };
    }
  } catch {
    // Fall back to defaults
  }
  return structuredClone(DEFAULT_SETTINGS);
}

function saveSettings(settings: DesktopSettings): DesktopSettings {
  fs.mkdirSync(path.dirname(settingsFilePath()), { recursive: true });
  fs.writeFileSync(settingsFilePath(), JSON.stringify(settings, null, 2), 'utf8');
  return settings;
}

function listHistory(): RunHistoryEntry[] {
  const dir = historyDirPath();
  if (!fs.existsSync(dir)) return [];
  const entries: RunHistoryEntry[] = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    try {
      entries.push(JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')) as RunHistoryEntry);
    } catch {
      // Skip malformed entry
    }
  }
  return entries.sort((a, b) => b.savedAt.localeCompare(a.savedAt));
}

function saveHistoryEntry(entry: RunHistoryEntry): void {
  const dir = historyDirPath();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${entry.id}.json`), JSON.stringify(entry, null, 2), 'utf8');
}

function emitEvent(event: LiveRunEvent): void {
  mainWindow?.webContents.send('run:event', event);
}

async function importPathfinderLib(repoDir: string): Promise<any> {
  const distIndex = path.join(repoDir, 'dist', 'index.js');
  if (!fs.existsSync(distIndex)) {
    throw new Error(`Pathfinder library not found at ${distIndex}. Run "npm run build" in the Pathfinder repo.`);
  }
  // Use Function('p', 'return import(p)') so CommonJS output executes native ESM import()
  const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<any>;
  return dynamicImport(pathToFileURL(distIndex).href);
}

async function loadCorpusFromRepo(): Promise<CorpusPayload> {
  const settings = loadSettings();
  const repoDir = path.resolve(settings.pathfinderRepoPath);
  const lib = await importPathfinderLib(repoDir);
  const loaded = lib.loadCorpus(path.join(repoDir, 'corpus'));
  const report = lib.analyzeCorpus(loaded);
  return {
    sourceCount: report.sourceCount,
    totalCases: report.totalCases,
    totalAttacks: report.totalAttacks,
    totalClean: report.totalClean,
    byCategory: report.byCategory,
    injectionPoints: report.injectionPoints,
    headerTargets: report.headerTargets,
    duplicateIds: report.duplicateIds,
    exactDuplicateCount: report.exactDuplicates.length,
    normalizedDuplicateCount: report.normalizedDuplicates.length,
    cases: loaded.cases,
    isDemo: false,
  };
}

async function runCliProcess(config: RunConfig): Promise<RunHistoryEntry> {
  const settings = loadSettings();
  const repoDir = path.resolve(settings.pathfinderRepoPath);
  const cliPath = path.join(repoDir, 'dist', 'cli.js');
  if (!fs.existsSync(cliPath)) {
    throw new Error(`Pathfinder CLI not found at ${cliPath}. Run "npm run build" in the Pathfinder repo.`);
  }

  const runId = `pf-${Date.now()}`;
  const outReport = path.join(os.tmpdir(), `${runId}.json`);
  const args: string[] = [];

  if (config.mode === 'mock-waf') {
    args.push('selftest', '--report-json', outReport);
  } else {
    args.push(
      'run',
      '--target',
      config.targetUrl,
      '--corpus',
      path.join(repoDir, 'corpus'),
      '--report-json',
      outReport,
      '--concurrency',
      String(config.concurrency),
      '--rps',
      String(config.rateLimitRps),
    );
    if (config.mode === 'dry-run') args.push('--dry-run');
    if (config.categories.length > 0 && config.categories.length < ALL_CATEGORIES.length) {
      args.push('--categories', config.categories.join(','));
    }
    if (!config.variations) args.push('--no-variations');
    if (config.retryWithTransforms) {
      args.push('--retry-with-transforms', '--retry-budget', String(config.retryBudget));
    }
    if (config.analysis) args.push('--analyze');
    if (config.followUp) {
      args.push('--follow-up', '--follow-up-budget', String(config.followUpBudget));
    }
    if (config.crawl) args.push('--crawl');
    if (config.useXff) args.push('--use-xff');
    if (config.failOnSeverity !== 'none') {
      args.push('--fail-on-severity', config.failOnSeverity);
    }
    if (config.sessionConfigPath.trim()) {
      args.push('--session-config', config.sessionConfigPath.trim());
    }
    if (config.scopeFilePath.trim()) {
      args.push('--scope', config.scopeFilePath.trim());
    }
    if (config.allowHost.trim()) {
      args.push('--allow-host', config.allowHost.trim());
    }
  }

  emitEvent({
    type: 'phase',
    runId,
    phase: 'starting',
    completed: 0,
    total: 100,
    message: config.mode === 'mock-waf' ? 'Starting built-in mock-WAF self-test...' : `Launching Pathfinder against ${config.targetUrl}...`,
  });

  await new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: repoDir,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    activeChild = child;
    let stderrBuf = '';

    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      for (const line of text.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const progressMatch = trimmed.match(/\[?(\d+)\s*\/\s*(\d+)\]?\s*(PASS|MISS|FP|FAIL|ERROR|429)?\s*(.*)/i);
        if (progressMatch) {
          const completed = Number(progressMatch[1]);
          const total = Number(progressMatch[2]);
          emitEvent({
            type: 'phase',
            runId,
            phase: 'running',
            completed,
            total,
            message: trimmed,
          });
        }
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      stderrBuf += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      activeChild = null;
      reject(err);
    });

    child.on('exit', () => {
      activeChild = null;
      if (fs.existsSync(outReport)) {
        resolve();
      } else {
        reject(new Error(stderrBuf.trim() || 'Pathfinder exited before writing a JSON report.'));
      }
    });
  });

  const report = JSON.parse(fs.readFileSync(outReport, 'utf8')) as PathfinderReport;
  fs.unlinkSync(outReport);

  const history = listHistory();
  if (history.length > 0) {
    try {
      const lib = await importPathfinderLib(repoDir);
      report.diff = lib.diffReports(report, history[0]!.report) as RegressionDiff;
    } catch {
      // Leave diff undefined if lib unavailable
    }
  }

  // Stream parsed results so the Live Run view shows exact per-case verdicts
  for (let i = 0; i < report.results.length; i++) {
    const r = report.results[i]!;
    emitEvent({
      type: 'case',
      runId,
      completed: i + 1,
      total: report.results.length,
      item: {
        id: r.id,
        name: r.name,
        category: r.category as TestCategory,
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

  const entry: RunHistoryEntry = {
    id: runId,
    label:
      config.mode === 'mock-waf'
        ? 'Mock WAF Self-Test'
        : config.mode === 'dry-run'
          ? `Dry Run · ${config.targetUrl}`
          : config.targetUrl,
    source: config.mode,
    savedAt: new Date().toISOString(),
    report,
  };
  saveHistoryEntry(entry);

  emitEvent({
    type: 'complete',
    runId,
    phase: 'completed',
    completed: report.summary.totalCases,
    total: report.summary.totalCases,
    entry,
  });

  return entry;
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#0A0D12',
    title: 'Pathfinder — WAF Regression Harness',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    void mainWindow.loadURL(devUrl);
  } else {
    void mainWindow.loadFile(path.resolve(__dirname, '..', 'dist', 'index.html'));
  }

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function registerIpc(): void {
  ipcMain.handle('settings:get', () => loadSettings());
  ipcMain.handle('settings:save', (_e, next: DesktopSettings) => saveSettings(next));
  ipcMain.handle('corpus:load', () => loadCorpusFromRepo());
  ipcMain.handle('dialog:pick-file', async (_e, title: string, filters: Array<{ name: string; extensions: string[] }>) => {
    const result = await dialog.showOpenDialog({
      title,
      properties: ['openFile'],
      filters,
    });
    if (result.canceled || result.filePaths.length === 0) return null;
    return result.filePaths[0] ?? null;
  });
  ipcMain.handle('run:start', (_e, cfg: RunConfig) => runCliProcess(cfg));
  ipcMain.handle('run:cancel', () => {
    if (activeChild && !activeChild.killed) {
      activeChild.kill('SIGTERM');
      activeChild = null;
      return true;
    }
    return false;
  });
  ipcMain.handle('history:list', () => listHistory());
  ipcMain.handle('history:delete', (_e, id: string) => {
    const target = path.join(historyDirPath(), `${path.basename(id)}.json`);
    if (fs.existsSync(target)) fs.unlinkSync(target);
    return listHistory();
  });
  ipcMain.handle('history:clear', () => {
    const dir = historyDirPath();
    if (fs.existsSync(dir)) {
      for (const f of fs.readdirSync(dir)) {
        if (f.endsWith('.json')) fs.unlinkSync(path.join(dir, f));
      }
    }
    return [];
  });
  ipcMain.handle('report:diff', async (_e, current: PathfinderReport, previous: PathfinderReport) => {
    const settings = loadSettings();
    const lib = await importPathfinderLib(path.resolve(settings.pathfinderRepoPath));
    return lib.diffReports(current, previous) as RegressionDiff;
  });
}

void app.whenReady().then(() => {
  registerIpc();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', () => {
  if (activeChild && !activeChild.killed) activeChild.kill('SIGTERM');
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
