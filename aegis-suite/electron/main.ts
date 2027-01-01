import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app, BrowserWindow, ipcMain } from 'electron';
import { AegisProcessAdapter } from './aegis-adapter';
import {
  ALL_PATHFINDER_CATEGORIES,
  type AppSettings,
  type CategoryDelta,
  type PathfinderProgressEvent,
  type PathfinderReport,
  type PathfinderRunConfig,
  type RegressionDiff,
  type ReportHistoryEntry,
} from './types';

const DEFAULT_SETTINGS: AppSettings = {
  demoModeDefault: true,
  aegisRepoPath: '',
  aegisStartCommand: 'node dist/index.js',
  aegisAdminApiUrl: '',
  pathfinderRepoPath: path.resolve(__dirname, '..', '..'),
  aegis: {
    upstreamUrl: 'http://127.0.0.1:4000',
    listenPort: 8080,
    listenHost: '127.0.0.1',
    adminApiUrl: '',
    rateLimit: {
      enabled: true,
      requestsPerMinute: 120,
      burstLimit: 30,
      banThreshold: 5,
      banDurationMinutes: 15,
      trustProxy: true,
    },
    rules: [
      { category: 'sqli', label: 'SQL Injection', enabled: true, action: 'block', description: 'UNION, boolean-blind, stacked queries, and comment evasions' },
      { category: 'xss', label: 'Cross-Site Scripting', enabled: true, action: 'block', description: 'Script tags, event handlers, and SVG/URI payloads' },
      { category: 'path-traversal', label: 'Path Traversal', enabled: true, action: 'block', description: 'Dot-dot-slash and double-encoded traversal sequences' },
      { category: 'command-injection', label: 'Command Injection', enabled: true, action: 'block', description: 'Shell metacharacters, subshells, and chained binaries' },
      { category: 'ssrf', label: 'SSRF', enabled: true, action: 'block', description: 'Loopback, link-local metadata, and private CIDR probes' },
      { category: 'header-injection', label: 'Header Injection', enabled: true, action: 'block', description: 'Malformed framing, duplicate Content-Length, hop-by-hop' },
      { category: 'sensitive-file-probes', label: 'Sensitive File Probes', enabled: true, action: 'block', description: '.env, .git, backups, and config disclosures' },
      { category: 'open-redirect', label: 'Open Redirect', enabled: true, action: 'block', description: 'External host redirects in return/next params' },
      { category: 'crlf-injection', label: 'CRLF Injection', enabled: true, action: 'block', description: 'Response-splitting CR/LF encoded sequences' },
      { category: 'xxe', label: 'XML / XXE', enabled: true, action: 'block', description: 'External entity declarations and DTD references' },
      { category: 'ldap-injection', label: 'LDAP Injection', enabled: true, action: 'block', description: 'Filter breakout parentheses and wildcard injections' },
      { category: 'nosql-injection', label: 'NoSQL Injection', enabled: true, action: 'block', description: 'Mongo-style operator injection ($ne, $gt, $where)' },
      { category: 'ssti', label: 'Template Injection', enabled: true, action: 'block', description: 'Jinja/EJS/Handlebars expression probes' },
    ],
  },
  pathfinderDefaults: {
    targetMode: 'mock-waf',
    targetUrl: 'http://127.0.0.1:8080',
    categories: [...ALL_PATHFINDER_CATEGORIES],
    variations: true,
    retryWithTransforms: true,
    retryBudget: 12,
    analysis: true,
    followUp: true,
    followUpBudget: 15,
    crawl: true,
    useXff: true,
    concurrency: 4,
    rateLimitRps: 0,
    failOnSeverity: 'high',
  },
};

let mainWindow: BrowserWindow | null = null;
let aegisAdapter: AegisProcessAdapter | null = null;
let activePathfinderChild: ChildProcess | null = null;

function userDataPath(...segments: string[]): string {
  return path.join(app.getPath('userData'), ...segments);
}

function settingsFilePath(): string {
  return userDataPath('settings.json');
}

function historyDirPath(): string {
  return userDataPath('history');
}

function loadSettings(): AppSettings {
  try {
    const file = settingsFilePath();
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<AppSettings>;
      return {
        ...DEFAULT_SETTINGS,
        ...parsed,
        aegis: {
          ...DEFAULT_SETTINGS.aegis,
          ...(parsed.aegis ?? {}),
          rateLimit: {
            ...DEFAULT_SETTINGS.aegis.rateLimit,
            ...(parsed.aegis?.rateLimit ?? {}),
          },
          rules: parsed.aegis?.rules ?? DEFAULT_SETTINGS.aegis.rules,
        },
        pathfinderDefaults: {
          ...DEFAULT_SETTINGS.pathfinderDefaults,
          ...(parsed.pathfinderDefaults ?? {}),
        },
      };
    }
  } catch {
    // Fall back to defaults on corrupted file
  }
  return structuredClone(DEFAULT_SETTINGS);
}

function saveSettings(settings: AppSettings): AppSettings {
  fs.mkdirSync(path.dirname(settingsFilePath()), { recursive: true });
  fs.writeFileSync(settingsFilePath(), JSON.stringify(settings, null, 2), 'utf8');
  aegisAdapter?.setPaths(settings.aegisRepoPath, settings.aegisStartCommand);
  return settings;
}

function listReportHistory(): ReportHistoryEntry[] {
  const dir = historyDirPath();
  if (!fs.existsSync(dir)) return [];
  const entries: ReportHistoryEntry[] = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    try {
      const raw = fs.readFileSync(path.join(dir, name), 'utf8');
      entries.push(JSON.parse(raw) as ReportHistoryEntry);
    } catch {
      // Skip invalid entries
    }
  }
  return entries.sort((a, b) => b.savedAt.localeCompare(a.savedAt));
}

function saveReportHistoryEntry(entry: ReportHistoryEntry): void {
  const dir = historyDirPath();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${entry.id}.json`), JSON.stringify(entry, null, 2), 'utf8');
}

function computeDiff(current: PathfinderReport, previous: PathfinderReport): RegressionDiff {
  const prevMissIds = new Set(previous.misses.map((m) => m.id));
  const currMissIds = new Set(current.misses.map((m) => m.id));
  const prevFpIds = new Set(previous.falsePositives.map((f) => f.id));
  const currFpIds = new Set(current.falsePositives.map((f) => f.id));

  const newMisses = current.misses.filter((m) => !prevMissIds.has(m.id));
  const fixedMisses = previous.misses.filter((m) => !currMissIds.has(m.id));
  const newFalsePositives = current.falsePositives.filter((f) => !prevFpIds.has(f.id));
  const fixedFalsePositives = previous.falsePositives.filter((f) => !currFpIds.has(f.id));

  const prevCats = new Map(previous.byCategory.map((c) => [c.category, c]));
  const currCats = new Map(current.byCategory.map((c) => [c.category, c]));
  const allCats = Array.from(new Set([...prevCats.keys(), ...currCats.keys()])).sort();

  const categoryDeltas: CategoryDelta[] = allCats.map((category) => {
    const p = prevCats.get(category);
    const c = currCats.get(category);
    const pRate = p?.blockRate ?? null;
    const cRate = c?.blockRate ?? null;
    return {
      category,
      previousBlockRate: pRate,
      currentBlockRate: cRate,
      delta: pRate !== null && cRate !== null ? Math.round((cRate - pRate) * 100) / 100 : null,
      previousMissed: p?.missed ?? 0,
      currentMissed: c?.missed ?? 0,
      previousFalsePositives: p?.falsePositives ?? 0,
      currentFalsePositives: c?.falsePositives ?? 0,
    };
  });

  const pOverall = previous.summary.blockRate;
  const cOverall = current.summary.blockRate;
  const overallBlockRateDelta =
    pOverall !== null && cOverall !== null ? Math.round((cOverall - pOverall) * 100) / 100 : null;

  return {
    baselineGeneratedAt: previous.generatedAt,
    baselineTarget: previous.target,
    overallBlockRateDelta,
    previousBlockRate: pOverall,
    currentBlockRate: cOverall,
    newMisses,
    fixedMisses,
    newFalsePositives,
    fixedFalsePositives,
    categoryDeltas,
    hasRegression: newMisses.length > 0 || newFalsePositives.length > 0,
  };
}

function sendProgress(event: PathfinderProgressEvent): void {
  mainWindow?.webContents.send('pathfinder:progress', event);
}

async function runPathfinderChild(config: PathfinderRunConfig): Promise<ReportHistoryEntry> {
  const settings = loadSettings();
  const repoDir = path.resolve(settings.pathfinderRepoPath || path.resolve(__dirname, '..', '..'));
  const cliPath = path.join(repoDir, 'dist', 'cli.js');
  if (!fs.existsSync(cliPath)) {
    throw new Error(`Pathfinder CLI not found at ${cliPath}. Run "npm run build" in the Pathfinder repo first.`);
  }

  const runId = `pf-${Date.now()}`;
  const outReport = path.join(os.tmpdir(), `${runId}.json`);
  const args: string[] =
    config.targetMode === 'mock-waf'
      ? ['selftest', '--report-json', outReport]
      : [
          'run',
          '--target',
          config.targetUrl,
          '--report-json',
          outReport,
          '--concurrency',
          String(config.concurrency),
          '--rps',
          String(config.rateLimitRps),
        ];

  if (config.targetMode !== 'mock-waf') {
    if (config.categories.length > 0 && config.categories.length < ALL_PATHFINDER_CATEGORIES.length) {
      args.push('--categories', config.categories.join(','));
    }
    if (config.variations) args.push('--variations');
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
  }

  sendProgress({
    runId,
    phase: 'starting',
    completed: 0,
    total: 100,
    message: `Spawning Pathfinder (${config.targetMode === 'mock-waf' ? 'mock WAF self-test' : config.targetUrl})`,
  });

  await new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: repoDir,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    activePathfinderChild = child;
    let combinedErr = '';

    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      const match = text.match(/(\d+)\s*\/\s*(\d+)/);
      if (match) {
        sendProgress({
          runId,
          phase: 'running',
          completed: Number(match[1]),
          total: Number(match[2]),
          message: text.trim().split('\n').pop() ?? 'Running regression cases...',
        });
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      combinedErr += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      activePathfinderChild = null;
      reject(err);
    });

    child.on('exit', () => {
      activePathfinderChild = null;
      if (fs.existsSync(outReport)) {
        resolve();
      } else {
        reject(new Error(combinedErr.trim() || 'Pathfinder exited without generating a JSON report.'));
      }
    });
  });

  const report = JSON.parse(fs.readFileSync(outReport, 'utf8')) as PathfinderReport;
  fs.unlinkSync(outReport);

  const history = listReportHistory();
  if (history.length > 0) {
    report.diff = computeDiff(report, history[0]!.report);
  }

  const entry: ReportHistoryEntry = {
    id: runId,
    label: config.targetMode === 'mock-waf' ? 'Mock WAF Self-Test' : config.targetUrl,
    source: config.targetMode === 'mock-waf' ? 'mock-waf' : 'live',
    savedAt: new Date().toISOString(),
    report,
  };
  saveReportHistoryEntry(entry);

  sendProgress({
    runId,
    phase: 'completed',
    completed: report.summary.totalCases,
    total: report.summary.totalCases,
    message: `Completed ${report.summary.totalCases} cases`,
  });

  return entry;
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#0b0f17',
    title: 'Aegis Suite',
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
  ipcMain.handle('settings:save', (_e, next: AppSettings) => saveSettings(next));

  ipcMain.handle('aegis:snapshot', () => aegisAdapter?.getSnapshot());
  ipcMain.handle('aegis:start', (_e, cfg) => aegisAdapter?.start(cfg));
  ipcMain.handle('aegis:stop', () => aegisAdapter?.stop());
  ipcMain.handle('aegis:update-config', (_e, cfg) => aegisAdapter?.updateConfig(cfg));
  ipcMain.handle('aegis:unban', (_e, ip: string) => aegisAdapter?.unbanIp(ip));

  ipcMain.handle('pathfinder:run', (_e, cfg: PathfinderRunConfig) => runPathfinderChild(cfg));
  ipcMain.handle('pathfinder:cancel', () => {
    if (activePathfinderChild && !activePathfinderChild.killed) {
      activePathfinderChild.kill('SIGTERM');
      activePathfinderChild = null;
      return true;
    }
    return false;
  });
  ipcMain.handle('history:list', () => listReportHistory());
  ipcMain.handle('history:delete', (_e, id: string) => {
    const target = path.join(historyDirPath(), `${path.basename(id)}.json`);
    if (fs.existsSync(target)) fs.unlinkSync(target);
    return listReportHistory();
  });
  ipcMain.handle('history:clear', () => {
    const dir = historyDirPath();
    if (fs.existsSync(dir)) {
      for (const name of fs.readdirSync(dir)) {
        if (name.endsWith('.json')) fs.unlinkSync(path.join(dir, name));
      }
    }
    return [];
  });
  ipcMain.handle('pathfinder:diff', (_e, current: PathfinderReport, previous: PathfinderReport) =>
    computeDiff(current, previous),
  );
}

void app.whenReady().then(() => {
  const settings = loadSettings();
  aegisAdapter = new AegisProcessAdapter({
    repoPath: settings.aegisRepoPath,
    startCommand: settings.aegisStartCommand,
    initialConfig: settings.aegis,
    onUpdate: (snapshot) => {
      mainWindow?.webContents.send('aegis:snapshot-updated', snapshot);
    },
  });

  registerIpc();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', () => {
  if (activePathfinderChild && !activePathfinderChild.killed) {
    activePathfinderChild.kill('SIGTERM');
  }
  void aegisAdapter?.stop();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
