import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { app, BrowserWindow, dialog, ipcMain } from 'electron';
import {
  ALL_CATEGORIES,
  type BrainConnectionTestRequest,
  type BrainConnectionTestResult,
  type ChainPlan,
  type ChainProposeRequest,
  type CorpusPayload,
  type DesktopSettings,
  type LabSessionEvent,
  type LabSessionStartRequest,
  type LiveRunEvent,
  type PathfinderEvent,
  type PathfinderReport,
  type RegressionDiff,
  type RunConfig,
  type RunHistoryEntry,
  type TestCategory,
} from './types';

function defaultRepoPath(): string {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'pathfinder');
  }
  return path.resolve(__dirname, '..', '..');
}

const DEFAULT_SETTINGS: DesktopSettings = {
  pathfinderRepoPath: defaultRepoPath(),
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
    targetMode: 'local',
    authorizationConfirmed: false,
    authorizationTicket: '',
    scopeFilePath: '',
    allowHost: '',
    reconEnabled: false,
    reconPorts: 'top-1000',
    reconServiceChecks: true,
    brainEnabled: false,
    brainProvider: 'ollama',
    brainModel: 'qwen2.5:7b',
    brainBaseUrl: '',
    brainBudget: 30,
    brainRounds: 1,
    brainAllowDestructive: false,
  },
};

let mainWindow: BrowserWindow | null = null;
let activeChild: ChildProcess | null = null;
let labManagerInstance: any = null;
const chainPlannerInstances = new Map<string, any>();

async function getLabManager(): Promise<any> {
  if (labManagerInstance) return labManagerInstance;
  const settings = loadSettings();
  const lib = await importPathfinderLib(resolveEngineDir(settings));
  const manager = new lib.LabSessionManager();
  manager.on('session', (payload: LabSessionEvent) => {
    mainWindow?.webContents.send('lab:event', payload);
  });
  labManagerInstance = manager;
  return manager;
}

function userDataPath(...segments: string[]): string {
  return path.join(app.getPath('userData'), ...segments);
}

function settingsFilePath(): string {
  return userDataPath('settings.json');
}

function historyDirPath(): string {
  return userDataPath('history');
}

function resolveEngineDir(settings?: DesktopSettings): string {
  const s = settings ?? loadSettings();
  const bundled = app.isPackaged ? path.join(process.resourcesPath, 'pathfinder') : undefined;
  const candidate = s.pathfinderRepoPath ? path.resolve(s.pathfinderRepoPath) : defaultRepoPath();
  if (fs.existsSync(path.join(candidate, 'dist', 'cli.js'))) {
    return candidate;
  }
  if (bundled && fs.existsSync(path.join(bundled, 'dist', 'cli.js'))) {
    return bundled;
  }
  return bundled ?? candidate;
}

function loadSettings(): DesktopSettings {
  try {
    const file = settingsFilePath();
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<DesktopSettings>;
      return {
        pathfinderRepoPath: parsed.pathfinderRepoPath || defaultRepoPath(),
        defaultConfig: {
          ...DEFAULT_SETTINGS.defaultConfig,
          ...(parsed.defaultConfig ?? {}),
        },
      };
    }
  } catch {
    // Fall back to defaults
  }
  return structuredClone({
    ...DEFAULT_SETTINGS,
    pathfinderRepoPath: defaultRepoPath(),
  });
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
  const repoDir = resolveEngineDir(settings);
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
  const repoDir = resolveEngineDir(settings);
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
    const targetMode = config.targetMode || 'local';
    args.push('--mode', targetMode);
    if (config.sessionConfigPath.trim()) {
      args.push('--session-config', config.sessionConfigPath.trim());
    }
    if (config.scopeFilePath.trim()) {
      args.push('--scope', config.scopeFilePath.trim());
    } else if (targetMode === 'lab' || targetMode === 'owned') {
      if (!config.authorizationConfirmed) {
        throw new Error(`Authorization confirmation is required before running in "${targetMode}" mode.`);
      }
      args.push('--confirm-authorized');
      if (config.authorizationTicket.trim()) {
        args.push('--ticket', config.authorizationTicket.trim());
      }
    }
    if (config.allowHost.trim()) {
      args.push('--allow-host', config.allowHost.trim());
    }
    if (config.brainEnabled) {
      args.push('--brain');
      if (config.brainProvider.trim()) {
        args.push('--brain-provider', config.brainProvider.trim());
      }
      if (config.brainModel.trim()) {
        args.push('--brain-model', config.brainModel.trim());
      }
      if (config.brainBaseUrl.trim()) {
        args.push('--brain-url', config.brainBaseUrl.trim());
      }
      if (config.brainBudget > 0) {
        args.push('--brain-budget', String(config.brainBudget));
      }
      if (config.brainRounds > 0) {
        args.push('--brain-rounds', String(config.brainRounds));
      }
      if (config.brainAllowDestructive) {
        args.push('--brain-allow-destructive');
      }
    }
    if (config.reconEnabled) {
      args.push('--recon', '--recon-ports', config.reconPorts || 'top-1000');
      if (!config.reconServiceChecks) {
        args.push('--no-recon-checks');
      }
    }
    args.push('--events');
  }

  emitEvent({
    type: 'phase',
    runId,
    phase: 'starting',
    completed: 0,
    total: 100,
    message: config.mode === 'mock-waf' ? 'Starting built-in mock-WAF self-test...' : `Launching Pathfinder against ${config.targetUrl}...`,
  });

  let sawLiveCases = false;

  await new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, ...args], {
      cwd: repoDir,
      env: {
        ...process.env,
        ELECTRON_RUN_AS_NODE: '1',
        PATHFINDER_STATE_DIR: userDataPath('scopes'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    activeChild = child;
    let stdoutBuf = '';
    let stderrBuf = '';

    const handleStdoutLine = (rawLine: string): void => {
      const trimmed = rawLine.trim();
      if (!trimmed) return;

      if (trimmed.startsWith('{')) {
        try {
          const parsed = JSON.parse(trimmed) as Partial<PathfinderEvent>;
          if (parsed && typeof parsed.type === 'string' && typeof parsed.ts === 'string') {
            const ev = parsed as PathfinderEvent;
            emitEvent({ type: 'graph', runId, graphEvent: ev });
            if (ev.type === 'case:result' && ev.actualOutcome !== 'skipped') {
              sawLiveCases = true;
              emitEvent({
                type: 'case',
                runId,
                completed: ev.completed,
                total: ev.total,
                item: {
                  id: ev.id,
                  name: ev.name,
                  category: ev.category,
                  variationLabel: ev.variationLabel,
                  expectedVerdict: ev.expectedVerdict,
                  actualOutcome: ev.actualOutcome,
                  passed: ev.passed,
                  failureKind: ev.failureKind,
                  statusCode: ev.statusCode,
                  latencyMs: ev.latencyMs,
                },
              });
            } else if (ev.type === 'route:discovered' && ev.source === 'crawl') {
              emitEvent({
                type: 'phase',
                runId,
                phase: 'crawling',
                message: `Discovered route ${ev.method} ${ev.path}`,
              });
            } else if (ev.type === 'followup:start') {
              emitEvent({
                type: 'phase',
                runId,
                phase: 'followup',
                message: `Follow-up check: ${ev.ruleLabel}`,
              });
            }
            return;
          }
        } catch {
          // Fall through to plain-text progress parsing
        }
      }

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
    };

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        handleStdoutLine(line);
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
      if (stdoutBuf.trim()) {
        handleStdoutLine(stdoutBuf);
        stdoutBuf = '';
      }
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

  // Fallback replay for modes without --events (e.g., mock-waf selftest)
  if (!sawLiveCases) {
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

function resolveWindowIcon(): string | undefined {
  const iconName = process.platform === 'win32' ? 'icon.ico' : 'icon.png';
  const candidate = path.resolve(__dirname, '..', 'build', iconName);
  return fs.existsSync(candidate) ? candidate : undefined;
}

function createWindow(): void {
  const icon = resolveWindowIcon();
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#0A0A0A',
    title: `Pathfinder v${app.getVersion()} — WAF Regression Harness`,
    ...(icon ? { icon } : {}),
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
    const lib = await importPathfinderLib(resolveEngineDir(settings));
    return lib.diffReports(current, previous) as RegressionDiff;
  });
  ipcMain.handle('brain:test', async (_e, req: BrainConnectionTestRequest): Promise<BrainConnectionTestResult> => {
    const settings = loadSettings();
    const lib = await importPathfinderLib(resolveEngineDir(settings));
    try {
      const cfg = lib.resolveBrainConfig({
        preset: req.provider || 'ollama',
        model: req.model?.trim() || undefined,
        baseUrl: req.baseUrl?.trim() || undefined,
      });
      return (await lib.testBrainConnection(cfg)) as BrainConnectionTestResult;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: 'error',
        provider: req.provider || 'ollama',
        model: req.model || '',
        endpoint: req.baseUrl || '',
        latencyMs: 0,
        message,
        requiresApiKey: false,
        apiKeyPresent: false,
      };
    }
  });
  ipcMain.handle('lab:list', async () => {
    const manager = await getLabManager();
    return manager.listSessions();
  });
  ipcMain.handle('lab:get', async (_e, id: string) => {
    const manager = await getLabManager();
    return manager.getSession(id);
  });
  ipcMain.handle('lab:start', async (_e, req: LabSessionStartRequest) => {
    const manager = await getLabManager();
    return manager.startSession(req);
  });
  ipcMain.handle('lab:send', async (_e, id: string, command: string) => {
    const manager = await getLabManager();
    return manager.sendCommand(id, command);
  });
  ipcMain.handle('lab:audit', async (_e, id: string) => {
    const manager = await getLabManager();
    return manager.runHostAudit(id);
  });
  ipcMain.handle('lab:objectives', async (_e, id: string, files: string[]) => {
    const manager = await getLabManager();
    return manager.runObjectiveCheck(id, files);
  });
  ipcMain.handle('lab:kill', async (_e, id: string) => {
    const manager = await getLabManager();
    return manager.killSession(id, 'kill-switch');
  });
  ipcMain.handle('chain:list', async () => {
    const seen = new Map<string, ChainPlan>();
    for (const planner of new Set(chainPlannerInstances.values())) {
      for (const plan of planner.listPlans() as ChainPlan[]) {
        seen.set(plan.id, plan);
      }
    }
    return [...seen.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  });
  ipcMain.handle('chain:propose', async (_e, req: ChainProposeRequest) => {
    const manager = await getLabManager();
    const repoDir = resolveEngineDir();
    const lib = await importPathfinderLib(repoDir);
    const brainCfg = lib.resolveBrainConfig({
      preset: req.brain?.provider || 'ollama',
      model: req.brain?.model?.trim() || undefined,
      baseUrl: req.brain?.baseUrl?.trim() || undefined,
    });
    const apiKey = lib.resolveBrainApiKey(brainCfg);
    const planner = new lib.LabChainPlanner(manager, async (prompt: string) =>
      lib.callBrainProvider(brainCfg, [{ role: 'user', content: prompt }], { apiKey }),
    );
    const plan = await planner.proposePlan(req.sessionId, req.context, { budget: req.budget });
    chainPlannerInstances.set(plan.id, planner);
    return plan as ChainPlan;
  });
  ipcMain.handle('chain:approve', (_e, planId: string, stepId: string) => {
    const planner = chainPlannerInstances.get(planId);
    if (!planner) throw new Error(`Chain plan "${planId}" not found.`);
    return planner.approveStep(planId, stepId) as ChainPlan;
  });
  ipcMain.handle('chain:reject', (_e, planId: string, stepId: string) => {
    const planner = chainPlannerInstances.get(planId);
    if (!planner) throw new Error(`Chain plan "${planId}" not found.`);
    return planner.rejectStep(planId, stepId) as ChainPlan;
  });
  ipcMain.handle('chain:execute', async (_e, planId: string, stepId: string) => {
    const planner = chainPlannerInstances.get(planId);
    if (!planner) throw new Error(`Chain plan "${planId}" not found.`);
    return (await planner.executeStep(planId, stepId)) as ChainPlan;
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
  if (labManagerInstance) labManagerInstance.shutdownAll();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
