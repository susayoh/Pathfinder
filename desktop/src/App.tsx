import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  ChainPlan,
  CorpusPayload,
  DesktopSettings,
  LabSessionRecord,
  LiveRunEvent,
  PathfinderEvent,
  RunConfig,
  RunHistoryEntry,
  StreamedCaseItem,
} from '../electron/types';
import { BrainView } from './components/BrainView';
import { ChainPlannerView } from './components/ChainPlannerView';
import { CorpusView } from './components/CorpusView';
import { GraphView } from './components/GraphView';
import { HistoryView } from './components/HistoryView';
import { LabSessionView } from './components/LabSessionView';
import { LiveRunView } from './components/LiveRunView';
import { ResultsView } from './components/ResultsView';
import { SetupView } from './components/SetupView';
import { Sidebar, type ViewId } from './components/Sidebar';
import { chainPlanToGraphEvents } from './lib/chain-helpers';
import {
  cancelActiveRun,
  clearHistoryEntries,
  deleteHistoryEntry,
  diffReports,
  executeRun,
  isElectronRuntime,
  loadCorpus,
  loadHistory,
  loadSettings,
  pickConfigFile,
  saveLocalHistory,
  saveSettings,
} from './lib/client';
import { createFallbackCorpus, DEFAULT_DESKTOP_SETTINGS } from './lib/demo-data';

export function App() {
  const isElectron = useMemo(() => isElectronRuntime(), []);
  const [view, setView] = useState<ViewId>('setup');
  const [settings, setSettings] = useState<DesktopSettings>(DEFAULT_DESKTOP_SETTINGS);
  const [corpus, setCorpus] = useState<CorpusPayload>(() => createFallbackCorpus());
  const [history, setHistory] = useState<RunHistoryEntry[]>([]);
  const [selectedHistoryId, setSelectedHistoryId] = useState('');

  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runStatusMessage, setRunStatusMessage] = useState('Idle — ready to run');
  const [runCompleted, setRunCompleted] = useState(0);
  const [runTotal, setRunTotal] = useState(0);
  const [runStartedAtMs, setRunStartedAtMs] = useState<number | null>(null);
  const [streamItems, setStreamItems] = useState<StreamedCaseItem[]>([]);
  const [graphEvents, setGraphEvents] = useState<PathfinderEvent[]>([]);
  const [workerStatuses, setWorkerStatuses] = useState<
    Record<number, { workerId: number; state: 'busy' | 'idle'; completed: number; currentRoute?: string }>
  >({});
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    void (async () => {
      const [loadedSettings, loadedCorpus, loadedHistory] = await Promise.all([
        loadSettings(),
        loadCorpus(),
        loadHistory(),
      ]);
      setSettings(loadedSettings);
      setCorpus(loadedCorpus);
      setHistory(loadedHistory);
      if (loadedHistory[0]) {
        setSelectedHistoryId(loadedHistory[0].id);
      }
    })();
  }, []);

  const updateConfig = useCallback((nextConfig: RunConfig) => {
    setSettings((prev) => {
      const updated = { ...prev, defaultConfig: nextConfig };
      void saveSettings(updated);
      return updated;
    });
  }, []);

  const updateRepoPath = useCallback((nextRepoPath: string) => {
    setSettings((prev) => {
      const updated = { ...prev, pathfinderRepoPath: nextRepoPath };
      void saveSettings(updated);
      return updated;
    });
  }, []);

  async function handlePickSessionConfig() {
    const picked = await pickConfigFile('Select Session Config', [
      { name: 'YAML / JSON', extensions: ['yaml', 'yml', 'json'] },
    ]);
    if (picked) updateConfig({ ...settings.defaultConfig, sessionConfigPath: picked });
  }

  async function handlePickScopeFile() {
    const picked = await pickConfigFile('Select Ownership Scope File', [
      { name: 'YAML / JSON', extensions: ['yaml', 'yml', 'json'] },
    ]);
    if (picked) updateConfig({ ...settings.defaultConfig, scopeFilePath: picked });
  }

  const handleRunEvent = useCallback((event: LiveRunEvent) => {
    if (event.type === 'phase') {
      if (event.message) setRunStatusMessage(event.message);
      if (typeof event.completed === 'number') setRunCompleted(event.completed);
      if (typeof event.total === 'number') setRunTotal(event.total);
    } else if (event.type === 'case' && event.item) {
      if (typeof event.completed === 'number') setRunCompleted(event.completed);
      if (typeof event.total === 'number') setRunTotal(event.total);
      setRunStatusMessage(`Running case ${event.completed ?? ''}/${event.total ?? ''}: ${event.item.name}`);
      setStreamItems((prev) => [...prev, event.item!]);
    } else if (event.type === 'graph' && event.graphEvent) {
      setGraphEvents((prev) => [...prev, event.graphEvent!]);
      if (event.graphEvent.type === 'worker:status') {
        const ev = event.graphEvent;
        setWorkerStatuses((prev) => ({
          ...prev,
          [ev.workerId]: {
            workerId: ev.workerId,
            state: ev.state,
            completed: ev.completed,
            currentRoute: ev.currentRoute,
          },
        }));
      }
    } else if (event.type === 'complete') {
      setRunStatusMessage(`Completed ${event.total ?? 0} cases`);
      if (typeof event.total === 'number') {
        setRunCompleted(event.total);
        setRunTotal(event.total);
      }
    }
  }, []);

  async function handleStartRun(overrideConfig?: RunConfig) {
    const cfg = overrideConfig ?? settings.defaultConfig;
    setRunError(null);
    setStreamItems([]);
    setGraphEvents([]);
    setWorkerStatuses({});
    setRunCompleted(0);
    setRunTotal(cfg.mode === 'demo' ? 20 : corpus.totalCases);
    setRunStartedAtMs(Date.now());
    setRunStatusMessage('Launching Pathfinder run...');
    setRunning(true);
    setView('live');

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const entry = await executeRun(cfg, handleRunEvent, controller.signal);
      setHistory((prev) => [entry, ...prev.filter((h) => h.id !== entry.id)]);
      setSelectedHistoryId(entry.id);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setRunError(msg);
      setRunStatusMessage(`Run failed: ${msg}`);
    } finally {
      abortRef.current = null;
      setRunning(false);
    }
  }

  async function handleStopRun() {
    abortRef.current?.abort();
    await cancelActiveRun();
    setRunning(false);
    setRunStatusMessage('Run cancelled by user');
  }

  async function handleDeleteHistory(id: string) {
    const next = await deleteHistoryEntry(id);
    setHistory(next);
    if (selectedHistoryId === id) {
      setSelectedHistoryId(next[0]?.id ?? '');
    }
  }

  async function handleClearHistory() {
    const next = await clearHistoryEntries();
    setHistory(next);
    setSelectedHistoryId('');
  }

  const handleComputeDiff = useCallback(
    async (current: RunHistoryEntry, previous: RunHistoryEntry) =>
      diffReports(current.report, previous.report),
    [],
  );

  const handleAttachLabSession = useCallback(
    (session: LabSessionRecord) => {
      setHistory((prev) => {
        const targetId = selectedHistoryId || prev[0]?.id;
        if (!targetId) return prev;
        const next = prev.map((entry) => {
          if (entry.id !== targetId) return entry;
          const existing = entry.report.labSessions ?? [];
          const updated = [session, ...existing.filter((s) => s.id !== session.id)];
          return {
            ...entry,
            report: {
              ...entry.report,
              labSessions: updated,
            },
          };
        });
        saveLocalHistory(next);
        return next;
      });
    },
    [selectedHistoryId],
  );

  const handleAttachChainPlan = useCallback(
    (plan: ChainPlan) => {
      setHistory((prev) => {
        const targetId = selectedHistoryId || prev[0]?.id;
        if (!targetId) return prev;
        const next = prev.map((entry) => {
          if (entry.id !== targetId) return entry;
          const existing = entry.report.chainPlans ?? [];
          const updated = [plan, ...existing.filter((p) => p.id !== plan.id)];
          return {
            ...entry,
            report: {
              ...entry.report,
              chainPlans: updated,
            },
          };
        });
        saveLocalHistory(next);
        return next;
      });
    },
    [selectedHistoryId],
  );

  const handleChainPlanUpdated = useCallback((plan: ChainPlan, host?: string) => {
    const newEvents = chainPlanToGraphEvents(plan, host);
    setGraphEvents((prev) => [
      ...prev.filter((ev) => !(ev.type === 'lab:chain-step' && ev.planId === plan.id)),
      ...newEvents,
    ]);
  }, []);

  const selectedEntry = history.find((h) => h.id === selectedHistoryId) ?? history[0] ?? null;
  const findingsCount = selectedEntry
    ? selectedEntry.report.misses.length + selectedEntry.report.falsePositives.length
    : 0;

  return (
    <div className="flex h-screen overflow-hidden bg-[#0a0a0a] text-neutral-100">
      <Sidebar
        activeView={view}
        onSelect={setView}
        running={running}
        brainEnabled={settings.defaultConfig.brainEnabled}
        labMode={settings.defaultConfig.targetMode === 'lab'}
        corpusCount={corpus.totalCases}
        historyCount={history.length}
        findingsCount={findingsCount}
        isElectron={isElectron}
      />

      <main className={view === 'graph' ? 'flex-1 overflow-hidden px-6 py-6' : 'flex-1 overflow-y-auto px-6 py-6 lg:px-8'}>
        <div className={view === 'graph' ? 'h-full w-full' : 'mx-auto max-w-[1380px]'}>
          {view === 'setup' && (
            <SetupView
              config={settings.defaultConfig}
              corpus={corpus}
              repoPath={settings.pathfinderRepoPath}
              onRepoPathChange={updateRepoPath}
              onConfigChange={updateConfig}
              onPickSessionConfig={() => void handlePickSessionConfig()}
              onPickScopeFile={() => void handlePickScopeFile()}
              onOpenBrainTab={() => setView('brain')}
              onStartRun={() => void handleStartRun()}
              running={running}
              error={runError}
            />
          )}

          {view === 'live' && (
            <LiveRunView
              running={running}
              completed={runCompleted}
              total={runTotal}
              startedAtMs={runStartedAtMs}
              statusMessage={runStatusMessage}
              items={streamItems}
              workerStatuses={Object.values(workerStatuses).sort((a, b) => a.workerId - b.workerId)}
              onStartDemoRun={() => void handleStartRun()}
              onStopRun={() => void handleStopRun()}
              onViewResults={() => setView('results')}
              hasReport={Boolean(selectedEntry)}
            />
          )}

          {view === 'graph' && (
            <GraphView
              liveEvents={graphEvents}
              running={running}
              runStartedAtMs={runStartedAtMs}
              runCompleted={runCompleted}
              runTotal={runTotal}
              history={history}
              selectedHistoryId={selectedHistoryId}
            />
          )}

          {view === 'results' && (
            <ResultsView
              entry={selectedEntry}
              onOpenBrainTab={() => setView('brain')}
              onCorpusPromoted={() => {
                void loadCorpus().then(setCorpus);
              }}
            />
          )}

          {view === 'lab' && (
            <LabSessionView
              config={settings.defaultConfig}
              selectedReport={selectedEntry}
              onAttachToReport={handleAttachLabSession}
              onOpenSetup={() => setView('setup')}
            />
          )}

          {view === 'chain' && (
            <ChainPlannerView
              config={settings.defaultConfig}
              selectedReport={selectedEntry}
              onPlanUpdated={handleChainPlanUpdated}
              onAttachPlanToReport={handleAttachChainPlan}
              onOpenLab={() => setView('lab')}
              onOpenSetup={() => setView('setup')}
            />
          )}

          {view === 'brain' && (
            <BrainView
              config={settings.defaultConfig}
              onConfigChange={updateConfig}
              history={history}
              selectedHistoryId={selectedHistoryId}
            />
          )}

          {view === 'history' && (
            <HistoryView
              history={history}
              selectedId={selectedHistoryId}
              onSelect={setSelectedHistoryId}
              onOpenResults={(id) => {
                setSelectedHistoryId(id);
                setView('results');
              }}
              onDelete={(id) => void handleDeleteHistory(id)}
              onClearAll={() => void handleClearHistory()}
              onComputeDiff={handleComputeDiff}
            />
          )}

          {view === 'corpus' && <CorpusView corpus={corpus} />}
        </div>
      </main>
    </div>
  );
}
