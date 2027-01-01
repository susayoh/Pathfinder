import { useEffect, useMemo, useState } from 'react';
import type {
  AegisConfig,
  AegisSnapshot,
  AppSettings,
  PathfinderProgressEvent,
  PathfinderRunConfig,
  ReportHistoryEntry,
} from '../electron/types';
import { AegisView } from './components/AegisView';
import { PathfinderView } from './components/PathfinderView';
import { SettingsView } from './components/SettingsView';
import { Sidebar, type NavSection } from './components/Sidebar';
import {
  checkBridgeHealth,
  clearReportHistory,
  createAegisController,
  deleteReportHistory,
  detectRuntimeMode,
  loadReportHistory,
  loadSettings,
  runPathfinderScan,
  saveSettings,
} from './lib/client';
import { createDemoAegisSnapshot, DEFAULT_APP_SETTINGS } from './lib/demo-data';

export function App() {
  const runtimeMode = useMemo(() => detectRuntimeMode(), []);
  const [section, setSection] = useState<NavSection>('aegis');
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_APP_SETTINGS);
  const [aegis, setAegis] = useState<AegisSnapshot>(() => createDemoAegisSnapshot());
  const [demoPaused, setDemoPaused] = useState(false);
  const [bridgeOnline, setBridgeOnline] = useState(false);

  const [pfConfig, setPfConfig] = useState<PathfinderRunConfig>(DEFAULT_APP_SETTINGS.pathfinderDefaults);
  const [pfRunning, setPfRunning] = useState(false);
  const [pfProgress, setPfProgress] = useState<PathfinderProgressEvent | null>(null);
  const [pfError, setPfError] = useState<string | null>(null);
  const [history, setHistory] = useState<ReportHistoryEntry[]>([]);
  const [selectedHistoryId, setSelectedHistoryId] = useState('');

  const controller = useMemo(() => createAegisController(settings.aegis), [settings.aegis]);

  useEffect(() => {
    void (async () => {
      const [loadedSettings, loadedHistory, health] = await Promise.all([
        loadSettings(),
        loadReportHistory(),
        checkBridgeHealth(),
      ]);
      setSettings(loadedSettings);
      setPfConfig(loadedSettings.pathfinderDefaults);
      setHistory(loadedHistory);
      if (loadedHistory[0]) setSelectedHistoryId(loadedHistory[0].id);
      setBridgeOnline(health.ok && health.pathfinderReady);

      if (window.aegisSuite) {
        const snap = await window.aegisSuite.getAegisSnapshot();
        if (snap && (snap.running || !loadedSettings.demoModeDefault)) {
          setAegis(snap);
        } else {
          setAegis(createDemoAegisSnapshot(loadedSettings.aegis));
        }
      } else {
        setAegis(createDemoAegisSnapshot(loadedSettings.aegis));
      }
    })();
  }, []);

  useEffect(() => {
    if (!window.aegisSuite) return;
    return window.aegisSuite.onAegisSnapshot((next) => {
      setAegis(next);
    });
  }, []);

  // Gentle live Demo Mode ticker so the UI stays visibly alive when no live proxy is running
  useEffect(() => {
    if (!aegis.running || aegis.mode !== 'demo' || demoPaused) return;
    const timer = setInterval(() => {
      setAegis((prev) => (prev.running && prev.mode === 'demo' ? controller.tickDemo(prev) : prev));
    }, 2400);
    return () => clearInterval(timer);
  }, [aegis.running, aegis.mode, demoPaused, controller]);

  async function handleStartAegis(partial: Partial<AegisConfig>) {
    const next = await controller.start(partial);
    setAegis(next);
  }

  async function handleStopAegis() {
    const next = await controller.stop(aegis);
    setAegis(next);
  }

  async function handleUpdateAegisConfig(partial: Partial<AegisConfig>) {
    const next = await controller.updateConfig(aegis, partial);
    setAegis(next);
    const updatedSettings = { ...settings, aegis: next.config };
    setSettings(updatedSettings);
    void saveSettings(updatedSettings);
  }

  async function handleUnban(ip: string) {
    const next = await controller.unban(aegis, ip);
    setAegis(next);
  }

  async function handleRunPathfinder() {
    setPfError(null);
    setPfRunning(true);
    try {
      const entry = await runPathfinderScan(pfConfig, setPfProgress);
      setHistory((prev) => [entry, ...prev.filter((item) => item.id !== entry.id)]);
      setSelectedHistoryId(entry.id);
    } catch (err) {
      setPfError(err instanceof Error ? err.message : String(err));
    } finally {
      setPfRunning(false);
    }
  }

  async function handleDeleteHistory(id: string) {
    const next = await deleteReportHistory(id);
    setHistory(next);
    if (selectedHistoryId === id) {
      setSelectedHistoryId(next[0]?.id ?? '');
    }
  }

  async function handleSaveSettings(next: AppSettings) {
    const saved = await saveSettings(next);
    setSettings(saved);
    setPfConfig(saved.pathfinderDefaults);
  }

  async function handleClearHistory() {
    const next = await clearReportHistory();
    setHistory(next);
    setSelectedHistoryId('');
  }

  return (
    <div className="flex h-screen overflow-hidden bg-[#0B0F17] text-slate-100">
      <Sidebar
        activeSection={section}
        onSelectSection={setSection}
        runtimeMode={runtimeMode}
        aegisRunning={aegis.running}
        aegisMode={aegis.mode}
        pathfinderRunning={pfRunning}
        bridgeOnline={bridgeOnline}
      />

      <main className="flex-1 overflow-y-auto px-6 py-6 lg:px-8">
        <div className="mx-auto max-w-[1400px]">
          {section === 'aegis' && (
            <AegisView
              snapshot={aegis}
              isDemoPaused={demoPaused}
              onToggleDemoPause={() => setDemoPaused((p) => !p)}
              onStart={(cfg) => void handleStartAegis(cfg)}
              onStop={() => void handleStopAegis()}
              onUpdateConfig={(cfg) => void handleUpdateAegisConfig(cfg)}
              onUnban={(ip) => void handleUnban(ip)}
              onClearLogs={() => setAegis((prev) => ({ ...prev, logs: [] }))}
            />
          )}

          {section === 'pathfinder' && (
            <PathfinderView
              config={pfConfig}
              onConfigChange={(next) => {
                setPfConfig(next);
                const updatedSettings = { ...settings, pathfinderDefaults: next };
                setSettings(updatedSettings);
                void saveSettings(updatedSettings);
              }}
              running={pfRunning}
              progress={pfProgress}
              error={pfError}
              history={history}
              selectedHistoryId={selectedHistoryId}
              onSelectHistory={setSelectedHistoryId}
              onRunScan={() => void handleRunPathfinder()}
              onDeleteHistory={(id) => void handleDeleteHistory(id)}
            />
          )}

          {section === 'settings' && (
            <SettingsView
              settings={settings}
              onSave={handleSaveSettings}
              onClearHistory={handleClearHistory}
            />
          )}
        </div>
      </main>
    </div>
  );
}
