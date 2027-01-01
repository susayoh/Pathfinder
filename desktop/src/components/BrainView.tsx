import { useMemo, useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, Loader2, Plug, Plus, Trash2, XCircle } from 'lucide-react';
import type {
  BrainConnectionTestResult,
  BrainDroppedRecord,
  BrainExpertConfig,
  BrainExpertRole,
  BrainProposalRecord,
  BrainRoutingConfig,
  RunConfig,
  RunHistoryEntry,
  SeverityLevel,
} from '../../electron/types';
import { BRAIN_PRESETS, findBrainPreset } from '../lib/brain-presets';
import { testBrainConnection } from '../lib/client';
import { formatDateTime } from '../lib/helpers';

interface BrainViewProps {
  config: RunConfig;
  onConfigChange: (next: RunConfig) => void;
  history: RunHistoryEntry[];
  selectedHistoryId: string;
}

const SEV_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-red-400',
  high: 'text-orange-400',
  medium: 'text-amber-400',
  low: 'text-neutral-400',
};

const STATUS_LABEL: Record<BrainConnectionTestResult['status'], string> = {
  ok: 'Connected',
  'model-missing': 'Model not installed',
  'auth-error': 'Authentication failed',
  unreachable: 'Unreachable',
  error: 'Connection error',
};

export function BrainView({
  config,
  onConfigChange,
  history,
  selectedHistoryId,
}: BrainViewProps) {
  const activePreset = findBrainPreset(config.brainProvider);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<BrainConnectionTestResult | null>(null);
  const [installedModels, setInstalledModels] = useState<string[]>([]);
  const [manualModelEntry, setManualModelEntry] = useState(false);
  const [copiedPull, setCopiedPull] = useState(false);
  const [expertTesting, setExpertTesting] = useState<Record<number, boolean>>({});
  const [expertResults, setExpertResults] = useState<Record<number, BrainConnectionTestResult>>({});

  const experts: BrainExpertConfig[] = config.brainExperts ?? [];
  const routing: BrainRoutingConfig = config.brainRouting ?? {};

  function updateExperts(nextExperts: BrainExpertConfig[], nextRouting?: BrainRoutingConfig) {
    const validNames = new Set(nextExperts.map((e) => e.name));
    const currentRouting = nextRouting ?? routing;
    const prunedRouting: BrainRoutingConfig = {
      ...(currentRouting.routineProposals && validNames.has(currentRouting.routineProposals)
        ? { routineProposals: currentRouting.routineProposals }
        : {}),
      ...(currentRouting.deepAnalysis && validNames.has(currentRouting.deepAnalysis)
        ? { deepAnalysis: currentRouting.deepAnalysis }
        : {}),
      ...(currentRouting.criticalSecondOpinion && validNames.has(currentRouting.criticalSecondOpinion)
        ? { criticalSecondOpinion: currentRouting.criticalSecondOpinion }
        : {}),
    };
    onConfigChange({
      ...config,
      brainExperts: nextExperts,
      brainRouting: prunedRouting,
    });
  }

  function handleAddExpert() {
    const baseIdx = experts.length + 1;
    const defaultRole: BrainExpertRole =
      experts.length === 0 ? 'fast' : experts.length === 1 ? 'strong' : 'cloud';
    const preset = findBrainPreset(config.brainProvider);
    const used = new Set(experts.map((e) => e.name));
    let name = `${defaultRole}-${baseIdx}`;
    let suffix = baseIdx;
    while (used.has(name)) {
      suffix += 1;
      name = `${defaultRole}-${suffix}`;
    }
    const nextExpert: BrainExpertConfig = {
      name,
      role: defaultRole,
      preset: preset.id,
      model: config.brainModel || preset.defaultModel || 'qwen2.5:7b',
      baseUrl: config.brainBaseUrl || undefined,
      budget: Math.max(5, Math.floor(config.brainBudget / Math.max(1, experts.length + 1))),
    };
    updateExperts([...experts, nextExpert]);
  }

  function handleUpdateExpert(index: number, patch: Partial<BrainExpertConfig>) {
    const prevName = experts[index]?.name;
    const nextExperts = experts.map((ex, i) => (i === index ? { ...ex, ...patch } : ex));
    if (patch.name && prevName && patch.name !== prevName) {
      const renamedRouting: BrainRoutingConfig = {
        routineProposals:
          routing.routineProposals === prevName ? patch.name : routing.routineProposals,
        deepAnalysis: routing.deepAnalysis === prevName ? patch.name : routing.deepAnalysis,
        criticalSecondOpinion:
          routing.criticalSecondOpinion === prevName ? patch.name : routing.criticalSecondOpinion,
      };
      updateExperts(nextExperts, renamedRouting);
      return;
    }
    updateExperts(nextExperts);
  }

  function handleRemoveExpert(index: number) {
    const nextExperts = experts.filter((_, i) => i !== index);
    setExpertResults((prev) => {
      const next: Record<number, BrainConnectionTestResult> = {};
      Object.entries(prev).forEach(([k, v]) => {
        const idx = Number(k);
        if (idx < index) next[idx] = v;
        else if (idx > index) next[idx - 1] = v;
      });
      return next;
    });
    updateExperts(nextExperts);
  }

  async function handleTestExpert(index: number) {
    const ex = experts[index];
    if (!ex) return;
    setExpertTesting((prev) => ({ ...prev, [index]: true }));
    try {
      const res = await testBrainConnection({
        provider: ex.preset,
        model: ex.model,
        baseUrl: ex.baseUrl,
      });
      setExpertResults((prev) => ({ ...prev, [index]: res }));
    } finally {
      setExpertTesting((prev) => ({ ...prev, [index]: false }));
    }
  }

  const runsWithBrain = useMemo(
    () => history.filter((h) => Boolean(h.report.brainSummary)),
    [history],
  );

  const defaultRunId = useMemo(() => {
    const selected = runsWithBrain.find((h) => h.id === selectedHistoryId);
    return selected?.id ?? runsWithBrain[0]?.id ?? '';
  }, [runsWithBrain, selectedHistoryId]);

  const [inspectedRunId, setInspectedRunId] = useState<string>(defaultRunId);
  const activeRun =
    runsWithBrain.find((h) => h.id === inspectedRunId) ??
    runsWithBrain.find((h) => h.id === defaultRunId) ??
    runsWithBrain[0] ??
    null;
  const summary = activeRun?.report.brainSummary ?? null;

  const groupedRounds = useMemo(() => {
    if (!summary) return [];
    const map = new Map<
      number,
      { round: number; records: BrainProposalRecord[]; dropped: BrainDroppedRecord[] }
    >();
    for (const r of summary.records) {
      const bucket = map.get(r.round) ?? { round: r.round, records: [], dropped: [] };
      bucket.records.push(r);
      map.set(r.round, bucket);
    }
    for (const d of summary.dropped) {
      const bucket = map.get(d.round) ?? { round: d.round, records: [], dropped: [] };
      bucket.dropped.push(d);
      map.set(d.round, bucket);
    }
    return [...map.values()].sort((a, b) => a.round - b.round);
  }, [summary]);

  async function handleTestConnection() {
    setTesting(true);
    setCopiedPull(false);
    try {
      const res = await testBrainConnection({
        provider: config.brainProvider,
        model: config.brainModel,
        baseUrl: config.brainBaseUrl,
      });
      setTestResult(res);
      if (res.installedModels && res.installedModels.length > 0 && res.provider === 'ollama') {
        setInstalledModels(res.installedModels);
        setManualModelEntry(false);
      } else if (res.provider === 'ollama' && !res.ok && res.status !== 'model-missing') {
        setInstalledModels([]);
        setManualModelEntry(true);
      }
    } finally {
      setTesting(false);
    }
  }

  async function copyPullCommand(cmd: string) {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedPull(true);
      setTimeout(() => setCopiedPull(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  }

  const showModelDropdown =
    activePreset.isOllama && installedModels.length > 0 && !manualModelEntry;

  const modelNotInDropdown =
    Boolean(config.brainModel.trim()) &&
    installedModels.length > 0 &&
    activePreset.isOllama &&
    !installedModels.some(
      (m) =>
        m.toLowerCase() === config.brainModel.trim().toLowerCase() ||
        (!config.brainModel.includes(':') &&
          m.toLowerCase() === `${config.brainModel.trim().toLowerCase()}:latest`),
    );

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Brain</h1>
          <p className="mt-1 text-[13px] text-neutral-400">
            Configure optional post-run reasoning over redacted findings, verify provider connectivity, and review proposal logs.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-[12px] text-neutral-400">
            {config.brainEnabled ? 'Enabled for runs' : 'Disabled (default)'}
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={config.brainEnabled}
            aria-label="Toggle LLM Brain Mode"
            onClick={() => onConfigChange({ ...config, brainEnabled: !config.brainEnabled })}
            className={`relative h-5 w-9 shrink-0 rounded-full border transition-colors ${
              config.brainEnabled
                ? 'border-neutral-300 bg-neutral-200/25'
                : 'border-[#333333] bg-[#1a1a1a]'
            }`}
          >
            <span
              className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                config.brainEnabled ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
              }`}
            />
          </button>
        </div>
      </header>

      {/* Provider Configuration & Connection Testing */}
      <section className="rounded-lg border border-[#242424] bg-[#121212] p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[15px] font-semibold text-neutral-100">Provider &amp; Connection</h2>
            <p className="mt-0.5 text-[12px] text-neutral-500">
              Settings persist locally and are applied whenever Brain Mode is toggled on.
            </p>
          </div>

          <button
            type="button"
            onClick={() => void handleTestConnection()}
            disabled={testing}
            className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-neutral-100 px-4 py-2 text-[13px] font-semibold text-[#0a0a0a] transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            {testing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Plug className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {testing ? 'Testing...' : 'Test Connection'}
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
          <label className="block space-y-1.5 md:col-span-4">
            <span className="text-[12px] font-medium text-neutral-300">Provider / Preset</span>
            <select
              aria-label="Brain provider"
              value={config.brainProvider}
              onChange={(e) => {
                const nextPreset = findBrainPreset(e.target.value);
                setTestResult(null);
                setInstalledModels([]);
                setManualModelEntry(false);
                onConfigChange({
                  ...config,
                  brainProvider: e.target.value,
                  brainModel: nextPreset.defaultModel || config.brainModel,
                  brainBaseUrl: '',
                });
              }}
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            >
              {BRAIN_PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>

          <label className="block space-y-1.5 md:col-span-4">
            <span className="text-[12px] font-medium text-neutral-300">Endpoint</span>
            <input
              type="text"
              aria-label="Brain endpoint"
              value={config.brainBaseUrl}
              onChange={(e) => onConfigChange({ ...config, brainBaseUrl: e.target.value })}
              placeholder={activePreset.defaultUrl || 'https://api.example.com/v1'}
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          <div className="space-y-1.5 md:col-span-4">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="brain-model-field" className="text-[12px] font-medium text-neutral-300">
                Model ID
              </label>
              {activePreset.isOllama && installedModels.length > 0 && (
                <button
                  type="button"
                  onClick={() => setManualModelEntry((v) => !v)}
                  className="text-[11px] text-neutral-400 underline-offset-2 hover:text-neutral-200 hover:underline"
                >
                  {manualModelEntry ? 'Choose installed' : 'Custom model'}
                </button>
              )}
            </div>

            {showModelDropdown ? (
              <select
                id="brain-model-field"
                aria-label="Brain model"
                value={installedModels.includes(config.brainModel) ? config.brainModel : '__custom__'}
                onChange={(e) => {
                  if (e.target.value === '__custom__') {
                    setManualModelEntry(true);
                    return;
                  }
                  onConfigChange({ ...config, brainModel: e.target.value });
                }}
                className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
              >
                {!installedModels.includes(config.brainModel) && config.brainModel.trim() && (
                  <option value="__custom__">{config.brainModel} (not installed)</option>
                )}
                {installedModels.map((modelName) => (
                  <option key={modelName} value={modelName}>
                    {modelName}
                  </option>
                ))}
              </select>
            ) : (
              <input
                id="brain-model-field"
                type="text"
                aria-label="Brain model"
                value={config.brainModel}
                onChange={(e) => onConfigChange({ ...config, brainModel: e.target.value })}
                placeholder={activePreset.defaultModel || 'model-id'}
                className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
              />
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-12 sm:items-end">
          <label className="block space-y-1.5 sm:col-span-2">
            <span className="text-[12px] font-medium text-neutral-300">Budget</span>
            <input
              type="number"
              aria-label="Brain budget"
              min={1}
              max={200}
              value={config.brainBudget}
              onChange={(e) =>
                onConfigChange({
                  ...config,
                  brainBudget: Math.max(1, Number(e.target.value) || 30),
                })
              }
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5 sm:col-span-2">
            <span className="text-[12px] font-medium text-neutral-300">Rounds</span>
            <input
              type="number"
              aria-label="Brain rounds"
              min={1}
              max={10}
              value={config.brainRounds}
              onChange={(e) =>
                onConfigChange({
                  ...config,
                  brainRounds: Math.max(1, Number(e.target.value) || 1),
                })
              }
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          <div className="flex items-center justify-between gap-4 pb-2 sm:col-span-8">
            <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] text-neutral-300">
              <input
                type="checkbox"
                checked={config.brainAllowDestructive}
                onChange={(e) =>
                  onConfigChange({ ...config, brainAllowDestructive: e.target.checked })
                }
                className="h-3.5 w-3.5 accent-neutral-200"
              />
              Allow destructive methods (PUT / PATCH / DELETE)
            </label>

            <span className="font-mono text-[11px] text-neutral-500">
              {activePreset.envHint} · keys never displayed or stored
            </span>
          </div>
        </div>

        {/* Inline connection status feedback */}
        {testResult && (
          <div
            role="status"
            aria-live="polite"
            className={`rounded-md border px-4 py-3 text-[13px] ${
              testResult.ok
                ? 'border-emerald-500/35 bg-emerald-500/[0.06] text-emerald-200'
                : testResult.status === 'model-missing'
                  ? 'border-amber-500/40 bg-amber-500/[0.07] text-amber-200'
                  : 'border-red-500/40 bg-red-500/[0.07] text-red-200'
            }`}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                {testResult.ok ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : testResult.status === 'model-missing' ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                )}
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 font-medium">
                    <span>{STATUS_LABEL[testResult.status]}</span>
                    <span className="font-mono text-[11px] tabular-nums opacity-75">
                      {testResult.latencyMs}ms · {testResult.model}
                    </span>
                  </div>
                  <div className="text-[12px] opacity-90">{testResult.message}</div>
                  {testResult.pullCommand && (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      <code className="rounded border border-amber-500/30 bg-[#0a0a0a] px-2.5 py-1 font-mono text-[12px] text-amber-100">
                        {testResult.pullCommand}
                      </code>
                      <button
                        type="button"
                        onClick={() => void copyPullCommand(testResult.pullCommand!)}
                        className="inline-flex items-center gap-1 rounded border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-500"
                      >
                        {copiedPull ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" aria-hidden="true" />
                            Copy command
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>
              </div>

              <span className="font-mono text-[11px] text-neutral-400">
                {testResult.endpoint}
              </span>
            </div>
          </div>
        )}

        {!testResult && modelNotInDropdown && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/[0.06] px-4 py-2.5 text-[12px] text-amber-200">
            <span>
              Model <code className="font-mono">{config.brainModel}</code> is not in the detected Ollama tags list.
            </span>
            <code className="font-mono text-amber-100">ollama pull {config.brainModel}</code>
          </div>
        )}
      </section>

      {/* Multi-Model Experts & Routing (Mixture of Experts) */}
      <section className="rounded-lg border border-[#242424] bg-[#121212] p-5 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <h2 className="text-[15px] font-semibold text-neutral-100">Experts &amp; Routing</h2>
            <p className="mt-0.5 text-[12px] text-neutral-500">
              Optionally define multiple named experts to route routine proposals, deep finding analysis, and critical second opinions across models. Leave empty to use the single provider above.
            </p>
          </div>
          <button
            type="button"
            onClick={handleAddExpert}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3.5 py-2 text-[12px] font-medium text-neutral-200 transition-colors hover:border-neutral-500"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            Add Expert
          </button>
        </div>

        {experts.length === 0 ? (
          <div className="rounded-md border border-dashed border-[#2a2a2a] bg-[#0a0a0a] px-4 py-6 text-center text-[12px] text-neutral-500">
            No named experts configured — Pathfinder uses the single default provider above for all tasks.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="space-y-3">
              {experts.map((expert, idx) => {
                const exPreset = findBrainPreset(expert.preset);
                const exTesting = Boolean(expertTesting[idx]);
                const exResult = expertResults[idx];
                return (
                  <div
                    key={idx}
                    className="rounded-md border border-[#242424] bg-[#0a0a0a] p-4 space-y-3"
                  >
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-12 md:items-end">
                      <label className="block space-y-1 md:col-span-2">
                        <span className="text-[11px] font-medium text-neutral-400">Name</span>
                        <input
                          type="text"
                          aria-label={`Expert ${idx + 1} name`}
                          value={expert.name}
                          onChange={(e) =>
                            handleUpdateExpert(idx, {
                              name: e.target.value.replace(/[^a-zA-Z0-9._-]/g, ''),
                            })
                          }
                          placeholder="fast-local"
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                        />
                      </label>

                      <label className="block space-y-1 md:col-span-2">
                        <span className="text-[11px] font-medium text-neutral-400">Role</span>
                        <select
                          aria-label={`Expert ${idx + 1} role`}
                          value={expert.role}
                          onChange={(e) =>
                            handleUpdateExpert(idx, { role: e.target.value as BrainExpertRole })
                          }
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                        >
                          <option value="fast">fast</option>
                          <option value="strong">strong</option>
                          <option value="cloud">cloud</option>
                          <option value="general">general</option>
                        </select>
                      </label>

                      <label className="block space-y-1 md:col-span-2">
                        <span className="text-[11px] font-medium text-neutral-400">Provider</span>
                        <select
                          aria-label={`Expert ${idx + 1} provider`}
                          value={expert.preset}
                          onChange={(e) => {
                            const nextPreset = findBrainPreset(e.target.value);
                            setExpertResults((prev) => {
                              const copy = { ...prev };
                              delete copy[idx];
                              return copy;
                            });
                            handleUpdateExpert(idx, {
                              preset: e.target.value,
                              model: nextPreset.defaultModel || expert.model,
                              baseUrl: undefined,
                            });
                          }}
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                        >
                          {BRAIN_PRESETS.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.label}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label className="block space-y-1 md:col-span-2">
                        <span className="text-[11px] font-medium text-neutral-400">Model</span>
                        <input
                          type="text"
                          aria-label={`Expert ${idx + 1} model`}
                          value={expert.model}
                          onChange={(e) => handleUpdateExpert(idx, { model: e.target.value })}
                          placeholder={exPreset.defaultModel || 'model-id'}
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                        />
                      </label>

                      <label className="block space-y-1 md:col-span-2">
                        <span className="text-[11px] font-medium text-neutral-400">Endpoint (optional)</span>
                        <input
                          type="text"
                          aria-label={`Expert ${idx + 1} endpoint`}
                          value={expert.baseUrl ?? ''}
                          onChange={(e) =>
                            handleUpdateExpert(idx, {
                              baseUrl: e.target.value.trim() || undefined,
                            })
                          }
                          placeholder="Default"
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[12px] text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                        />
                      </label>

                      <label className="block space-y-1 md:col-span-1">
                        <span className="text-[11px] font-medium text-neutral-400">Budget</span>
                        <input
                          type="number"
                          aria-label={`Expert ${idx + 1} budget`}
                          min={0}
                          max={200}
                          value={expert.budget}
                          onChange={(e) =>
                            handleUpdateExpert(idx, {
                              budget: Math.max(0, Number(e.target.value) || 0),
                            })
                          }
                          className="w-full rounded-md border border-[#2a2a2a] bg-[#121212] px-2 py-1.5 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                        />
                      </label>

                      <div className="flex items-center justify-end gap-1.5 md:col-span-1">
                        <button
                          type="button"
                          onClick={() => void handleTestExpert(idx)}
                          disabled={exTesting}
                          title="Test expert connection"
                          aria-label={`Test connection for ${expert.name || `expert ${idx + 1}`}`}
                          className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-[#2a2a2a] bg-[#121212] text-neutral-300 hover:border-neutral-500 hover:text-neutral-100 disabled:opacity-50"
                        >
                          {exTesting ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <Plug className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleRemoveExpert(idx)}
                          title="Remove expert"
                          aria-label={`Remove ${expert.name || `expert ${idx + 1}`}`}
                          className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-[#2a2a2a] bg-[#121212] text-neutral-400 hover:border-red-500/40 hover:text-red-300"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono text-neutral-500">
                        {exPreset.envHint} · credentials read from environment only
                      </span>
                      {exResult && (
                        <span
                          role="status"
                          className={`inline-flex items-center gap-1.5 font-mono ${
                            exResult.ok
                              ? 'text-emerald-400'
                              : exResult.status === 'model-missing'
                                ? 'text-amber-400'
                                : 'text-red-400'
                          }`}
                        >
                          {exResult.ok ? (
                            <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          ) : exResult.status === 'model-missing' ? (
                            <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          ) : (
                            <XCircle className="h-3 w-3" aria-hidden="true" />
                          )}
                          {STATUS_LABEL[exResult.status]} ({exResult.latencyMs}ms) — {exResult.message}
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Task Routing Rules */}
            <div className="grid grid-cols-1 gap-3 border-t border-[#242424] pt-4 md:grid-cols-3">
              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">Routine proposals</span>
                <select
                  aria-label="Route routine proposals"
                  value={routing.routineProposals ?? ''}
                  onChange={(e) =>
                    onConfigChange({
                      ...config,
                      brainRouting: {
                        ...routing,
                        routineProposals: e.target.value || undefined,
                      },
                    })
                  }
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1.5 text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                >
                  <option value="">Auto (fast → general → first)</option>
                  {experts.map((ex) => (
                    <option key={ex.name} value={ex.name}>
                      {ex.name} ({ex.role})
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">Deep finding analysis</span>
                <select
                  aria-label="Route deep finding analysis"
                  value={routing.deepAnalysis ?? ''}
                  onChange={(e) =>
                    onConfigChange({
                      ...config,
                      brainRouting: {
                        ...routing,
                        deepAnalysis: e.target.value || undefined,
                      },
                    })
                  }
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1.5 text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                >
                  <option value="">Auto (strong → cloud → first)</option>
                  {experts.map((ex) => (
                    <option key={ex.name} value={ex.name}>
                      {ex.name} ({ex.role})
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">Critical second opinion</span>
                <select
                  aria-label="Route critical second opinion"
                  value={routing.criticalSecondOpinion ?? ''}
                  onChange={(e) =>
                    onConfigChange({
                      ...config,
                      brainRouting: {
                        ...routing,
                        criticalSecondOpinion: e.target.value || undefined,
                      },
                    })
                  }
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1.5 text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                >
                  <option value="">Auto (optional cloud expert)</option>
                  {experts.map((ex) => (
                    <option key={ex.name} value={ex.name}>
                      {ex.name} ({ex.role})
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </div>
        )}
      </section>

      {/* Proposals Log */}
      <section className="rounded-lg border border-[#242424] bg-[#121212]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] px-5 py-4">
          <div>
            <h2 className="text-[15px] font-semibold text-neutral-100">Proposals Log</h2>
            <p className="mt-0.5 text-[12px] text-neutral-500">
              Past brain rounds showing model rationale, executed vs dropped checks, safety-rail reasons, and findings produced.
            </p>
          </div>

          {runsWithBrain.length > 0 && (
            <label className="flex items-center gap-2 text-[12px] text-neutral-400">
              <span>Run:</span>
              <select
                aria-label="Select run with brain proposals"
                value={activeRun?.id ?? ''}
                onChange={(e) => setInspectedRunId(e.target.value)}
                className="rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1.5 font-mono text-[11px] text-neutral-200 focus:border-neutral-400 focus:outline-none"
              >
                {runsWithBrain.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.label} ({r.report.brainSummary?.proposalsExecuted ?? 0} run · {r.report.brainSummary?.proposalsDropped ?? 0} dropped)
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        <div className="p-5">
          {!summary || !activeRun ? (
            <div className="py-12 text-center text-[13px] text-neutral-500">
              No Brain rounds recorded yet. Enable Brain Mode above, verify your provider connection, and run Pathfinder to populate this log.
            </div>
          ) : (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-4 font-mono text-[11px] tabular-nums text-neutral-400">
                <div>
                  <span className="text-neutral-200">
                    {summary.preset ?? summary.provider} / {summary.model}
                  </span>
                  <span className="mx-2 text-neutral-600">·</span>
                  <span>{summary.endpoint}</span>
                  <span className="mx-2 text-neutral-600">·</span>
                  <span>{formatDateTime(activeRun.savedAt)}</span>
                </div>
                <div className="flex flex-wrap items-center gap-4">
                  <span>
                    status:{' '}
                    <strong className={summary.status === 'completed' ? 'text-emerald-400' : 'text-amber-400'}>
                      {summary.status}
                    </strong>
                  </span>
                  <span>rounds {summary.roundsCompleted}/{summary.roundsConfigured}</span>
                  <span>executed {summary.proposalsExecuted}/{summary.budget}</span>
                  <span>dropped {summary.proposalsDropped}</span>
                  <span className={summary.findingsProduced > 0 ? 'text-red-400' : 'text-neutral-400'}>
                    findings {summary.findingsProduced}
                  </span>
                  <span>retries {summary.malformedRetries}</span>
                </div>
              </div>

              {summary.error && (
                <div className="rounded-md border border-amber-500/35 bg-amber-500/[0.07] px-3.5 py-2.5 text-[12px] text-amber-200">
                  {summary.error}
                </div>
              )}

              {summary.experts && summary.experts.length > 0 && (
                <div className="overflow-x-auto rounded-md border border-[#242424] bg-[#0a0a0a]">
                  <table className="w-full border-collapse text-left font-mono text-[11px]">
                    <thead className="border-b border-[#242424] bg-[#0f0f0f] text-[10px] uppercase tracking-wider text-neutral-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">Expert</th>
                        <th className="px-3 py-2 font-medium">Role</th>
                        <th className="px-3 py-2 font-medium">Model</th>
                        <th className="px-3 py-2 text-right font-medium">Budget</th>
                        <th className="px-3 py-2 text-right font-medium">Executed</th>
                        <th className="px-3 py-2 text-right font-medium">Dropped</th>
                        <th className="px-3 py-2 text-right font-medium">Findings</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1f1f1f]">
                      {summary.experts.map((ex) => (
                        <tr key={ex.name} className="hover:bg-[#141414]">
                          <td className="px-3 py-2 text-neutral-200">{ex.name}</td>
                          <td className="px-3 py-2 text-neutral-400">{ex.role}</td>
                          <td className="px-3 py-2 text-neutral-300">
                            {ex.preset ?? ex.provider} / {ex.model}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums text-neutral-300">
                            {ex.budgetUsed}/{ex.budgetAllocated}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums text-neutral-300">
                            {ex.proposalsExecuted}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums text-neutral-500">
                            {ex.proposalsDropped}
                          </td>
                          <td
                            className={`px-3 py-2 text-right tabular-nums ${
                              ex.findingsProduced > 0 ? 'text-red-400' : 'text-neutral-500'
                            }`}
                          >
                            {ex.findingsProduced}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {groupedRounds.length === 0 ? (
                <div className="py-8 text-center text-[13px] text-neutral-500">
                  This Brain run produced no proposals.
                </div>
              ) : (
                <div className="space-y-6">
                  {groupedRounds.map((group) => (
                    <div key={group.round} className="space-y-3">
                      <div className="flex items-center justify-between text-[13px]">
                        <h3 className="font-semibold text-neutral-100">
                          Round {group.round}
                        </h3>
                        <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                          {group.records.length} executed · {group.dropped.length} dropped
                        </span>
                      </div>

                      {group.records.length > 0 && (
                        <div className="overflow-x-auto rounded-md border border-[#242424] bg-[#0a0a0a]">
                          <table className="w-full border-collapse text-left text-[12px]">
                            <thead className="border-b border-[#242424] bg-[#0f0f0f] font-mono text-[10px] uppercase tracking-wider text-neutral-500">
                              <tr>
                                <th className="px-3.5 py-2.5 font-medium">ID / Category</th>
                                <th className="px-3 py-2.5 font-medium">Request</th>
                                <th className="px-3 py-2.5 font-medium">Verdict</th>
                                <th className="px-3 py-2.5 font-medium">Model Rationale &amp; Signal</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#1f1f1f]">
                              {group.records.map((rec) => {
                                const isMiss = rec.failureKind === 'miss';
                                const isFp = rec.failureKind === 'false-positive';
                                return (
                                  <tr key={rec.id} className="align-top hover:bg-[#141414]">
                                    <td className="whitespace-nowrap px-3.5 py-3 font-mono text-[11px]">
                                      <div className="text-neutral-200">{rec.id}</div>
                                      <div className="mt-0.5 text-neutral-500">{rec.category}</div>
                                      {rec.expertName && (
                                        <div className="mt-0.5 text-[10px] text-neutral-400">
                                          {rec.expertName}
                                          {rec.taskType ? ` · ${rec.taskType}` : ''}
                                        </div>
                                      )}
                                    </td>
                                    <td className="max-w-[280px] break-all px-3 py-3 font-mono text-[11px] text-neutral-300">
                                      <span className="mr-1.5 text-neutral-500">{rec.method}</span>
                                      {rec.path}
                                    </td>
                                    <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px]">
                                      <div
                                        className={
                                          isMiss
                                            ? 'font-semibold text-red-400'
                                            : isFp
                                              ? 'font-semibold text-amber-400'
                                              : rec.passed
                                                ? 'text-emerald-400'
                                                : 'text-neutral-300'
                                        }
                                      >
                                        {isMiss
                                          ? 'finding · miss'
                                          : isFp
                                            ? 'finding · false pos'
                                            : `${rec.actualOutcome} · pass`}
                                      </div>
                                      <div className="mt-0.5 tabular-nums text-neutral-500">
                                        HTTP {rec.statusCode ?? '—'}
                                        {rec.severityLevel && (
                                          <>
                                            {' · '}
                                            <span className={SEV_COLOR[rec.severityLevel]}>
                                              {rec.severityLevel}
                                            </span>
                                          </>
                                        )}
                                      </div>
                                    </td>
                                    <td className="max-w-[380px] px-3 py-3">
                                      <div className="text-[12px] leading-relaxed text-neutral-200">
                                        {rec.rationale}
                                      </div>
                                      <div className="mt-1 font-mono text-[11px] text-neutral-500">
                                        Expected: {rec.expectedSignal}
                                      </div>
                                      {rec.errorSignatures && rec.errorSignatures.length > 0 && (
                                        <div className="mt-1 font-mono text-[11px] text-red-300">
                                          Signature: {rec.errorSignatures.join(', ')}
                                        </div>
                                      )}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {group.dropped.length > 0 && (
                        <div className="space-y-2 pt-1">
                          <div className="text-[11px] font-medium text-neutral-400">
                            Dropped by safety rails ({group.dropped.length})
                          </div>
                          <div className="divide-y divide-[#1f1f1f] rounded-md border border-[#242424] bg-[#0a0a0a]">
                            {group.dropped.map((d, idx) => (
                              <div
                                key={`${d.round}-${d.method}-${d.path}-${idx}`}
                                className="flex flex-wrap items-start justify-between gap-3 px-3.5 py-2.5 text-[12px]"
                              >
                                <div className="min-w-0">
                                  <div className="font-mono text-[11px] text-neutral-400 line-through">
                                    {d.method} {d.path}
                                  </div>
                                  <div className="mt-0.5 text-[11px] text-neutral-500">
                                    {d.reason}
                                    {d.expertName && (
                                      <span className="ml-2 font-mono text-neutral-400">
                                        [{d.expertName}{d.taskType ? ` · ${d.taskType}` : ''}]
                                      </span>
                                    )}
                                  </div>
                                </div>
                                <span className="shrink-0 font-mono text-[11px] text-amber-400">
                                  {d.reasonCode}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
