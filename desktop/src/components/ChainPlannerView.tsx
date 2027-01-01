import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FilePlus2,
  ListChecks,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  XCircle,
} from 'lucide-react';
import type {
  ChainContext,
  ChainPlan,
  ChainStep,
  ChainStepRisk,
  ChainStepStatus,
  LabSessionRecord,
  RunConfig,
  RunHistoryEntry,
} from '../../electron/types';
import {
  buildChainContextFromReport,
  triggerFileDownload,
} from '../lib/chain-helpers';
import {
  approveChainStep,
  executeChainStep,
  listChainPlans,
  listLabSessions,
  proposeChainPlan,
  rejectChainStep,
  subscribeLabSession,
} from '../lib/client';

interface ChainPlannerViewProps {
  config: RunConfig;
  selectedReport: RunHistoryEntry | null;
  onPlanUpdated: (plan: ChainPlan, host?: string) => void;
  onAttachPlanToReport: (plan: ChainPlan) => void;
  onOpenLab: () => void;
  onOpenSetup: () => void;
}

interface BrainOption {
  id: string;
  label: string;
  provider: string;
  model: string;
  baseUrl?: string;
}

const STEP_STATUS_STYLE: Record<ChainStepStatus, string> = {
  proposed: 'border-[#3a3a3a] bg-[#1a1a1a] text-neutral-200',
  approved: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  executed: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  rejected: 'border-[#2e2e2e] bg-[#141414] text-neutral-400 line-through',
  failed: 'border-red-500/40 bg-red-500/10 text-red-300',
  skipped: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
};

const RISK_STYLE: Record<ChainStepRisk, string> = {
  'read-only': 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
  'state-changing': 'border-amber-500/40 bg-amber-500/10 text-amber-300',
};

export function ChainPlannerView({
  config,
  selectedReport,
  onPlanUpdated,
  onAttachPlanToReport,
  onOpenLab,
  onOpenSetup,
}: ChainPlannerViewProps) {
  const [sessions, setSessions] = useState<LabSessionRecord[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [plans, setPlans] = useState<ChainPlan[]>([]);
  const [activePlanId, setActivePlanId] = useState('');
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [attachedNotice, setAttachedNotice] = useState<string | null>(null);

  const [objective, setObjective] = useState('read user flag');
  const [budget, setBudget] = useState(20);
  const [findingsSummary, setFindingsSummary] = useState('');
  const [reconSummary, setReconSummary] = useState('');
  const [hostAuditSummary, setHostAuditSummary] = useState('');
  const [priorStepOutputs, setPriorStepOutputs] = useState('');
  const [contextInitializedFor, setContextInitializedFor] = useState<string>('');

  const brainOptions = useMemo<BrainOption[]>(() => {
    const opts: BrainOption[] = [];
    for (const expert of config.brainExperts ?? []) {
      opts.push({
        id: `expert:${expert.name}`,
        label: `${expert.name} (${expert.role} · ${expert.preset}/${expert.model})`,
        provider: expert.preset,
        model: expert.model,
        baseUrl: expert.baseUrl || undefined,
      });
    }
    const defaultProvider = config.brainProvider || 'ollama';
    const defaultModel = config.brainModel || 'qwen2.5:7b';
    opts.push({
      id: 'default',
      label: `Default (${defaultProvider}/${defaultModel})`,
      provider: defaultProvider,
      model: defaultModel,
      baseUrl: config.brainBaseUrl || undefined,
    });
    return opts;
  }, [config.brainBaseUrl, config.brainExperts, config.brainModel, config.brainProvider]);

  const [selectedBrainId, setSelectedBrainId] = useState<string>('');

  useEffect(() => {
    if (!selectedBrainId && brainOptions[0]) {
      setSelectedBrainId(brainOptions[0].id);
    } else if (selectedBrainId && !brainOptions.some((o) => o.id === selectedBrainId)) {
      setSelectedBrainId(brainOptions[0]?.id ?? 'default');
    }
  }, [brainOptions, selectedBrainId]);

  const connectedSessions = useMemo(
    () => sessions.filter((s) => s.status === 'connected'),
    [sessions],
  );

  const activeSession = useMemo(
    () =>
      connectedSessions.find((s) => s.id === selectedSessionId) ??
      connectedSessions[0] ??
      null,
    [connectedSessions, selectedSessionId],
  );

  const activePlan = useMemo(
    () => plans.find((p) => p.id === activePlanId) ?? plans[0] ?? null,
    [activePlanId, plans],
  );

  const selectedBrain = useMemo(
    () => brainOptions.find((o) => o.id === selectedBrainId) ?? brainOptions[0],
    [brainOptions, selectedBrainId],
  );

  const refreshData = useCallback(async () => {
    setLoading(true);
    try {
      const [loadedSessions, loadedPlans] = await Promise.all([
        listLabSessions(),
        listChainPlans(),
      ]);
      setSessions(loadedSessions);
      setPlans(loadedPlans);
      setSelectedSessionId((prev) => {
        if (prev && loadedSessions.some((s) => s.id === prev && s.status === 'connected')) {
          return prev;
        }
        return loadedSessions.find((s) => s.status === 'connected')?.id ?? '';
      });
      setActivePlanId((prev) => {
        if (prev && loadedPlans.some((p) => p.id === prev)) return prev;
        return loadedPlans[0]?.id ?? '';
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  // Keep selected live session status & hostAudit fresh via SSE/IPC
  useEffect(() => {
    if (!activeSession?.id) return;
    const unsubscribe = subscribeLabSession(activeSession.id, (ev) => {
      setSessions((prev) => {
        const exists = prev.some((s) => s.id === ev.session.id);
        return exists
          ? prev.map((s) => (s.id === ev.session.id ? ev.session : s))
          : [ev.session, ...prev];
      });
    });
    return unsubscribe;
  }, [activeSession?.id]);

  const fillContextFromLatest = useCallback(
    (force = false) => {
      if (!activeSession) return;
      const key = `${activeSession.id}:${selectedReport?.id ?? 'none'}:${activeSession.hostAudit?.id ?? 'noaudit'}`;
      if (!force && contextInitializedFor === key) return;
      const ctx = buildChainContextFromReport(
        selectedReport?.report ?? null,
        activeSession,
        objective,
        activePlan,
      );
      setFindingsSummary(ctx.findingsSummary ?? '');
      setReconSummary(ctx.reconSummary ?? '');
      setHostAuditSummary(ctx.hostAuditSummary ?? '');
      setPriorStepOutputs(ctx.priorStepOutputs ?? '');
      setContextInitializedFor(key);
    },
    [activePlan, activeSession, contextInitializedFor, objective, selectedReport],
  );

  useEffect(() => {
    if (activeSession) {
      fillContextFromLatest(false);
    }
  }, [activeSession, fillContextFromLatest]);

  function upsertPlan(updated: ChainPlan) {
    setPlans((prev) => {
      const rest = prev.filter((p) => p.id !== updated.id);
      return [updated, ...rest];
    });
    setActivePlanId(updated.id);
    const sessionHost = sessions.find((s) => s.id === updated.sessionId)?.scopedHost;
    onPlanUpdated(updated, sessionHost);
  }

  async function handleProposePlan() {
    if (!activeSession) return;
    const trimmedObj = objective.trim();
    if (!trimmedObj) {
      setError('Enter an objective before proposing a plan.');
      return;
    }
    setError(null);
    setBusyAction('propose');
    try {
      const context: ChainContext = {
        objective: trimmedObj,
        findingsSummary: findingsSummary.trim() || undefined,
        reconSummary: reconSummary.trim() || undefined,
        hostAuditSummary: hostAuditSummary.trim() || undefined,
        priorStepOutputs: priorStepOutputs.trim() || undefined,
      };
      const clampedBudget = Math.max(1, Math.min(50, Math.round(Number(budget) || 20)));
      const created = await proposeChainPlan({
        sessionId: activeSession.id,
        context,
        budget: clampedBudget,
        brain: selectedBrain
          ? {
              provider: selectedBrain.provider,
              model: selectedBrain.model,
              baseUrl: selectedBrain.baseUrl,
            }
          : undefined,
      });
      upsertPlan(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleStepAction(
    plan: ChainPlan,
    step: ChainStep,
    action: 'approve' | 'reject' | 'execute',
  ) {
    setError(null);
    setBusyAction(`${action}:${step.id}`);
    try {
      let updated: ChainPlan;
      if (action === 'approve') {
        updated = await approveChainStep(plan.id, step.id);
      } else if (action === 'reject') {
        updated = await rejectChainStep(plan.id, step.id);
      } else {
        updated = await executeChainStep(plan.id, step.id);
      }
      upsertPlan(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      // Refresh plans so any guard-triggered status update (e.g. rejected/skipped/failed) reflects immediately
      const refreshed = await listChainPlans().catch(() => null);
      if (refreshed) {
        setPlans(refreshed);
        const match = refreshed.find((p) => p.id === plan.id);
        if (match) {
          const sessionHost = sessions.find((s) => s.id === match.sessionId)?.scopedHost;
          onPlanUpdated(match, sessionHost);
        }
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCopyCommand(step: ChainStep) {
    try {
      await navigator.clipboard.writeText(step.command);
      setCopiedKey(step.id);
      setTimeout(() => setCopiedKey((prev) => (prev === step.id ? null : prev)), 1400);
    } catch {
      // Ignore clipboard failures
    }
  }

  function handleAttach(plan: ChainPlan) {
    onAttachPlanToReport(plan);
    setAttachedNotice(`Attached plan ${plan.id.slice(0, 8)} to report`);
    setTimeout(() => setAttachedNotice(null), 2600);
  }

  function handleExportPlan(plan: ChainPlan) {
    triggerFileDownload(
      `chain-plan-${plan.id.slice(0, 8)}.json`,
      JSON.stringify(plan, null, 2),
      'application/json',
    );
  }

  const unavailabilityReason = useMemo(() => {
    if (config.targetMode !== 'lab') {
      return 'Target mode is not set to Lab / CTF. Switch Run Setup to Lab / CTF mode and establish a connected Lab Session first.';
    }
    if (sessions.length === 0) {
      return 'No Lab Session has been started yet. Open Lab Session, connect to your scoped lab target (or accept a single incoming connection), and return here.';
    }
    const latest = sessions[0]!;
    if (latest.status === 'listening') {
      return `Lab Session ${latest.id} is still listening for a connection from ${latest.scopedHost} on port ${latest.boundPort ?? latest.port}. Once connected, the Chain Planner will unlock.`;
    }
    if (latest.status === 'connecting') {
      return `Lab Session ${latest.id} is currently connecting to ${latest.scopedHost}:${latest.port}. Wait for the connected state to unlock the Chain Planner.`;
    }
    return `No active connected Lab Session found (latest session ${latest.id} is ${latest.status}). Start and connect a new Lab Session to propose and execute steps.`;
  }, [config.targetMode, sessions]);

  const budgetPct = activePlan
    ? Math.min(100, Math.round((activePlan.executedCount / Math.max(1, activePlan.budget)) * 100))
    : 0;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">
              Chain Planner
            </h1>
            <span className="inline-flex items-center gap-1.5 rounded border border-[#2e2e2e] bg-[#141414] px-2 py-0.5 font-mono text-[11px] text-neutral-300">
              <ListChecks className="h-3 w-3 text-neutral-400" aria-hidden="true" />
              lab-mode only
            </span>
          </div>
          <p className="mt-1 text-[13px] text-neutral-400">
            Propose an ordered next-steps plan from findings, recon, and host audit data. Every step requires explicit approval before running through the connected Lab Session.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void refreshData()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#121212] px-3 py-1.5 text-[12px] text-neutral-200 hover:border-neutral-500 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          Refresh
        </button>
      </header>

      {error && (
        <div
          role="alert"
          className="flex items-start justify-between gap-3 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-3 text-[12px] text-red-200"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-[11px] text-red-300 underline hover:text-red-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {!loading && connectedSessions.length === 0 ? (
        <section
          data-testid="chain-planner-unavailable"
          className="rounded-lg border border-[#242424] bg-[#121212] p-8"
        >
          <div className="flex max-w-[640px] items-start gap-4">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-[#2e2e2e] bg-[#181818] text-neutral-400">
              <Lock className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="space-y-3">
              <div>
                <h2 className="text-[16px] font-semibold text-neutral-100">
                  Chain Planner Unavailable
                </h2>
                <p className="mt-1 text-[13px] leading-relaxed text-neutral-400">
                  {unavailabilityReason}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={onOpenLab}
                  className="inline-flex items-center gap-1.5 rounded-md border border-neutral-100 bg-neutral-100 px-3.5 py-2 text-[12px] font-medium text-[#0a0a0a] hover:bg-neutral-200"
                >
                  Open Lab Session
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={onOpenSetup}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#0a0a0a] px-3.5 py-2 text-[12px] font-medium text-neutral-200 hover:border-neutral-500"
                >
                  Open Run Setup
                </button>
              </div>
            </div>
          </div>
        </section>
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          {/* Left column: Objective & Context */}
          <section className="space-y-4 rounded-lg border border-[#242424] bg-[#121212] p-5 xl:col-span-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#242424] pb-3">
              <h2 className="text-[14px] font-semibold text-neutral-100">Proposal Context</h2>
              <button
                type="button"
                onClick={() => fillContextFromLatest(true)}
                className="inline-flex items-center gap-1 rounded border border-[#2e2e2e] bg-[#0a0a0a] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-500"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                Refresh from Latest
              </button>
            </div>

            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block space-y-1">
                  <span className="text-[11px] font-medium text-neutral-400">Connected Lab Session</span>
                  <select
                    value={activeSession?.id ?? ''}
                    onChange={(e) => setSelectedSessionId(e.target.value)}
                    className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                  >
                    {connectedSessions.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id} · {s.scopedHost}:{s.boundPort ?? s.port}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="text-[11px] font-medium text-neutral-400">Plan Budget (max 50)</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    value={budget}
                    onChange={(e) => setBudget(Number(e.target.value))}
                    className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">Brain Expert / Provider</span>
                <select
                  value={selectedBrainId}
                  onChange={(e) => setSelectedBrainId(e.target.value)}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                >
                  {brainOptions.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">Objective</span>
                <input
                  type="text"
                  value={objective}
                  onChange={(e) => setObjective(e.target.value)}
                  placeholder="read user flag"
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 text-[13px] text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">
                  Findings Summary (editable)
                </span>
                <textarea
                  rows={3}
                  value={findingsSummary}
                  onChange={(e) => setFindingsSummary(e.target.value)}
                  placeholder="Auto-filled from latest run findings when available"
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[11px] leading-relaxed text-neutral-200 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">
                  Recon Summary (editable)
                </span>
                <textarea
                  rows={3}
                  value={reconSummary}
                  onChange={(e) => setReconSummary(e.target.value)}
                  placeholder="Auto-filled from latest recon report when available"
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[11px] leading-relaxed text-neutral-200 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">
                  Host Audit Summary (editable)
                </span>
                <textarea
                  rows={3}
                  value={hostAuditSummary}
                  onChange={(e) => setHostAuditSummary(e.target.value)}
                  placeholder="Auto-filled from active session host audit when available"
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[11px] leading-relaxed text-neutral-200 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">
                  Prior Step Outputs (optional)
                </span>
                <textarea
                  rows={2}
                  value={priorStepOutputs}
                  onChange={(e) => setPriorStepOutputs(e.target.value)}
                  placeholder="Previous executed step outputs to inform the next proposal"
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-2 font-mono text-[11px] leading-relaxed text-neutral-200 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </label>

              <button
                type="button"
                onClick={() => void handleProposePlan()}
                disabled={busyAction === 'propose' || !activeSession}
                className="inline-flex w-full items-center justify-center gap-2 rounded-md border border-neutral-100 bg-neutral-100 px-4 py-2.5 text-[13px] font-medium text-[#0a0a0a] transition-colors hover:bg-neutral-200 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4" aria-hidden="true" />
                {busyAction === 'propose' ? 'Proposing plan...' : 'Propose plan'}
              </button>
            </div>

            {plans.length > 1 && (
              <div className="space-y-2 border-t border-[#242424] pt-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-neutral-500">
                  Recorded Chain Plans ({plans.length})
                </div>
                <div className="max-h-48 space-y-1.5 overflow-y-auto">
                  {plans.map((p) => {
                    const selected = p.id === activePlan?.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => setActivePlanId(p.id)}
                        className={`flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left text-[12px] transition-colors ${
                          selected
                            ? 'border-[#404040] bg-[#1c1c1c] text-neutral-100'
                            : 'border-[#242424] bg-[#0a0a0a] text-neutral-400 hover:border-[#333333] hover:text-neutral-200'
                        }`}
                      >
                        <span className="truncate font-medium">{p.objective}</span>
                        <span className="shrink-0 font-mono text-[11px] tabular-nums text-neutral-500">
                          {p.executedCount}/{p.budget}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          {/* Right column: Active Plan & Step Cards */}
          <section className="space-y-4 xl:col-span-7">
            {!activePlan ? (
              <div className="flex min-h-[360px] flex-col items-center justify-center rounded-lg border border-dashed border-[#2a2a2a] bg-[#0e0e0e] p-10 text-center">
                <ListChecks className="h-7 w-7 text-neutral-600" aria-hidden="true" />
                <div className="mt-3 text-[14px] font-medium text-neutral-300">
                  No plan proposed yet
                </div>
                <p className="mt-1 max-w-md text-[12px] text-neutral-500">
                  Review the auto-filled context on the left, enter your lab objective, and click{' '}
                  <strong className="text-neutral-300">Propose plan</strong>. Proposed steps will appear here for manual review and approval.
                </p>
              </div>
            ) : (
              <>
                {/* Plan Header + Budget Bar */}
                <div className="rounded-lg border border-[#242424] bg-[#121212] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-neutral-500">
                        <span>plan {activePlan.id.slice(0, 8)}</span>
                        <span>·</span>
                        <span>session {activePlan.sessionId}</span>
                        <span>·</span>
                        <span>{activePlan.steps.length} steps</span>
                      </div>
                      <h2 className="mt-1 break-words text-[18px] font-semibold text-neutral-100">
                        {activePlan.objective}
                      </h2>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleAttach(activePlan)}
                        disabled={!selectedReport}
                        title={selectedReport ? 'Include this plan in the active report' : 'Select or run a report first'}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#0a0a0a] px-3 py-1.5 text-[12px] text-neutral-200 hover:border-neutral-500 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Attach to Report
                      </button>
                      <button
                        type="button"
                        onClick={() => handleExportPlan(activePlan)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#0a0a0a] px-3 py-1.5 text-[12px] text-neutral-200 hover:border-neutral-500"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        Export Plan JSON
                      </button>
                    </div>
                  </div>

                  {attachedNotice && (
                    <div className="mt-3 rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 font-mono text-[11px] text-emerald-300">
                      {attachedNotice}
                    </div>
                  )}

                  <div className="mt-4 space-y-1.5">
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="text-neutral-400">Plan Execution Budget</span>
                      <span className="tabular-nums text-neutral-200">
                        {activePlan.executedCount} / {activePlan.budget} executed
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1f1f1f]">
                      <div
                        className={`h-full transition-all ${
                          activePlan.executedCount >= activePlan.budget
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                        }`}
                        style={{ width: `${budgetPct}%` }}
                      />
                    </div>
                  </div>
                </div>

                {/* Step Cards */}
                <div className="space-y-3">
                  {activePlan.steps.map((step, idx) => {
                    const isBusy =
                      busyAction === `approve:${step.id}` ||
                      busyAction === `reject:${step.id}` ||
                      busyAction === `execute:${step.id}`;
                    return (
                      <article
                        key={step.id}
                        data-testid={`chain-step-${idx + 1}`}
                        className={`rounded-lg border p-4 transition-colors ${
                          step.status === 'rejected'
                            ? 'border-[#242424] bg-[#0c0c0c] opacity-75'
                            : step.status === 'failed'
                              ? 'border-red-500/30 bg-[#121212]'
                              : step.status === 'executed'
                                ? 'border-emerald-500/30 bg-[#121212]'
                                : step.status === 'skipped'
                                  ? 'border-amber-500/30 bg-[#121212]'
                                  : 'border-[#242424] bg-[#121212]'
                        }`}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                                #{idx + 1}
                              </span>
                              <h3 className="text-[14px] font-semibold text-neutral-100">
                                {step.title}
                              </h3>
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${RISK_STYLE[step.risk]}`}
                              >
                                {step.risk}
                              </span>
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${STEP_STATUS_STYLE[step.status]}`}
                              >
                                {step.status}
                              </span>
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {step.status === 'proposed' && (
                              <>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleStepAction(activePlan, step, 'approve')}
                                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
                                >
                                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                                  Approve
                                </button>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleStepAction(activePlan, step, 'reject')}
                                  className="inline-flex items-center gap-1 rounded-md border border-[#333333] bg-[#0a0a0a] px-2.5 py-1 text-[11px] font-medium text-neutral-300 hover:border-red-500/40 hover:text-red-300 disabled:opacity-50"
                                >
                                  <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                                  Reject
                                </button>
                              </>
                            )}
                            {step.status === 'approved' && (
                              <>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleStepAction(activePlan, step, 'execute')}
                                  className="inline-flex items-center gap-1 rounded-md border border-neutral-100 bg-neutral-100 px-3 py-1 text-[11px] font-medium text-[#0a0a0a] hover:bg-neutral-200 disabled:opacity-50"
                                >
                                  <Play className="h-3 w-3" aria-hidden="true" />
                                  {busyAction === `execute:${step.id}` ? 'Running...' : 'Execute'}
                                </button>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleStepAction(activePlan, step, 'reject')}
                                  className="inline-flex items-center gap-1 rounded-md border border-[#333333] bg-[#0a0a0a] px-2.5 py-1 text-[11px] font-medium text-neutral-300 hover:border-red-500/40 hover:text-red-300 disabled:opacity-50"
                                >
                                  <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                                  Reject
                                </button>
                              </>
                            )}
                          </div>
                        </div>

                        {/* Command Block */}
                        <div className="mt-3 flex items-start justify-between gap-2 rounded-md border border-[#242424] bg-[#060606] px-3 py-2">
                          <code className="break-all font-mono text-[12px] text-neutral-100">
                            {step.command}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopyCommand(step)}
                            aria-label={`Copy command for step ${idx + 1}`}
                            className="shrink-0 rounded border border-[#2a2a2a] bg-[#121212] p-1 text-neutral-400 hover:border-neutral-500 hover:text-neutral-200"
                          >
                            {copiedKey === step.id ? (
                              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                          </button>
                        </div>

                        {/* Rationale & Expected Signal */}
                        <dl className="mt-3 grid grid-cols-1 gap-2 text-[12px] sm:grid-cols-2">
                          <div>
                            <dt className="text-[11px] font-medium text-neutral-500">Rationale</dt>
                            <dd className="mt-0.5 leading-relaxed text-neutral-300">
                              {step.rationale || '—'}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-[11px] font-medium text-neutral-500">
                              Expected Signal
                            </dt>
                            <dd className="mt-0.5 leading-relaxed text-neutral-300">
                              {step.expectedSignal || '—'}
                            </dd>
                          </div>
                        </dl>

                        {/* Executed Output */}
                        {step.status === 'executed' && (
                          <div className="mt-3 space-y-1.5 border-t border-[#242424] pt-3">
                            <div className="flex items-center justify-between font-mono text-[11px]">
                              <span className="inline-flex items-center gap-1.5 text-emerald-400">
                                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                Captured Output
                              </span>
                              {step.executedAt && (
                                <span className="tabular-nums text-neutral-500">
                                  {step.executedAt.replace('T', ' ').slice(0, 19)}Z
                                </span>
                              )}
                            </div>
                            <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-md border border-[#242424] bg-[#060606] p-3 font-mono text-[11px] leading-relaxed text-neutral-200">
                              {step.output || '(no output captured)'}
                            </pre>
                          </div>
                        )}

                        {/* Rejected / Failed / Skipped Banner */}
                        {(step.status === 'rejected' ||
                          step.status === 'failed' ||
                          step.status === 'skipped') && (
                          <div
                            className={`mt-3 flex items-start gap-2 rounded-md border px-3 py-2 text-[11px] ${
                              step.status === 'failed'
                                ? 'border-red-500/35 bg-red-500/10 text-red-200'
                                : step.status === 'skipped'
                                  ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                                  : 'border-[#2e2e2e] bg-[#141414] text-neutral-400'
                            }`}
                          >
                            {step.status === 'failed' ? (
                              <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" aria-hidden="true" />
                            ) : step.status === 'skipped' ? (
                              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
                            ) : (
                              <Ban className="mt-0.5 h-3.5 w-3.5 shrink-0 text-neutral-500" aria-hidden="true" />
                            )}
                            <span className="font-mono">
                              {step.error ||
                                (step.status === 'rejected'
                                  ? 'Rejected before execution.'
                                  : step.status === 'skipped'
                                    ? 'Skipped due to budget or planner guard.'
                                    : 'Step execution failed.')}
                            </span>
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
