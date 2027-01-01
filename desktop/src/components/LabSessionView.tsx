import { type FormEvent, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  ClipboardCheck,
  Copy,
  Download,
  Eye,
  EyeOff,
  FilePlus2,
  Flag,
  Lock,
  OctagonX,
  Plug,
  Radio,
  Send,
  Terminal,
} from 'lucide-react';
import type {
  LabSessionMode,
  LabSessionRecord,
  RunConfig,
  RunHistoryEntry,
} from '../../electron/types';
import {
  killLabSession,
  listLabSessions,
  runLabHostAudit,
  runLabObjectiveCheck,
  sendLabCommand,
  startLabSession,
  subscribeLabSession,
} from '../lib/client';
import { formatDurationMs, parseTargetInput } from '../lib/helpers';

interface LabSessionViewProps {
  config: RunConfig;
  selectedReport: RunHistoryEntry | null;
  onAttachToReport: (session: LabSessionRecord) => void;
  onOpenSetup: () => void;
}

function defaultPortFromUrl(rawUrl: string): string {
  try {
    const withScheme = rawUrl.includes('://') ? rawUrl : `http://${rawUrl}`;
    const parsed = new URL(withScheme);
    if (parsed.port) return parsed.port;
    return parsed.protocol === 'https:' ? '443' : '80';
  } catch {
    return '8080';
  }
}

function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

function formatTranscriptText(session: LabSessionRecord): string {
  const header = [
    `Session: ${session.id}`,
    `Mode: ${session.mode}`,
    `Scoped Host: ${session.scopedHost}`,
    `Port: ${session.boundPort ?? session.port}`,
    session.peerAddress ? `Peer: ${session.peerAddress}${session.peerPort ? `:${session.peerPort}` : ''}` : undefined,
    `Status: ${session.status}${session.terminationReason ? ` (${session.terminationReason})` : ''}`,
    `Started: ${session.startedAt}`,
    session.endedAt ? `Ended: ${session.endedAt}` : undefined,
  ].filter(Boolean);
  const lines = session.entries.map((e) => {
    const time = e.ts.slice(11, 23);
    const marker = e.direction === 'tx' ? '>' : e.direction === 'rx' ? '<' : e.direction === 'error' ? '!' : '*';
    return `[${time}] ${marker} ${e.text}`;
  });
  return [...header, '---', ...lines].join('\n');
}

const STATUS_BADGE: Record<LabSessionRecord['status'], string> = {
  idle: 'border-[#2e2e2e] bg-[#161616] text-neutral-400',
  connecting: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  listening: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  connected: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  ended: 'border-[#2e2e2e] bg-[#161616] text-neutral-400',
};

export function LabSessionView({
  config,
  selectedReport,
  onAttachToReport,
  onOpenSetup,
}: LabSessionViewProps) {
  const targetCheck = useMemo(() => parseTargetInput(config.targetUrl), [config.targetUrl]);
  const isLabMode = config.targetMode === 'lab';
  const hasManualScope = Boolean(config.scopeFilePath.trim());
  const isAuthorized = isLabMode && targetCheck.valid && (config.authorizationConfirmed || hasManualScope);

  const [mode, setMode] = useState<LabSessionMode>('connect');
  const [portInput, setPortInput] = useState(() => defaultPortFromUrl(config.targetUrl));
  const [timeoutInput, setTimeoutInput] = useState('300');
  const [command, setCommand] = useState('');
  const [commandHistory, setCommandHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState(-1);

  const [sessions, setSessions] = useState<LabSessionRecord[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [sending, setSending] = useState(false);
  const [auditing, setAuditing] = useState(false);
  const [checkingObjectives, setCheckingObjectives] = useState(false);
  const [killing, setKilling] = useState(false);
  const [objectiveInput, setObjectiveInput] = useState('flag.txt, user.txt');
  /** Ephemeral in-memory map: sessionId -> fileName -> raw content (never persisted or sent to reports/Brain). */
  const [objectiveContents, setObjectiveContents] = useState<Record<string, Record<string, string>>>({});
  const [revealedObjectives, setRevealedObjectives] = useState<Record<string, boolean>>({});
  const [copiedObjective, setCopiedObjective] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [attachedIds, setAttachedIds] = useState<Record<string, boolean>>({});
  const [nowTick, setNowTick] = useState(() => Date.now());

  const outputRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    void listLabSessions().then((items) => {
      setSessions(items);
      if (items[0]) setActiveId((prev) => prev ?? items[0]!.id);
    });
  }, []);

  useEffect(() => {
    if (mode === 'connect') {
      setPortInput(defaultPortFromUrl(config.targetUrl));
    } else {
      setPortInput('0');
    }
  }, [mode, config.targetUrl]);

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === activeId) ?? sessions[0] ?? null,
    [sessions, activeId],
  );

  const isSessionLive =
    activeSession !== null &&
    (activeSession.status === 'connecting' ||
      activeSession.status === 'listening' ||
      activeSession.status === 'connected');

  useEffect(() => {
    if (!activeSession || activeSession.status === 'ended') return;
    return subscribeLabSession(activeSession.id, (ev) => {
      setSessions((prev) => {
        const idx = prev.findIndex((s) => s.id === ev.session.id);
        if (idx === -1) return [ev.session, ...prev];
        const next = [...prev];
        next[idx] = ev.session;
        return next;
      });
    });
  }, [activeSession?.id, activeSession?.status]);

  useEffect(() => {
    if (!isSessionLive) return;
    const id = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(id);
  }, [isSessionLive]);

  useEffect(() => {
    const el = outputRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [activeSession?.entries.length]);

  const remainingSeconds = useMemo(() => {
    if (!activeSession || activeSession.status === 'ended') return 0;
    const elapsedSec = Math.floor((nowTick - Date.parse(activeSession.startedAt)) / 1000);
    return Math.max(0, activeSession.timeoutSeconds - elapsedSec);
  }, [activeSession, nowTick]);

  const alreadyInReport = Boolean(
    activeSession &&
      (attachedIds[activeSession.id] ||
        selectedReport?.report.labSessions?.some((s) => s.id === activeSession.id)),
  );

  async function handleStartSession(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const parsedPort = Number(portInput.trim());
    const parsedTimeout = Number(timeoutInput.trim());
    if (!Number.isInteger(parsedPort) || (mode === 'connect' && (parsedPort < 1 || parsedPort > 65535)) || (mode === 'listener' && (parsedPort < 0 || parsedPort > 65535))) {
      setError(
        mode === 'connect'
          ? 'Enter a target port between 1 and 65535.'
          : 'Enter a listener port between 0 and 65535 (0 picks an available port).',
      );
      return;
    }
    setStarting(true);
    try {
      const session = await startLabSession({
        mode,
        targetMode: config.targetMode,
        targetUrl: config.targetUrl,
        authorizationConfirmed: config.authorizationConfirmed,
        authorizationTicket: config.authorizationTicket || undefined,
        scopeFilePath: config.scopeFilePath || undefined,
        port: parsedPort,
        timeoutSeconds: Number.isFinite(parsedTimeout) ? parsedTimeout : 300,
      });
      setSessions((prev) => [session, ...prev.filter((s) => s.id !== session.id)]);
      setActiveId(session.id);
      setNowTick(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setStarting(false);
    }
  }

  async function handleSendCommand(e: FormEvent) {
    e.preventDefault();
    if (!activeSession || activeSession.status !== 'connected' || sending) return;
    const text = command;
    if (!text.trim()) return;
    setError(null);
    setSending(true);
    try {
      const updated = await sendLabCommand(activeSession.id, text);
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      setCommandHistory((prev) => [text, ...prev.filter((item) => item !== text)].slice(0, 50));
      setHistoryIndex(-1);
      setCommand('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  }

  async function handleKillSwitch() {
    if (!activeSession || killing) return;
    setError(null);
    setKilling(true);
    try {
      const updated = await killLabSession(activeSession.id);
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKilling(false);
    }
  }

  async function handleRunHostAudit() {
    if (!activeSession || activeSession.status !== 'connected' || auditing) return;
    setError(null);
    setAuditing(true);
    try {
      const updated = await runLabHostAudit(activeSession.id);
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAuditing(false);
    }
  }

  async function handleCheckObjectives(e: FormEvent) {
    e.preventDefault();
    if (!activeSession || activeSession.status !== 'connected' || checkingObjectives) return;
    const files = objectiveInput
      .split(/[\s,]+/)
      .map((f) => f.trim())
      .filter(Boolean);
    if (files.length === 0) {
      setError('Enter at least one objective file name (e.g. flag.txt).');
      return;
    }
    setError(null);
    setCheckingObjectives(true);
    try {
      const result = await runLabObjectiveCheck(activeSession.id, files);
      setSessions((prev) => prev.map((s) => (s.id === result.session.id ? result.session : s)));
      setObjectiveContents((prev) => ({
        ...prev,
        [result.session.id]: {
          ...(prev[result.session.id] ?? {}),
          ...result.contents,
        },
      }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingObjectives(false);
    }
  }

  async function handleCopyObjectiveContent(fileName: string, content: string) {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedObjective(fileName);
      setTimeout(() => setCopiedObjective((cur) => (cur === fileName ? null : cur)), 1500);
    } catch {
      // Ignore clipboard failures
    }
  }

  async function handleCopyTranscript() {
    if (!activeSession) return;
    try {
      await navigator.clipboard.writeText(formatTranscriptText(activeSession));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  }

  function handleDownloadJson() {
    if (!activeSession) return;
    const blob = new Blob([JSON.stringify(activeSession, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeSession.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleAttach() {
    if (!activeSession) return;
    onAttachToReport(activeSession);
    setAttachedIds((prev) => ({ ...prev, [activeSession.id]: true }));
  }

  if (!isAuthorized) {
    return (
      <div className="space-y-6">
        <header className="border-b border-[#242424] pb-5">
          <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Lab Session</h1>
          <p className="mt-1 text-[13px] text-neutral-400">
            Interactive scoped TCP terminal and single-connection listener for authorized lab targets.
          </p>
        </header>

        <section className="rounded-lg border border-[#242424] bg-[#121212] p-8">
          <div className="flex max-w-[620px] flex-col gap-4">
            <div className="flex h-10 w-10 items-center justify-center rounded-md border border-[#2e2e2e] bg-[#161616] text-neutral-200">
              <Lock className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-[16px] font-semibold text-neutral-100">Lab / CTF mode required</h2>
              <p className="mt-1.5 text-[13px] leading-relaxed text-neutral-400">
                Lab Session is locked when Pathfinder is in <span className="font-mono text-neutral-200">{config.targetMode}</span> mode
                {!config.authorizationConfirmed && !hasManualScope ? ' or before target authorization is confirmed' : ''}.
                Switch Target Mode to <span className="font-mono text-neutral-200">Lab / CTF</span>, set your exact lab target host or URL, and check the authorization confirmation in Run Setup to unlock this console.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={onOpenSetup}
                className="inline-flex items-center gap-2 rounded-md bg-neutral-100 px-4 py-2 text-[13px] font-semibold text-[#0a0a0a] transition-colors hover:bg-white"
              >
                Open Run Setup
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <span className="font-mono text-[11px] text-neutral-500">
                Current target: {config.targetUrl || 'unset'}
              </span>
            </div>
          </div>
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Lab Session</h1>
            <span className="rounded border border-[#2e2e2e] bg-[#161616] px-2 py-0.5 font-mono text-[11px] text-neutral-300">
              lab · {targetCheck.host}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-neutral-400">
            Scoped TCP terminal locked to <span className="font-mono text-neutral-200">{targetCheck.host}</span> with single-connection listener, timeout enforcement, kill switch, and full report logging.
          </p>
        </div>

        {isSessionLive && (
          <button
            type="button"
            onClick={() => void handleKillSwitch()}
            disabled={killing}
            className="inline-flex shrink-0 items-center gap-2 rounded-md border border-red-500/60 bg-red-500/15 px-4 py-2 text-[13px] font-semibold text-red-200 transition-colors hover:bg-red-500/25 disabled:opacity-50"
          >
            <OctagonX className="h-4 w-4" aria-hidden="true" />
            {killing ? 'Terminating...' : 'Kill Switch'}
          </button>
        )}
      </header>

      {error && (
        <div role="alert" className="rounded-md border border-red-500/40 bg-red-500/[0.08] px-4 py-3 text-[13px] text-red-200">
          {error}
        </div>
      )}

      {/* Connection / Listener Controls */}
      <form
        onSubmit={(e) => void handleStartSession(e)}
        aria-label="Start lab session"
        className="space-y-4 rounded-lg border border-[#242424] bg-[#121212] p-5"
      >
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-end">
          <div className="space-y-1.5 lg:col-span-4">
            <span className="text-[12px] font-medium text-neutral-300">Session Mode</span>
            <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="Lab session mode">
              {([
                { id: 'connect' as const, label: 'Connect', icon: Plug },
                { id: 'listener' as const, label: 'Listener (1 conn)', icon: Radio },
              ]).map((opt) => {
                const Icon = opt.icon;
                const active = mode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setMode(opt.id)}
                    className={`flex items-center justify-center gap-2 rounded-md border px-3 py-2 text-[13px] font-medium transition-colors ${
                      active
                        ? 'border-neutral-300 bg-[#1c1c1c] text-neutral-100'
                        : 'border-[#262626] bg-[#0a0a0a] text-neutral-400 hover:border-[#383838] hover:text-neutral-200'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    <span className="whitespace-nowrap">{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <label className="block space-y-1.5 lg:col-span-3">
            <span className="text-[12px] font-medium text-neutral-300">Scoped Lab Host</span>
            <input
              type="text"
              value={targetCheck.host}
              readOnly
              aria-readonly="true"
              className="w-full rounded-md border border-[#242424] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-400"
            />
          </label>

          <label className="block space-y-1.5 lg:col-span-2">
            <span className="text-[12px] font-medium text-neutral-300">
              {mode === 'connect' ? 'Target Port' : 'Listen Port (0=auto)'}
            </span>
            <input
              type="number"
              min={mode === 'connect' ? 1 : 0}
              max={65535}
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              className="w-full rounded-md border border-[#2c2c2c] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5 lg:col-span-1">
            <span className="text-[12px] font-medium text-neutral-300">Timeout (s)</span>
            <input
              type="number"
              min={5}
              max={3600}
              value={timeoutInput}
              onChange={(e) => setTimeoutInput(e.target.value)}
              className="w-full rounded-md border border-[#2c2c2c] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          <div className="lg:col-span-2">
            <button
              type="submit"
              disabled={starting}
              className="inline-flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-md bg-neutral-100 px-4 py-2 text-[13px] font-semibold text-[#0a0a0a] transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-45"
            >
              {mode === 'connect' ? <Plug className="h-3.5 w-3.5" aria-hidden="true" /> : <Radio className="h-3.5 w-3.5" aria-hidden="true" />}
              {starting ? 'Starting...' : mode === 'connect' ? 'Connect' : 'Start Listener'}
            </button>
          </div>
        </div>
      </form>

      {/* Terminal Panel */}
      <section className="overflow-hidden rounded-lg border border-[#242424] bg-[#121212]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] px-5 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-neutral-100">
              <Terminal className="h-4 w-4 text-neutral-400" aria-hidden="true" />
              <span>{activeSession ? activeSession.id : 'Terminal Console'}</span>
            </div>

            {activeSession && (
              <>
                <span className={`rounded border px-2 py-0.5 font-mono text-[11px] capitalize ${STATUS_BADGE[activeSession.status]}`}>
                  {activeSession.status}
                  {activeSession.terminationReason ? ` · ${activeSession.terminationReason}` : ''}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-neutral-400">
                  {activeSession.mode === 'listener'
                    ? `bind :${activeSession.boundPort ?? activeSession.port}`
                    : `${activeSession.scopedHost}:${activeSession.port}`}
                </span>
                {activeSession.peerAddress && (
                  <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                    peer {activeSession.peerAddress}
                    {activeSession.peerPort ? `:${activeSession.peerPort}` : ''}
                  </span>
                )}
                {isSessionLive && (
                  <span className="font-mono text-[11px] tabular-nums text-amber-300">
                    TTL {formatCountdown(remainingSeconds)}
                  </span>
                )}
              </>
            )}
          </div>

          {activeSession && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                TX {activeSession.bytesSent}B · RX {activeSession.bytesReceived}B
                {activeSession.rejectedConnections > 0
                  ? ` · ${activeSession.rejectedConnections} rejected`
                  : ''}
              </span>
              <button
                type="button"
                onClick={() => void handleRunHostAudit()}
                disabled={activeSession.status !== 'connected' || auditing}
                className="inline-flex items-center gap-1.5 rounded border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-200 transition-colors hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-45"
                title="Run fixed read-only host-audit checklist (whoami, hostname, OS, interfaces, listening ports, scheduled tasks)"
              >
                <ClipboardCheck className="h-3 w-3" aria-hidden="true" />
                {auditing
                  ? 'Auditing...'
                  : activeSession.hostAudit
                    ? 'Re-run Host-Audit'
                    : 'Run Host-Audit'}
              </button>
              <button
                type="button"
                onClick={handleAttach}
                disabled={!selectedReport || alreadyInReport}
                className="inline-flex items-center gap-1.5 rounded border border-[#2e2e2e] bg-[#161616] px-2.5 py-1 text-[11px] font-medium text-neutral-200 transition-colors hover:bg-[#1f1f1f] disabled:cursor-not-allowed disabled:opacity-45"
                title={selectedReport ? `Log session to ${selectedReport.label}` : 'Run or select a report first'}
              >
                {alreadyInReport ? <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" /> : <FilePlus2 className="h-3 w-3" aria-hidden="true" />}
                {alreadyInReport ? 'Logged to Report' : 'Log to Report'}
              </button>
              <button
                type="button"
                onClick={() => void handleCopyTranscript()}
                className="inline-flex items-center gap-1.5 rounded border border-[#2e2e2e] bg-[#161616] px-2.5 py-1 text-[11px] font-medium text-neutral-300 transition-colors hover:bg-[#1f1f1f]"
              >
                {copied ? <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
                {copied ? 'Copied' : 'Copy Log'}
              </button>
              <button
                type="button"
                onClick={handleDownloadJson}
                className="inline-flex items-center gap-1.5 rounded border border-[#2e2e2e] bg-[#161616] px-2.5 py-1 text-[11px] font-medium text-neutral-300 transition-colors hover:bg-[#1f1f1f]"
              >
                <Download className="h-3 w-3" aria-hidden="true" />
                JSON
              </button>
            </div>
          )}
        </div>

        {activeSession?.hostAudit && (
          <div
            data-testid="lab-host-audit-summary"
            className="border-b border-[#242424] bg-[#0e0e0e] px-5 py-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <ClipboardCheck className="h-3.5 w-3.5 text-sky-300" aria-hidden="true" />
                <span className="font-semibold text-neutral-100">Host-Audit Checklist</span>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] capitalize ${
                    activeSession.hostAudit.status === 'completed'
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                      : activeSession.hostAudit.status === 'running'
                        ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                        : activeSession.hostAudit.status === 'partial'
                          ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                          : 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                  }`}
                >
                  {activeSession.hostAudit.status}
                </span>
                <span className="tabular-nums text-neutral-400">
                  {activeSession.hostAudit.summary.completedChecks}/{activeSession.hostAudit.summary.totalChecks} checks
                </span>
              </div>
              <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                {formatDurationMs(activeSession.hostAudit.durationMs)}
              </span>
            </div>
            <div className="mt-2.5 grid grid-cols-2 gap-x-4 gap-y-2 font-mono text-[11px] sm:grid-cols-3 lg:grid-cols-6">
              <div>
                <div className="text-[10px] text-neutral-500">User</div>
                <div className="truncate text-neutral-200">{activeSession.hostAudit.summary.user ?? '—'}</div>
              </div>
              <div>
                <div className="text-[10px] text-neutral-500">Hostname</div>
                <div className="truncate text-neutral-200">{activeSession.hostAudit.summary.hostname ?? '—'}</div>
              </div>
              <div>
                <div className="text-[10px] text-neutral-500">OS</div>
                <div className="truncate text-neutral-200" title={activeSession.hostAudit.summary.os}>
                  {activeSession.hostAudit.summary.os ?? '—'}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-neutral-500">Interfaces</div>
                <div className="tabular-nums text-neutral-200">{activeSession.hostAudit.summary.interfaceCount}</div>
              </div>
              <div>
                <div className="text-[10px] text-neutral-500">Listening Ports</div>
                <div className="tabular-nums text-neutral-200">{activeSession.hostAudit.summary.listeningPortCount}</div>
              </div>
              <div>
                <div className="text-[10px] text-neutral-500">Scheduled Tasks</div>
                <div className="tabular-nums text-neutral-200">{activeSession.hostAudit.summary.scheduledTaskCount}</div>
              </div>
            </div>
          </div>
        )}

        <div
          ref={outputRef}
          data-testid="lab-terminal-output"
          className="h-[360px] overflow-y-auto bg-[#070707] px-5 py-4 font-mono text-[12px] leading-relaxed"
        >
          {!activeSession ? (
            <div className="flex h-full items-center justify-center text-neutral-500">
              Start a Connect session or single-connection Listener above to open the scoped terminal.
            </div>
          ) : activeSession.entries.length === 0 ? (
            <div className="text-neutral-500">Waiting for session events...</div>
          ) : (
            <div className="space-y-1">
              {activeSession.entries.map((entry) => {
                const colorClass =
                  entry.direction === 'tx'
                    ? 'text-neutral-100'
                    : entry.direction === 'rx'
                      ? 'text-emerald-300'
                      : entry.direction === 'error'
                        ? 'text-red-300'
                        : 'text-neutral-500';
                const marker =
                  entry.direction === 'tx'
                    ? '>'
                    : entry.direction === 'rx'
                      ? '<'
                      : entry.direction === 'error'
                        ? '!'
                        : '*';
                return (
                  <div key={entry.seq} className={`flex items-start gap-2.5 whitespace-pre-wrap break-all ${colorClass}`}>
                    <span className="shrink-0 select-none text-[11px] tabular-nums text-neutral-600">
                      {entry.ts.slice(11, 23)}
                    </span>
                    <span className="w-3 shrink-0 select-none text-neutral-500">{marker}</span>
                    <span className="min-w-0 flex-1">{entry.text}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => void handleSendCommand(e)}
          aria-label="Send lab command"
          className="flex items-center gap-2 border-t border-[#242424] bg-[#0e0e0e] px-4 py-3"
        >
          <span className="select-none font-mono text-[13px] text-neutral-500">&gt;</span>
          <input
            type="text"
            aria-label="Lab command"
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowUp' && commandHistory.length > 0) {
                e.preventDefault();
                const nextIdx = Math.min(commandHistory.length - 1, historyIndex + 1);
                setHistoryIndex(nextIdx);
                setCommand(commandHistory[nextIdx] ?? '');
              } else if (e.key === 'ArrowDown' && historyIndex >= 0) {
                e.preventDefault();
                const nextIdx = historyIndex - 1;
                setHistoryIndex(nextIdx);
                setCommand(nextIdx >= 0 ? commandHistory[nextIdx] ?? '' : '');
              }
            }}
            disabled={!activeSession || activeSession.status !== 'connected' || sending}
            placeholder={
              activeSession?.status === 'connected'
                ? 'Type command and press Enter...'
                : activeSession?.status === 'listening'
                  ? `Waiting for single incoming connection from ${activeSession.scopedHost}...`
                  : 'Connect or accept a listener connection to send commands'
            }
            className="min-w-0 flex-1 bg-transparent font-mono text-[13px] text-neutral-100 placeholder:text-neutral-600 focus:outline-none disabled:cursor-not-allowed"
          />
          <button
            type="submit"
            disabled={!activeSession || activeSession.status !== 'connected' || sending || !command.trim()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-neutral-100 px-3 py-1.5 text-[12px] font-semibold text-[#0a0a0a] transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3 w-3" aria-hidden="true" />
            Send
          </button>
        </form>
      </section>

      {/* Objective Tracker */}
      <section
        aria-label="Objective Tracker"
        className="space-y-4 rounded-lg border border-[#242424] bg-[#121212] p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Flag className="h-4 w-4 text-neutral-300" aria-hidden="true" />
              <h2 className="text-[14px] font-semibold text-neutral-100">Objective Tracker</h2>
              {activeSession?.objectiveChecks && (
                <span className="rounded border border-[#2e2e2e] bg-[#161616] px-2 py-0.5 font-mono text-[10px] tabular-nums text-neutral-300">
                  {activeSession.objectiveChecks.summary.found}/{activeSession.objectiveChecks.summary.total} found
                </span>
              )}
            </div>
            <p className="mt-1 text-[12px] text-neutral-400">
              Checks common lab locations (<span className="font-mono text-neutral-300">., $HOME, /tmp, /opt, /var/www/html, /srv</span>) for objective file names. File contents are shown only here and are redacted from transcripts, reports, and Brain prompts.
            </p>
          </div>
        </div>

        <form onSubmit={(e) => void handleCheckObjectives(e)} className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            aria-label="Objective file names"
            value={objectiveInput}
            onChange={(e) => setObjectiveInput(e.target.value)}
            placeholder="flag.txt, user.txt"
            disabled={!activeSession || activeSession.status !== 'connected' || checkingObjectives}
            className="min-w-[220px] flex-1 rounded-md border border-[#2c2c2c] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={!activeSession || activeSession.status !== 'connected' || checkingObjectives || !objectiveInput.trim()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#3a3a3a] bg-[#1a1a1a] px-3.5 py-2 text-[12px] font-semibold text-neutral-100 transition-colors hover:bg-[#242424] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Flag className="h-3.5 w-3.5" aria-hidden="true" />
            {checkingObjectives ? 'Checking...' : 'Check Objectives'}
          </button>
        </form>

        {activeSession?.objectiveChecks && activeSession.objectiveChecks.items.length > 0 && (
          <div data-testid="lab-objective-results" className="divide-y divide-[#1d1d1d] rounded-md border border-[#242424] bg-[#0a0a0a]">
            {activeSession.objectiveChecks.items.map((item) => {
              const key = `${activeSession.id}:${item.fileName}`;
              const rawContent = objectiveContents[activeSession.id]?.[item.fileName];
              const isRevealed = Boolean(revealedObjectives[key]);
              return (
                <div key={item.fileName} className="space-y-2 px-4 py-3 font-mono text-[11px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-neutral-100">{item.fileName}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] ${
                          item.status === 'found'
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                            : item.status === 'not-found'
                              ? 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                              : item.status === 'unreadable'
                                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                : 'border-red-500/40 bg-red-500/10 text-red-300'
                        }`}
                      >
                        {item.status}
                      </span>
                      {item.foundPath && <span className="text-neutral-400">{item.foundPath}</span>}
                      {item.byteSize !== undefined && (
                        <span className="tabular-nums text-neutral-500">{item.byteSize}B</span>
                      )}
                    </div>
                    <span className="tabular-nums text-[10px] text-neutral-500">
                      {formatDurationMs(item.durationMs)}
                    </span>
                  </div>
                  <div className="text-neutral-400">{item.summary}</div>
                  {item.status === 'found' && rawContent !== undefined && (
                    <div className="flex flex-wrap items-start gap-2 rounded border border-[#242424] bg-[#060606] p-2.5">
                      <div className="min-w-0 flex-1 whitespace-pre-wrap break-all text-emerald-300">
                        {isRevealed ? rawContent : '••••••••••••••••••••'}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setRevealedObjectives((prev) => ({ ...prev, [key]: !prev[key] }))
                          }
                          className="inline-flex items-center gap-1 rounded border border-[#2e2e2e] bg-[#121212] px-2 py-1 text-[10px] text-neutral-300 hover:bg-[#1e1e1e]"
                        >
                          {isRevealed ? (
                            <>
                              <EyeOff className="h-3 w-3" aria-hidden="true" />
                              Hide
                            </>
                          ) : (
                            <>
                              <Eye className="h-3 w-3" aria-hidden="true" />
                              Reveal
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleCopyObjectiveContent(item.fileName, rawContent)}
                          className="inline-flex items-center gap-1 rounded border border-[#2e2e2e] bg-[#121212] px-2 py-1 text-[10px] text-neutral-300 hover:bg-[#1e1e1e]"
                        >
                          {copiedObjective === item.fileName ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" aria-hidden="true" />
                              Copy
                            </>
                          )}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Recorded Sessions */}
      {sessions.length > 0 && (
        <section className="rounded-lg border border-[#242424] bg-[#121212]">
          <div className="border-b border-[#242424] px-5 py-3">
            <h2 className="text-[13px] font-semibold text-neutral-100">
              Recorded Lab Sessions ({sessions.length})
            </h2>
          </div>
          <div className="divide-y divide-[#1d1d1d]">
            {sessions.map((s) => {
              const selected = activeSession?.id === s.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setActiveId(s.id)}
                  className={`flex w-full flex-wrap items-center justify-between gap-3 px-5 py-3 text-left text-[12px] transition-colors ${
                    selected ? 'bg-[#191919]' : 'hover:bg-[#151515]'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2.5 font-mono">
                    <span className="font-medium text-neutral-100">{s.id}</span>
                    <span className="text-neutral-500">·</span>
                    <span className="text-neutral-400">{s.mode}</span>
                    <span className="text-neutral-500">·</span>
                    <span className="text-neutral-400">
                      {s.scopedHost}:{s.boundPort ?? s.port}
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 text-[10px] capitalize ${STATUS_BADGE[s.status]}`}>
                      {s.status}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-neutral-500">
                    {formatDurationMs(s.durationMs)} · {s.commandsSent} cmd · TX {s.bytesSent}B / RX {s.bytesReceived}B
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
