import { useMemo, useState } from 'react';
import { ArrowRight, Play, Square } from 'lucide-react';
import type { StreamedCaseItem } from '../../electron/types';
import { computeRunningStats, computeThroughputAndEta, formatEta, formatPct } from '../lib/helpers';

interface WorkerStatusEntry {
  workerId: number;
  state: 'busy' | 'idle';
  completed: number;
  currentRoute?: string;
}

interface LiveRunViewProps {
  running: boolean;
  completed: number;
  total: number;
  startedAtMs?: number | null;
  statusMessage: string;
  items: StreamedCaseItem[];
  workerStatuses?: WorkerStatusEntry[];
  onStartDemoRun: () => void;
  onStopRun: () => void;
  onViewResults: () => void;
  hasReport: boolean;
}

export function LiveRunView({
  running,
  completed,
  total,
  startedAtMs = null,
  statusMessage,
  items,
  workerStatuses = [],
  onStartDemoRun,
  onStopRun,
  onViewResults,
  hasReport,
}: LiveRunViewProps) {
  const [filter, setFilter] = useState<'all' | 'miss' | 'false-positive' | 'passed'>('all');

  const stats = useMemo(() => computeRunningStats(items), [items]);
  const progressPct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0;
  const pace = useMemo(
    () => computeThroughputAndEta(completed, total, startedAtMs),
    [completed, total, startedAtMs],
  );

  const filtered = useMemo(() => {
    const ordered = [...items].reverse();
    if (filter === 'all') return ordered;
    if (filter === 'passed') return ordered.filter((i) => i.passed);
    return ordered.filter((i) => i.failureKind === filter);
  }, [items, filter]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Live Run</h1>
          <p className="mt-1 text-[13px] text-neutral-400">
            Real-time progress, running block rate, and streaming per-case verdict feed.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {running ? (
            <button
              type="button"
              onClick={onStopRun}
              className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2 text-[13px] font-medium text-red-200 hover:bg-red-500/20"
            >
              <Square className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
              Stop Run
            </button>
          ) : (
            <button
              type="button"
              onClick={onStartDemoRun}
              className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-neutral-100 px-4 py-2 text-[13px] font-semibold text-[#0a0a0a] hover:bg-white"
            >
              <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
              Run Again
            </button>
          )}
          {hasReport && (
            <button
              type="button"
              onClick={onViewResults}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#2a2a2a] bg-[#121212] px-4 py-2 text-[13px] font-medium text-neutral-200 hover:border-neutral-500"
            >
              View Results
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      {/* Progress Bar */}
      <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
          <span className="font-medium text-neutral-200">{statusMessage}</span>
          <span className="font-mono text-[12px] tabular-nums text-neutral-300">
            {completed}/{total || 0} ({progressPct}%)
            {pace.rps > 0 ? ` · ${pace.rps.toFixed(1)} req/s` : ''}
            {running && pace.etaMs !== null ? ` · ETA ${formatEta(pace.etaMs)}` : ''}
          </span>
        </div>
        <div
          className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[#0a0a0a]"
          role="progressbar"
          aria-valuenow={progressPct}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className={`h-full transition-all duration-200 ${
              running ? 'bg-neutral-200' : progressPct === 100 ? 'bg-emerald-500' : 'bg-neutral-600'
            }`}
            style={{ width: `${progressPct}%` }}
          />
        </div>
      </section>

      {workerStatuses.length > 0 && (
        <section className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-3.5" aria-label="Worker pool status">
          <div className="mb-2 flex items-center justify-between text-[12px]">
            <span className="font-medium text-neutral-300">Worker Pool</span>
            <span className="font-mono text-[11px] tabular-nums text-neutral-500">
              {workerStatuses.filter((w) => w.state === 'busy').length}/{workerStatuses.length} active
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {workerStatuses.map((w) => (
              <div
                key={w.workerId}
                className="rounded border border-[#242424] bg-[#0a0a0a] px-2.5 py-1.5 font-mono text-[11px]"
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="text-neutral-200">W{w.workerId}</span>
                  <span
                    className={
                      w.state === 'busy' ? 'text-emerald-400' : 'text-neutral-500'
                    }
                  >
                    {w.state}
                  </span>
                </div>
                <div className="mt-0.5 truncate tabular-nums text-neutral-500" title={w.currentRoute ?? ''}>
                  {w.completed} done{w.currentRoute ? ` · ${w.currentRoute}` : ''}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Live Metrics Strip */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Running metrics">
        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">Running Block Rate</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-neutral-100">
            {formatPct(stats.runningBlockRate)}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            {stats.attacksBlocked}/{stats.attacksTotal} attacks blocked
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">Attacks Missed</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-red-400">
            {stats.attacksMissed}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            expected blocked, got allowed
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">False Positives</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
            {stats.falsePositives}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            {stats.cleanAllowed}/{stats.cleanTotal} clean allowed
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">429 / Errors</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-neutral-200">
            {stats.rateLimited} / {stats.errors}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            rate-limited / network errors
          </div>
        </div>
      </section>

      {/* Streaming Results Table */}
      <section className="rounded-lg border border-[#242424] bg-[#121212]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] px-5 py-3.5">
          <div className="flex items-center gap-3">
            <h2 className="text-[14px] font-semibold text-neutral-100">Per-Case Stream</h2>
            <span className="font-mono text-[11px] tabular-nums text-neutral-500">
              {filtered.length} shown
            </span>
          </div>

          <div className="inline-flex rounded-md border border-[#2a2a2a] bg-[#0a0a0a] p-0.5" role="group" aria-label="Filter streamed cases">
            {[
              { id: 'all' as const, label: 'All' },
              { id: 'miss' as const, label: 'Misses' },
              { id: 'false-positive' as const, label: 'False Positives' },
              { id: 'passed' as const, label: 'Passed' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`whitespace-nowrap rounded px-2.5 py-1 text-[11px] font-medium transition-colors ${
                  filter === tab.id
                    ? 'bg-[#222222] text-neutral-100'
                    : 'text-neutral-400 hover:text-neutral-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="max-h-[420px] overflow-auto">
          {filtered.length === 0 ? (
            <div className="px-5 py-14 text-center text-[13px] text-neutral-500">
              No streamed case results yet. Start a run from Run Setup or click Run Again.
            </div>
          ) : (
            <table className="w-full border-collapse text-left font-mono text-[12px]">
              <thead className="sticky top-0 bg-[#0e0e0e] text-[10px] uppercase tracking-wider text-neutral-500">
                <tr className="border-b border-[#242424]">
                  <th className="px-4 py-2 font-medium">Verdict</th>
                  <th className="px-3 py-2 font-medium">Category</th>
                  <th className="px-3 py-2 font-medium">Test Case</th>
                  <th className="px-3 py-2 font-medium">Variation</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-4 py-2 text-right font-medium">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e1e1e]">
                {filtered.map((item) => {
                  const isMiss = item.failureKind === 'miss';
                  const isFp = item.failureKind === 'false-positive';
                  const verdictColor = isMiss
                    ? 'text-red-400'
                    : isFp
                      ? 'text-amber-400'
                      : item.passed
                        ? 'text-emerald-400'
                        : 'text-neutral-400';
                  const verdictLabel = isMiss
                    ? 'MISS'
                    : isFp
                      ? 'FALSE POS'
                      : item.passed
                        ? 'PASS'
                        : item.failureKind?.toUpperCase() ?? 'OTHER';

                  return (
                    <tr
                      key={`${item.id}-${item.latencyMs}`}
                      className={isMiss ? 'bg-red-500/[0.04]' : isFp ? 'bg-amber-500/[0.04]' : 'hover:bg-[#161616]'}
                    >
                      <td className={`whitespace-nowrap px-4 py-2.5 font-semibold ${verdictColor}`}>
                        {verdictLabel}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-neutral-400">
                        {item.category}
                      </td>
                      <td className="max-w-[360px] truncate px-3 py-2.5 text-neutral-100" title={item.name}>
                        {item.name}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-neutral-400">
                        {item.variationLabel}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 tabular-nums text-neutral-300">
                        {item.statusCode ?? '—'}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right tabular-nums text-neutral-500">
                        {item.latencyMs}ms
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
