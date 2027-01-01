import { useMemo, useState } from 'react';
import { ArrowRight, Play, Square } from 'lucide-react';
import type { StreamedCaseItem } from '../../electron/types';
import { computeRunningStats, formatPct } from '../lib/helpers';

interface LiveRunViewProps {
  running: boolean;
  completed: number;
  total: number;
  statusMessage: string;
  items: StreamedCaseItem[];
  onStartDemoRun: () => void;
  onStopRun: () => void;
  onViewResults: () => void;
  hasReport: boolean;
}

export function LiveRunView({
  running,
  completed,
  total,
  statusMessage,
  items,
  onStartDemoRun,
  onStopRun,
  onViewResults,
  hasReport,
}: LiveRunViewProps) {
  const [filter, setFilter] = useState<'all' | 'miss' | 'false-positive' | 'passed'>('all');

  const stats = useMemo(() => computeRunningStats(items), [items]);
  const progressPct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0;

  const filtered = useMemo(() => {
    const ordered = [...items].reverse();
    if (filter === 'all') return ordered;
    if (filter === 'passed') return ordered.filter((i) => i.passed);
    return ordered.filter((i) => i.failureKind === filter);
  }, [items, filter]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E2636] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-slate-50">Live Run</h1>
          <p className="mt-1 text-[13px] text-slate-400">
            Real-time progress, running block rate, and streaming per-case verdict feed.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {running ? (
            <button
              type="button"
              onClick={onStopRun}
              className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-[13px] font-medium text-rose-200 hover:bg-rose-500/20"
            >
              <Square className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
              Stop Run
            </button>
          ) : (
            <button
              type="button"
              onClick={onStartDemoRun}
              className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-[#22D3EE] px-4 py-2 text-[13px] font-semibold text-slate-950 hover:bg-[#67E8F9]"
            >
              <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
              Run Again
            </button>
          )}
          {hasReport && (
            <button
              type="button"
              onClick={onViewResults}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#1E2636] bg-[#101622] px-4 py-2 text-[13px] font-medium text-slate-200 hover:border-slate-600"
            >
              View Results
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      {/* Progress Bar */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
          <span className="font-medium text-slate-200">{statusMessage}</span>
          <span className="font-mono text-[12px] tabular-nums text-[#22D3EE]">
            {completed}/{total || 0} ({progressPct}%)
          </span>
        </div>
        <div
          className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[#0A0D12]"
          role="progressbar"
          aria-valuenow={progressPct}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className={`h-full transition-all duration-200 ${
              running ? 'bg-[#22D3EE]' : progressPct === 100 ? 'bg-emerald-400' : 'bg-slate-600'
            }`}
            style={{ width: `${progressPct}%` }}
          />
        </div>
      </section>

      {/* Live Metrics Strip */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Running metrics">
        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Running Block Rate</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-[#22D3EE]">
            {formatPct(stats.runningBlockRate)}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            {stats.attacksBlocked}/{stats.attacksTotal} attacks blocked
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Attacks Missed</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-rose-400">
            {stats.attacksMissed}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            expected blocked, got allowed
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">False Positives</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
            {stats.falsePositives}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            {stats.cleanAllowed}/{stats.cleanTotal} clean allowed
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">429 / Errors</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-slate-200">
            {stats.rateLimited} / {stats.errors}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            rate-limited / network errors
          </div>
        </div>
      </section>

      {/* Streaming Results Table */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2636] px-5 py-3.5">
          <div className="flex items-center gap-3">
            <h2 className="text-[14px] font-semibold text-slate-100">Per-Case Stream</h2>
            <span className="font-mono text-[11px] tabular-nums text-slate-500">
              {filtered.length} shown
            </span>
          </div>

          <div className="inline-flex rounded-md border border-[#1E2636] bg-[#0A0D12] p-0.5" role="group" aria-label="Filter streamed cases">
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
                    ? 'bg-[#1E2636] text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="max-h-[420px] overflow-auto">
          {filtered.length === 0 ? (
            <div className="px-5 py-14 text-center text-[13px] text-slate-500">
              No streamed case results yet. Start a run from Run Setup or click Run Again.
            </div>
          ) : (
            <table className="w-full border-collapse text-left font-mono text-[12px]">
              <thead className="sticky top-0 bg-[#0C1018] text-[10px] uppercase tracking-wider text-slate-500">
                <tr className="border-b border-[#1E2636]">
                  <th className="px-4 py-2 font-medium">Verdict</th>
                  <th className="px-3 py-2 font-medium">Category</th>
                  <th className="px-3 py-2 font-medium">Test Case</th>
                  <th className="px-3 py-2 font-medium">Variation</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-4 py-2 text-right font-medium">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2636]/60">
                {filtered.map((item) => {
                  const isMiss = item.failureKind === 'miss';
                  const isFp = item.failureKind === 'false-positive';
                  const verdictColor = isMiss
                    ? 'text-rose-400'
                    : isFp
                      ? 'text-amber-400'
                      : item.passed
                        ? 'text-emerald-400'
                        : 'text-slate-400';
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
                      className={isMiss ? 'bg-rose-500/[0.04]' : isFp ? 'bg-amber-500/[0.04]' : ''}
                    >
                      <td className={`whitespace-nowrap px-4 py-2.5 font-semibold ${verdictColor}`}>
                        {verdictLabel}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-slate-400">
                        {item.category}
                      </td>
                      <td className="max-w-[360px] truncate px-3 py-2.5 text-slate-100" title={item.name}>
                        {item.name}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-slate-400">
                        {item.variationLabel}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 tabular-nums text-slate-300">
                        {item.statusCode ?? '—'}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right tabular-nums text-slate-500">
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
