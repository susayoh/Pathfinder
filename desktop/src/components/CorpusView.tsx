import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import type { CorpusPayload } from '../../electron/types';
import { filterCorpusCases, formatCorpusCaseRequest } from '../lib/helpers';

interface CorpusViewProps {
  corpus: CorpusPayload;
}

export function CorpusView({ corpus }: CorpusViewProps) {
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filtered = useMemo(
    () => filterCorpusCases(corpus.cases, categoryFilter, searchQuery),
    [corpus.cases, categoryFilter, searchQuery],
  );

  const categoryRows = useMemo(
    () =>
      Object.entries(corpus.byCategory).sort((a, b) => {
        if (a[0] === 'clean') return 1;
        if (b[0] === 'clean') return -1;
        return b[1] - a[1];
      }),
    [corpus.byCategory],
  );

  const injectionData = useMemo(
    () =>
      Object.entries(corpus.injectionPoints)
        .map(([location, count]) => ({ location, count }))
        .sort((a, b) => b.count - a.count),
    [corpus.injectionPoints],
  );

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-[#1E2636] pb-5">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[24px] font-semibold tracking-tight text-slate-50">
              Corpus Browser
            </h1>
            <span className="font-mono text-[12px] text-slate-500">
              {corpus.totalCases} cases · {corpus.totalAttacks} attack · {corpus.totalClean} clean
              {corpus.isDemo ? ' · sample preview' : ''}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-slate-400">
            Browse and search all Pathfinder test cases with counts per category and injection point.
          </p>
        </div>

        <div className="font-mono text-[11px] tabular-nums text-slate-500">
          {corpus.sourceCount} files · {corpus.duplicateIds.length} duplicate IDs · {corpus.exactDuplicateCount} exact dupes
        </div>
      </header>

      {/* Top Split: Injection Point Distribution Chart + Category Counts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5 lg:col-span-6">
          <h2 className="text-[14px] font-semibold text-slate-100">Counts by Injection Point</h2>
          <p className="mb-3 text-[12px] text-slate-500">
            Targeted input locations across query, body, JSON, form, and headers
          </p>
          <div className="h-[230px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={injectionData} layout="vertical" margin={{ top: 0, right: 20, left: 10, bottom: 0 }}>
                <CartesianGrid stroke="#1E2636" strokeDasharray="3 3" horizontal={false} />
                <XAxis
                  type="number"
                  stroke="#64748B"
                  tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="location"
                  width={100}
                  interval={0}
                  stroke="#94A3B8"
                  tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0C1018',
                    border: '1px solid #334155',
                    borderRadius: '6px',
                    fontSize: '12px',
                    fontFamily: 'JetBrains Mono',
                    color: '#E2E8F0',
                  }}
                />
                <Bar dataKey="count" fill="#22D3EE" radius={[0, 3, 3, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5 lg:col-span-6">
          <h2 className="text-[14px] font-semibold text-slate-100">Counts by Category</h2>
          <p className="mb-3 text-[12px] text-slate-500">Click any category to filter the case list below</p>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => setCategoryFilter('all')}
              className={`flex items-center justify-between rounded border px-2.5 py-2 font-mono text-[11px] transition-colors ${
                categoryFilter === 'all'
                  ? 'border-[#22D3EE]/50 bg-[#22D3EE]/10 text-slate-50'
                  : 'border-[#1E2636] bg-[#0A0D12] text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>all</span>
              <span className="tabular-nums">{corpus.totalCases}</span>
            </button>
            {categoryRows.map(([cat, count]) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`flex items-center justify-between gap-2 rounded border px-2.5 py-2 font-mono text-[11px] transition-colors ${
                  categoryFilter === cat
                    ? cat === 'clean'
                      ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200'
                      : 'border-[#22D3EE]/50 bg-[#22D3EE]/10 text-slate-50'
                    : 'border-[#1E2636] bg-[#0A0D12] text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="truncate">{cat}</span>
                <span className="shrink-0 tabular-nums">{count}</span>
              </button>
            ))}
          </div>
        </section>
      </div>

      {/* Searchable Case List */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2636] px-5 py-3.5">
          <div className="flex items-center gap-3">
            <h2 className="text-[14px] font-semibold text-slate-100">Cases</h2>
            <span className="font-mono text-[11px] tabular-nums text-slate-500">
              {filtered.length} matching
            </span>
          </div>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" aria-hidden="true" />
            <input
              type="search"
              aria-label="Search corpus cases"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search ID, name, path, tag, notes..."
              className="w-[260px] rounded-md border border-[#1E2636] bg-[#0A0D12] py-1.5 pl-8 pr-3 text-[12px] text-slate-100 placeholder:text-slate-600 focus:border-[#22D3EE] focus:outline-none"
            />
          </div>
        </div>

        <div className="max-h-[460px] divide-y divide-[#1E2636]/70 overflow-auto">
          {filtered.length === 0 ? (
            <div className="px-5 py-12 text-center text-[13px] text-slate-500">
              No corpus cases match your search filter.
            </div>
          ) : (
            filtered.slice(0, 120).map((tc) => {
              const expanded = expandedId === tc.id;
              return (
                <div key={tc.id}>
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setExpandedId(expanded ? null : tc.id)}
                    className="flex w-full items-center justify-between gap-4 px-5 py-3 text-left transition-colors hover:bg-[#141D2D]/60"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      {expanded ? (
                        <ChevronDown className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                          <span className="text-[#22D3EE]">{tc.id}</span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-400">{tc.category}</span>
                          <span className="text-slate-600">·</span>
                          <span className={tc.expectedVerdict === 'allowed' ? 'text-emerald-400' : 'text-rose-400'}>
                            expect {tc.expectedVerdict}
                          </span>
                          {tc.variationTarget?.location && (
                            <>
                              <span className="text-slate-600">·</span>
                              <span className="text-slate-500">
                                {tc.variationTarget.location}
                                {tc.variationTarget.key ? `:${tc.variationTarget.key}` : ''}
                              </span>
                            </>
                          )}
                        </div>
                        <div className="mt-0.5 truncate text-[13px] font-medium text-slate-100">
                          {tc.name}
                        </div>
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-slate-500">
                      {tc.request.method} {tc.request.path}
                    </span>
                  </button>

                  {expanded && (
                    <div className="grid grid-cols-1 gap-4 border-t border-[#1E2636] bg-[#0A0D12] px-10 py-4 lg:grid-cols-2">
                      <div className="space-y-2 text-[12px]">
                        <div className="font-semibold text-slate-300">Notes</div>
                        <div className="text-slate-400">{tc.notes}</div>
                        {tc.tags.length > 0 && (
                          <div className="pt-1 font-mono text-[11px] text-slate-500">
                            tags: {tc.tags.join(', ')}
                          </div>
                        )}
                      </div>
                      <div>
                        <div className="mb-1.5 text-[12px] font-semibold text-slate-300">Request Template</div>
                        <pre className="overflow-x-auto rounded border border-[#1E2636] bg-[#06080C] p-3 font-mono text-[11px] leading-relaxed text-cyan-200">
                          {formatCorpusCaseRequest(tc)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
