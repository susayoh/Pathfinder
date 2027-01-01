import { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Ban,
  Pause,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import type { AegisConfig, AegisSnapshot } from '../../electron/types';
import { filterAegisLogs, formatDuration, formatPct, formatShortTime } from '../lib/helpers';

interface AegisViewProps {
  snapshot: AegisSnapshot;
  isDemoPaused: boolean;
  onToggleDemoPause: () => void;
  onStart: (config: Partial<AegisConfig>) => void;
  onStop: () => void;
  onUpdateConfig: (partial: Partial<AegisConfig>) => void;
  onUnban: (ip: string) => void;
  onClearLogs: () => void;
}

export function AegisView({
  snapshot,
  isDemoPaused,
  onToggleDemoPause,
  onStart,
  onStop,
  onUpdateConfig,
  onUnban,
  onClearLogs,
}: AegisViewProps) {
  const [upstreamInput, setUpstreamInput] = useState(snapshot.config.upstreamUrl);
  const [portInput, setPortInput] = useState(String(snapshot.config.listenPort));
  const [decisionFilter, setDecisionFilter] = useState<'all' | 'allowed' | 'blocked'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [rightPanelTab, setRightPanelTab] = useState<'rules' | 'ratelimit' | 'bans'>('rules');

  const filteredLogs = useMemo(
    () => filterAegisLogs(snapshot.logs, decisionFilter, searchQuery),
    [snapshot.logs, decisionFilter, searchQuery],
  );

  const enabledRulesCount = snapshot.config.rules.filter((r) => r.enabled).length;

  function handleStartStop() {
    if (snapshot.running) {
      onStop();
      return;
    }
    const parsedPort = Number(portInput);
    onStart({
      upstreamUrl: upstreamInput.trim() || snapshot.config.upstreamUrl,
      listenPort: Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 8080,
    });
  }

  function handleToggleRule(category: string) {
    const nextRules = snapshot.config.rules.map((rule) =>
      rule.category === category ? { ...rule, enabled: !rule.enabled } : rule,
    );
    onUpdateConfig({ rules: nextRules });
  }

  function handleToggleRuleAction(category: string) {
    const nextRules = snapshot.config.rules.map((rule) =>
      rule.category === category ? { ...rule, action: rule.action === 'block' ? ('log' as const) : ('block' as const) } : rule,
    );
    onUpdateConfig({ rules: nextRules });
  }

  return (
    <div className="space-y-6">
      {/* Header & Runtime Bar */}
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] pb-5">
        <div className="min-w-0">
          <div className="flex items-center gap-3">
            <h1 className="text-[22px] font-semibold tracking-tight text-slate-50">
              Aegis Proxy
            </h1>
            <span
              className={`font-mono text-[12px] ${
                !snapshot.running
                  ? 'text-slate-500'
                  : snapshot.mode === 'live'
                    ? 'text-emerald-400'
                    : 'text-amber-400'
              }`}
            >
              {!snapshot.running
                ? 'stopped'
                : snapshot.mode === 'live'
                  ? `live · pid ${snapshot.pid ?? '—'} · ${formatDuration(snapshot.stats.uptimeSeconds)}`
                  : `demo mode · ${formatDuration(snapshot.stats.uptimeSeconds)}`}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-slate-400">
            Reverse-proxy WAF telemetry, rule enforcement toggles, rate limits, and active IP bans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 rounded-md border border-[#1E293B] bg-[#111827] px-2.5 py-1.5">
            <label htmlFor="aegis-upstream" className="text-[11px] font-medium text-slate-500">
              Upstream
            </label>
            <input
              id="aegis-upstream"
              type="text"
              value={upstreamInput}
              onChange={(e) => setUpstreamInput(e.target.value)}
              className="w-[180px] bg-transparent font-mono text-[12px] text-slate-100 focus:outline-none"
              placeholder="http://127.0.0.1:4000"
            />
          </div>

          <div className="flex items-center gap-1.5 rounded-md border border-[#1E293B] bg-[#111827] px-2.5 py-1.5">
            <label htmlFor="aegis-port" className="text-[11px] font-medium text-slate-500">
              Port
            </label>
            <input
              id="aegis-port"
              type="number"
              min={1}
              max={65535}
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              className="w-[64px] bg-transparent font-mono text-[12px] tabular-nums text-slate-100 focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={handleStartStop}
            className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md px-4 py-2 text-[13px] font-medium transition-colors ${
              snapshot.running
                ? 'border border-rose-500/35 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                : 'bg-[#38BDF8] text-slate-950 hover:bg-[#7DD3FC]'
            }`}
          >
            {snapshot.running ? (
              <>
                <Square className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
                Stop Proxy
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
                Start Proxy
              </>
            )}
          </button>
        </div>
      </header>

      {snapshot.lastError && (
        <div
          role="alert"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-[13px] text-rose-200"
        >
          {snapshot.lastError}
        </div>
      )}

      {/* KPI Strip */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Aegis live statistics">
        <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Requests / min</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-slate-50">
            {snapshot.stats.requestsPerMin.toLocaleString()}
          </div>
          <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
            {snapshot.stats.totalRequests.toLocaleString()} total observed
          </div>
        </div>

        <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Blocked Requests</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-rose-400">
            {snapshot.stats.blockedCount.toLocaleString()}
          </div>
          <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
            {snapshot.stats.allowedCount.toLocaleString()} allowed through
          </div>
        </div>

        <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Block Rate</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-[#38BDF8]">
            {formatPct(snapshot.stats.blockRate)}
          </div>
          <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
            {enabledRulesCount}/{snapshot.config.rules.length} categories active
          </div>
        </div>

        <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Banned IPs</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
            {snapshot.stats.bannedIpCount}
          </div>
          <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
            threshold {snapshot.config.rateLimit.banThreshold} hits · {snapshot.config.rateLimit.banDurationMinutes}m TTL
          </div>
        </div>
      </section>

      {/* Main Split: Traffic Chart + Logs | Rules / Rate Limit / Bans */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left 8 cols */}
        <div className="space-y-5 xl:col-span-8">
          {/* Area Chart */}
          <section className="rounded-lg border border-[#1E293B] bg-[#111827] p-5">
            <div className="mb-4 flex items-center justify-between gap-3">
              <div>
                <h2 className="text-[14px] font-semibold text-slate-100">Traffic Throughput</h2>
                <p className="text-[12px] text-slate-500">
                  Allowed vs blocked requests per polling interval
                </p>
              </div>
              <div className="flex items-center gap-4 font-mono text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-sm bg-emerald-400" aria-hidden="true" />
                  Allowed
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-sm bg-rose-400" aria-hidden="true" />
                  Blocked
                </span>
              </div>
            </div>

            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={snapshot.timeline} margin={{ top: 8, right: 28, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="aegisAllowedGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10B981" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#10B981" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="aegisBlockedGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#EF4444" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="time"
                    stroke="#64748B"
                    minTickGap={28}
                    tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    stroke="#64748B"
                    tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0F172A',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      fontSize: '12px',
                      fontFamily: 'JetBrains Mono',
                      color: '#E2E8F0',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="allowed"
                    name="Allowed"
                    stroke="#10B981"
                    strokeWidth={2}
                    fill="url(#aegisAllowedGrad)"
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    name="Blocked"
                    stroke="#EF4444"
                    strokeWidth={2}
                    fill="url(#aegisBlockedGrad)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Live Log Stream */}
          <section className="rounded-lg border border-[#1E293B] bg-[#111827]">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E293B] px-5 py-3.5">
              <div className="flex items-center gap-3">
                <h2 className="text-[14px] font-semibold text-slate-100">Live Request Log</h2>
                <span className="font-mono text-[11px] tabular-nums text-slate-500">
                  {filteredLogs.length} / {snapshot.logs.length} shown
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-md border border-[#1E293B] bg-[#0B0F17] p-0.5" role="group" aria-label="Filter logs by decision">
                  {(['all', 'allowed', 'blocked'] as const).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setDecisionFilter(mode)}
                      className={`whitespace-nowrap rounded px-2.5 py-1 text-[11px] font-medium capitalize transition-colors ${
                        decisionFilter === mode
                          ? mode === 'blocked'
                            ? 'bg-rose-500/20 text-rose-300'
                            : mode === 'allowed'
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-[#1E293B] text-slate-100'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {mode}
                    </button>
                  ))}
                </div>

                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" aria-hidden="true" />
                  <input
                    type="search"
                    aria-label="Search request logs"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter IP, path, category..."
                    className="w-[180px] rounded-md border border-[#1E293B] bg-[#0B0F17] py-1 pl-8 pr-2.5 text-[12px] text-slate-200 placeholder:text-slate-600 focus:border-[#38BDF8] focus:outline-none"
                  />
                </div>

                {snapshot.mode === 'demo' && (
                  <button
                    type="button"
                    onClick={onToggleDemoPause}
                    aria-label={isDemoPaused ? 'Resume live demo stream' : 'Pause live demo stream'}
                    className="inline-flex h-[28px] shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-[#1E293B] bg-[#0B0F17] px-2.5 text-[11px] text-slate-300 hover:border-slate-600 hover:text-slate-100"
                  >
                    {isDemoPaused ? <Play className="h-3 w-3" aria-hidden="true" /> : <Pause className="h-3 w-3" aria-hidden="true" />}
                    {isDemoPaused ? 'Resume' : 'Pause'}
                  </button>
                )}

                <button
                  type="button"
                  onClick={onClearLogs}
                  aria-label="Clear request logs"
                  className="inline-flex h-[28px] shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-[#1E293B] bg-[#0B0F17] px-2.5 text-[11px] text-slate-400 hover:border-slate-600 hover:text-slate-200"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                  Clear
                </button>
              </div>
            </div>

            <div className="max-h-[340px] overflow-auto">
              {filteredLogs.length === 0 ? (
                <div className="px-5 py-12 text-center text-[13px] text-slate-500">
                  No log entries match the active filter.
                </div>
              ) : (
                <table className="w-full border-collapse text-left font-mono text-[11px]">
                  <thead className="sticky top-0 bg-[#0D1320] text-[10px] uppercase tracking-wider text-slate-500">
                    <tr className="border-b border-[#1E293B]">
                      <th className="px-3 py-2 font-medium">Time</th>
                      <th className="px-2 py-2 font-medium">Decision</th>
                      <th className="px-2 py-2 font-medium">Code</th>
                      <th className="px-2 py-2 font-medium">Request</th>
                      <th className="px-2 py-2 font-medium">Client IP</th>
                      <th className="px-2 py-2 font-medium">Category</th>
                      <th className="px-3 py-2 text-right font-medium">ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E293B]/60">
                    {filteredLogs.slice(0, 80).map((entry) => {
                      const blocked = entry.decision === 'blocked';
                      return (
                        <tr
                          key={entry.id}
                          className={`transition-colors hover:bg-[#172133]/70 ${
                            blocked ? 'bg-rose-500/[0.03]' : ''
                          }`}
                        >
                          <td className="whitespace-nowrap px-3 py-2 tabular-nums text-slate-500">
                            {formatShortTime(entry.timestamp)}
                          </td>
                          <td className={`whitespace-nowrap px-2 py-2 font-medium ${blocked ? 'text-rose-400' : 'text-emerald-400'}`}>
                            {blocked ? 'BLOCKED' : 'ALLOWED'}
                          </td>
                          <td className={`whitespace-nowrap px-2 py-2 tabular-nums ${blocked ? 'text-rose-300' : 'text-slate-300'}`}>
                            {entry.statusCode}
                          </td>
                          <td className="max-w-[195px] truncate px-2 py-2 text-slate-200" title={`${entry.method} ${entry.path}`}>
                            <span className="mr-1 text-slate-500">{entry.method}</span>
                            {entry.path}
                          </td>
                          <td className="whitespace-nowrap px-2 py-2 tabular-nums text-slate-400">
                            {entry.clientIp}
                          </td>
                          <td className="max-w-[125px] truncate px-2 py-2 text-slate-400" title={entry.category}>
                            {entry.category}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 text-right tabular-nums text-slate-500">
                            {entry.latencyMs}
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

        {/* Right 4 cols: Rules, Rate Limit, Banned IPs */}
        <section className="flex flex-col rounded-lg border border-[#1E293B] bg-[#111827] xl:col-span-4">
          <div className="flex border-b border-[#1E293B]" role="tablist" aria-label="Aegis configuration panels">
            {[
              { id: 'rules' as const, label: 'Rules', count: enabledRulesCount },
              { id: 'ratelimit' as const, label: 'Rate Limit', count: null },
              { id: 'bans' as const, label: 'Banned IPs', count: snapshot.bannedIps.length },
            ].map((tab) => {
              const active = rightPanelTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setRightPanelTab(tab.id)}
                  className={`flex-1 whitespace-nowrap border-b-2 px-3 py-3 text-[12px] font-medium transition-colors ${
                    active
                      ? 'border-[#38BDF8] text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                  {tab.count !== null && (
                    <span className="ml-1.5 font-mono text-[11px] tabular-nums text-slate-500">
                      {tab.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="max-h-[600px] flex-1 overflow-auto p-4">
            {rightPanelTab === 'rules' && (
              <div className="divide-y divide-[#1E293B]/70">
                {snapshot.config.rules.map((rule) => (
                  <div key={rule.category} className="flex items-start justify-between gap-3 py-3 first:pt-0 last:pb-0">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`text-[13px] font-medium ${rule.enabled ? 'text-slate-100' : 'text-slate-500'}`}>
                          {rule.label}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] leading-snug text-slate-500">
                        {rule.description}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleToggleRuleAction(rule.category)}
                        disabled={!rule.enabled}
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider transition-colors disabled:opacity-40 ${
                          rule.action === 'block'
                            ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                            : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        }`}
                      >
                        {rule.action}
                      </button>

                      <button
                        type="button"
                        role="switch"
                        aria-checked={rule.enabled}
                        aria-label={`Toggle ${rule.label} rule`}
                        onClick={() => handleToggleRule(rule.category)}
                        className={`relative h-5 w-9 rounded-full border transition-colors ${
                          rule.enabled
                            ? 'border-[#38BDF8]/60 bg-[#38BDF8]/25'
                            : 'border-slate-700 bg-slate-800'
                        }`}
                      >
                        <span
                          className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                            rule.enabled ? 'translate-x-4 bg-[#38BDF8]' : 'translate-x-0.5 bg-slate-400'
                          }`}
                        />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {rightPanelTab === 'ratelimit' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
                  <div>
                    <div className="text-[13px] font-medium text-slate-100">Rate Limiting</div>
                    <div className="text-[11px] text-slate-500">Throttle &amp; auto-ban abusive clients</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={snapshot.config.rateLimit.enabled}
                    aria-label="Toggle rate limiting"
                    onClick={() =>
                      onUpdateConfig({
                        rateLimit: {
                          ...snapshot.config.rateLimit,
                          enabled: !snapshot.config.rateLimit.enabled,
                        },
                      })
                    }
                    className={`relative h-5 w-9 rounded-full border transition-colors ${
                      snapshot.config.rateLimit.enabled
                        ? 'border-emerald-500/60 bg-emerald-500/25'
                        : 'border-slate-700 bg-slate-800'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        snapshot.config.rateLimit.enabled
                          ? 'translate-x-4 bg-emerald-400'
                          : 'translate-x-0.5 bg-slate-400'
                      }`}
                    />
                  </button>
                </div>

                {[
                  { key: 'requestsPerMinute' as const, label: 'Requests per minute', min: 10, max: 10000, step: 10 },
                  { key: 'burstLimit' as const, label: 'Burst limit', min: 1, max: 500, step: 5 },
                  { key: 'banThreshold' as const, label: 'Auto-ban hit threshold', min: 1, max: 100, step: 1 },
                  { key: 'banDurationMinutes' as const, label: 'Ban duration (minutes)', min: 1, max: 1440, step: 1 },
                ].map((field) => (
                  <label key={field.key} className="block space-y-1.5">
                    <span className="flex items-center justify-between text-[12px] text-slate-300">
                      <span>{field.label}</span>
                      <span className="font-mono text-[12px] tabular-nums text-[#38BDF8]">
                        {snapshot.config.rateLimit[field.key]}
                      </span>
                    </span>
                    <input
                      type="number"
                      min={field.min}
                      max={field.max}
                      step={field.step}
                      value={snapshot.config.rateLimit[field.key]}
                      onChange={(e) => {
                        const val = Number(e.target.value);
                        if (Number.isFinite(val) && val >= 0) {
                          onUpdateConfig({
                            rateLimit: { ...snapshot.config.rateLimit, [field.key]: val },
                          });
                        }
                      }}
                      className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                    />
                  </label>
                ))}

                <div className="flex items-center justify-between rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2.5">
                  <div>
                    <div className="text-[12px] font-medium text-slate-200">Trust Proxy (X-Forwarded-For)</div>
                    <div className="text-[11px] text-slate-500">Required for Pathfinder --use-xff isolation</div>
                  </div>
                  <input
                    type="checkbox"
                    aria-label="Trust proxy X-Forwarded-For header"
                    checked={snapshot.config.rateLimit.trustProxy}
                    onChange={(e) =>
                      onUpdateConfig({
                        rateLimit: { ...snapshot.config.rateLimit, trustProxy: e.target.checked },
                      })
                    }
                    className="h-4 w-4 accent-[#38BDF8]"
                  />
                </div>
              </div>
            )}

            {rightPanelTab === 'bans' && (
              <div className="space-y-3">
                {snapshot.bannedIps.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-12 text-center">
                    <ShieldCheck className="h-8 w-8 text-emerald-400/70" aria-hidden="true" />
                    <div className="mt-2 text-[13px] font-medium text-slate-300">No active IP bans</div>
                    <div className="mt-0.5 text-[12px] text-slate-500">
                      Clients exceeding {snapshot.config.rateLimit.banThreshold} blocked hits appear here.
                    </div>
                  </div>
                ) : (
                  snapshot.bannedIps.map((entry) => (
                    <div
                      key={entry.ip}
                      className="rounded-md border border-[#1E293B] bg-[#0B0F17] p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 font-mono text-[13px] font-medium tabular-nums text-rose-300">
                            <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            {entry.ip}
                          </div>
                          <div className="mt-1 text-[11px] text-slate-400">{entry.reason}</div>
                          <div className="mt-1.5 font-mono text-[11px] text-slate-500 tabular-nums">
                            {entry.hits} hits · exp {formatShortTime(entry.expiresAt)}
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={() => onUnban(entry.ip)}
                          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded border border-[#1E293B] bg-[#111827] px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-[#38BDF8]/50 hover:text-[#38BDF8]"
                        >
                          <RotateCcw className="h-3 w-3" aria-hidden="true" />
                          Unban
                        </button>
                      </div>
                    </div>
                  ))
                )}
                {snapshot.bannedIps.length > 0 && (
                  <div className="flex items-center justify-between pt-2 text-[11px] text-slate-500">
                    <span className="inline-flex items-center gap-1">
                      <Ban className="h-3 w-3" aria-hidden="true" />
                      Active bans synced with proxy config
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
