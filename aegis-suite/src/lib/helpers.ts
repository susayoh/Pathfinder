import type {
  AegisLogEntry,
  ExecutedCaseResult,
  PathfinderReport,
  RegressionDiff,
  SeverityLevel,
} from '../../electron/types';

export const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function severityRank(level?: SeverityLevel): number {
  if (!level) return 0;
  return SEVERITY_ORDER[level] ?? 0;
}

export function sortFindingsBySeverity(findings: ExecutedCaseResult[]): ExecutedCaseResult[] {
  return [...findings].sort((a, b) => {
    const rankDiff = severityRank(b.severity?.level) - severityRank(a.severity?.level);
    if (rankDiff !== 0) return rankDiff;
    const scoreDiff = (b.severity?.score ?? 0) - (a.severity?.score ?? 0);
    if (scoreDiff !== 0) return scoreDiff;
    return a.id.localeCompare(b.id);
  });
}

export function formatHttpRequest(finding: ExecutedCaseResult, targetUrl: string): string {
  let hostHeader = '127.0.0.1:8080';
  try {
    hostHeader = new URL(targetUrl).host || hostHeader;
  } catch {
    // Keep default host
  }

  const lines: string[] = [`${finding.request.method} ${finding.request.rawPath} HTTP/1.1`];
  const hasHost = finding.request.headers.some((h) => h.name.toLowerCase() === 'host');
  if (!hasHost) {
    lines.push(`Host: ${hostHeader}`);
  }
  for (const h of finding.request.headers) {
    lines.push(`${h.name}: ${h.value}`);
  }
  if (finding.request.body !== undefined && finding.request.body.length > 0) {
    lines.push('');
    lines.push(finding.request.body);
  }
  return lines.join('\n');
}

export function filterAegisLogs(
  logs: AegisLogEntry[],
  decisionFilter: 'all' | 'allowed' | 'blocked',
  searchQuery: string,
): AegisLogEntry[] {
  const q = searchQuery.trim().toLowerCase();
  return logs.filter((entry) => {
    if (decisionFilter !== 'all' && entry.decision !== decisionFilter) {
      return false;
    }
    if (!q) return true;
    return (
      entry.path.toLowerCase().includes(q) ||
      entry.clientIp.toLowerCase().includes(q) ||
      entry.category.toLowerCase().includes(q) ||
      entry.method.toLowerCase().includes(q) ||
      (entry.reason?.toLowerCase().includes(q) ?? false) ||
      (entry.ruleId?.toLowerCase().includes(q) ?? false)
    );
  });
}

export function formatDuration(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const h = Math.floor(safe / 3600);
  const m = Math.floor((safe % 3600) / 60);
  const s = safe % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function formatPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${value.toFixed(digits)}%`;
}

export function formatDelta(delta: number | null | undefined): string {
  if (delta === null || delta === undefined || !Number.isFinite(delta)) return '0.0%';
  const sign = delta > 0 ? '+' : '';
  return `${sign}${delta.toFixed(1)}%`;
}

export function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toTimeString().slice(0, 8);
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

export function computeClientReportDiff(
  current: PathfinderReport,
  previous: PathfinderReport,
): RegressionDiff {
  const prevMissIds = new Set(previous.misses.map((m) => m.id));
  const currMissIds = new Set(current.misses.map((m) => m.id));
  const prevFpIds = new Set(previous.falsePositives.map((f) => f.id));
  const currFpIds = new Set(current.falsePositives.map((f) => f.id));

  const newMisses = current.misses.filter((m) => !prevMissIds.has(m.id));
  const fixedMisses = previous.misses.filter((m) => !currMissIds.has(m.id));
  const newFalsePositives = current.falsePositives.filter((f) => !prevFpIds.has(f.id));
  const fixedFalsePositives = previous.falsePositives.filter((f) => !currFpIds.has(f.id));

  const prevCats = new Map(previous.byCategory.map((c) => [c.category, c]));
  const currCats = new Map(current.byCategory.map((c) => [c.category, c]));
  const allCats = Array.from(new Set([...prevCats.keys(), ...currCats.keys()])).sort();

  const categoryDeltas = allCats.map((category) => {
    const p = prevCats.get(category);
    const c = currCats.get(category);
    const pRate = p?.blockRate ?? null;
    const cRate = c?.blockRate ?? null;
    return {
      category,
      previousBlockRate: pRate,
      currentBlockRate: cRate,
      delta: pRate !== null && cRate !== null ? Math.round((cRate - pRate) * 100) / 100 : null,
      previousMissed: p?.missed ?? 0,
      currentMissed: c?.missed ?? 0,
      previousFalsePositives: p?.falsePositives ?? 0,
      currentFalsePositives: c?.falsePositives ?? 0,
    };
  });

  const pOverall = previous.summary.blockRate;
  const cOverall = current.summary.blockRate;
  const overallBlockRateDelta =
    pOverall !== null && cOverall !== null ? Math.round((cOverall - pOverall) * 100) / 100 : null;

  return {
    baselineGeneratedAt: previous.generatedAt,
    baselineTarget: previous.target,
    overallBlockRateDelta,
    previousBlockRate: pOverall,
    currentBlockRate: cOverall,
    newMisses,
    fixedMisses,
    newFalsePositives,
    fixedFalsePositives,
    categoryDeltas,
    hasRegression: newMisses.length > 0 || newFalsePositives.length > 0,
  };
}
