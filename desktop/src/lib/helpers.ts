import type {
  CorpusCase,
  ExecutedCaseResult,
  PathfinderReport,
  RegressionDiff,
  SeverityLevel,
  StreamedCaseItem,
} from '../../electron/types';

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '::ffff:127.0.0.1']);

export function isLoopbackTarget(rawUrl: string): { valid: boolean; isLoopback: boolean; host: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { valid: false, isLoopback: false, host: '' };
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, isLoopback: false, host: parsed.hostname };
    }
    const norm = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return {
      valid: true,
      isLoopback: LOOPBACK_HOSTS.has(norm),
      host: parsed.hostname,
    };
  } catch {
    return { valid: false, isLoopback: false, host: '' };
  }
}

export function parseTargetInput(raw: string): { valid: boolean; isLoopback: boolean; host: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: false, isLoopback: false, host: '', error: 'Enter a target host, IP, or URL.' };
  if (trimmed.includes('*')) {
    return { valid: false, isLoopback: false, host: '', error: 'Wildcards are forbidden. Use an exact host or IP.' };
  }
  if (trimmed.includes('://')) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { valid: false, isLoopback: false, host: '', error: 'Only http:// and https:// URLs are permitted.' };
      }
      if (parsed.username || parsed.password) {
        return { valid: false, isLoopback: false, host: '', error: 'Embedded credentials are forbidden.' };
      }
      const norm = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      return { valid: true, isLoopback: LOOPBACK_HOSTS.has(norm), host: norm };
    } catch {
      return { valid: false, isLoopback: false, host: '', error: 'Invalid target URL.' };
    }
  }
  if (trimmed.includes('/') || trimmed.includes(' ') || trimmed.includes('@') || trimmed.includes('?') || trimmed.includes('#')) {
    return { valid: false, isLoopback: false, host: '', error: 'Use a bare hostname/IP or full http(s):// URL.' };
  }
  let host = trimmed.toLowerCase();
  if (host.startsWith('[') && host.includes(']')) {
    const end = host.indexOf(']');
    host = host.slice(1, end);
  } else {
    const colons = (host.match(/:/g) ?? []).length;
    if (colons === 1) {
      const [h, p] = host.split(':');
      if (!h || !p || !/^\d{1,5}$/.test(p) || Number(p) < 1 || Number(p) > 65535) {
        return { valid: false, isLoopback: false, host: '', error: 'Invalid host:port value.' };
      }
      host = h;
    }
  }
  if (!host) return { valid: false, isLoopback: false, host: '', error: 'Invalid host.' };
  return { valid: true, isLoopback: LOOPBACK_HOSTS.has(host), host };
}

export interface RunningStats {
  completed: number;
  attacksTotal: number;
  attacksBlocked: number;
  attacksMissed: number;
  cleanTotal: number;
  cleanAllowed: number;
  falsePositives: number;
  rateLimited: number;
  errors: number;
  runningBlockRate: number | null;
}

export function computeRunningStats(items: readonly StreamedCaseItem[]): RunningStats {
  let attacksTotal = 0;
  let attacksBlocked = 0;
  let attacksMissed = 0;
  let cleanTotal = 0;
  let cleanAllowed = 0;
  let falsePositives = 0;
  let rateLimited = 0;
  let errors = 0;

  for (const item of items) {
    if (item.failureKind === 'rate-limited' || item.actualOutcome === 'rate-limited') {
      rateLimited += 1;
    } else if (item.failureKind === 'network-error' || item.failureKind === 'timeout' || item.actualOutcome === 'error') {
      errors += 1;
    }

    if (item.expectedVerdict === 'blocked') {
      attacksTotal += 1;
      if (item.actualOutcome === 'blocked') attacksBlocked += 1;
      else if (item.failureKind === 'miss') attacksMissed += 1;
    } else {
      cleanTotal += 1;
      if (item.actualOutcome === 'allowed') cleanAllowed += 1;
      else if (item.failureKind === 'false-positive') falsePositives += 1;
    }
  }

  return {
    completed: items.length,
    attacksTotal,
    attacksBlocked,
    attacksMissed,
    cleanTotal,
    cleanAllowed,
    falsePositives,
    rateLimited,
    errors,
    runningBlockRate:
      attacksTotal > 0 ? Math.round((attacksBlocked / attacksTotal) * 10000) / 100 : null,
  };
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function sortFindingsBySeverity(items: readonly ExecutedCaseResult[]): ExecutedCaseResult[] {
  return [...items].sort((a, b) => {
    const rankDiff =
      (b.severity ? SEVERITY_RANK[b.severity.level] : 0) -
      (a.severity ? SEVERITY_RANK[a.severity.level] : 0);
    if (rankDiff !== 0) return rankDiff;
    const scoreDiff = (b.severity?.score ?? 0) - (a.severity?.score ?? 0);
    if (scoreDiff !== 0) return scoreDiff;
    return a.id.localeCompare(b.id);
  });
}

export function formatHttpRequest(finding: ExecutedCaseResult, targetUrl: string): string {
  let host = '127.0.0.1:8080';
  try {
    host = new URL(targetUrl).host || host;
  } catch {
    // Keep fallback host
  }
  const lines = [`${finding.request.method} ${finding.request.rawPath} HTTP/1.1`];
  if (!finding.request.headers.some((h) => h.name.toLowerCase() === 'host')) {
    lines.push(`Host: ${host}`);
  }
  for (const h of finding.request.headers) {
    lines.push(`${h.name}: ${h.value}`);
  }
  if (finding.request.body && finding.request.body.length > 0) {
    lines.push('');
    lines.push(finding.request.body);
  }
  return lines.join('\n');
}

export function formatCorpusCaseRequest(tc: CorpusCase): string {
  const req = tc.request;
  let query = '';
  if (req.rawQuery !== undefined && req.rawQuery.length > 0) {
    query = `?${req.rawQuery}`;
  } else if (req.query && Object.keys(req.query).length > 0) {
    query = `?${new URLSearchParams(req.query).toString()}`;
  }
  const lines = [`${req.method} ${req.path}${query} HTTP/1.1`, 'Host: 127.0.0.1:8080'];
  if (req.contentType) {
    lines.push(`Content-Type: ${req.contentType}`);
  }
  if (req.rawHeaders && req.rawHeaders.length > 0) {
    for (const h of req.rawHeaders) lines.push(`${h.name}: ${h.value}`);
  } else if (req.headers) {
    for (const [k, v] of Object.entries(req.headers)) lines.push(`${k}: ${v}`);
  }
  if (req.body && req.body.length > 0) {
    lines.push('');
    lines.push(req.body);
  }
  return lines.join('\n');
}

export function filterCorpusCases(
  cases: readonly CorpusCase[],
  categoryFilter: string,
  searchQuery: string,
): CorpusCase[] {
  const q = searchQuery.trim().toLowerCase();
  return cases.filter((tc) => {
    if (categoryFilter !== 'all' && tc.category !== categoryFilter) return false;
    if (!q) return true;
    return (
      tc.id.toLowerCase().includes(q) ||
      tc.name.toLowerCase().includes(q) ||
      tc.category.toLowerCase().includes(q) ||
      tc.request.path.toLowerCase().includes(q) ||
      tc.notes.toLowerCase().includes(q) ||
      tc.tags.some((t) => t.toLowerCase().includes(q)) ||
      (tc.variationTarget?.location.toLowerCase().includes(q) ?? false) ||
      (tc.variationTarget?.key?.toLowerCase().includes(q) ?? false)
    );
  });
}

export function computeReportDiff(current: PathfinderReport, previous: PathfinderReport): RegressionDiff {
  const prevMissIds = new Set(previous.misses.map((m) => m.id));
  const currMissIds = new Set(current.misses.map((m) => m.id));
  const prevFpIds = new Set(previous.falsePositives.map((f) => f.id));
  const currFpIds = new Set(current.falsePositives.map((f) => f.id));

  const newMisses = current.misses.filter((m) => !prevMissIds.has(m.id));
  const fixedMisses = previous.misses.filter((m) => !currMissIds.has(m.id));
  const newFalsePositives = current.falsePositives.filter((f) => !prevFpIds.has(f.id));
  const fixedFalsePositives = previous.falsePositives.filter((f) => !currFpIds.has(f.id));

  const prevMap = new Map(previous.byCategory.map((c) => [c.category, c]));
  const currMap = new Map(current.byCategory.map((c) => [c.category, c]));
  const allCats = Array.from(new Set([...prevMap.keys(), ...currMap.keys()])).sort();

  const categoryDeltas = allCats.map((category) => {
    const p = prevMap.get(category);
    const c = currMap.get(category);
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
  return {
    baselineGeneratedAt: previous.generatedAt,
    baselineTarget: previous.target,
    overallBlockRateDelta:
      pOverall !== null && cOverall !== null ? Math.round((cOverall - pOverall) * 100) / 100 : null,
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

export function formatPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${value.toFixed(digits)}%`;
}

export function formatDelta(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '0.0%';
  return `${value > 0 ? '+' : ''}${value.toFixed(1)}%`;
}

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export interface ThroughputEta {
  elapsedMs: number;
  rps: number;
  etaMs: number | null;
}

/**
 * Computes live throughput (req/s) and estimated remaining time (ms) from completed/total progress.
 */
export function computeThroughputAndEta(
  completed: number,
  total: number,
  startedAtMs: number | null,
  nowMs: number = Date.now(),
): ThroughputEta {
  if (startedAtMs === null || !Number.isFinite(startedAtMs) || startedAtMs <= 0) {
    return { elapsedMs: 0, rps: 0, etaMs: null };
  }
  const elapsedMs = Math.max(1, nowMs - startedAtMs);
  if (completed <= 0) {
    return { elapsedMs, rps: 0, etaMs: null };
  }
  const rps = Math.round((completed / (elapsedMs / 1000)) * 10) / 10;
  if (total <= 0) {
    return { elapsedMs, rps, etaMs: null };
  }
  if (completed >= total) {
    return { elapsedMs, rps, etaMs: 0 };
  }
  const ratePerMs = completed / elapsedMs;
  return {
    elapsedMs,
    rps,
    etaMs: Math.round((total - completed) / ratePerMs),
  };
}

export function formatEta(etaMs: number | null | undefined): string {
  if (etaMs === null || etaMs === undefined || !Number.isFinite(etaMs) || etaMs < 0) return '—';
  if (etaMs === 0) return '0s';
  if (etaMs < 1000) return '<1s';
  const totalSec = Math.ceil(etaMs / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m ${String(secs).padStart(2, '0')}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${String(remMins).padStart(2, '0')}m`;
}

