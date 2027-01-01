import net from 'node:net';

export type PortState = 'open' | 'closed' | 'filtered';
export type PortPreset = 'top-100' | 'top-1000' | 'full';

export interface PortScanResult {
  port: number;
  state: PortState;
  latencyMs: number;
  errorCode?: string;
}

export interface PortScanOptions {
  concurrency?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  /** Shorter timeout used when probes appear filtered/dropped (adaptive mode). */
  filteredTimeoutMs?: number;
  /** Enable adaptive connect timeout adjustment based on observed filtered ratio. */
  adaptiveTimeout?: boolean;
  onResult?: (result: PortScanResult, completed: number, total: number) => void;
}

export interface TwoPhasePortPlan {
  fastPorts: number[];
  remainingPorts: number[];
}

export interface AdaptiveTimeoutInputs {
  baseTimeoutMs: number;
  filteredTimeoutMs?: number;
  observedCompleted: number;
  observedFiltered: number;
  observedOpen: number;
}

/**
 * Curated high-frequency service ports (TCP) used by the `top-100` preset.
 */
const PRIORITY_PORTS: readonly number[] = [
  21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 179, 389, 443, 445, 465, 512, 513,
  514, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1025, 1080, 1194, 1433, 1434, 1521,
  1723, 1883, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 2375, 2376, 2379, 2483, 2484, 3000,
  3001, 3128, 3268, 3269, 3306, 3389, 3690, 4000, 4040, 4200, 4369, 4443, 4500, 5000, 5001,
  5060, 5061, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6667,
  7001, 7070, 7474, 8000, 8001, 8008, 8080, 8081, 8088, 8090, 8161, 8443, 8888, 9000, 9042,
  9090, 9200, 9300, 9418, 9443, 9999, 10000, 11211, 15672, 27017, 27018, 28017,
];

function buildTop1000Ports(): number[] {
  const seen = new Set<number>();
  const ordered: number[] = [];
  const add = (p: number) => {
    if (p >= 1 && p <= 65535 && !seen.has(p)) {
      seen.add(p);
      ordered.push(p);
    }
  };
  for (const p of PRIORITY_PORTS) add(p);
  // Fill remaining slots with sequential low well-known & registered ports up to 1000 distinct ports.
  for (let p = 1; p <= 1024 && ordered.length < 1000; p++) add(p);
  for (let p = 1025; p <= 65535 && ordered.length < 1000; p++) add(p);
  return ordered.sort((a, b) => a - b);
}

export const TOP_100_PORTS: readonly number[] = PRIORITY_PORTS.slice(0, 100).sort((a, b) => a - b);
export const TOP_1000_PORTS: readonly number[] = buildTop1000Ports();
const TOP_100_SET = new Set<number>(TOP_100_PORTS);

/**
 * Splits a requested port list into two phases:
 * - `fastPorts`: high-frequency `top-100` ports (reported immediately)
 * - `remainingPorts`: all remaining ports (scanned in phase 2 / background)
 */
export function partitionPortsTwoPhase(ports: readonly number[]): TwoPhasePortPlan {
  const seen = new Set<number>();
  const fastPorts: number[] = [];
  const remainingPorts: number[] = [];

  for (const port of ports) {
    if (!Number.isInteger(port) || port < 1 || port > 65535 || seen.has(port)) continue;
    seen.add(port);
    if (TOP_100_SET.has(port)) {
      fastPorts.push(port);
    } else {
      remainingPorts.push(port);
    }
  }

  fastPorts.sort((a, b) => a - b);
  remainingPorts.sort((a, b) => a - b);

  // If the user explicitly passed a small custom list with zero top-100 ports, run it all in phase 1.
  if (fastPorts.length === 0 && remainingPorts.length <= 100) {
    return { fastPorts: remainingPorts, remainingPorts: [] };
  }

  return { fastPorts, remainingPorts };
}

/**
 * Computes an adaptive TCP connect timeout:
 * - Keeps `baseTimeoutMs` initially (or when open/responsive ports dominate).
 * - Lowers connect wait toward `filteredTimeoutMs` once many filtered/timed-out probes are observed
 *   so firewalled hosts do not stall the scan.
 */
export function computeAdaptiveConnectTimeout(inputs: AdaptiveTimeoutInputs): number {
  const base = Math.max(50, Math.min(30_000, Math.round(inputs.baseTimeoutMs)));
  const floor = Math.max(
    50,
    Math.min(base, Math.round(inputs.filteredTimeoutMs ?? Math.min(base, 250))),
  );
  if (inputs.observedCompleted < 8) {
    return base;
  }
  const filteredRatio = inputs.observedFiltered / inputs.observedCompleted;
  if (filteredRatio >= 0.7) {
    return floor;
  }
  if (filteredRatio >= 0.4) {
    return Math.round(floor + (base - floor) * 0.45);
  }
  return base;
}

export function fullPortRange(): number[] {
  const ports = new Array<number>(65535);
  for (let i = 0; i < 65535; i++) {
    ports[i] = i + 1;
  }
  return ports;
}

/**
 * Parses a port preset name (`top-100`, `top-1000`, `full`) or explicit port list/ranges
 * (e.g. `22,80,443,8000-8010`). Returns a sorted, deduplicated array of valid TCP ports.
 */
export function parsePortSpec(spec?: string): { preset: string; ports: number[] } {
  const raw = (spec ?? 'top-1000').trim().toLowerCase();
  if (!raw || raw === 'top-1000' || raw === 'top1000' || raw === 'default') {
    return { preset: 'top-1000', ports: [...TOP_1000_PORTS] };
  }
  if (raw === 'top-100' || raw === 'top100' || raw === 'fast') {
    return { preset: 'top-100', ports: [...TOP_100_PORTS] };
  }
  if (raw === 'full' || raw === 'all' || raw === '1-65535') {
    return { preset: 'full', ports: fullPortRange() };
  }

  const set = new Set<number>();
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length === 0) {
    throw new Error(`Invalid port specification "${spec}".`);
  }

  for (const part of parts) {
    const rangeMatch = /^(\d+)-(\d+)$/.exec(part);
    if (rangeMatch) {
      const start = Number.parseInt(rangeMatch[1]!, 10);
      const end = Number.parseInt(rangeMatch[2]!, 10);
      if (start < 1 || end > 65535 || start > end) {
        throw new Error(`Invalid port range "${part}". Ports must be within 1-65535 with start <= end.`);
      }
      for (let p = start; p <= end; p++) set.add(p);
      continue;
    }
    if (/^\d+$/.test(part)) {
      const port = Number.parseInt(part, 10);
      if (port < 1 || port > 65535) {
        throw new Error(`Invalid port "${part}". Ports must be within 1-65535.`);
      }
      set.add(port);
      continue;
    }
    throw new Error(`Invalid port token "${part}". Use presets (top-100, top-1000, full) or ranges like 22,80,8000-8010.`);
  }

  return {
    preset: raw,
    ports: Array.from(set).sort((a, b) => a - b),
  };
}

/**
 * Pure error classifier for plain TCP connect() results.
 * Refused/reset means the host actively answered with RST (closed).
 * Timeouts and unreachable/permission errors mean no answer / packet drop (filtered).
 */
export function classifyConnectError(errorCode?: string): Exclude<PortState, 'open'> {
  if (!errorCode) return 'filtered';
  const code = errorCode.toUpperCase();
  if (code === 'ECONNREFUSED' || code === 'ECONNRESET') {
    return 'closed';
  }
  return 'filtered';
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Plain TCP connect() check against a single host:port.
 * No raw sockets, no SYN scanning.
 */
export function scanPort(host: string, port: number, timeoutMs = 800): Promise<PortScanResult> {
  const start = nowMs();
  const safeTimeout = Math.max(50, Math.min(30_000, Math.round(timeoutMs)));

  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (state: PortState, errorCode?: string) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      try {
        socket.destroy();
      } catch {
        // ignore close errors
      }
      resolve({
        port,
        state,
        latencyMs: Math.max(0, Math.round(nowMs() - start)),
        ...(errorCode ? { errorCode } : {}),
      });
    };

    socket.setTimeout(safeTimeout);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('filtered', 'ETIMEDOUT'));
    socket.once('error', (err: NodeJS.ErrnoException) => {
      const code = err.code ?? 'ERROR';
      finish(classifyConnectError(code), code);
    });

    try {
      socket.connect(port, host);
    } catch (err) {
      const code = err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : 'ERROR';
      finish(classifyConnectError(code), code);
    }
  });
}

/**
 * Scans a list of TCP ports using plain connect() sockets with bounded concurrency,
 * optional RPS pacing, and optional adaptive timeouts for filtered hosts.
 */
export async function scanPorts(
  host: string,
  ports: readonly number[],
  options: PortScanOptions = {},
): Promise<PortScanResult[]> {
  if (ports.length === 0) return [];
  const concurrency = Math.max(1, Math.min(200, Math.floor(options.concurrency ?? 50)));
  const baseTimeoutMs = Math.max(50, Math.min(30_000, Math.floor(options.timeoutMs ?? 800)));
  const adaptiveTimeout = options.adaptiveTimeout !== false;
  const rps = options.rateLimitRps ?? 0;
  const minIntervalMs = rps > 0 ? 1000 / rps : 0;

  const results: PortScanResult[] = new Array(ports.length);
  let nextIdx = 0;
  let completed = 0;
  let filteredObserved = 0;
  let openObserved = 0;
  let nextAllowedAt = nowMs();

  async function pace(): Promise<void> {
    if (minIntervalMs <= 0) return;
    const now = nowMs();
    const scheduled = Math.max(now, nextAllowedAt);
    nextAllowedAt = scheduled + minIntervalMs;
    const wait = scheduled - now;
    if (wait > 0.5) {
      await sleep(wait);
    }
  }

  const workerCount = Math.min(concurrency, ports.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= ports.length) return;
      const port = ports[idx]!;
      await pace();
      const effectiveTimeoutMs = adaptiveTimeout
        ? computeAdaptiveConnectTimeout({
            baseTimeoutMs,
            filteredTimeoutMs: options.filteredTimeoutMs,
            observedCompleted: completed,
            observedFiltered: filteredObserved,
            observedOpen: openObserved,
          })
        : baseTimeoutMs;
      const res = await scanPort(host, port, effectiveTimeoutMs);
      results[idx] = res;
      completed += 1;
      if (res.state === 'filtered') filteredObserved += 1;
      if (res.state === 'open') openObserved += 1;
      options.onResult?.(res, completed, ports.length);
    }
  });

  await Promise.all(workers);
  return results.sort((a, b) => a.port - b.port);
}
