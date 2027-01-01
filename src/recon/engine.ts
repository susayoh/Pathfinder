import type { SeverityLevel } from '../report/severity.js';
import { nowEventTs, type PathfinderEventSink } from '../runner/events.js';
import type { TargetSafetyOptions } from '../runner/safety.js';
import type { TargetAuthorizationRecord } from '../runner/target-modes.js';
import {
  analyzeDnsRecords,
  dnsAdvisoriesToExposureFindings,
  type DnsReconReport,
} from './dns.js';
import {
  DEFAULT_HTTP_ADMIN_PATHS,
  runExposureChecks,
  type ReconExposureFinding,
} from './exposures.js';
import { fingerprintPort, type ServiceFingerprint } from './fingerprint.js';
import { parsePortSpec, partitionPortsTwoPhase, scanPorts, type PortScanResult } from './ports.js';
import { enforceReconTargetSafety } from './scope.js';
import {
  analyzeTlsEndpoint,
  tlsIssuesToExposureFindings,
  type TlsEndpointAnalysis,
  type TlsReconSummary,
} from './tls.js';

export interface ReconOptions {
  target: string;
  /** Preset (`top-100`, `top-1000`, `full`) or explicit list/ranges (e.g. `22,80,8000-8010`). Default: `top-1000`. */
  ports?: string;
  concurrency?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  /** Shorter connect timeout used when probes appear filtered/dropped. */
  filteredTimeoutMs?: number;
  /** Longer timeout reserved for banner grabbing / open port fingerprinting. */
  openTimeoutMs?: number;
  /** Enable adaptive connect timeouts based on observed filtered ratio (default: true). */
  adaptiveTimeout?: boolean;
  /** Enable two-phase scan: top-100 fast pass reports immediately, remainder runs second (default: true). */
  twoPhase?: boolean;
  /** Concurrency for parallel banner grabbing and TLS checks (default: 16). */
  bannerConcurrency?: number;
  /** Run read-only service exposure checks on open services. Default: `true`. */
  serviceChecks?: boolean;
  /** Opt-in read-only TLS/certificate analysis on TLS-capable ports. Default: `false`. */
  tlsCheck?: boolean;
  /** Opt-in read-only DNS record & hygiene checks (A/AAAA/MX/NS/TXT/DMARC). Default: `false`. */
  dnsCheck?: boolean;
  /** Custom admin paths for HTTP panel discovery. */
  httpAdminPaths?: readonly string[];
  safety?: TargetSafetyOptions;
  authorization?: TargetAuthorizationRecord;
  onEvent?: PathfinderEventSink;
  onProgress?: (completed: number, total: number, latest: PortScanResult) => void;
  /** Invoked immediately after the top-100 fast pass completes with its partial report. */
  onPhase1Complete?: (partialReport: ReconReport) => void;
}

export interface TwoPhaseReconHandle {
  /** Fast pass (top-100) report, available immediately once phase 1 finishes. */
  phase1: ReconReport;
  /** Final merged report once background remainder scanning completes. */
  complete: Promise<ReconReport>;
}

export interface ReconReport {
  schemaVersion: '1.0.0';
  tool: string;
  generatedAt: string;
  target: string;
  host: string;
  isLoopback: boolean;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  authorization?: TargetAuthorizationRecord;
  scopeOwner?: string;
  preset: string;
  durationMs: number;
  portsScanned: number;
  openPorts: PortScanResult[];
  closedCount: number;
  filteredCount: number;
  services: ServiceFingerprint[];
  httpUrls: string[];
  exposures: ReconExposureFinding[];
  tls?: TlsReconSummary;
  dns?: DnsReconReport;
  /** Offensive checks intentionally excluded from automated recon. */
  excludedChecks: string[];
  summary: {
    openCount: number;
    closedCount: number;
    filteredCount: number;
    servicesIdentified: number;
    httpServices: number;
    exposuresCount: number;
    severityCounts: Record<SeverityLevel, number>;
  };
}

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  const limit = Math.max(1, Math.min(concurrency, items.length));
  let nextIdx = 0;

  const workers = Array.from({ length: limit }, async () => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) return;
      results[idx] = await fn(items[idx]!, idx);
    }
  });

  await Promise.all(workers);
  return results;
}

function collectHttpUrls(services: readonly ServiceFingerprint[]): string[] {
  return Array.from(
    new Set(
      services
        .filter((s) => (s.service === 'http' || s.service === 'https') && s.http?.url)
        .map((s) => s.http!.url),
    ),
  );
}

function buildReconReport(params: {
  options: ReconOptions;
  verified: ReturnType<typeof enforceReconTargetSafety>;
  preset: string;
  durationMs: number;
  portsScanned: number;
  openPorts: PortScanResult[];
  closedCount: number;
  filteredCount: number;
  services: ServiceFingerprint[];
  exposures: ReconExposureFinding[];
  tlsSummary?: TlsReconSummary;
  dnsReport?: DnsReconReport;
}): ReconReport {
  const sortedOpen = [...params.openPorts].sort((a, b) => a.port - b.port);
  const sortedServices = [...params.services].sort((a, b) => a.port - b.port);
  const httpUrls = collectHttpUrls(sortedServices);
  const sortedExposures = [...params.exposures].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
  );
  const severityCounts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const ex of sortedExposures) {
    severityCounts[ex.severity] += 1;
  }

  return {
    schemaVersion: '1.0.0',
    tool: 'pathfinder-recon',
    generatedAt: new Date().toISOString(),
    target: params.options.target,
    host: params.verified.host,
    isLoopback: params.verified.isLoopback,
    authorizedBy: params.verified.authorizedBy,
    ...(params.options.authorization ? { authorization: params.options.authorization } : {}),
    ...(params.verified.scopeOwner ? { scopeOwner: params.verified.scopeOwner } : {}),
    preset: params.preset,
    durationMs: params.durationMs,
    portsScanned: params.portsScanned,
    openPorts: sortedOpen,
    closedCount: params.closedCount,
    filteredCount: params.filteredCount,
    services: sortedServices,
    httpUrls,
    exposures: sortedExposures,
    ...(params.tlsSummary ? { tls: params.tlsSummary } : {}),
    ...(params.dnsReport ? { dns: params.dnsReport } : {}),
    excludedChecks: ['default-credentials', 'smb-share-enumeration'],
    summary: {
      openCount: sortedOpen.length,
      closedCount: params.closedCount,
      filteredCount: params.filteredCount,
      servicesIdentified: sortedServices.filter((s) => s.service !== 'unknown').length,
      httpServices: httpUrls.length,
      exposuresCount: sortedExposures.length,
      severityCounts,
    },
  };
}

/**
 * Executes a two-phase safety-enforced network reconnaissance pass:
 * - Phase 1 scans the `top-100` fast ports, grabs banners in parallel, emits events immediately,
 *   and returns `phase1` so callers (e.g., web planning) do not wait for the remaining ports.
 * - Phase 2 scans the remaining ports in the background and resolves `complete` with the merged report.
 */
export async function runReconTwoPhase(options: ReconOptions): Promise<TwoPhaseReconHandle> {
  const verified = enforceReconTargetSafety(options.target, options.safety);
  const { preset, ports } = parsePortSpec(options.ports);
  const timeoutMs = Math.max(50, Math.min(30_000, Math.floor(options.timeoutMs ?? 800)));
  const filteredTimeoutMs = options.filteredTimeoutMs
    ? Math.max(50, Math.min(timeoutMs, Math.floor(options.filteredTimeoutMs)))
    : Math.min(timeoutMs, 250);
  const openTimeoutMs = Math.max(timeoutMs, Math.floor(options.openTimeoutMs ?? 1200));
  const adaptiveTimeout = options.adaptiveTimeout !== false;
  const concurrency = Math.max(1, Math.min(200, Math.floor(options.concurrency ?? 50)));
  const bannerConcurrency = Math.max(1, Math.min(64, Math.floor(options.bannerConcurrency ?? 16)));
  const serviceChecks = options.serviceChecks !== false;
  const start = nowMs();

  options.onEvent?.({
    type: 'recon:start',
    ts: nowEventTs(),
    host: verified.host,
    preset,
    totalPorts: ports.length,
  });

  const plan =
    options.twoPhase === false
      ? { fastPorts: ports, remainingPorts: [] as number[] }
      : partitionPortsTwoPhase(ports);

  const totalPorts = ports.length;
  let globalCompleted = 0;

  async function scanAndFingerprintBatch(
    batchPorts: readonly number[],
  ): Promise<{
    scanResults: PortScanResult[];
    openPorts: PortScanResult[];
    closedCount: number;
    filteredCount: number;
    services: ServiceFingerprint[];
  }> {
    if (batchPorts.length === 0) {
      return { scanResults: [], openPorts: [], closedCount: 0, filteredCount: 0, services: [] };
    }

    const scanResults = await scanPorts(verified.host, batchPorts, {
      concurrency,
      rateLimitRps: options.rateLimitRps,
      timeoutMs,
      filteredTimeoutMs,
      adaptiveTimeout,
      onResult: (res) => {
        globalCompleted += 1;
        if (res.state === 'open') {
          options.onEvent?.({
            type: 'recon:port',
            ts: nowEventTs(),
            host: verified.host,
            port: res.port,
            state: res.state,
            latencyMs: res.latencyMs,
          });
        }
        options.onProgress?.(globalCompleted, totalPorts, res);
      },
    });

    const openPorts = scanResults.filter((r) => r.state === 'open');
    const closedCount = scanResults.filter((r) => r.state === 'closed').length;
    const filteredCount = scanResults.filter((r) => r.state === 'filtered').length;

    // Parallel banner grabbing across all discovered open ports.
    const services = await mapWithConcurrency(openPorts, bannerConcurrency, async (op) => {
      const fp = await fingerprintPort(verified.host, op.port, {
        timeoutMs: openTimeoutMs,
      });
      options.onEvent?.({
        type: 'recon:service',
        ts: nowEventTs(),
        host: verified.host,
        port: fp.port,
        service: fp.service,
        product: fp.product,
        version: fp.version,
        banner: fp.banner,
        confidence: fp.confidence,
        url: fp.http?.url,
      });
      return fp;
    });

    return { scanResults, openPorts, closedCount, filteredCount, services };
  }

  // --- Phase 1: fast top-100 pass ---
  const phase1Start = nowMs();
  const fastBatch = await scanAndFingerprintBatch(plan.fastPorts);
  const phase1DurationMs = Math.max(0, Math.round(nowMs() - phase1Start));

  const phase1HttpUrls = collectHttpUrls(fastBatch.services);
  options.onEvent?.({
    type: 'recon:phase',
    ts: nowEventTs(),
    host: verified.host,
    phase: 'fast',
    portsScanned: plan.fastPorts.length,
    openCount: fastBatch.openPorts.length,
    httpCount: phase1HttpUrls.length,
    durationMs: phase1DurationMs,
  });

  const phase1Report = buildReconReport({
    options,
    verified,
    preset,
    durationMs: Math.max(0, Math.round(nowMs() - start)),
    portsScanned: plan.fastPorts.length,
    openPorts: fastBatch.openPorts,
    closedCount: fastBatch.closedCount,
    filteredCount: fastBatch.filteredCount,
    services: fastBatch.services,
    exposures: [],
  });

  options.onPhase1Complete?.(phase1Report);

  // --- Phase 2: remainder + exposure/TLS/DNS checks ---
  const complete = (async (): Promise<ReconReport> => {
    const phase2Start = nowMs();
    const remBatch = await scanAndFingerprintBatch(plan.remainingPorts);
    if (plan.remainingPorts.length > 0) {
      const remHttpUrls = collectHttpUrls(remBatch.services);
      options.onEvent?.({
        type: 'recon:phase',
        ts: nowEventTs(),
        host: verified.host,
        phase: 'remainder',
        portsScanned: plan.remainingPorts.length,
        openCount: remBatch.openPorts.length,
        httpCount: remHttpUrls.length,
        durationMs: Math.max(0, Math.round(nowMs() - phase2Start)),
      });
    }

    const openPorts = [...fastBatch.openPorts, ...remBatch.openPorts];
    const closedCount = fastBatch.closedCount + remBatch.closedCount;
    const filteredCount = fastBatch.filteredCount + remBatch.filteredCount;
    const services = [...fastBatch.services, ...remBatch.services].sort((a, b) => a.port - b.port);

    const exposures = serviceChecks
      ? await runExposureChecks(verified.host, services, {
          timeoutMs: openTimeoutMs,
          httpAdminPaths: options.httpAdminPaths ?? DEFAULT_HTTP_ADMIN_PATHS,
          rateLimitRps: options.rateLimitRps,
        })
      : [];

    let tlsSummary: TlsReconSummary | undefined;
    if (options.tlsCheck) {
      const tlsPorts = Array.from(
        new Set<number>(
          services
            .filter((s) => s.tls || s.service === 'https' || s.port === 443 || s.port === 8443)
            .map((s) => s.port),
        ),
      );
      const tlsMaybe = await mapWithConcurrency(tlsPorts, bannerConcurrency, async (port) =>
        analyzeTlsEndpoint(verified.host, port, {
          timeoutMs: Math.max(openTimeoutMs, 2000),
        }),
      );
      const tlsResults: TlsEndpointAnalysis[] = tlsMaybe.filter(
        (item): item is TlsEndpointAnalysis => item !== null,
      );
      if (tlsResults.length > 0) {
        const tlsFindings = tlsIssuesToExposureFindings(tlsResults);
        exposures.push(...tlsFindings);
        tlsSummary = {
          results: tlsResults,
          issuesCount: tlsFindings.length,
        };
      } else {
        tlsSummary = { results: [], issuesCount: 0 };
      }
    }

    let dnsReport: DnsReconReport | undefined;
    if (options.dnsCheck) {
      dnsReport = await analyzeDnsRecords(verified.host);
      const dnsFindings = dnsAdvisoriesToExposureFindings(dnsReport);
      exposures.push(...dnsFindings);
    }

    const durationMs = Math.max(0, Math.round(nowMs() - start));
    const report = buildReconReport({
      options,
      verified,
      preset,
      durationMs,
      portsScanned: totalPorts,
      openPorts,
      closedCount,
      filteredCount,
      services,
      exposures,
      tlsSummary,
      dnsReport,
    });

    for (const ex of report.exposures) {
      options.onEvent?.({
        type: 'recon:exposure',
        ts: nowEventTs(),
        id: ex.id,
        host: verified.host,
        port: ex.port,
        service: ex.service,
        check: ex.check,
        severity: ex.severity,
        title: ex.title,
        evidence: ex.evidence,
        remediation: ex.remediation,
        url: ex.url,
      });
    }

    options.onEvent?.({
      type: 'recon:complete',
      ts: nowEventTs(),
      host: verified.host,
      durationMs,
      openCount: report.summary.openCount,
      closedCount: report.summary.closedCount,
      filteredCount: report.summary.filteredCount,
      exposuresCount: report.summary.exposuresCount,
    });

    return report;
  })();

  return { phase1: phase1Report, complete };
}

/**
 * Executes a safety-enforced network reconnaissance pass:
 * 1. Validates target against Pathfinder's scope + allowlist rails (loopback default).
 * 2. Runs two-phase plain TCP connect() scan (top-100 fast pass reported immediately, remainder second)
 *    with adaptive timeouts for filtered hosts.
 * 3. Grabs banners and fingerprints open ports in parallel across common protocols.
 * 4. Optionally runs non-destructive, read-only exposure, TLS, and DNS checks.
 */
export async function runRecon(options: ReconOptions): Promise<ReconReport> {
  const handle = await runReconTwoPhase(options);
  return handle.complete;
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Renders a standalone Markdown report for `pathfinder recon`.
 */
export function renderReconMarkdown(report: ReconReport): string {
  const lines: string[] = [];
  lines.push('# Pathfinder Network Recon Report');
  lines.push('');
  lines.push(`- **Target:** \`${report.host}\` (authorized by: \`${report.authorizedBy}\`)`);
  if (report.authorization) {
    const auth = report.authorization;
    const parts = [
      `mode=\`${auth.mode}\``,
      `confirmed=\`${auth.confirmedAt}\``,
      ...(auth.scopeSource ? [`scope=\`${auth.scopeSource}\``] : []),
      ...(auth.ticket ? [`ticket=\`${escapeCell(auth.ticket)}\``] : []),
      ...(auth.expiresAt ? [`expires=\`${auth.expiresAt}\``] : []),
    ];
    lines.push(`- **Authorization:** ${parts.join(' · ')}`);
  }
  lines.push(`- **Generated:** \`${report.generatedAt}\``);
  lines.push(`- **Port Preset:** \`${report.preset}\` (${report.portsScanned} ports scanned)`);
  lines.push(`- **Duration:** ${report.durationMs} ms`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Open Ports | ${report.summary.openCount} |`);
  lines.push(`| Closed Ports | ${report.summary.closedCount} |`);
  lines.push(`| Filtered Ports | ${report.summary.filteredCount} |`);
  lines.push(`| Services Identified | ${report.summary.servicesIdentified} |`);
  lines.push(`| HTTP(S) Services | ${report.summary.httpServices} |`);
  lines.push(`| Read-Only Exposures | ${report.summary.exposuresCount} |`);
  lines.push('');
  lines.push(...renderReconReportSection(report));
  return lines.join('\n') + '\n';
}

/**
 * Renders the embeddable Markdown section for combined Pathfinder web + recon reports.
 */
export function renderReconReportSection(report: ReconReport): string[] {
  const lines: string[] = [];
  lines.push('## Network Reconnaissance');
  lines.push('');
  lines.push(
    `Scanned **${report.portsScanned}** TCP port(s) on \`${report.host}\` (\`${report.preset}\`): ` +
      `**${report.summary.openCount}** open, **${report.summary.closedCount}** closed, **${report.summary.filteredCount}** filtered ` +
      `(${report.durationMs} ms).`,
  );
  lines.push('');

  if (report.services.length > 0) {
    lines.push('### Discovered Services');
    lines.push('');
    lines.push('| Port | Service | Product / Version | Confidence | Banner |');
    lines.push('| ---: | --- | --- | --- | --- |');
    for (const s of report.services) {
      const pv = [s.product, s.version].filter(Boolean).join(' ') || '—';
      lines.push(
        `| ${s.port} | \`${s.service}\` | ${escapeCell(pv)} | ${s.confidence} | ${escapeCell(s.banner)} |`,
      );
    }
    lines.push('');
  } else {
    lines.push('_No open TCP services detected in the scanned port range._');
    lines.push('');
  }

  if (report.exposures.length > 0) {
    lines.push(`### Service Exposures (${report.exposures.length})`);
    lines.push('');
    for (const ex of report.exposures) {
      lines.push(`- [**${ex.severity.toUpperCase()}**] **${escapeCell(ex.title)}** (\`${ex.service}\`, port ${ex.port})`);
      lines.push(`  - Evidence: ${escapeCell(ex.evidence)}`);
      lines.push(`  - Remediation: ${escapeCell(ex.remediation)}`);
    }
    lines.push('');
  } else {
    lines.push('_No read-only service exposures flagged._');
    lines.push('');
  }

  if (report.tls && report.tls.results.length > 0) {
    lines.push('### TLS / Certificate Analysis');
    lines.push('');
    lines.push('| Port | Protocol | Cipher | Expiry (days) | Self-Signed | Issues |');
    lines.push('| ---: | --- | --- | ---: | --- | ---: |');
    for (const t of report.tls.results) {
      lines.push(
        `| ${t.port} | \`${escapeCell(t.protocol ?? 'unknown')}\` | \`${escapeCell(t.cipherName ?? 'unknown')}\` | ${t.certificate?.daysUntilExpiry ?? '—'} | ${t.certificate?.selfSigned ? 'yes' : 'no'} | ${t.issues.length} |`,
      );
    }
    lines.push('');
  }

  if (report.dns) {
    lines.push('### DNS Record Checks');
    lines.push('');
    if (report.dns.skippedReason) {
      lines.push(`_${escapeCell(report.dns.skippedReason)}_`);
    } else if (report.dns.records.length > 0) {
      lines.push('| Type | Name | Value |');
      lines.push('| --- | --- | --- |');
      for (const rec of report.dns.records.slice(0, 30)) {
        lines.push(`| \`${rec.type}\` | \`${escapeCell(rec.name)}\` | ${escapeCell(rec.value)} |`);
      }
    } else {
      lines.push('_No DNS records resolved._');
    }
    lines.push('');
  }

  if (report.excludedChecks.length > 0) {
    lines.push(
      `> Note: Offensive/state-changing checks intentionally excluded: \`${report.excludedChecks.join('`, `')}\`.`,
    );
    lines.push('');
  }

  return lines;
}
