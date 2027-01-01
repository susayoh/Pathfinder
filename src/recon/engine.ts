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
import { parsePortSpec, scanPorts, type PortScanResult } from './ports.js';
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

/**
 * Executes a safety-enforced network reconnaissance pass:
 * 1. Validates target against Pathfinder's scope + allowlist rails (loopback default).
 * 2. Runs plain TCP connect() scan (no raw sockets / no SYN scan).
 * 3. Grabs banners and fingerprints open ports across 12 common protocols.
 * 4. Optionally runs non-destructive, read-only exposure checks.
 */
export async function runRecon(options: ReconOptions): Promise<ReconReport> {
  const verified = enforceReconTargetSafety(options.target, options.safety);
  const { preset, ports } = parsePortSpec(options.ports);
  const timeoutMs = Math.max(50, Math.min(30_000, Math.floor(options.timeoutMs ?? 800)));
  const concurrency = Math.max(1, Math.min(200, Math.floor(options.concurrency ?? 50)));
  const serviceChecks = options.serviceChecks !== false;
  const start = nowMs();

  options.onEvent?.({
    type: 'recon:start',
    ts: nowEventTs(),
    host: verified.host,
    preset,
    totalPorts: ports.length,
  });

  const scanResults = await scanPorts(verified.host, ports, {
    concurrency,
    rateLimitRps: options.rateLimitRps,
    timeoutMs,
    onResult: (res, completed, total) => {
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
      options.onProgress?.(completed, total, res);
    },
  });

  const openPorts = scanResults.filter((r) => r.state === 'open');
  const closedCount = scanResults.filter((r) => r.state === 'closed').length;
  const filteredCount = scanResults.filter((r) => r.state === 'filtered').length;

  const services: ServiceFingerprint[] = [];
  for (const op of openPorts) {
    const fp = await fingerprintPort(verified.host, op.port, {
      timeoutMs: Math.max(timeoutMs, 1200),
    });
    services.push(fp);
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
  }

  const httpUrls = Array.from(
    new Set(
      services
        .filter((s) => (s.service === 'http' || s.service === 'https') && s.http?.url)
        .map((s) => s.http!.url),
    ),
  );

  const exposures = serviceChecks
    ? await runExposureChecks(verified.host, services, {
        timeoutMs: Math.max(timeoutMs, 1200),
        httpAdminPaths: options.httpAdminPaths ?? DEFAULT_HTTP_ADMIN_PATHS,
        rateLimitRps: options.rateLimitRps,
      })
    : [];

  let tlsSummary: TlsReconSummary | undefined;
  if (options.tlsCheck) {
    const tlsPorts = new Set<number>(
      services.filter((s) => s.tls || s.service === 'https' || s.port === 443 || s.port === 8443).map((s) => s.port),
    );
    const tlsResults: TlsEndpointAnalysis[] = [];
    for (const port of tlsPorts) {
      const analysis = await analyzeTlsEndpoint(verified.host, port, {
        timeoutMs: Math.max(timeoutMs, 2000),
      });
      if (analysis) tlsResults.push(analysis);
    }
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

  exposures.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  for (const ex of exposures) {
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

  const severityCounts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const ex of exposures) {
    severityCounts[ex.severity] += 1;
  }

  const durationMs = Math.max(0, Math.round(nowMs() - start));
  const report: ReconReport = {
    schemaVersion: '1.0.0',
    tool: 'pathfinder-recon',
    generatedAt: new Date().toISOString(),
    target: options.target,
    host: verified.host,
    isLoopback: verified.isLoopback,
    authorizedBy: verified.authorizedBy,
    ...(options.authorization ? { authorization: options.authorization } : {}),
    ...(verified.scopeOwner ? { scopeOwner: verified.scopeOwner } : {}),
    preset,
    durationMs,
    portsScanned: ports.length,
    openPorts,
    closedCount,
    filteredCount,
    services,
    httpUrls,
    exposures,
    ...(tlsSummary ? { tls: tlsSummary } : {}),
    ...(dnsReport ? { dns: dnsReport } : {}),
    excludedChecks: ['default-credentials', 'smb-share-enumeration'],
    summary: {
      openCount: openPorts.length,
      closedCount,
      filteredCount,
      servicesIdentified: services.filter((s) => s.service !== 'unknown').length,
      httpServices: httpUrls.length,
      exposuresCount: exposures.length,
      severityCounts,
    },
  };

  options.onEvent?.({
    type: 'recon:complete',
    ts: nowEventTs(),
    host: verified.host,
    durationMs,
    openCount: openPorts.length,
    closedCount,
    filteredCount,
    exposuresCount: exposures.length,
  });

  return report;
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
