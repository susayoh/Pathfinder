import dns from 'node:dns/promises';
import net from 'node:net';
import type { SeverityLevel } from '../report/severity.js';
import type { ReconExposureFinding } from './exposures.js';

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'NS' | 'TXT' | 'DMARC';

export interface DnsRecordEntry {
  type: DnsRecordType;
  name: string;
  value: string;
}

export interface DnsAdvisory {
  id: string;
  severity: SeverityLevel;
  title: string;
  evidence: string;
  remediation: string;
}

export interface DnsReconReport {
  host: string;
  skippedReason?: string;
  records: DnsRecordEntry[];
  advisories: DnsAdvisory[];
}

/**
 * Pure DNS hygiene analyzer checking SPF, DMARC, and mail/nameserver presence.
 */
export function evaluateDnsRecords(host: string, records: readonly DnsRecordEntry[]): DnsAdvisory[] {
  const advisories: DnsAdvisory[] = [];
  const txtValues = records.filter((r) => r.type === 'TXT').map((r) => r.value.toLowerCase());
  const dmarcValues = records.filter((r) => r.type === 'DMARC').map((r) => r.value.toLowerCase());
  const hasMx = records.some((r) => r.type === 'MX');
  const hasSpf = txtValues.some((v) => v.includes('v=spf1'));
  const hasDmarc = dmarcValues.some((v) => v.includes('v=dmarc1'));

  if (hasMx && !hasSpf) {
    advisories.push({
      id: `dns-missing-spf-${host}`,
      severity: 'low',
      title: 'Missing SPF record for mail-enabled domain',
      evidence: `${host} publishes MX record(s) without a v=spf1 TXT policy.`,
      remediation: 'Publish a restrictive SPF TXT record (e.g., v=spf1 ... -all) to mitigate spoofing.',
    });
  }

  if (hasMx && !hasDmarc) {
    advisories.push({
      id: `dns-missing-dmarc-${host}`,
      severity: 'low',
      title: 'Missing DMARC record for mail-enabled domain',
      evidence: `${host} publishes MX record(s) without a _dmarc.${host} v=DMARC1 TXT record.`,
      remediation: 'Publish a DMARC policy at _dmarc.<domain> starting with p=none/quarantine and migrate to p=reject.',
    });
  }

  if (hasSpf && txtValues.some((v) => v.includes('v=spf1') && v.includes('+all'))) {
    advisories.push({
      id: `dns-permissive-spf-${host}`,
      severity: 'medium',
      title: 'Overly permissive SPF record (+all)',
      evidence: `SPF TXT policy on ${host} ends with +all, authorizing any sender.`,
      remediation: 'Replace +all with ~all or -all to restrict authorized mail senders.',
    });
  }

  if (hasDmarc && dmarcValues.some((v) => v.includes('p=none'))) {
    advisories.push({
      id: `dns-monitor-dmarc-${host}`,
      severity: 'low',
      title: 'DMARC policy is in monitor-only mode (p=none)',
      evidence: `_dmarc.${host} sets p=none, which does not quarantine or reject spoofed mail.`,
      remediation: 'After reviewing DMARC aggregate reports, tighten policy to p=quarantine or p=reject.',
    });
  }

  return advisories;
}

async function safeResolve<T>(fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch {
    return null;
  }
}

/**
 * Performs read-only DNS record lookups (A, AAAA, CNAME, MX, NS, TXT, _dmarc)
 * for non-IP hostnames and emits defensive email/DNS hygiene advisories.
 */
export async function analyzeDnsRecords(host: string): Promise<DnsReconReport> {
  const cleanHost = host.trim().replace(/^\[|\]$/g, '');
  if (!cleanHost || net.isIP(cleanHost) !== 0 || cleanHost.toLowerCase() === 'localhost') {
    return {
      host: cleanHost,
      skippedReason: 'DNS record checks skipped for IP literal or localhost target.',
      records: [],
      advisories: [],
    };
  }

  const records: DnsRecordEntry[] = [];
  const [a, aaaa, cname, mx, ns, txt, dmarc] = await Promise.all([
    safeResolve(() => dns.resolve4(cleanHost)),
    safeResolve(() => dns.resolve6(cleanHost)),
    safeResolve(() => dns.resolveCname(cleanHost)),
    safeResolve(() => dns.resolveMx(cleanHost)),
    safeResolve(() => dns.resolveNs(cleanHost)),
    safeResolve(() => dns.resolveTxt(cleanHost)),
    safeResolve(() => dns.resolveTxt(`_dmarc.${cleanHost}`)),
  ]);

  for (const v of a ?? []) records.push({ type: 'A', name: cleanHost, value: v });
  for (const v of aaaa ?? []) records.push({ type: 'AAAA', name: cleanHost, value: v });
  for (const v of cname ?? []) records.push({ type: 'CNAME', name: cleanHost, value: v });
  for (const v of mx ?? []) records.push({ type: 'MX', name: cleanHost, value: `${v.priority} ${v.exchange}` });
  for (const v of ns ?? []) records.push({ type: 'NS', name: cleanHost, value: v });
  for (const chunks of txt ?? []) records.push({ type: 'TXT', name: cleanHost, value: chunks.join('') });
  for (const chunks of dmarc ?? []) {
    records.push({ type: 'DMARC', name: `_dmarc.${cleanHost}`, value: chunks.join('') });
  }

  const advisories = evaluateDnsRecords(cleanHost, records);
  return { host: cleanHost, records, advisories };
}

export function dnsAdvisoriesToExposureFindings(dnsReport: DnsReconReport): ReconExposureFinding[] {
  return dnsReport.advisories.map((adv) => ({
    id: adv.id,
    check: 'dns-record-checks',
    port: 53,
    service: 'dns',
    severity: adv.severity,
    title: adv.title,
    evidence: adv.evidence,
    remediation: adv.remediation,
  }));
}
