import net from 'node:net';
import tls from 'node:tls';
import type { SeverityLevel } from '../report/severity.js';
import type { ReconExposureFinding } from './exposures.js';

export interface TlsCertificateInfo {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysUntilExpiry: number;
  expired: boolean;
  expiringSoon: boolean;
  selfSigned: boolean;
  hostnameMatches: boolean;
  subjectAltNames: string[];
  fingerprint256?: string;
}

export interface TlsAnalysisIssue {
  id: string;
  severity: SeverityLevel;
  title: string;
  evidence: string;
  remediation: string;
}

export interface TlsEndpointAnalysis {
  host: string;
  port: number;
  protocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  weakProtocol: boolean;
  weakCipher: boolean;
  authorized: boolean;
  authorizationError?: string;
  certificate?: TlsCertificateInfo;
  issues: TlsAnalysisIssue[];
}

export interface TlsReconSummary {
  results: TlsEndpointAnalysis[];
  issuesCount: number;
}

const WEAK_PROTOCOLS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']);
const WEAK_CIPHER_RE = /(RC4|DES|3DES|NULL|EXPORT|MD5|ANON|AECDH|ADH|CBC-SHA$)/i;

function formatDistinguishedName(entry: Record<string, string | string[] | undefined> | undefined): string {
  if (!entry) return '';
  return Object.entries(entry)
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : (v ?? '')}`)
    .join(', ');
}

function parseSans(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => part.replace(/^(DNS|IP Address):/i, '').trim());
}

/**
 * Pure evaluator for TLS handshake metadata and peer certificate posture.
 */
export function evaluateTlsMetadata(input: {
  host: string;
  port: number;
  protocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  authorized: boolean;
  authorizationError?: string;
  subject?: Record<string, string | string[] | undefined>;
  issuer?: Record<string, string | string[] | undefined>;
  subjectAltName?: string;
  validFrom?: string;
  validTo?: string;
  fingerprint256?: string;
  now?: Date;
}): TlsEndpointAnalysis {
  const now = input.now ?? new Date();
  const issues: TlsAnalysisIssue[] = [];
  const protocol = input.protocol;
  const cipherName = input.cipherName;
  const weakProtocol = Boolean(protocol && WEAK_PROTOCOLS.has(protocol));
  const weakCipher = Boolean(cipherName && WEAK_CIPHER_RE.test(cipherName));

  if (weakProtocol) {
    issues.push({
      id: `tls-weak-proto-${input.port}`,
      severity: 'high',
      title: `Deprecated TLS protocol negotiated (${protocol})`,
      evidence: `Host ${input.host}:${input.port} accepted ${protocol}.`,
      remediation: 'Disable SSLv3/TLSv1.0/TLSv1.1 and allow only TLSv1.2 and TLSv1.3.',
    });
  }

  if (weakCipher) {
    issues.push({
      id: `tls-weak-cipher-${input.port}`,
      severity: 'medium',
      title: `Weak TLS cipher suite negotiated (${cipherName})`,
      evidence: `Cipher ${cipherName} negotiated on ${input.host}:${input.port}.`,
      remediation: 'Prefer AEAD cipher suites (ECDHE-ECDSA/RSA with AES-GCM or ChaCha20-Poly1305).',
    });
  }

  let certificate: TlsCertificateInfo | undefined;
  if (input.validTo && input.validFrom) {
    const expiryMs = Date.parse(input.validTo);
    const daysUntilExpiry = Number.isFinite(expiryMs)
      ? Math.floor((expiryMs - now.getTime()) / (24 * 60 * 60 * 1000))
      : 0;
    const expired = Number.isFinite(expiryMs) && expiryMs < now.getTime();
    const expiringSoon = !expired && daysUntilExpiry <= 30;
    const subjectStr = formatDistinguishedName(input.subject);
    const issuerStr = formatDistinguishedName(input.issuer);
    const selfSigned = Boolean(subjectStr && issuerStr && subjectStr === issuerStr);
    const sans = parseSans(input.subjectAltName);
    const hostnameMatches = input.authorized || !String(input.authorizationError ?? '').toLowerCase().includes('altnames');

    certificate = {
      subject: subjectStr || '(empty)',
      issuer: issuerStr || '(empty)',
      validFrom: input.validFrom,
      validTo: input.validTo,
      daysUntilExpiry,
      expired,
      expiringSoon,
      selfSigned,
      hostnameMatches,
      subjectAltNames: sans.slice(0, 25),
      ...(input.fingerprint256 ? { fingerprint256: input.fingerprint256 } : {}),
    };

    if (expired) {
      issues.push({
        id: `tls-expired-${input.port}`,
        severity: 'high',
        title: `TLS certificate expired on ${input.validTo}`,
        evidence: `Certificate for ${certificate.subject} expired ${Math.abs(daysUntilExpiry)} day(s) ago.`,
        remediation: 'Renew and deploy a valid TLS certificate immediately.',
      });
    } else if (expiringSoon) {
      issues.push({
        id: `tls-expiring-${input.port}`,
        severity: 'medium',
        title: `TLS certificate expiring soon (${daysUntilExpiry} day(s))`,
        evidence: `Certificate expires on ${input.validTo}.`,
        remediation: 'Schedule automated renewal (e.g., ACME) before expiration.',
      });
    }

    if (selfSigned) {
      issues.push({
        id: `tls-self-signed-${input.port}`,
        severity: 'low',
        title: 'Self-signed TLS certificate detected',
        evidence: `Issuer matches subject: ${certificate.issuer}.`,
        remediation: 'Use a certificate issued by a trusted internal or public Certificate Authority.',
      });
    } else if (!input.authorized && input.authorizationError) {
      issues.push({
        id: `tls-untrusted-${input.port}`,
        severity: 'medium',
        title: 'TLS certificate trust or hostname validation failed',
        evidence: input.authorizationError,
        remediation: 'Verify certificate chain completeness and ensure SANs match the target hostname.',
      });
    }
  }

  return {
    host: input.host,
    port: input.port,
    protocol,
    cipherName,
    cipherVersion: input.cipherVersion,
    weakProtocol,
    weakCipher,
    authorized: input.authorized,
    ...(input.authorizationError ? { authorizationError: input.authorizationError } : {}),
    ...(certificate ? { certificate } : {}),
    issues,
  };
}

/**
 * Performs a read-only TLS handshake to inspect protocol, cipher suite, and certificate posture.
 * Sends no HTTP requests or credentials; certificate verification failures are reported as findings.
 */
export async function analyzeTlsEndpoint(
  host: string,
  port: number,
  options: { timeoutMs?: number; now?: Date } = {},
): Promise<TlsEndpointAnalysis | null> {
  const timeoutMs = Math.max(200, Math.min(15_000, Math.floor(options.timeoutMs ?? 2500)));
  const isIp = net.isIP(host) !== 0;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: TlsEndpointAnalysis | null): void => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect({
      host,
      port,
      ...(isIp ? {} : { servername: host }),
      // Read-only certificate inspection must succeed even on self-signed/expired certs to report them
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    socket.once('timeout', () => {
      socket.destroy();
      finish(null);
    });

    socket.once('error', () => {
      socket.destroy();
      finish(null);
    });

    socket.once('secureConnect', () => {
      try {
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const peer = socket.getPeerCertificate(false);
        const authErr = socket.authorizationError
          ? String(socket.authorizationError)
          : undefined;
        const result = evaluateTlsMetadata({
          host,
          port,
          protocol: protocol || null,
          cipherName: cipher?.name || null,
          cipherVersion: cipher?.version || null,
          authorized: socket.authorized,
          authorizationError: authErr,
          subject: peer?.subject as unknown as Record<string, string | string[] | undefined>,
          issuer: peer?.issuer as unknown as Record<string, string | string[] | undefined>,
          subjectAltName: peer?.subjectaltname,
          validFrom: peer?.valid_from,
          validTo: peer?.valid_to,
          fingerprint256: peer?.fingerprint256,
          now: options.now,
        });
        socket.end();
        finish(result);
      } catch {
        socket.destroy();
        finish(null);
      }
    });
  });
}

export function tlsIssuesToExposureFindings(results: readonly TlsEndpointAnalysis[]): ReconExposureFinding[] {
  const findings: ReconExposureFinding[] = [];
  for (const res of results) {
    for (const issue of res.issues) {
      findings.push({
        id: issue.id,
        check: 'tls-certificate-analysis',
        port: res.port,
        service: 'tls',
        severity: issue.severity,
        title: issue.title,
        evidence: issue.evidence,
        remediation: issue.remediation,
      });
    }
  }
  return findings;
}
