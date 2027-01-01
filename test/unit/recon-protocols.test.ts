import { describe, expect, it } from 'vitest';
import {
  analyzeDnsRecords,
  evaluateDnsRecords,
  evaluateTlsMetadata,
  runRecon,
} from '../../src/recon/index.js';

describe('protocol expansion (safe defensive TLS & DNS checks)', () => {
  it('flags weak TLS protocols, weak ciphers, expiry, and self-signed certs', () => {
    const now = new Date('2027-06-01T00:00:00.000Z');
    const result = evaluateTlsMetadata({
      host: 'example.invalid',
      port: 443,
      protocol: 'TLSv1',
      cipherName: 'ECDHE-RSA-DES-CBC3-SHA',
      cipherVersion: 'TLSv1.0',
      authorized: false,
      authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT',
      subject: { CN: 'example.invalid' },
      issuer: { CN: 'example.invalid' },
      subjectAltName: 'DNS:example.invalid, DNS:www.example.invalid',
      validFrom: 'Jan 01 00:00:00 2026 GMT',
      validTo: 'May 01 00:00:00 2027 GMT',
      now,
    });

    expect(result.weakProtocol).toBe(true);
    expect(result.weakCipher).toBe(true);
    expect(result.certificate?.expired).toBe(true);
    expect(result.certificate?.selfSigned).toBe(true);
    expect(result.issues.map((i) => i.severity)).toContain('high');
    expect(result.issues.map((i) => i.severity)).toContain('medium');
    expect(result.issues.map((i) => i.severity)).toContain('low');
  });

  it('reports no issues for healthy TLSv1.3 AEAD CA-issued certificates', () => {
    const now = new Date('2027-01-01T00:00:00.000Z');
    const result = evaluateTlsMetadata({
      host: 'app.example.invalid',
      port: 443,
      protocol: 'TLSv1.3',
      cipherName: 'TLS_AES_256_GCM_SHA384',
      cipherVersion: 'TLSv1.3',
      authorized: true,
      subject: { CN: 'app.example.invalid' },
      issuer: { CN: 'Example Root CA' },
      subjectAltName: 'DNS:app.example.invalid',
      validFrom: 'Jan 01 00:00:00 2027 GMT',
      validTo: 'Jan 01 00:00:00 2028 GMT',
      now,
    });

    expect(result.weakProtocol).toBe(false);
    expect(result.weakCipher).toBe(false);
    expect(result.certificate?.expired).toBe(false);
    expect(result.certificate?.selfSigned).toBe(false);
    expect(result.issues).toHaveLength(0);
  });

  it('evaluates SPF and DMARC DNS hygiene advisories', () => {
    const missing = evaluateDnsRecords('example.invalid', [
      { type: 'MX', name: 'example.invalid', value: '10 mail.example.invalid' },
    ]);
    expect(missing.map((a) => a.id)).toContain('dns-missing-spf-example.invalid');
    expect(missing.map((a) => a.id)).toContain('dns-missing-dmarc-example.invalid');

    const weak = evaluateDnsRecords('example.invalid', [
      { type: 'TXT', name: 'example.invalid', value: 'v=spf1 include:mail.example +all' },
      { type: 'DMARC', name: '_dmarc.example.invalid', value: 'v=DMARC1; p=none' },
    ]);
    expect(weak.map((a) => a.id)).toContain('dns-permissive-spf-example.invalid');
    expect(weak.map((a) => a.id)).toContain('dns-monitor-dmarc-example.invalid');
  });

  it('skips DNS resolution for IP literals and localhost', async () => {
    const ipReport = await analyzeDnsRecords('127.0.0.1');
    expect(ipReport.skippedReason).toMatch(/skipped/i);
    expect(ipReport.records).toHaveLength(0);

    const localReport = await analyzeDnsRecords('localhost');
    expect(localReport.skippedReason).toMatch(/skipped/i);
  });

  it('keeps offensive default-credentials and smb-share-enumeration in excludedChecks', async () => {
    const report = await runRecon({
      target: '127.0.0.1',
      ports: '1',
      timeoutMs: 250,
      serviceChecks: false,
      tlsCheck: false,
      dnsCheck: true,
    });
    expect(report.excludedChecks).toContain('default-credentials');
    expect(report.excludedChecks).toContain('smb-share-enumeration');
    expect(report.dns?.skippedReason).toMatch(/skipped/i);
  });
});
