import net from 'node:net';
import tls from 'node:tls';
import type { SeverityLevel } from '../report/severity.js';
import type { ServiceFingerprint } from './fingerprint.js';

export type ReconExposureCheckId =
  | 'anonymous-ftp'
  | 'redis-unauth'
  | 'mongodb-unauth'
  | 'elasticsearch-unauth'
  | 'http-admin-panel'
  | 'smb-exposure'
  | 'cleartext-protocol'
  | 'tls-certificate-analysis'
  | 'dns-record-checks';

export interface ReconExposureFinding {
  id: string;
  check: ReconExposureCheckId;
  port: number;
  service: string;
  severity: SeverityLevel;
  title: string;
  evidence: string;
  remediation: string;
  url?: string;
}

export interface ExposureCheckOptions {
  timeoutMs?: number;
  httpAdminPaths?: readonly string[];
  rateLimitRps?: number;
}

export const DEFAULT_HTTP_ADMIN_PATHS: readonly string[] = [
  '/admin',
  '/admin/',
  '/wp-admin/',
  '/phpmyadmin/',
  '/manager/html',
  '/actuator',
  '/actuator/env',
  '/server-status',
  '/metrics',
  '/swagger-ui.html',
  '/kibana',
  '/grafana',
];

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function cleanExcerpt(text: string, maxLen = 220): string {
  return text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

/**
 * Sends a single line-oriented TCP conversation (read-only checks only).
 */
function runTcpExchange(
  host: string,
  port: number,
  commands: readonly string[],
  timeoutMs: number,
): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    let transcript = '';
    let idx = 0;
    let settled = false;
    let stepTimer: NodeJS.Timeout | undefined;

    const finish = () => {
      if (settled) return;
      settled = true;
      if (stepTimer) clearTimeout(stepTimer);
      socket.removeAllListeners();
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(transcript);
    };

    const overall = setTimeout(finish, timeoutMs);

    const sendNext = () => {
      if (idx >= commands.length) {
        if (stepTimer) clearTimeout(stepTimer);
        stepTimer = setTimeout(finish, 200);
        return;
      }
      const cmd = commands[idx++]!;
      try {
        socket.write(cmd);
      } catch {
        finish();
      }
    };

    socket.on('data', (chunk: Buffer) => {
      transcript += chunk.toString('utf8');
      if (transcript.length > 4096) {
        clearTimeout(overall);
        finish();
        return;
      }
      if (stepTimer) clearTimeout(stepTimer);
      stepTimer = setTimeout(sendNext, 120);
    });

    socket.once('connect', () => {
      // Wait briefly for server greeting (e.g. FTP 220); otherwise start commands.
      stepTimer = setTimeout(sendNext, 350);
    });
    socket.once('end', () => {
      clearTimeout(overall);
      finish();
    });
    socket.once('error', () => {
      clearTimeout(overall);
      finish();
    });
  });
}

/**
 * Checks whether FTP accepts `USER anonymous` (never lists or reads files).
 */
async function checkAnonymousFtp(host: string, svc: ServiceFingerprint, timeoutMs: number): Promise<ReconExposureFinding | null> {
  const transcript = await runTcpExchange(
    host,
    svc.port,
    ['USER anonymous\r\n', 'PASS anonymous@local\r\n', 'QUIT\r\n'],
    timeoutMs,
  );
  if (/(^|\r?\n)230[- ]/.test(transcript)) {
    return {
      id: `recon-ftp-anon-${svc.port}`,
      check: 'anonymous-ftp',
      port: svc.port,
      service: 'ftp',
      severity: 'high',
      title: `Anonymous FTP login enabled on port ${svc.port}`,
      evidence: cleanExcerpt(transcript),
      remediation: 'Disable anonymous FTP access in the server configuration and require authenticated SFTP/FTPS.',
    };
  }
  return null;
}

/**
 * Checks whether Redis responds +PONG to PING without authentication (read-only; never runs KEYS/CONFIG/GET).
 */
async function checkUnauthRedis(host: string, svc: ServiceFingerprint, timeoutMs: number): Promise<ReconExposureFinding | null> {
  const reply = await runTcpExchange(host, svc.port, ['PING\r\n'], timeoutMs);
  if (/^\+PONG\b/im.test(reply)) {
    return {
      id: `recon-redis-unauth-${svc.port}`,
      check: 'redis-unauth',
      port: svc.port,
      service: 'redis',
      severity: 'critical',
      title: `Unauthenticated Redis access on port ${svc.port}`,
      evidence: cleanExcerpt(reply),
      remediation: 'Set a strong requirepass/ACL configuration, bind Redis to loopback or a private network, and disable external access.',
    };
  }
  return null;
}

function buildMongoListDatabasesProbe(): Buffer {
  // Read-only OP_MSG: { listDatabases: 1, nameOnly: true, $db: "admin" }
  const dbName = Buffer.from('admin\0', 'utf8');
  const cmdField = Buffer.concat([
    Buffer.from([0x10]), // int32
    Buffer.from('listDatabases\0', 'utf8'),
    Buffer.from([0x01, 0x00, 0x00, 0x00]),
  ]);
  const nameOnlyField = Buffer.concat([
    Buffer.from([0x08]), // boolean
    Buffer.from('nameOnly\0', 'utf8'),
    Buffer.from([0x01]),
  ]);
  const dbField = Buffer.concat([
    Buffer.from([0x02]), // utf8 string
    Buffer.from('$db\0', 'utf8'),
    Buffer.alloc(4),
    dbName,
  ]);
  dbField.writeInt32LE(dbName.length, 4);
  const bodyLen = 4 + cmdField.length + nameOnlyField.length + dbField.length + 1;
  const bson = Buffer.alloc(bodyLen);
  bson.writeInt32LE(bodyLen, 0);
  let off = 4;
  cmdField.copy(bson, off);
  off += cmdField.length;
  nameOnlyField.copy(bson, off);
  off += nameOnlyField.length;
  dbField.copy(bson, off);
  bson[bodyLen - 1] = 0x00;

  const msgLen = 16 + 4 + 1 + bson.length;
  const packet = Buffer.alloc(msgLen);
  packet.writeInt32LE(msgLen, 0);
  packet.writeInt32LE(2, 4);
  packet.writeInt32LE(0, 8);
  packet.writeInt32LE(2013, 12);
  packet.writeUInt32LE(0, 16);
  packet[20] = 0;
  bson.copy(packet, 21);
  return packet;
}

/**
 * Checks whether MongoDB allows unauthenticated listDatabases (metadata boolean check only; never reads documents).
 */
async function checkUnauthMongo(host: string, svc: ServiceFingerprint, timeoutMs: number): Promise<ReconExposureFinding | null> {
  const response = await new Promise<Buffer>((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const socket = net.connect({ host, port: svc.port });
    const finish = () => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(Buffer.concat(chunks));
    };
    const timer = setTimeout(finish, timeoutMs);
    socket.once('connect', () => {
      try {
        socket.write(buildMongoListDatabasesProbe());
      } catch {
        clearTimeout(timer);
        finish();
      }
    });
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      if (Buffer.concat(chunks).length >= 21) {
        clearTimeout(timer);
        setTimeout(finish, 80);
      }
    });
    socket.once('end', () => {
      clearTimeout(timer);
      finish();
    });
    socket.once('error', () => {
      clearTimeout(timer);
      finish();
    });
  });

  if (response.length > 25 && response.includes(Buffer.from('databases\0'))) {
    return {
      id: `recon-mongo-unauth-${svc.port}`,
      check: 'mongodb-unauth',
      port: svc.port,
      service: 'mongodb',
      severity: 'critical',
      title: `Unauthenticated MongoDB access on port ${svc.port}`,
      evidence: 'MongoDB responded with database listing metadata to an unauthenticated OP_MSG request (no documents read).',
      remediation: 'Enable authorization (`security.authorization: enabled`), create least-privilege accounts, and restrict network binding.',
    };
  }
  return null;
}

function httpGetRaw(
  host: string,
  port: number,
  reqPath: string,
  useTls: boolean,
  timeoutMs: number,
): Promise<{ statusCode: number; title?: string; body: string } | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const socket = useTls
      ? tls.connect({ host, port, rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host })
      : net.connect({ host, port });

    const finish = () => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      const text = Buffer.concat(chunks).toString('utf8');
      const m = /^HTTP\/1\.[01]\s+(\d{3})\b/i.exec(text);
      if (!m) {
        resolve(null);
        return;
      }
      const statusCode = Number.parseInt(m[1]!, 10);
      const splitIdx = text.indexOf('\r\n\r\n');
      const body = splitIdx === -1 ? '' : text.slice(splitIdx + 4);
      const titleMatch = /<title[^>]*>([^<]{1,120})<\/title>/i.exec(body);
      resolve({ statusCode, title: titleMatch?.[1]?.trim(), body });
    };

    const timer = setTimeout(finish, timeoutMs);
    const send = () => {
      try {
        socket.write(
          `GET ${reqPath} HTTP/1.0\r\nHost: ${host}:${port}\r\nUser-Agent: Pathfinder-Recon/1.0\r\nConnection: close\r\n\r\n`,
        );
      } catch {
        clearTimeout(timer);
        finish();
      }
    };

    if (useTls) {
      socket.once('secureConnect', send);
    } else {
      socket.once('connect', send);
    }
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      if (Buffer.concat(chunks).length > 16384) {
        clearTimeout(timer);
        finish();
      }
    });
    socket.once('end', () => {
      clearTimeout(timer);
      finish();
    });
    socket.once('error', () => {
      clearTimeout(timer);
      finish();
    });
  });
}

/**
 * Checks Elasticsearch root metadata endpoint only (`GET /`, never queries indices or documents).
 */
function checkUnauthElasticsearch(svc: ServiceFingerprint): ReconExposureFinding | null {
  const json = svc.http?.jsonRoot;
  if (
    svc.service === 'elasticsearch' &&
    svc.http?.statusCode === 200 &&
    json &&
    typeof json.cluster_name === 'string'
  ) {
    const ver =
      json.version && typeof (json.version as { number?: unknown }).number === 'string'
        ? String((json.version as { number: string }).number)
        : 'unknown';
    return {
      id: `recon-es-unauth-${svc.port}`,
      check: 'elasticsearch-unauth',
      port: svc.port,
      service: 'elasticsearch',
      severity: 'high',
      title: `Unauthenticated Elasticsearch cluster metadata on port ${svc.port}`,
      evidence: `GET / returned HTTP 200 with cluster_name="${json.cluster_name}", version="${ver}"`,
      remediation: 'Enable Elasticsearch security (TLS + authentication), restrict network exposure, and avoid binding to public interfaces.',
      url: svc.http.url,
    };
  }
  return null;
}

/**
 * Probes a small fixed list of common admin/diagnostics paths on discovered HTTP services (GET only).
 */
async function checkHttpAdminPanels(
  host: string,
  svc: ServiceFingerprint,
  paths: readonly string[],
  timeoutMs: number,
  minIntervalMs: number,
): Promise<ReconExposureFinding[]> {
  const findings: ReconExposureFinding[] = [];
  const baseUrl = svc.http?.url ?? `${svc.tls ? 'https' : 'http'}://${host}:${svc.port}`;

  for (const adminPath of paths) {
    if (minIntervalMs > 0) await sleep(minIntervalMs);
    const res = await httpGetRaw(host, svc.port, adminPath, Boolean(svc.tls), timeoutMs);
    if (!res) continue;

    if (res.statusCode === 200) {
      const highRisk = /\/(actuator\/env|phpmyadmin|manager\/html|kibana|metrics)/i.test(adminPath);
      findings.push({
        id: `recon-admin-${svc.port}-${adminPath.replace(/[^a-z0-9]+/gi, '_')}`,
        check: 'http-admin-panel',
        port: svc.port,
        service: svc.service,
        severity: highRisk ? 'high' : 'medium',
        title: `Exposed HTTP admin/diagnostic path ${adminPath} on port ${svc.port}`,
        evidence: `GET ${adminPath} returned HTTP 200${res.title ? ` (title: "${cleanExcerpt(res.title, 80)}")` : ''}`,
        remediation: 'Require strong authentication, IP allowlisting, or move admin/diagnostic interfaces off publicly reachable listeners.',
        url: `${baseUrl}${adminPath}`,
      });
    } else if (res.statusCode === 401 || res.statusCode === 403) {
      findings.push({
        id: `recon-admin-protected-${svc.port}-${adminPath.replace(/[^a-z0-9]+/gi, '_')}`,
        check: 'http-admin-panel',
        port: svc.port,
        service: svc.service,
        severity: 'low',
        title: `Protected admin path ${adminPath} discovered on port ${svc.port} (HTTP ${res.statusCode})`,
        evidence: `GET ${adminPath} returned HTTP ${res.statusCode}`,
        remediation: 'Verify access control enforcement and restrict admin routes to trusted management networks.',
        url: `${baseUrl}${adminPath}`,
      });
    }
  }

  return findings;
}

/**
 * Passive SMB exposure advisory (no active null-session share enumeration performed).
 */
function checkSmbExposureAdvisory(svc: ServiceFingerprint): ReconExposureFinding {
  const isV1 = svc.version === 'SMBv1';
  return {
    id: `recon-smb-advisory-${svc.port}`,
    check: 'smb-exposure',
    port: svc.port,
    service: 'smb',
    severity: isV1 ? 'high' : 'medium',
    title: isV1
      ? `SMBv1 service exposed on port ${svc.port}`
      : `SMB service exposed on port ${svc.port} (verify null-session restrictions)`,
    evidence: isV1
      ? `Banner/negotiation indicated legacy SMBv1 (${svc.banner}). Active share enumeration was intentionally skipped.`
      : `TCP port ${svc.port} accepted SMB connections (${svc.banner}). Active share enumeration was intentionally skipped.`,
    remediation: isV1
      ? 'Disable SMBv1 immediately, enforce SMBv2/v3 signing, block port 445/139 externally, and disable anonymous/null sessions.'
      : 'Block SMB ports at network boundaries, enforce SMB signing, and verify guest/null-session access is disabled locally.',
  };
}

/**
 * Runs strictly non-destructive, read-only exposure checks across fingerprinted services.
 * Intentionally excludes automated default-credential guessing and active SMB share enumeration.
 */
export async function runExposureChecks(
  host: string,
  services: readonly ServiceFingerprint[],
  options: ExposureCheckOptions = {},
): Promise<ReconExposureFinding[]> {
  const timeoutMs = Math.max(250, Math.min(8000, options.timeoutMs ?? 1500));
  const adminPaths = options.httpAdminPaths ?? DEFAULT_HTTP_ADMIN_PATHS;
  const minIntervalMs = options.rateLimitRps && options.rateLimitRps > 0 ? 1000 / options.rateLimitRps : 0;
  const findings: ReconExposureFinding[] = [];

  for (const svc of services) {
    if (svc.service === 'ftp') {
      findings.push({
        id: `recon-cleartext-ftp-${svc.port}`,
        check: 'cleartext-protocol',
        port: svc.port,
        service: 'ftp',
        severity: 'medium',
        title: `Cleartext FTP protocol on port ${svc.port}`,
        evidence: svc.banner,
        remediation: 'Prefer SFTP or FTPS over plaintext FTP.',
      });
      const anon = await checkAnonymousFtp(host, svc, timeoutMs);
      if (anon) findings.push(anon);
    } else if (svc.service === 'telnet') {
      findings.push({
        id: `recon-cleartext-telnet-${svc.port}`,
        check: 'cleartext-protocol',
        port: svc.port,
        service: 'telnet',
        severity: 'high',
        title: `Cleartext Telnet service on port ${svc.port}`,
        evidence: svc.banner,
        remediation: 'Disable Telnet and migrate remote administration to SSH.',
      });
    } else if (svc.service === 'redis') {
      const redis = await checkUnauthRedis(host, svc, timeoutMs);
      if (redis) findings.push(redis);
    } else if (svc.service === 'mongodb') {
      const mongo = await checkUnauthMongo(host, svc, timeoutMs);
      if (mongo) findings.push(mongo);
    } else if (svc.service === 'elasticsearch') {
      const es = checkUnauthElasticsearch(svc);
      if (es) findings.push(es);
    } else if (svc.service === 'smb') {
      findings.push(checkSmbExposureAdvisory(svc));
    } else if (svc.service === 'http' || svc.service === 'https') {
      const panels = await checkHttpAdminPanels(host, svc, adminPaths, timeoutMs, minIntervalMs);
      findings.push(...panels);
    }
  }

  return findings;
}
