import net from 'node:net';
import tls from 'node:tls';

export type ReconServiceName =
  | 'http'
  | 'https'
  | 'ssh'
  | 'ftp'
  | 'smtp'
  | 'smb'
  | 'rdp'
  | 'mysql'
  | 'postgresql'
  | 'redis'
  | 'mongodb'
  | 'elasticsearch'
  | 'telnet'
  | 'unknown';

export interface HttpServiceMeta {
  statusCode: number;
  server?: string;
  poweredBy?: string;
  title?: string;
  url: string;
  bodyPreview?: string;
  jsonRoot?: Record<string, unknown>;
}

export interface ServiceFingerprint {
  port: number;
  service: ReconServiceName;
  product?: string;
  version?: string;
  banner: string;
  confidence: 'high' | 'medium' | 'low';
  tls?: boolean;
  http?: HttpServiceMeta;
}

const PORT_SERVICE_HINTS: Record<number, ReconServiceName> = {
  21: 'ftp',
  22: 'ssh',
  23: 'telnet',
  25: 'smtp',
  80: 'http',
  81: 'http',
  443: 'https',
  445: 'smb',
  139: 'smb',
  465: 'smtp',
  587: 'smtp',
  2222: 'ssh',
  3000: 'http',
  3306: 'mysql',
  3389: 'rdp',
  4443: 'https',
  5000: 'http',
  5432: 'postgresql',
  6379: 'redis',
  8000: 'http',
  8080: 'http',
  8081: 'http',
  8443: 'https',
  8888: 'http',
  9200: 'elasticsearch',
  9443: 'https',
  27017: 'mongodb',
  27018: 'mongodb',
  28017: 'mongodb',
};

const TLS_PORTS = new Set([443, 4443, 8443, 9443]);

function cleanBannerText(raw: Buffer | string, maxLen = 280): string {
  const str = typeof raw === 'string' ? raw : raw.toString('utf8');
  return str
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function parseHttpRaw(rawText: string, host: string, port: number, isTls: boolean): HttpServiceMeta | null {
  const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})\b/i.exec(rawText);
  if (!statusMatch) return null;
  const statusCode = Number.parseInt(statusMatch[1]!, 10);
  const splitIdx = rawText.indexOf('\r\n\r\n');
  const altSplitIdx = splitIdx === -1 ? rawText.indexOf('\n\n') : splitIdx;
  const headerPart = altSplitIdx === -1 ? rawText : rawText.slice(0, altSplitIdx);
  const bodyPart = altSplitIdx === -1 ? '' : rawText.slice(altSplitIdx + (splitIdx === -1 ? 2 : 4));

  const getHeader = (name: string): string | undefined => {
    const re = new RegExp(`^${name}\\s*:\\s*(.+)$`, 'im');
    const m = re.exec(headerPart);
    return m?.[1]?.trim();
  };

  const titleMatch = /<title[^>]*>([^<]{1,160})<\/title>/i.exec(bodyPart);
  const scheme = isTls ? 'https' : 'http';
  const hostFmt = host.includes(':') ? `[${host}]` : host;
  const defaultPort = isTls ? 443 : 80;
  const url = port === defaultPort ? `${scheme}://${hostFmt}` : `${scheme}://${hostFmt}:${port}`;

  let jsonRoot: Record<string, unknown> | undefined;
  const trimmedBody = bodyPart.trim();
  if (trimmedBody.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmedBody) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        jsonRoot = parsed as Record<string, unknown>;
      }
    } catch {
      // ignore non-JSON bodies
    }
  }

  return {
    statusCode,
    server: getHeader('server'),
    poweredBy: getHeader('x-powered-by'),
    title: titleMatch?.[1]?.trim(),
    url,
    bodyPreview: trimmedBody.slice(0, 300) || undefined,
    jsonRoot,
  };
}

function parseServerProductVersion(serverHeader?: string): { product?: string; version?: string } {
  if (!serverHeader) return {};
  const m = /^([A-Za-z0-9._-]+)(?:\/([0-9][0-9A-Za-z._-]*))?/.exec(serverHeader.trim());
  if (!m) return { product: serverHeader.trim() };
  return { product: m[1], version: m[2] };
}

/**
 * Pure banner & protocol-response parser covering 12 common service protocols.
 */
export function parseServiceBanner(
  port: number,
  rawBuffer: Buffer,
  options: { host?: string; tls?: boolean } = {},
): ServiceFingerprint {
  const host = options.host ?? '127.0.0.1';
  const isTls = Boolean(options.tls);
  const text = rawBuffer.toString('utf8');
  const banner = cleanBannerText(rawBuffer);

  // 1. SSH
  const sshMatch = /SSH-(\d+\.\d+)-([^\s\r\n]+)/i.exec(text);
  if (sshMatch) {
    const software = sshMatch[2]!;
    const verMatch = /^(OpenSSH|dropbear|libssh|Paramiko)[_-]?([0-9][0-9A-Za-z._-]*)/i.exec(software);
    return {
      port,
      service: 'ssh',
      product: verMatch ? verMatch[1] : software,
      version: verMatch ? verMatch[2] : undefined,
      banner,
      confidence: 'high',
    };
  }

  // 2. HTTP / HTTPS / Elasticsearch
  const httpMeta = parseHttpRaw(text, host, port, isTls);
  if (httpMeta) {
    const esVersion =
      httpMeta.jsonRoot &&
      typeof httpMeta.jsonRoot.cluster_name === 'string' &&
      httpMeta.jsonRoot.version &&
      typeof (httpMeta.jsonRoot.version as { number?: unknown }).number === 'string'
        ? String((httpMeta.jsonRoot.version as { number: string }).number)
        : undefined;
    if (esVersion) {
      return {
        port,
        service: 'elasticsearch',
        product: 'Elasticsearch',
        version: esVersion,
        banner: `Elasticsearch ${esVersion} (cluster: ${String(httpMeta.jsonRoot!.cluster_name)})`,
        confidence: 'high',
        tls: isTls,
        http: httpMeta,
      };
    }
    const { product, version } = parseServerProductVersion(httpMeta.server);
    return {
      port,
      service: isTls ? 'https' : 'http',
      product,
      version,
      banner:
        `HTTP ${httpMeta.statusCode}` +
        (httpMeta.server ? ` · ${httpMeta.server}` : '') +
        (httpMeta.title ? ` · "${httpMeta.title}"` : ''),
      confidence: 'high',
      tls: isTls,
      http: httpMeta,
    };
  }

  // 3. Redis
  if (/^\+PONG\b/i.test(text) || /^-NOAUTH\b/i.test(text) || /^-ERR unknown command/i.test(text) || /redis_version:/i.test(text)) {
    const rvMatch = /redis_version:([0-9][0-9A-Za-z._-]*)/i.exec(text);
    const authRequired = /^-NOAUTH\b/i.test(text);
    return {
      port,
      service: 'redis',
      product: 'Redis',
      version: rvMatch?.[1],
      banner: banner || (authRequired ? 'Redis (auth required)' : 'Redis (+PONG)'),
      confidence: 'high',
    };
  }

  // 4. FTP
  if (/^220[- ].*\b(ftp|vsftpd|proftpd|pure-ftpd|filezilla)\b/i.test(text) || (port === 21 && /^220[- ]/.test(text))) {
    const vsMatch = /\b(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server|wu-ftpd)\s*\/?\s*v?([0-9][0-9A-Za-z._-]*)/i.exec(text);
    return {
      port,
      service: 'ftp',
      product: vsMatch?.[1] ?? 'FTP',
      version: vsMatch?.[2],
      banner,
      confidence: 'high',
    };
  }

  // 5. SMTP
  if (/^220[- ].*\b(esmtp|smtp|postfix|exim|sendmail|opensmtpd|mail)\b/i.test(text) || ((port === 25 || port === 587 || port === 465) && /^220[- ]/.test(text))) {
    const smMatch = /\b(Postfix|Exim|Sendmail|OpenSMTPD|Microsoft ESMTP MAIL Service)\s*(?:Version\s*)?([0-9][0-9A-Za-z._-]*)?/i.exec(text);
    return {
      port,
      service: 'smtp',
      product: smMatch?.[1] ?? 'SMTP',
      version: smMatch?.[2] || undefined,
      banner,
      confidence: 'high',
    };
  }

  // 6. MySQL (binary greeting packet: 4-byte header + protocol 0x0a + null-terminated version)
  if (rawBuffer.length >= 10 && rawBuffer[4] === 0x0a) {
    const nulIdx = rawBuffer.indexOf(0x00, 5);
    if (nulIdx > 5) {
      const verStr = rawBuffer.subarray(5, nulIdx).toString('utf8');
      if (/^[0-9]+\.[0-9]+/.test(verStr)) {
        const isMaria = /mariadb/i.test(verStr);
        return {
          port,
          service: 'mysql',
          product: isMaria ? 'MariaDB' : 'MySQL',
          version: verStr,
          banner: `${isMaria ? 'MariaDB' : 'MySQL'} ${verStr}`,
          confidence: 'high',
        };
      }
    }
  }
  if (/mysql|mariadb/i.test(text)) {
    const mv = /([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*)/.exec(text);
    return {
      port,
      service: 'mysql',
      product: /mariadb/i.test(text) ? 'MariaDB' : 'MySQL',
      version: mv?.[1],
      banner,
      confidence: 'medium',
    };
  }

  // 7. PostgreSQL (SSLRequest reply 'S' or 'N', or error packet mentioning postgres)
  if (port === 5432 && rawBuffer.length === 1 && (rawBuffer[0] === 0x53 || rawBuffer[0] === 0x4e)) {
    return {
      port,
      service: 'postgresql',
      product: 'PostgreSQL',
      banner: rawBuffer[0] === 0x53 ? 'PostgreSQL (SSL supported)' : 'PostgreSQL (SSL disabled)',
      confidence: 'high',
    };
  }
  if (/postgresql|postgres/i.test(text)) {
    const pv = /([0-9]+\.[0-9]+(?:\.[0-9]+)?)/.exec(text);
    return {
      port,
      service: 'postgresql',
      product: 'PostgreSQL',
      version: pv?.[1],
      banner,
      confidence: 'high',
    };
  }

  // 8. SMB (SMBv1 magic 0xff 'S' 'M' 'B' or SMBv2/3 magic 0xfe 'S' 'M' 'B')
  if (rawBuffer.includes(Buffer.from([0xff, 0x53, 0x4d, 0x42]))) {
    return {
      port,
      service: 'smb',
      product: 'SMB',
      version: 'SMBv1',
      banner: 'SMBv1 header detected',
      confidence: 'high',
    };
  }
  if (rawBuffer.includes(Buffer.from([0xfe, 0x53, 0x4d, 0x42]))) {
    return {
      port,
      service: 'smb',
      product: 'SMB',
      version: 'SMBv2/v3',
      banner: 'SMBv2/v3 header detected',
      confidence: 'high',
    };
  }

  // 9. RDP (TPKT header 0x03 0x00 .. X.224 CC 0xd0)
  if (rawBuffer.length >= 7 && rawBuffer[0] === 0x03 && rawBuffer[1] === 0x00 && rawBuffer[5] === 0xd0) {
    return {
      port,
      service: 'rdp',
      product: 'RDP',
      banner: 'RDP X.224 connection confirm',
      confidence: 'high',
    };
  }

  // 10. MongoDB (OP_MSG / legacy REST / native banner)
  if (/mongodb|maxBsonObjectSize|ismaster|It looks like you are trying to access MongoDB/i.test(text)) {
    const mv = /version["']?\s*[:=]\s*["']?([0-9]+\.[0-9]+\.[0-9]+)/i.exec(text);
    return {
      port,
      service: 'mongodb',
      product: 'MongoDB',
      version: mv?.[1],
      banner: banner || 'MongoDB wire service',
      confidence: 'high',
    };
  }

  // 11. Telnet (IAC negotiation bytes 0xff [0xfb|0xfc|0xfd|0xfe])
  if (
    rawBuffer.length >= 2 &&
    rawBuffer[0] === 0xff &&
    (rawBuffer[1] === 0xfb || rawBuffer[1] === 0xfc || rawBuffer[1] === 0xfd || rawBuffer[1] === 0xfe)
  ) {
    return {
      port,
      service: 'telnet',
      product: 'Telnet',
      banner: banner || 'Telnet IAC negotiation',
      confidence: 'high',
    };
  }
  if (/\btelnet\b/i.test(text) || (port === 23 && /\blogin:\s*$/i.test(text))) {
    return {
      port,
      service: 'telnet',
      product: 'Telnet',
      banner,
      confidence: 'medium',
    };
  }

  // Fallback: port hint with low confidence
  const hint = PORT_SERVICE_HINTS[port];
  if (hint) {
    return {
      port,
      service: hint,
      banner: banner || '(no banner)',
      confidence: 'low',
    };
  }

  return {
    port,
    service: 'unknown',
    banner: banner || '(no banner)',
    confidence: 'low',
  };
}

function readSocketData(
  host: string,
  port: number,
  options: { timeoutMs: number; probe?: Buffer; waitGreetingMs?: number; useTls?: boolean },
): Promise<Buffer> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let totalLen = 0;
    const maxBytes = 8192;
    let done = false;
    let greetingTimer: NodeJS.Timeout | undefined;
    let overallTimer: NodeJS.Timeout | undefined;

    const socket = options.useTls
      ? tls.connect({ host, port, rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host })
      : net.connect({ host, port });

    const finish = () => {
      if (done) return;
      done = true;
      if (greetingTimer) clearTimeout(greetingTimer);
      if (overallTimer) clearTimeout(overallTimer);
      socket.removeAllListeners();
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(Buffer.concat(chunks));
    };

    overallTimer = setTimeout(finish, options.timeoutMs);

    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      totalLen += chunk.length;
      if (totalLen >= maxBytes) {
        finish();
        return;
      }
      // Once we receive data after sending a probe, wait a short window for trailing headers/body.
      if (greetingTimer) clearTimeout(greetingTimer);
      greetingTimer = setTimeout(finish, 180);
    });

    socket.once('end', finish);
    socket.once('error', finish);

    const onReady = () => {
      if (options.probe) {
        try {
          socket.write(options.probe);
        } catch {
          finish();
        }
      } else if (options.waitGreetingMs) {
        greetingTimer = setTimeout(finish, options.waitGreetingMs);
      }
    };

    if (options.useTls) {
      socket.once('secureConnect', onReady);
    } else {
      socket.once('connect', onReady);
    }
  });
}

function buildMongoHelloOpMsg(): Buffer {
  // Minimal BSON doc: { hello: 1, $db: "admin" }
  const dbName = Buffer.from('admin\0', 'utf8');
  const helloField = Buffer.concat([
    Buffer.from([0x10]), // int32
    Buffer.from('hello\0', 'utf8'),
    Buffer.from([0x01, 0x00, 0x00, 0x00]),
  ]);
  const dbField = Buffer.concat([
    Buffer.from([0x02]), // utf8 string
    Buffer.from('$db\0', 'utf8'),
    Buffer.alloc(4),
    dbName,
  ]);
  dbField.writeInt32LE(dbName.length, 4);
  const bodyLen = 4 + helloField.length + dbField.length + 1;
  const bson = Buffer.alloc(bodyLen);
  bson.writeInt32LE(bodyLen, 0);
  helloField.copy(bson, 4);
  dbField.copy(bson, 4 + helloField.length);
  bson[bodyLen - 1] = 0x00;

  // OP_MSG header (16 bytes) + flagBits (4 bytes) + section kind 0 (1 byte) + bson
  const msgLen = 16 + 4 + 1 + bson.length;
  const packet = Buffer.alloc(msgLen);
  packet.writeInt32LE(msgLen, 0);
  packet.writeInt32LE(1, 4); // requestID
  packet.writeInt32LE(0, 8); // responseTo
  packet.writeInt32LE(2013, 12); // OP_MSG
  packet.writeUInt32LE(0, 16); // flagBits
  packet[20] = 0; // kind 0 (body)
  bson.copy(packet, 21);
  return packet;
}

const PG_SSL_REQUEST = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);

// Read-only X.224 Connection Request for RDP dialect confirmation.
const RDP_X224_CR = Buffer.from([
  0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
  0x00, 0x00, 0x00,
]);

/**
 * Grabs a banner and runs safe, read-only protocol probes against a single open TCP port.
 */
export async function fingerprintPort(
  host: string,
  port: number,
  options: { timeoutMs?: number } = {},
): Promise<ServiceFingerprint> {
  const timeoutMs = Math.max(250, Math.min(8000, options.timeoutMs ?? 1500));
  const useTls = TLS_PORTS.has(port);

  // If TLS port, probe HTTP over TLS first.
  if (useTls) {
    const httpProbe = Buffer.from(`GET / HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: Pathfinder-Recon/1.0\r\nConnection: close\r\n\r\n`);
    const buf = await readSocketData(host, port, { timeoutMs, probe: httpProbe, useTls: true });
    if (buf.length > 0) {
      return parseServiceBanner(port, buf, { host, tls: true });
    }
  }

  // Targeted protocol-specific read-only probes for non-greeting services.
  if (port === 5432) {
    const pgBuf = await readSocketData(host, port, { timeoutMs, probe: PG_SSL_REQUEST });
    if (pgBuf.length > 0) return parseServiceBanner(port, pgBuf, { host });
  }
  if (port === 3389) {
    const rdpBuf = await readSocketData(host, port, { timeoutMs, probe: RDP_X224_CR });
    if (rdpBuf.length > 0) return parseServiceBanner(port, rdpBuf, { host });
  }
  if (port === 27017 || port === 27018) {
    const mongoBuf = await readSocketData(host, port, { timeoutMs, probe: buildMongoHelloOpMsg() });
    if (mongoBuf.length > 0) return parseServiceBanner(port, mongoBuf, { host });
  }

  // 1. Try passive greeting first (SSH, FTP, SMTP, MySQL, Telnet, custom banners).
  const greeting = await readSocketData(host, port, {
    timeoutMs: Math.min(timeoutMs, 1000),
    waitGreetingMs: Math.min(timeoutMs, 450),
  });
  if (greeting.length > 0) {
    const parsed = parseServiceBanner(port, greeting, { host });
    if (parsed.confidence === 'high' || parsed.service !== 'unknown') {
      return parsed;
    }
  }

  // 2. Try Redis read-only PING probe.
  if (port === 6379 || greeting.length === 0) {
    const redisBuf = await readSocketData(host, port, {
      timeoutMs: Math.min(timeoutMs, 700),
      probe: Buffer.from('PING\r\n'),
    });
    if (redisBuf.length > 0) {
      const parsed = parseServiceBanner(port, redisBuf, { host });
      if (parsed.service === 'redis') {
        return parsed;
      }
    }
  }

  // 3. Try HTTP GET / probe (detects HTTP servers AND Elasticsearch root JSON on any port).
  const httpProbe = Buffer.from(`GET / HTTP/1.0\r\nHost: ${host}:${port}\r\nUser-Agent: Pathfinder-Recon/1.0\r\nConnection: close\r\n\r\n`);
  const httpBuf = await readSocketData(host, port, { timeoutMs, probe: httpProbe });
  if (httpBuf.length > 0) {
    const parsed = parseServiceBanner(port, httpBuf, { host });
    if (parsed.service === 'http' || parsed.service === 'elasticsearch') {
      return parsed;
    }
  }

  // 4. Return whatever passive banner we captured (or port hint).
  return parseServiceBanner(port, greeting, { host });
}
