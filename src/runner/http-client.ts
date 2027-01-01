import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { RawHeader } from '../corpus/schema.js';
import type { ResolvedRequest } from '../variations/generator.js';
import type { VerifiedTarget } from './safety.js';

export interface HttpSendResult {
  statusCode?: number;
  headers: Record<string, string>;
  /** Raw Set-Cookie header values preserved individually (Expires dates contain commas). */
  setCookies?: string[];
  bodyPreview: string;
  latencyMs: number;
  error?: string;
  timedOut?: boolean;
}

export interface SendOptions {
  timeoutMs: number;
  maxBodyBytes?: number;
  extraHeaders?: RawHeader[];
}

const DEFAULT_MAX_BODY_BYTES = 16 * 1024;

function buildHeaderList(request: ResolvedRequest, target: VerifiedTarget, extraHeaders?: RawHeader[]): RawHeader[] {
  const out: RawHeader[] = [...request.headers];
  if (extraHeaders) {
    for (const eh of extraHeaders) {
      const idx = out.findIndex((h) => h.name.toLowerCase() === eh.name.toLowerCase());
      if (idx === -1) {
        out.push({ name: eh.name, value: eh.value });
      }
    }
  }
  const hasHost = out.some((h) => h.name.toLowerCase() === 'host');
  if (!hasHost) {
    const defaultPort = target.scheme === 'https' ? 443 : 80;
    const hostVal =
      target.port === defaultPort ? target.url.hostname : `${target.url.hostname}:${target.port}`;
    out.push({ name: 'Host', value: hostVal });
  }
  const hasUa = out.some((h) => h.name.toLowerCase() === 'user-agent');
  if (!hasUa) {
    out.push({ name: 'User-Agent', value: 'Mozilla/5.0 Pathfinder-WAF-QA/1.0' });
  }
  return out;
}

function sendViaNodeHttp(
  target: VerifiedTarget,
  request: ResolvedRequest,
  options: SendOptions,
): Promise<HttpSendResult> {
  const start = Date.now();
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const headerList = buildHeaderList(request, target, options.extraHeaders);

  const headerObj: Record<string, string | string[]> = {};
  for (const h of headerList) {
    const existing = headerObj[h.name];
    if (existing === undefined) {
      headerObj[h.name] = h.value;
    } else if (Array.isArray(existing)) {
      existing.push(h.value);
    } else {
      headerObj[h.name] = [existing, h.value];
    }
  }

  const bodyBuf = request.body !== undefined ? Buffer.from(request.body, 'utf8') : undefined;
  const hasCl = Object.keys(headerObj).some((k) => k.toLowerCase() === 'content-length');
  if (bodyBuf && !hasCl) {
    headerObj['Content-Length'] = String(bodyBuf.length);
  }

  const transportMod = target.scheme === 'https' ? https : http;

  return new Promise<HttpSendResult>((resolve) => {
    let settled = false;
    const finish = (result: HttpSendResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const req = transportMod.request(
      {
        hostname: target.hostname,
        port: target.port,
        method: request.method,
        path: request.rawPath,
        headers: headerObj,
        agent: false,
        timeout: options.timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let collected = 0;
        res.on('data', (chunk: Buffer) => {
          if (collected < maxBodyBytes) {
            const slice = chunk.subarray(0, maxBodyBytes - collected);
            chunks.push(slice);
            collected += slice.length;
          }
        });
        res.on('end', () => {
          const headers: Record<string, string> = {};
          const setCookies: string[] = [];
          for (const [k, v] of Object.entries(res.headers)) {
            if (k.toLowerCase() === 'set-cookie') {
              if (typeof v === 'string') setCookies.push(v);
              else if (Array.isArray(v)) setCookies.push(...v);
            }
            if (typeof v === 'string') headers[k] = v;
            else if (Array.isArray(v)) headers[k] = v.join(', ');
          }
          finish({
            statusCode: res.statusCode,
            headers,
            setCookies: setCookies.length > 0 ? setCookies : undefined,
            bodyPreview: Buffer.concat(chunks).toString('utf8'),
            latencyMs: Date.now() - start,
          });
        });
        res.on('error', (err) => {
          finish({
            headers: {},
            bodyPreview: '',
            latencyMs: Date.now() - start,
            error: err.message,
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      finish({
        headers: {},
        bodyPreview: '',
        latencyMs: Date.now() - start,
        timedOut: true,
        error: `Request timed out after ${options.timeoutMs}ms`,
      });
    });

    req.on('error', (err) => {
      finish({
        headers: {},
        bodyPreview: '',
        latencyMs: Date.now() - start,
        error: err.message,
      });
    });

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function parseRawHttpResponse(raw: string): {
  statusCode?: number;
  headers: Record<string, string>;
  setCookies?: string[];
  bodyPreview: string;
} {
  const sepIdx = raw.indexOf('\r\n\r\n');
  const head = sepIdx === -1 ? raw : raw.slice(0, sepIdx);
  const bodyPreview = sepIdx === -1 ? '' : raw.slice(sepIdx + 4);
  const lines = head.split('\r\n');
  const statusLine = lines[0] ?? '';
  const match = /^HTTP\/\d+\.\d+\s+(\d{3})/.exec(statusLine);
  const statusCode = match ? Number.parseInt(match[1]!, 10) : undefined;
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (name === 'set-cookie') {
      setCookies.push(val);
    }
    headers[name] = val;
  }
  return {
    statusCode,
    headers,
    setCookies: setCookies.length > 0 ? setCookies : undefined,
    bodyPreview,
  };
}

/**
 * Raw socket HTTP/1.1 sender used exclusively for RFC framing/header-injection tests
 * (e.g., duplicate Host or conflicting Transfer-Encoding + Content-Length) that Node's
 * built-in http.request rejects or rewrites client-side.
 */
function sendViaRawSocket(
  target: VerifiedTarget,
  request: ResolvedRequest,
  options: SendOptions,
): Promise<HttpSendResult> {
  const start = Date.now();
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const headerList = buildHeaderList(request, target, options.extraHeaders);

  const lines: string[] = [`${request.method} ${request.rawPath} HTTP/1.1`];
  for (const h of headerList) {
    lines.push(`${h.name}: ${h.value}`);
  }
  if (!headerList.some((h) => h.name.toLowerCase() === 'connection')) {
    lines.push('Connection: close');
  }
  const body = request.body ?? '';
  const wire = `${lines.join('\r\n')}\r\n\r\n${body}`;

  return new Promise<HttpSendResult>((resolve) => {
    let settled = false;
    const chunks: Buffer[] = [];
    let collected = 0;

    const finish = (result: HttpSendResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    const onConnect = () => {
      socket.write(wire);
    };

    const socket =
      target.scheme === 'https'
        ? tls.connect({ host: target.hostname, port: target.port, servername: target.hostname }, onConnect)
        : net.connect({ host: target.hostname, port: target.port }, onConnect);

    socket.setTimeout(options.timeoutMs);

    socket.on('data', (chunk: Buffer) => {
      if (collected < maxBodyBytes) {
        chunks.push(chunk.subarray(0, maxBodyBytes - collected));
        collected += Math.min(chunk.length, maxBodyBytes - collected);
      }
      // Once we have the complete status line + header block, parse promptly if server keeps open.
      const combined = Buffer.concat(chunks).toString('utf8');
      if (combined.includes('\r\n\r\n')) {
        const parsed = parseRawHttpResponse(combined);
        if (parsed.statusCode !== undefined) {
          finish({
            statusCode: parsed.statusCode,
            headers: parsed.headers,
            setCookies: parsed.setCookies,
            bodyPreview: parsed.bodyPreview,
            latencyMs: Date.now() - start,
          });
        }
      }
    });

    socket.on('end', () => {
      const combined = Buffer.concat(chunks).toString('utf8');
      const parsed = parseRawHttpResponse(combined);
      finish({
        statusCode: parsed.statusCode,
        headers: parsed.headers,
        setCookies: parsed.setCookies,
        bodyPreview: parsed.bodyPreview,
        latencyMs: Date.now() - start,
        error: parsed.statusCode === undefined ? 'Unparseable or empty raw HTTP response' : undefined,
      });
    });

    socket.on('timeout', () => {
      finish({
        headers: {},
        bodyPreview: '',
        latencyMs: Date.now() - start,
        timedOut: true,
        error: `Raw socket timed out after ${options.timeoutMs}ms`,
      });
    });

    socket.on('error', (err) => {
      const combined = Buffer.concat(chunks).toString('utf8');
      if (combined.includes('\r\n\r\n')) {
        const parsed = parseRawHttpResponse(combined);
        if (parsed.statusCode !== undefined) {
          finish({
            statusCode: parsed.statusCode,
            headers: parsed.headers,
            setCookies: parsed.setCookies,
            bodyPreview: parsed.bodyPreview,
            latencyMs: Date.now() - start,
          });
          return;
        }
      }
      finish({
        headers: {},
        bodyPreview: '',
        latencyMs: Date.now() - start,
        error: err.message,
      });
    });
  });
}

export async function sendRequest(
  target: VerifiedTarget,
  request: ResolvedRequest,
  options: SendOptions,
): Promise<HttpSendResult> {
  if (request.transport === 'raw') {
    return sendViaRawSocket(target, request, options);
  }
  return sendViaNodeHttp(target, request, options);
}
