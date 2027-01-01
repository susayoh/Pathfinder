import { z } from 'zod';
import type { HostAuditRecord } from './host-audit.js';
import type { ObjectiveCheckRecord } from './objective-tracker.js';

export type LabSessionMode = 'connect' | 'listener';
export type LabSessionStatus = 'idle' | 'connecting' | 'listening' | 'connected' | 'ended';
export type LabSessionTerminationReason =
  | 'remote-close'
  | 'local-close'
  | 'kill-switch'
  | 'timeout'
  | 'error'
  | 'server-shutdown';
export type LabSessionLogDirection = 'tx' | 'rx' | 'system' | 'error';

export interface LabSessionLogEntry {
  seq: number;
  ts: string;
  direction: LabSessionLogDirection;
  text: string;
  bytes?: number;
}

export interface LabSessionRecord {
  id: string;
  mode: LabSessionMode;
  status: LabSessionStatus;
  scopedHost: string;
  target: string;
  port: number;
  boundPort?: number;
  peerAddress?: string;
  peerPort?: number;
  ticket?: string;
  timeoutSeconds: number;
  startedAt: string;
  connectedAt?: string;
  endedAt?: string;
  durationMs: number;
  terminationReason?: LabSessionTerminationReason;
  bytesSent: number;
  bytesReceived: number;
  commandsSent: number;
  rejectedConnections: number;
  hostAudit?: HostAuditRecord;
  objectiveChecks?: ObjectiveCheckRecord;
  entries: LabSessionLogEntry[];
}

export interface StartLabSessionInput {
  mode: LabSessionMode;
  targetMode: string;
  targetUrl: string;
  authorizationConfirmed: boolean;
  authorizationTicket?: string;
  scopeFilePath?: string;
  port: number;
  timeoutSeconds?: number;
  /** Optional override for test isolation only; production uses the verified scoped host. */
  bindHost?: string;
}

export const LAB_MIN_TIMEOUT_SECONDS = 5;
export const LAB_MAX_TIMEOUT_SECONDS = 3600;
export const LAB_DEFAULT_TIMEOUT_SECONDS = 300;
export const LAB_MAX_COMMAND_BYTES = 4096;
export const LAB_MAX_LOG_ENTRIES = 2000;
export const LAB_MAX_RETAINED_SESSIONS = 25;

export const StartLabSessionSchema = z.object({
  mode: z.enum(['connect', 'listener']),
  targetMode: z.string(),
  targetUrl: z.string().min(1),
  authorizationConfirmed: z.boolean(),
  authorizationTicket: z.string().optional(),
  scopeFilePath: z.string().optional(),
  port: z.number().int().min(0).max(65535),
  timeoutSeconds: z.number().finite().optional(),
  bindHost: z.string().optional(),
});

/**
 * Normalizes IPv4, IPv6, bracketed IPv6, and IPv4-mapped IPv6 addresses
 * so peer comparisons like `::ffff:127.0.0.1` vs `127.0.0.1` behave reliably.
 */
export function normalizeIpAddress(raw: string): string {
  let addr = raw.trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (addr.startsWith('::ffff:')) {
    const mapped = addr.slice('::ffff:'.length);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      return mapped;
    }
  }
  return addr;
}

/**
 * Checks whether a remote peer address matches the scoped lab host.
 * Treats `localhost`, `127.0.0.1`, and `::1` as equivalent loopback aliases.
 */
export function hostsMatch(peerAddress: string, scopedHost: string): boolean {
  const peer = normalizeIpAddress(peerAddress);
  const scoped = normalizeIpAddress(scopedHost);
  if (!peer || !scoped) return false;
  if (peer === scoped) return true;
  const loopback = new Set(['localhost', '127.0.0.1', '::1']);
  return loopback.has(peer) && loopback.has(scoped);
}

/**
 * Clamps a requested session timeout to the safe range [5s, 3600s].
 */
export function clampTimeoutSeconds(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) return LAB_DEFAULT_TIMEOUT_SECONDS;
  return Math.max(LAB_MIN_TIMEOUT_SECONDS, Math.min(LAB_MAX_TIMEOUT_SECONDS, Math.floor(raw)));
}

/**
 * Validates a TCP port for connect (1..65535) or listener (0..65535, where 0 picks an ephemeral port).
 */
export function validateLabPort(mode: LabSessionMode, port: number): { valid: boolean; error?: string } {
  if (!Number.isInteger(port)) {
    return { valid: false, error: 'Port must be a whole number.' };
  }
  if (mode === 'connect' && (port < 1 || port > 65535)) {
    return { valid: false, error: 'Connect mode requires a port between 1 and 65535.' };
  }
  if (mode === 'listener' && (port < 0 || port > 65535)) {
    return { valid: false, error: 'Listener port must be between 0 and 65535 (0 selects an available port).' };
  }
  return { valid: true };
}

/**
 * Normalizes a command before writing to the socket (ensures trailing LF, enforces byte cap).
 */
export function prepareCommandPayload(command: string): { ok: true; payload: string; bytes: number } | { ok: false; error: string } {
  const trimmedEnd = command.replace(/\r?\n$/, '');
  const payload = `${trimmedEnd}\n`;
  const bytes = Buffer.byteLength(payload, 'utf8');
  if (bytes > LAB_MAX_COMMAND_BYTES) {
    return { ok: false, error: `Command exceeds maximum allowed size of ${LAB_MAX_COMMAND_BYTES} bytes.` };
  }
  return { ok: true, payload, bytes };
}

/**
 * Formats a LabSessionRecord as a plain-text transcript for copying or reports.
 */
export function formatLabSessionTranscript(session: LabSessionRecord): string {
  const header = [
    `Session: ${session.id}`,
    `Mode: ${session.mode}`,
    `Scoped Host: ${session.scopedHost}`,
    `Port: ${session.boundPort ?? session.port}`,
    session.peerAddress ? `Peer: ${session.peerAddress}${session.peerPort ? `:${session.peerPort}` : ''}` : undefined,
    `Status: ${session.status}${session.terminationReason ? ` (${session.terminationReason})` : ''}`,
    `Started: ${session.startedAt}`,
    session.endedAt ? `Ended: ${session.endedAt}` : undefined,
    `Duration: ${session.durationMs}ms · TX ${session.bytesSent}B · RX ${session.bytesReceived}B`,
  ].filter(Boolean);

  const body = session.entries.map((e) => {
    const time = e.ts.slice(11, 23);
    const prefix =
      e.direction === 'tx' ? '>' : e.direction === 'rx' ? '<' : e.direction === 'error' ? '!' : '*';
    return `[${time}] ${prefix} ${e.text}`;
  });

  return [...header, '---', ...body].join('\n');
}
