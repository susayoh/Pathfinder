import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import net from 'node:net';
import { isLoopbackHost, SafetyRefusalError } from '../runner/safety.js';
import { extractExactHost, resolveTargetMode } from '../runner/target-modes.js';
import {
  clampTimeoutSeconds,
  hostsMatch,
  LAB_MAX_LOG_ENTRIES,
  LAB_MAX_RETAINED_SESSIONS,
  prepareCommandPayload,
  StartLabSessionSchema,
  validateLabPort,
  type LabSessionLogDirection,
  type LabSessionLogEntry,
  type LabSessionRecord,
  type LabSessionStatus,
  type LabSessionTerminationReason,
  type StartLabSessionInput,
} from './types.js';

export interface LabSessionEventPayload {
  type: 'state' | 'entry';
  sessionId: string;
  session: LabSessionRecord;
  entry?: LabSessionLogEntry;
}

interface ActiveSessionHandle {
  record: LabSessionRecord;
  startedAtMs: number;
  socket: net.Socket | null;
  server: net.Server | null;
  timer: ReturnType<typeof setTimeout> | null;
  ended: boolean;
  seq: number;
  acceptedPeer: boolean;
}

function cloneRecord(record: LabSessionRecord, startedAtMs: number): LabSessionRecord {
  const durationMs =
    record.status === 'ended' && record.endedAt
      ? record.durationMs
      : Math.max(0, Date.now() - startedAtMs);
  return {
    ...record,
    durationMs,
    entries: [...record.entries],
  };
}

/**
 * Manages lab-mode-only interactive TCP sessions (`connect` and single-connection `listener`).
 * Enforces exact scoped lab host verification, strict peer IP checks on listeners,
 * session timeouts, kill switch teardown, and full timestamped logging.
 */
export class LabSessionManager extends EventEmitter {
  private readonly handles = new Map<string, ActiveSessionHandle>();

  listSessions(): LabSessionRecord[] {
    return Array.from(this.handles.values())
      .map((h) => cloneRecord(h.record, h.startedAtMs))
      .sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  }

  getSession(id: string): LabSessionRecord | null {
    const handle = this.handles.get(id);
    if (!handle) return null;
    return cloneRecord(handle.record, handle.startedAtMs);
  }

  async startSession(rawInput: StartLabSessionInput): Promise<LabSessionRecord> {
    const parsed = StartLabSessionSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new SafetyRefusalError(
        `Invalid lab session request: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
      );
    }
    const input = parsed.data;

    // Hard gate: Lab Session is exclusively permitted in `lab` mode.
    if (input.targetMode.trim().toLowerCase() !== 'lab') {
      throw new SafetyRefusalError(
        `Lab Session is available in "lab" mode only (current mode: "${input.targetMode}").`,
      );
    }

    if (!input.authorizationConfirmed && !input.scopeFilePath?.trim()) {
      throw new SafetyRefusalError(
        'Explicit lab authorization confirmation is required before starting a Lab Session.',
      );
    }

    const portCheck = validateLabPort(input.mode, input.port);
    if (!portCheck.valid) {
      throw new SafetyRefusalError(portCheck.error || 'Invalid port.');
    }

    // Validate host against Pathfinder's exact target-mode & scope rules (no wildcards/credentials).
    const scopedHost = extractExactHost(input.targetUrl);
    const resolvedAuth = await resolveTargetMode({
      mode: 'lab',
      rawTarget: input.targetUrl,
      manualScope: input.scopeFilePath?.trim() || undefined,
      confirmAuthorized: input.authorizationConfirmed,
      ticket: input.authorizationTicket?.trim() || undefined,
    });

    const timeoutSeconds = clampTimeoutSeconds(input.timeoutSeconds);
    const id = `lab-${crypto.randomUUID().slice(0, 8)}`;
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();

    const record: LabSessionRecord = {
      id,
      mode: input.mode,
      status: input.mode === 'connect' ? 'connecting' : 'listening',
      scopedHost,
      target: input.targetUrl.trim(),
      port: input.port,
      ...(resolvedAuth.authorization.ticket ? { ticket: resolvedAuth.authorization.ticket } : {}),
      timeoutSeconds,
      startedAt,
      durationMs: 0,
      bytesSent: 0,
      bytesReceived: 0,
      commandsSent: 0,
      rejectedConnections: 0,
      entries: [],
    };

    const handle: ActiveSessionHandle = {
      record,
      startedAtMs,
      socket: null,
      server: null,
      timer: null,
      ended: false,
      seq: 0,
      acceptedPeer: false,
    };

    this.handles.set(id, handle);
    this.pruneOldSessions();

    // Enforce absolute session timeout server-side.
    handle.timer = setTimeout(() => {
      this.appendEntry(handle, 'system', `Session timeout reached (${timeoutSeconds}s). Closing.`);
      this.finalize(handle, 'timeout');
    }, timeoutSeconds * 1000);
    handle.timer.unref?.();

    this.appendEntry(
      handle,
      'system',
      input.mode === 'connect'
        ? `Connecting to scoped lab host ${scopedHost}:${input.port} (timeout ${timeoutSeconds}s)...`
        : `Opening single-connection listener on port ${input.port === 0 ? 'auto' : input.port} for scoped lab host ${scopedHost} (timeout ${timeoutSeconds}s)...`,
    );

    if (input.mode === 'connect') {
      await this.openConnectSession(handle);
    } else {
      await this.openListenerSession(handle, input.bindHost);
    }

    return cloneRecord(handle.record, handle.startedAtMs);
  }

  sendCommand(id: string, command: string): LabSessionRecord {
    const handle = this.handles.get(id);
    if (!handle) {
      throw new Error(`Lab session "${id}" not found.`);
    }
    if (handle.ended || !handle.socket || handle.record.status !== 'connected') {
      throw new Error(`Lab session "${id}" is not currently connected.`);
    }
    const prepared = prepareCommandPayload(command);
    if (!prepared.ok) {
      throw new Error(prepared.error);
    }

    handle.socket.write(prepared.payload, 'utf8');
    handle.record.bytesSent += prepared.bytes;
    handle.record.commandsSent += 1;
    this.appendEntry(handle, 'tx', prepared.payload.replace(/\r?\n$/, ''), prepared.bytes);
    return cloneRecord(handle.record, handle.startedAtMs);
  }

  killSession(id: string, reason: LabSessionTerminationReason = 'kill-switch'): LabSessionRecord {
    const handle = this.handles.get(id);
    if (!handle) {
      throw new Error(`Lab session "${id}" not found.`);
    }
    if (!handle.ended) {
      const label =
        reason === 'kill-switch'
          ? 'Kill switch activated — terminating session immediately.'
          : `Session closed (${reason}).`;
      this.appendEntry(handle, 'system', label);
      this.finalize(handle, reason);
    }
    return cloneRecord(handle.record, handle.startedAtMs);
  }

  shutdownAll(): void {
    for (const handle of this.handles.values()) {
      if (!handle.ended) {
        this.appendEntry(handle, 'system', 'Server shutting down — terminating active session.');
        this.finalize(handle, 'server-shutdown');
      }
    }
  }

  private async openConnectSession(handle: ActiveSessionHandle): Promise<void> {
    const socket = net.createConnection({
      host: handle.record.scopedHost,
      port: handle.record.port,
    });
    handle.socket = socket;

    this.attachSocketHandlers(handle, socket);

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        resolve();
      };

      socket.once('connect', () => {
        if (handle.ended) {
          socket.destroy();
          done();
          return;
        }
        handle.record.connectedAt = new Date().toISOString();
        handle.record.peerAddress = socket.remoteAddress;
        handle.record.peerPort = socket.remotePort;
        this.setStatus(handle, 'connected');
        this.appendEntry(
          handle,
          'system',
          `Connected to ${handle.record.scopedHost}:${handle.record.port}.`,
        );
        done();
      });

      socket.once('error', () => {
        // Error handler in attachSocketHandlers records and finalizes the session.
        done();
      });

      socket.once('close', () => {
        done();
      });
    });
  }

  private async openListenerSession(handle: ActiveSessionHandle, overrideBindHost?: string): Promise<void> {
    const bindHost =
      overrideBindHost?.trim() || (isLoopbackHost(handle.record.scopedHost) ? '127.0.0.1' : '0.0.0.0');

    const server = net.createServer((socket) => {
      const peerAddress = socket.remoteAddress ?? '';
      const peerPort = socket.remotePort;

      if (handle.ended || handle.acceptedPeer) {
        handle.record.rejectedConnections += 1;
        this.appendEntry(
          handle,
          'error',
          `Rejected extra connection from ${peerAddress || 'unknown'} (single-connection limit).`,
        );
        socket.destroy();
        return;
      }

      if (!hostsMatch(peerAddress, handle.record.scopedHost)) {
        handle.record.rejectedConnections += 1;
        this.appendEntry(
          handle,
          'error',
          `Rejected connection from unauthorized host ${peerAddress || 'unknown'} (expected scoped host ${handle.record.scopedHost}).`,
        );
        socket.destroy();
        return;
      }

      // Accept this single connection and immediately stop accepting new ones.
      handle.acceptedPeer = true;
      handle.socket = socket;
      handle.record.peerAddress = peerAddress;
      handle.record.peerPort = peerPort;
      handle.record.connectedAt = new Date().toISOString();
      server.close();
      handle.server = null;

      this.setStatus(handle, 'connected');
      this.appendEntry(
        handle,
        'system',
        `Accepted single connection from scoped lab host ${peerAddress}${peerPort ? `:${peerPort}` : ''}. Listener closed.`,
      );
      this.attachSocketHandlers(handle, socket);
    });

    server.maxConnections = 1;
    handle.server = server;

    await new Promise<void>((resolve) => {
      server.once('error', (err) => {
        this.appendEntry(handle, 'error', `Listener error: ${err.message}`);
        this.finalize(handle, 'error');
        resolve();
      });

      server.listen(handle.record.port, bindHost, () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          handle.record.boundPort = addr.port;
        } else {
          handle.record.boundPort = handle.record.port;
        }
        this.setStatus(handle, 'listening');
        this.appendEntry(
          handle,
          'system',
          `Listening on ${bindHost}:${handle.record.boundPort} — awaiting one connection from ${handle.record.scopedHost}.`,
        );
        resolve();
      });
    });
  }

  private attachSocketHandlers(handle: ActiveSessionHandle, socket: net.Socket): void {
    socket.on('data', (chunk: Buffer) => {
      if (handle.ended) return;
      const bytes = chunk.byteLength;
      handle.record.bytesReceived += bytes;
      const text = chunk.toString('utf8');
      this.appendEntry(handle, 'rx', text.replace(/\r?\n$/, ''), bytes);
    });

    socket.on('error', (err) => {
      if (handle.ended) return;
      this.appendEntry(handle, 'error', `Socket error: ${err.message}`);
      this.finalize(handle, 'error');
    });

    socket.on('close', () => {
      if (handle.ended) return;
      this.appendEntry(handle, 'system', 'Remote peer closed the connection.');
      this.finalize(handle, 'remote-close');
    });
  }

  private setStatus(handle: ActiveSessionHandle, status: LabSessionStatus): void {
    handle.record.status = status;
    this.emit('session', {
      type: 'state',
      sessionId: handle.record.id,
      session: cloneRecord(handle.record, handle.startedAtMs),
    } satisfies LabSessionEventPayload);
  }

  private appendEntry(
    handle: ActiveSessionHandle,
    direction: LabSessionLogDirection,
    text: string,
    bytes?: number,
  ): void {
    handle.seq += 1;
    const entry: LabSessionLogEntry = {
      seq: handle.seq,
      ts: new Date().toISOString(),
      direction,
      text,
      ...(bytes !== undefined ? { bytes } : {}),
    };
    handle.record.entries.push(entry);
    if (handle.record.entries.length > LAB_MAX_LOG_ENTRIES) {
      handle.record.entries.shift();
    }
    this.emit('session', {
      type: 'entry',
      sessionId: handle.record.id,
      session: cloneRecord(handle.record, handle.startedAtMs),
      entry,
    } satisfies LabSessionEventPayload);
  }

  private finalize(handle: ActiveSessionHandle, reason: LabSessionTerminationReason): void {
    if (handle.ended) return;
    handle.ended = true;

    if (handle.timer) {
      clearTimeout(handle.timer);
      handle.timer = null;
    }
    if (handle.socket) {
      handle.socket.removeAllListeners('close');
      handle.socket.removeAllListeners('data');
      handle.socket.destroy();
      handle.socket = null;
    }
    if (handle.server) {
      try {
        handle.server.close();
      } catch {
        // Ignore already-closed server
      }
      handle.server = null;
    }

    const endedAtMs = Date.now();
    handle.record.endedAt = new Date(endedAtMs).toISOString();
    handle.record.durationMs = Math.max(0, endedAtMs - handle.startedAtMs);
    handle.record.terminationReason = reason;
    this.setStatus(handle, 'ended');
  }

  private pruneOldSessions(): void {
    if (this.handles.size <= LAB_MAX_RETAINED_SESSIONS) return;
    const ended = Array.from(this.handles.values())
      .filter((h) => h.ended)
      .sort((a, b) => a.startedAtMs - b.startedAtMs);
    while (this.handles.size > LAB_MAX_RETAINED_SESSIONS && ended.length > 0) {
      const oldest = ended.shift();
      if (oldest) {
        this.handles.delete(oldest.record.id);
      }
    }
  }
}
