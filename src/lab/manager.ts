import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import net from 'node:net';
import { isLoopbackHost, SafetyRefusalError } from '../runner/safety.js';
import { extractExactHost, resolveTargetMode } from '../runner/target-modes.js';
import {
  buildHostAuditRecord,
  extractMarkerOutput,
  HOST_AUDIT_CHECKLIST,
  HOST_AUDIT_DEFAULT_CHECK_TIMEOUT_MS,
  parseHostAuditItem,
  wrapAuditCommand,
  type HostAuditItemResult,
} from './host-audit.js';
import {
  buildObjectiveCheckRecord,
  normalizeObjectiveFileList,
  OBJECTIVE_DEFAULT_CHECK_TIMEOUT_MS,
  parseObjectiveCheckOutput,
  wrapObjectiveCheckCommand,
  type ObjectiveCheckItem,
} from './objective-tracker.js';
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
  auditRunning: boolean;
  objectiveCapture: {
    startMarker: string;
    endMarker: string;
    buffer: string;
    onUpdate: (complete: boolean, output: string) => void;
  } | null;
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
    ...(record.hostAudit
      ? {
          hostAudit: {
            ...record.hostAudit,
            items: [...record.hostAudit.items],
            summary: { ...record.hostAudit.summary },
          },
        }
      : {}),
    ...(record.objectiveChecks
      ? {
          objectiveChecks: {
            ...record.objectiveChecks,
            items: [...record.objectiveChecks.items],
            summary: { ...record.objectiveChecks.summary },
          },
        }
      : {}),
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
      auditRunning: false,
      objectiveCapture: null,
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

  /**
   * Executes the fixed read-only host-audit checklist over an already-connected
   * lab-mode session. Every command and response is logged in `session.entries`.
   */
  async runHostAudit(
    id: string,
    options: { perCheckTimeoutMs?: number } = {},
  ): Promise<LabSessionRecord> {
    const handle = this.handles.get(id);
    if (!handle) {
      throw new Error(`Lab session "${id}" not found.`);
    }
    if (handle.ended || !handle.socket || handle.record.status !== 'connected') {
      throw new Error(`Lab session "${id}" must be connected to run the host-audit checklist.`);
    }
    if (handle.auditRunning) {
      throw new Error(`A host-audit checklist is already running on session "${id}".`);
    }

    const perCheckTimeoutMs = Math.max(
      200,
      Math.min(30_000, Math.floor(options.perCheckTimeoutMs ?? HOST_AUDIT_DEFAULT_CHECK_TIMEOUT_MS)),
    );
    const auditId = `audit-${crypto.randomUUID().slice(0, 8)}`;
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();
    const items: HostAuditItemResult[] = [];
    let aborted = false;
    let timedOutCount = 0;

    handle.auditRunning = true;
    handle.record.hostAudit = buildHostAuditRecord({
      id: auditId,
      sessionId: id,
      scopedHost: handle.record.scopedHost,
      startedAt,
      durationMs: 0,
      status: 'running',
      items,
    });
    this.appendEntry(
      handle,
      'system',
      `Starting fixed read-only host-audit checklist (${HOST_AUDIT_CHECKLIST.length} checks)...`,
    );

    try {
      for (const check of HOST_AUDIT_CHECKLIST) {
        if (handle.ended || !handle.socket || handle.record.status !== 'connected') {
          aborted = true;
          items.push(
            parseHostAuditItem(check, '', {
              status: 'aborted',
              durationMs: 0,
            }),
          );
          continue;
        }

        const checkStartMs = Date.now();
        const nonce = crypto.randomBytes(4).toString('hex');
        const { wrapped, startMarker, endMarker } = wrapAuditCommand(check.id, check.command, nonce);
        const result = await this.captureCommandOutput(
          handle,
          wrapped,
          startMarker,
          endMarker,
          perCheckTimeoutMs,
        );
        const durationMs = Date.now() - checkStartMs;

        if (result.aborted) {
          aborted = true;
          items.push(
            parseHostAuditItem(check, result.output, {
              status: 'aborted',
              durationMs,
            }),
          );
        } else if (result.timedOut) {
          timedOutCount += 1;
          items.push(
            parseHostAuditItem(check, result.output, {
              status: 'timeout',
              durationMs,
            }),
          );
        } else {
          items.push(
            parseHostAuditItem(check, result.output, {
              durationMs,
            }),
          );
        }

        handle.record.hostAudit = buildHostAuditRecord({
          id: auditId,
          sessionId: id,
          scopedHost: handle.record.scopedHost,
          startedAt,
          durationMs: Date.now() - startedAtMs,
          status: 'running',
          items: [...items],
        });
        this.emit('session', {
          type: 'state',
          sessionId: handle.record.id,
          session: cloneRecord(handle.record, handle.startedAtMs),
        } satisfies LabSessionEventPayload);
      }

      const finalStatus = aborted
        ? 'aborted'
        : timedOutCount > 0
          ? 'partial'
          : 'completed';
      const endedAt = new Date().toISOString();
      handle.record.hostAudit = buildHostAuditRecord({
        id: auditId,
        sessionId: id,
        scopedHost: handle.record.scopedHost,
        startedAt,
        completedAt: endedAt,
        durationMs: Date.now() - startedAtMs,
        status: finalStatus,
        items: [...items],
      });
      this.appendEntry(
        handle,
        'system',
        `Host-audit checklist ${finalStatus}: ${handle.record.hostAudit.summary.completedChecks}/${handle.record.hostAudit.summary.totalChecks} check(s) completed.`,
      );
      return cloneRecord(handle.record, handle.startedAtMs);
    } finally {
      handle.auditRunning = false;
    }
  }

  /**
   * Checks user-specified objective filenames (strictly validated basenames)
   * across common lab directories through the active lab session.
   * Report metadata is saved to `session.objectiveChecks` while raw file
   * contents are returned exclusively in `contents` and redacted from the
   * logged transcript.
   */
  async runObjectiveCheck(
    id: string,
    rawFiles: readonly string[],
    options: { perCheckTimeoutMs?: number } = {},
  ): Promise<{ session: LabSessionRecord; contents: Record<string, string> }> {
    const handle = this.handles.get(id);
    if (!handle) {
      throw new Error(`Lab session "${id}" not found.`);
    }
    if (handle.ended || !handle.socket || handle.record.status !== 'connected') {
      throw new Error('Cannot check objectives unless the lab session is connected.');
    }
    if (handle.auditRunning) {
      throw new Error('Another checklist operation is already running on this session.');
    }

    const validated = normalizeObjectiveFileList(rawFiles);
    if (!validated.valid) {
      throw new SafetyRefusalError(validated.error);
    }

    const perCheckTimeoutMs = Math.max(
      200,
      Math.min(30_000, Math.floor(options.perCheckTimeoutMs ?? OBJECTIVE_DEFAULT_CHECK_TIMEOUT_MS)),
    );
    const runId = `obj-${crypto.randomUUID().slice(0, 8)}`;
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();
    const items: ObjectiveCheckItem[] = [];
    const contents: Record<string, string> = {};
    let aborted = false;
    let timedOutCount = 0;

    handle.auditRunning = true;
    handle.record.objectiveChecks = buildObjectiveCheckRecord({
      id: runId,
      sessionId: id,
      scopedHost: handle.record.scopedHost,
      startedAt,
      durationMs: 0,
      status: 'running',
      items,
    });
    this.appendEntry(
      handle,
      'system',
      `Checking ${validated.files.length} objective file(s) in common lab locations (contents shown only to user; redacted from logs/reports)...`,
    );

    try {
      for (const fileName of validated.files) {
        if (handle.ended || !handle.socket || handle.record.status !== 'connected') {
          aborted = true;
          items.push(parseObjectiveCheckOutput(fileName, '', { status: 'aborted', durationMs: 0 }).item);
          continue;
        }

        const checkStartMs = Date.now();
        const nonce = crypto.randomBytes(4).toString('hex');
        const { wrapped, startMarker, endMarker } = wrapObjectiveCheckCommand(fileName, nonce);
        const result = await this.captureObjectiveOutput(
          handle,
          wrapped,
          startMarker,
          endMarker,
          perCheckTimeoutMs,
        );
        const durationMs = Date.now() - checkStartMs;

        if (result.aborted) {
          aborted = true;
          items.push(parseObjectiveCheckOutput(fileName, '', { status: 'aborted', durationMs }).item);
        } else if (result.timedOut) {
          timedOutCount += 1;
          items.push(parseObjectiveCheckOutput(fileName, '', { status: 'timeout', durationMs }).item);
        } else {
          const parsed = parseObjectiveCheckOutput(fileName, result.output, { durationMs });
          items.push(parsed.item);
          if (parsed.content !== undefined) {
            contents[fileName] = parsed.content;
          }
          // Log only redacted outcome summary — never the objective file content.
          this.appendEntry(handle, 'rx', `[objective:${fileName}] ${parsed.item.status}${parsed.item.foundPath ? ` (${parsed.item.foundPath}, ${parsed.item.byteSize ?? 0}B redacted)` : ''}`);
        }

        handle.record.objectiveChecks = buildObjectiveCheckRecord({
          id: runId,
          sessionId: id,
          scopedHost: handle.record.scopedHost,
          startedAt,
          durationMs: Date.now() - startedAtMs,
          status: 'running',
          items: [...items],
        });
        this.emit('session', {
          type: 'state',
          sessionId: handle.record.id,
          session: cloneRecord(handle.record, handle.startedAtMs),
        } satisfies LabSessionEventPayload);
      }

      const finalStatus = aborted
        ? 'aborted'
        : timedOutCount > 0
          ? 'partial'
          : 'completed';
      handle.record.objectiveChecks = buildObjectiveCheckRecord({
        id: runId,
        sessionId: id,
        scopedHost: handle.record.scopedHost,
        startedAt,
        completedAt: new Date().toISOString(),
        durationMs: Date.now() - startedAtMs,
        status: finalStatus,
        items: [...items],
      });
      this.appendEntry(
        handle,
        'system',
        `Objective check ${finalStatus}: ${handle.record.objectiveChecks.summary.found}/${handle.record.objectiveChecks.summary.total} found (contents redacted from report).`,
      );
      return {
        session: cloneRecord(handle.record, handle.startedAtMs),
        contents,
      };
    } finally {
      handle.objectiveCapture = null;
      handle.auditRunning = false;
    }
  }

  private captureObjectiveOutput(
    handle: ActiveSessionHandle,
    wrappedCommand: string,
    startMarker: string,
    endMarker: string,
    timeoutMs: number,
  ): Promise<{ output: string; timedOut: boolean; aborted: boolean }> {
    return new Promise((resolve) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | null = null;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        handle.objectiveCapture = null;
        this.off('session', onSessionEvent);
      };

      const finish = (outcome: { output: string; timedOut: boolean; aborted: boolean }) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(outcome);
      };

      const onSessionEvent = (payload: LabSessionEventPayload) => {
        if (payload.sessionId !== handle.record.id) return;
        if (payload.type === 'state' && payload.session.status === 'ended') {
          finish({ output: '', timedOut: false, aborted: true });
        }
      };

      handle.objectiveCapture = {
        startMarker,
        endMarker,
        buffer: '',
        onUpdate: (complete, output) => {
          if (complete) {
            finish({ output, timedOut: false, aborted: false });
          }
        },
      };

      this.on('session', onSessionEvent);

      timer = setTimeout(() => {
        finish({ output: '', timedOut: true, aborted: false });
      }, timeoutMs);
      timer.unref?.();

      try {
        this.sendCommand(handle.record.id, wrappedCommand);
      } catch {
        finish({ output: '', timedOut: false, aborted: true });
      }
    });
  }

  private captureCommandOutput(
    handle: ActiveSessionHandle,
    wrappedCommand: string,
    startMarker: string,
    endMarker: string,
    timeoutMs: number,
  ): Promise<{ output: string; timedOut: boolean; aborted: boolean }> {
    return new Promise((resolve) => {
      let buffer = '';
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | null = null;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        this.off('session', onSessionEvent);
      };

      const finish = (outcome: { output: string; timedOut: boolean; aborted: boolean }) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(outcome);
      };

      const onSessionEvent = (payload: LabSessionEventPayload) => {
        if (payload.sessionId !== handle.record.id) return;
        if (payload.type === 'entry' && payload.entry?.direction === 'rx') {
          buffer += `${payload.entry.text}\n`;
          const extracted = extractMarkerOutput(buffer, startMarker, endMarker);
          if (extracted.complete) {
            finish({ output: extracted.output, timedOut: false, aborted: false });
          }
          return;
        }
        if (payload.type === 'state' && payload.session.status === 'ended') {
          const extracted = extractMarkerOutput(buffer, startMarker, endMarker);
          finish({ output: extracted.output, timedOut: false, aborted: true });
        }
      };

      this.on('session', onSessionEvent);

      timer = setTimeout(() => {
        const extracted = extractMarkerOutput(buffer, startMarker, endMarker);
        finish({ output: extracted.output, timedOut: true, aborted: false });
      }, timeoutMs);
      timer.unref?.();

      try {
        this.sendCommand(handle.record.id, wrappedCommand);
      } catch {
        finish({ output: '', timedOut: false, aborted: true });
      }
    });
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
      if (handle.objectiveCapture) {
        const cap = handle.objectiveCapture;
        cap.buffer += text;
        const extracted = extractMarkerOutput(cap.buffer, cap.startMarker, cap.endMarker);
        cap.onUpdate(extracted.complete, extracted.output);
        return;
      }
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
