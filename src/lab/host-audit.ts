export const HOST_AUDIT_CHECK_IDS = [
  'user',
  'hostname',
  'os',
  'interfaces',
  'ports',
  'scheduled_tasks',
] as const;

export type HostAuditCheckId = (typeof HOST_AUDIT_CHECK_IDS)[number];

export interface HostAuditCheckDefinition {
  id: HostAuditCheckId;
  label: string;
  command: string;
  description: string;
}

/**
 * Fixed, read-only system information checklist for documenting lab host state.
 * Intentionally excludes privilege-escalation checks (sudo/SUID), credential access,
 * arbitrary command input, and objective file reads.
 */
export const HOST_AUDIT_CHECKLIST: readonly HostAuditCheckDefinition[] = [
  {
    id: 'user',
    label: 'Current User',
    command: 'whoami',
    description: 'Effective username running the lab session shell.',
  },
  {
    id: 'hostname',
    label: 'Hostname',
    command: 'hostname',
    description: 'Configured hostname reported by the lab host.',
  },
  {
    id: 'os',
    label: 'OS Version',
    command: 'cat /etc/os-release 2>/dev/null || uname -sr',
    description: 'Operating system distribution metadata or kernel release.',
  },
  {
    id: 'interfaces',
    label: 'Network Interfaces',
    command: 'ip -br addr 2>/dev/null || ifconfig 2>/dev/null',
    description: 'Assigned network interfaces and IP addresses.',
  },
  {
    id: 'ports',
    label: 'Listening Ports',
    command: 'ss -lntu 2>/dev/null || netstat -lntu 2>/dev/null',
    description: 'TCP/UDP sockets currently in a listening state.',
  },
  {
    id: 'scheduled_tasks',
    label: 'Scheduled Tasks',
    command: 'crontab -l 2>/dev/null; ls -1 /etc/cron.d 2>/dev/null',
    description: 'Current user crontab entries and system /etc/cron.d definitions.',
  },
];

export interface HostAuditInterfaceEntry {
  name: string;
  state: string;
  addresses: string[];
}

export interface HostAuditPortEntry {
  proto: string;
  localAddress: string;
  port: number | null;
  state: string;
}

export type HostAuditItemStatus = 'ok' | 'empty' | 'timeout' | 'aborted';

export interface HostAuditItemResult {
  id: HostAuditCheckId;
  label: string;
  command: string;
  status: HostAuditItemStatus;
  rawOutput: string;
  summary: string;
  durationMs: number;
  collectedAt: string;
  parsed?: {
    user?: string;
    hostname?: string;
    osName?: string;
    osVersion?: string;
    osPrettyName?: string;
    interfaces?: HostAuditInterfaceEntry[];
    ports?: HostAuditPortEntry[];
    tasks?: string[];
  };
}

export interface HostAuditSummary {
  user?: string;
  hostname?: string;
  os?: string;
  interfaceCount: number;
  listeningPortCount: number;
  scheduledTaskCount: number;
  completedChecks: number;
  totalChecks: number;
}

export type HostAuditStatus = 'running' | 'completed' | 'partial' | 'aborted';

export interface HostAuditRecord {
  id: string;
  sessionId: string;
  scopedHost: string;
  status: HostAuditStatus;
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  items: HostAuditItemResult[];
  summary: HostAuditSummary;
}

export const HOST_AUDIT_DEFAULT_CHECK_TIMEOUT_MS = 5000;

/**
 * Wraps a fixed checklist command with deterministic begin/end marker lines so
 * output can be reliably sliced from an interactive TCP shell stream.
 */
export function wrapAuditCommand(
  checkId: HostAuditCheckId,
  command: string,
  nonce: string,
): { wrapped: string; startMarker: string; endMarker: string } {
  const safeNonce = nonce.replace(/[^a-zA-Z0-9]/g, '').slice(0, 16) || 'run';
  const startMarker = `__PF_AUDIT_START_${checkId}_${safeNonce}__`;
  const endMarker = `__PF_AUDIT_END_${checkId}_${safeNonce}__`;
  const wrapped = `echo ${startMarker}; ${command}; echo ${endMarker}`;
  return { wrapped, startMarker, endMarker };
}

/**
 * Extracts text strictly between standalone start and end marker lines,
 * ignoring echoed command lines containing `; echo`.
 */
export function extractMarkerOutput(
  streamText: string,
  startMarker: string,
  endMarker: string,
): { complete: boolean; output: string } {
  const lines = streamText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let startIdx = -1;
  let endIdx = -1;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (startIdx === -1 && trimmed === startMarker) {
      startIdx = i;
      continue;
    }
    if (startIdx !== -1 && trimmed === endMarker) {
      endIdx = i;
      break;
    }
  }

  if (startIdx === -1) {
    return { complete: false, output: '' };
  }
  if (endIdx === -1) {
    return { complete: false, output: lines.slice(startIdx + 1).join('\n').trim() };
  }

  return {
    complete: true,
    output: lines.slice(startIdx + 1, endIdx).join('\n').trim(),
  };
}

function parseOsRelease(raw: string): {
  osName?: string;
  osVersion?: string;
  osPrettyName?: string;
} {
  const kv: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim().toUpperCase();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    kv[key] = val;
  }

  if (kv.PRETTY_NAME || kv.NAME || kv.VERSION_ID) {
    const name = kv.NAME;
    const version = kv.VERSION_ID ?? kv.VERSION;
    const pretty =
      kv.PRETTY_NAME || [name, version].filter(Boolean).join(' ') || undefined;
    return {
      ...(name ? { osName: name } : {}),
      ...(version ? { osVersion: version } : {}),
      ...(pretty ? { osPrettyName: pretty } : {}),
    };
  }

  const firstLine = raw
    .split('\n')
    .map((l) => l.trim())
    .find(Boolean);
  return firstLine ? { osPrettyName: firstLine } : {};
}

function parseInterfaces(raw: string): HostAuditInterfaceEntry[] {
  const entries: HostAuditInterfaceEntry[] = [];
  const lines = raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trimEnd());

  // Format 1: `ip -br addr` (e.g. `eth0   UP   10.10.10.5/24 fe80::1/64`)
  const ipBrCandidates = lines
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('inet') && !l.startsWith('ether') && !l.includes(': flags='));

  const looksLikeIpBr = ipBrCandidates.some((l) =>
    /^[a-zA-Z0-9._:@-]+\s+(?:UP|DOWN|UNKNOWN|LOWERLAYERDOWN)\b/i.test(l),
  );

  if (looksLikeIpBr) {
    for (const line of ipBrCandidates) {
      const parts = line.split(/\s+/);
      if (parts.length < 2) continue;
      const name = parts[0]!;
      const state = parts[1]!;
      const addresses = parts.slice(2).filter(Boolean);
      entries.push({ name, state, addresses });
    }
    return entries;
  }

  // Format 2: `ifconfig` block format
  let current: HostAuditInterfaceEntry | null = null;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const headerMatch = /^([a-zA-Z0-9._:-]+):\s+flags=.*\b(UP|DOWN)\b/i.exec(rawLine)
      ?? /^([a-zA-Z0-9._:-]+)\s+Link encap:/i.exec(rawLine);
    if (headerMatch) {
      if (current) entries.push(current);
      current = {
        name: headerMatch[1]!.replace(/:$/, ''),
        state: headerMatch[2]?.toUpperCase() ?? 'UNKNOWN',
        addresses: [],
      };
      continue;
    }
    if (!current) continue;
    const inetMatch = /\binet6?\s+(?:addr:)?([0-9a-fA-F.:/]+)/i.exec(trimmed);
    if (inetMatch && inetMatch[1]) {
      current.addresses.push(inetMatch[1]);
    }
    if (/\bUP\b/.test(trimmed) && current.state === 'UNKNOWN') {
      current.state = 'UP';
    }
  }
  if (current) entries.push(current);
  return entries;
}

function parseLocalPort(localAddr: string): number | null {
  const match = /:(\d+)$/.exec(localAddr.trim());
  if (!match || !match[1]) return null;
  const num = Number.parseInt(match[1], 10);
  return Number.isInteger(num) && num >= 0 && num <= 65535 ? num : null;
}

function parseListeningPorts(raw: string): HostAuditPortEntry[] {
  const entries: HostAuditPortEntry[] = [];
  const lines = raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  for (const line of lines) {
    if (/^(Netid|Proto|Active Internet connections)/i.test(line)) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    const proto = parts[0]!.toLowerCase();
    if (!/^(tcp|tcp6|udp|udp6)$/.test(proto)) continue;

    // `ss -lntu`: Netid State Recv-Q Send-Q Local Peer
    if (parts.length >= 5 && /^(LISTEN|UNCONN|ESTAB|TIME-WAIT)/i.test(parts[1]!)) {
      const localAddress = parts[4]!;
      entries.push({
        proto,
        localAddress,
        port: parseLocalPort(localAddress),
        state: parts[1]!.toUpperCase(),
      });
      continue;
    }

    // `netstat -lntu`: Proto Recv-Q Send-Q Local Foreign [State]
    const localAddress = parts[3]!;
    const state = parts[5]?.toUpperCase() || (proto.startsWith('udp') ? 'UNCONN' : 'LISTEN');
    entries.push({
      proto,
      localAddress,
      port: parseLocalPort(localAddress),
      state,
    });
  }
  return entries;
}

function parseScheduledTasks(raw: string): string[] {
  return raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#') && !/^no crontab for /i.test(l));
}

export function parseHostAuditItem(
  def: HostAuditCheckDefinition,
  rawOutput: string,
  meta: { status?: HostAuditItemStatus; durationMs?: number; collectedAt?: string } = {},
): HostAuditItemResult {
  const cleaned = rawOutput.replace(/\r\n/g, '\n').trim();
  const baseStatus: HostAuditItemStatus = meta.status ?? (cleaned ? 'ok' : 'empty');
  const durationMs = Math.max(0, Math.round(meta.durationMs ?? 0));
  const collectedAt = meta.collectedAt ?? new Date().toISOString();

  if (baseStatus === 'timeout') {
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: 'timeout',
      rawOutput: cleaned,
      summary: 'Timed out waiting for shell output.',
      durationMs,
      collectedAt,
    };
  }
  if (baseStatus === 'aborted') {
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: 'aborted',
      rawOutput: cleaned,
      summary: 'Audit interrupted before check completed.',
      durationMs,
      collectedAt,
    };
  }

  if (!cleaned) {
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: 'empty',
      rawOutput: '',
      summary: 'No output returned.',
      durationMs,
      collectedAt,
    };
  }

  if (def.id === 'user') {
    const user = cleaned.split('\n').map((l) => l.trim()).find(Boolean) ?? '';
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: user ? 'ok' : 'empty',
      rawOutput: cleaned,
      summary: user || 'No user reported.',
      durationMs,
      collectedAt,
      parsed: { user },
    };
  }

  if (def.id === 'hostname') {
    const hostname = cleaned.split('\n').map((l) => l.trim()).find(Boolean) ?? '';
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: hostname ? 'ok' : 'empty',
      rawOutput: cleaned,
      summary: hostname || 'No hostname reported.',
      durationMs,
      collectedAt,
      parsed: { hostname },
    };
  }

  if (def.id === 'os') {
    const parsed = parseOsRelease(cleaned);
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: parsed.osPrettyName ? 'ok' : 'empty',
      rawOutput: cleaned,
      summary: parsed.osPrettyName ?? 'OS version unavailable.',
      durationMs,
      collectedAt,
      parsed,
    };
  }

  if (def.id === 'interfaces') {
    const interfaces = parseInterfaces(cleaned);
    const addrCount = interfaces.reduce((acc, i) => acc + i.addresses.length, 0);
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: interfaces.length > 0 ? 'ok' : 'empty',
      rawOutput: cleaned,
      summary:
        interfaces.length > 0
          ? `${interfaces.length} interface(s), ${addrCount} address(es)`
          : 'No interfaces parsed.',
      durationMs,
      collectedAt,
      parsed: { interfaces },
    };
  }

  if (def.id === 'ports') {
    const ports = parseListeningPorts(cleaned);
    return {
      id: def.id,
      label: def.label,
      command: def.command,
      status: ports.length > 0 ? 'ok' : 'empty',
      rawOutput: cleaned,
      summary:
        ports.length > 0
          ? `${ports.length} listening socket(s)`
          : 'No listening sockets reported.',
      durationMs,
      collectedAt,
      parsed: { ports },
    };
  }

  const tasks = parseScheduledTasks(cleaned);
  return {
    id: def.id,
    label: def.label,
    command: def.command,
    status: tasks.length > 0 ? 'ok' : 'empty',
    rawOutput: cleaned,
    summary:
      tasks.length > 0
        ? `${tasks.length} scheduled task entry(ies)`
        : 'No scheduled tasks found.',
    durationMs,
    collectedAt,
    parsed: { tasks },
  };
}

export function buildHostAuditSummary(items: readonly HostAuditItemResult[]): HostAuditSummary {
  const byId = new Map<HostAuditCheckId, HostAuditItemResult>();
  for (const item of items) {
    byId.set(item.id, item);
  }
  const user = byId.get('user')?.parsed?.user;
  const hostname = byId.get('hostname')?.parsed?.hostname;
  const os = byId.get('os')?.parsed?.osPrettyName;
  const interfaceCount = byId.get('interfaces')?.parsed?.interfaces?.length ?? 0;
  const listeningPortCount = byId.get('ports')?.parsed?.ports?.length ?? 0;
  const scheduledTaskCount = byId.get('scheduled_tasks')?.parsed?.tasks?.length ?? 0;
  const completedChecks = items.filter((i) => i.status === 'ok' || i.status === 'empty').length;

  return {
    ...(user ? { user } : {}),
    ...(hostname ? { hostname } : {}),
    ...(os ? { os } : {}),
    interfaceCount,
    listeningPortCount,
    scheduledTaskCount,
    completedChecks,
    totalChecks: HOST_AUDIT_CHECKLIST.length,
  };
}

export function buildHostAuditRecord(input: {
  id: string;
  sessionId: string;
  scopedHost: string;
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  status: HostAuditStatus;
  items: HostAuditItemResult[];
}): HostAuditRecord {
  return {
    id: input.id,
    sessionId: input.sessionId,
    scopedHost: input.scopedHost,
    status: input.status,
    startedAt: input.startedAt,
    ...(input.completedAt ? { completedAt: input.completedAt } : {}),
    durationMs: Math.max(0, Math.round(input.durationMs)),
    items: input.items,
    summary: buildHostAuditSummary(input.items),
  };
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatHostAuditMarkdown(audit: HostAuditRecord): string[] {
  const lines: string[] = [];
  lines.push(`#### Host-Audit Checklist (\`${audit.id}\` · \`${audit.status}\` · ${audit.summary.completedChecks}/${audit.summary.totalChecks})`);
  lines.push('');
  lines.push('| Check | Command | Status | Summary |');
  lines.push('| --- | --- | --- | --- |');
  for (const item of audit.items) {
    lines.push(
      `| ${escapeCell(item.label)} | \`${escapeCell(item.command)}\` | \`${item.status}\` | ${escapeCell(item.summary)} |`,
    );
  }
  lines.push('');
  return lines;
}
