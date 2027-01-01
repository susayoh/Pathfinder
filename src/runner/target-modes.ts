import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import {
  isLoopbackHost,
  loadScopeFile,
  normalizeHostname,
  parseAndValidateTargetUrl,
  SafetyRefusalError,
  type ScopeFile,
} from './safety.js';

export const TARGET_MODES = ['local', 'lab', 'owned'] as const;
export type TargetMode = (typeof TARGET_MODES)[number];

export const LAB_SCOPE_EXPIRY_DAYS = 7;
export const OWNED_SCOPE_EXPIRY_DAYS = 90;

export const CONSERVATIVE_DEFAULT_CONCURRENCY = 4;
export const CONSERVATIVE_DEFAULT_RPS = 25;
export const LAB_DEFAULT_CONCURRENCY = 32;
export const LAB_DEFAULT_RPS = 150;

export interface ExecutionDefaults {
  concurrency: number;
  rateLimitRps: number;
  reconConcurrency: number;
  reconFilteredTimeoutMs: number;
  reconOpenTimeoutMs: number;
  bannerConcurrency: number;
}

/**
 * Returns execution defaults for a target mode.
 * `lab` mode uses higher throughput (32 workers, 150 RPS) and faster filtered timeouts;
 * `local` and `owned` modes keep conservative defaults (4 workers, 25 RPS).
 */
export function defaultExecutionConfigForMode(mode: TargetMode): ExecutionDefaults {
  if (mode === 'lab') {
    return {
      concurrency: LAB_DEFAULT_CONCURRENCY,
      rateLimitRps: LAB_DEFAULT_RPS,
      reconConcurrency: 100,
      reconFilteredTimeoutMs: 250,
      reconOpenTimeoutMs: 1200,
      bannerConcurrency: 16,
    };
  }
  return {
    concurrency: CONSERVATIVE_DEFAULT_CONCURRENCY,
    rateLimitRps: CONSERVATIVE_DEFAULT_RPS,
    reconConcurrency: 50,
    reconFilteredTimeoutMs: 450,
    reconOpenTimeoutMs: 1500,
    bannerConcurrency: 16,
  };
}

export const CONFIRMATION_STATEMENTS: Record<Exclude<TargetMode, 'local'>, string> = {
  lab: 'I confirm this is an authorized lab/CTF target',
  owned: 'I confirm this is authorized owned/staging infrastructure',
};

export interface TargetAuthorizationRecord {
  mode: TargetMode;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  target: string;
  host: string;
  confirmed: boolean;
  confirmationText?: string;
  confirmedAt: string;
  expiresAt?: string;
  ticket?: string;
  scopeSource?: 'auto-generated' | 'manual';
  scopeFile?: string;
}

export function isTargetMode(value: string): value is TargetMode {
  return (TARGET_MODES as readonly string[]).includes(value);
}

export function parseTargetMode(raw: string | undefined): TargetMode {
  if (!raw || !raw.trim()) return 'local';
  const normalized = raw.trim().toLowerCase();
  if (!isTargetMode(normalized)) {
    throw new SafetyRefusalError(
      `Invalid target mode "${raw}". Valid modes: ${TARGET_MODES.join(', ')}.`,
    );
  }
  return normalized;
}

export function resolveStateDir(cwd: string = process.cwd()): string {
  const override = process.env.PATHFINDER_STATE_DIR?.trim();
  if (override) return path.resolve(override);
  return path.resolve(cwd, '.pathfinder');
}

export function defaultScopeStateDir(cwd: string = process.cwd()): string {
  const override = process.env.PATHFINDER_STATE_DIR?.trim();
  if (override) return path.resolve(override);
  return path.resolve(cwd, '.pathfinder', 'scopes');
}

export function defaultExpiryDaysForMode(mode: Exclude<TargetMode, 'local'>): number {
  return mode === 'lab' ? LAB_SCOPE_EXPIRY_DAYS : OWNED_SCOPE_EXPIRY_DAYS;
}

/**
 * Validates and extracts an exact bare hostname or IP literal from a URL or host/IP string.
 * Rejects wildcards, credentials, paths (when bare host), and spaces.
 */
export function extractExactHost(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new SafetyRefusalError('Target host or URL must not be empty.');
  }
  if (trimmed.includes('*')) {
    throw new SafetyRefusalError(`Wildcard target "${rawTarget}" is forbidden. Specify an exact host or IP.`);
  }
  if (trimmed.includes('://')) {
    const parsed = parseAndValidateTargetUrl(trimmed);
    return normalizeHostname(parsed.hostname);
  }
  if (trimmed.includes('/') || trimmed.includes(' ') || trimmed.includes('@') || trimmed.includes('?') || trimmed.includes('#')) {
    throw new SafetyRefusalError(
      `Invalid target "${rawTarget}". Provide an exact hostname/IP literal or http(s):// URL.`,
    );
  }
  if (trimmed.startsWith('[') && trimmed.includes(']')) {
    const end = trimmed.indexOf(']');
    if (end <= 1) {
      throw new SafetyRefusalError(`Invalid IPv6 target "${rawTarget}".`);
    }
    const after = trimmed.slice(end + 1);
    if (after && !/^:\d{1,5}$/.test(after)) {
      throw new SafetyRefusalError(`Invalid IPv6 target "${rawTarget}".`);
    }
    return normalizeHostname(trimmed.slice(0, end + 1));
  }
  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount > 1) {
    return normalizeHostname(trimmed);
  }
  if (colonCount === 1) {
    const [hostPart, portPart] = trimmed.split(':');
    if (!hostPart || !portPart || !/^\d{1,5}$/.test(portPart)) {
      throw new SafetyRefusalError(`Invalid host:port target "${rawTarget}".`);
    }
    const portNum = Number.parseInt(portPart, 10);
    if (portNum < 1 || portNum > 65535) {
      throw new SafetyRefusalError(`Invalid port ${portNum} in target "${rawTarget}".`);
    }
    return normalizeHostname(hostPart);
  }
  return normalizeHostname(trimmed);
}

/**
 * Normalizes a target input into a valid `http(s)://` URL for web runs while preserving
 * strict scheme, credential, and wildcard validation.
 */
export function normalizeHttpTargetUrl(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new SafetyRefusalError('Target URL must not be empty.');
  }
  if (trimmed.includes('*')) {
    throw new SafetyRefusalError(`Wildcard target "${rawTarget}" is forbidden.`);
  }
  if (trimmed.includes('://')) {
    const parsed = parseAndValidateTargetUrl(trimmed);
    return parsed.origin + (parsed.pathname === '/' ? '' : parsed.pathname);
  }
  // Ensure bare host/IP is valid before prepending http://
  extractExactHost(trimmed);
  const candidate = trimmed.includes(':') && !trimmed.startsWith('[') && (trimmed.match(/:/g) ?? []).length > 1
    ? `http://[${trimmed}]`
    : `http://${trimmed}`;
  const parsed = parseAndValidateTargetUrl(candidate);
  return parsed.origin;
}

function sanitizeFilenameSegment(value: string): string {
  const cleaned = value.toLowerCase().replace(/[^a-z0-9.-]/g, '_').replace(/_+/g, '_').replace(/^[._-]+|[._-]+$/g, '');
  return (cleaned || 'target').slice(0, 64);
}

export interface AutoScopeOptions {
  mode: Exclude<TargetMode, 'local'>;
  rawTarget: string;
  confirmed: boolean;
  confirmedAt?: Date;
  ticket?: string;
  owner?: string;
  expiryDays?: number;
  stateDir?: string;
  /** When true, omits scheme/port locks so recon can connect to discovered TCP ports on the exact host. */
  allowAnyPort?: boolean;
}

export interface GeneratedScopeResult {
  scopeFilePath: string;
  scope: ScopeFile;
  host: string;
  allowHost: string;
  authorization: TargetAuthorizationRecord;
}

/**
 * Generates and persists a strict, unexpired, exact-host scope JSON file for `lab` or `owned` mode.
 * Refuses immediately without writing any file if authorization is not explicitly confirmed or
 * if the target contains wildcards/invalid syntax.
 */
export function generateAutoScopeFile(options: AutoScopeOptions): GeneratedScopeResult {
  if (!options.confirmed) {
    throw new SafetyRefusalError(
      `Authorization confirmation required for "${options.mode}" mode: "${CONFIRMATION_STATEMENTS[options.mode]}". Refusing to generate scope file.`,
    );
  }

  const host = extractExactHost(options.rawTarget);
  const now = options.confirmedAt ?? new Date();
  const requestedDays = options.expiryDays ?? defaultExpiryDaysForMode(options.mode);
  if (!Number.isFinite(requestedDays) || requestedDays < 1 || requestedDays > 365) {
    throw new SafetyRefusalError(
      `Scope expiry days must be between 1 and 365, got "${requestedDays}".`,
    );
  }
  const expiryDays = Math.floor(requestedDays);
  const expiresAt = new Date(now.getTime() + expiryDays * 24 * 60 * 60 * 1000).toISOString();
  const confirmedAt = now.toISOString();
  const confirmationText = CONFIRMATION_STATEMENTS[options.mode];
  const ticket = options.ticket?.trim() || undefined;

  let scheme: 'http' | 'https' | undefined;
  let port: number | undefined;
  if (!options.allowAnyPort && options.rawTarget.trim().includes('://')) {
    const parsed = parseAndValidateTargetUrl(options.rawTarget.trim());
    scheme = parsed.protocol === 'https:' ? 'https' : 'http';
    port = parsed.port ? Number.parseInt(parsed.port, 10) : scheme === 'https' ? 443 : 80;
  }

  const scope: ScopeFile = {
    schemaVersion: '1.0.0',
    ownershipConfirmed: true,
    owner: options.owner?.trim() || (options.mode === 'lab' ? 'authorized-lab-user' : 'authorized-owner'),
    ...(ticket ? { ticket } : {}),
    expiresAt,
    authorizedTargets: [
      {
        host,
        ...(scheme ? { scheme } : {}),
        ...(port ? { port } : {}),
        pathPrefixes: ['/'],
      },
    ],
    notes: `Auto-generated for "${options.mode}" mode on ${confirmedAt}. Confirmed: "${confirmationText}". Exact host only.`,
  };

  const stateDir = path.resolve(options.stateDir ?? defaultScopeStateDir());
  fs.mkdirSync(stateDir, { recursive: true });

  const dateStamp = confirmedAt.replace(/[:.]/g, '-');
  const safeHost = sanitizeFilenameSegment(host);
  const fileName = `${options.mode}-${safeHost}-${dateStamp}.json`;
  const scopeFilePath = path.resolve(stateDir, fileName);

  // Enforce strict directory confinement
  if (!scopeFilePath.startsWith(stateDir + path.sep)) {
    throw new SafetyRefusalError(`Refusing to write scope file outside state directory: ${scopeFilePath}`);
  }

  fs.writeFileSync(scopeFilePath, JSON.stringify(scope, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
  });

  // Re-validate through the exact same loader/schema enforcement used for manual scope files
  const validatedScope = loadScopeFile(scopeFilePath, now);

  return {
    scopeFilePath,
    scope: validatedScope,
    host,
    allowHost: host,
    authorization: {
      mode: options.mode,
      authorizedBy: 'scope+allowlist',
      target: options.rawTarget.trim(),
      host,
      confirmed: true,
      confirmationText,
      confirmedAt,
      expiresAt: validatedScope.expiresAt,
      ...(ticket ? { ticket } : {}),
      scopeSource: 'auto-generated',
      scopeFile: scopeFilePath,
    },
  };
}

export interface ResolveTargetModeOptions {
  mode: TargetMode;
  rawTarget: string;
  /** Manual scope file path (preserves existing manual flow unchanged). */
  manualScope?: string;
  /** Explicit hard allowlist entries from CLI/UI. */
  hardAllowlist?: readonly string[];
  /** Non-interactive explicit confirmation flag (e.g. --confirm-authorized or UI checkbox). */
  confirmAuthorized?: boolean;
  ticket?: string;
  expiryDays?: number;
  stateDir?: string;
  allowAnyPort?: boolean;
  now?: Date;
  /** Optional custom confirmation handler for interactive CLI or unit tests. */
  promptConfirm?: (info: {
    mode: Exclude<TargetMode, 'local'>;
    host: string;
    statement: string;
    expiryDays: number;
    ticket?: string;
  }) => Promise<{ confirmed: boolean; ticket?: string }>;
}

export interface ResolvedTargetAuthorization {
  mode: TargetMode;
  scope?: string;
  hardAllowlist: string[];
  authorization: TargetAuthorizationRecord;
}

async function defaultInteractivePrompt(info: {
  mode: Exclude<TargetMode, 'local'>;
  host: string;
  statement: string;
  expiryDays: number;
  ticket?: string;
}): Promise<{ confirmed: boolean; ticket?: string }> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    let ticket = info.ticket;
    if (info.mode === 'owned' && !ticket) {
      const enteredTicket = (
        await rl.question('Ticket / change reference (optional, e.g. QA-WAF-001): ')
      ).trim();
      if (enteredTicket) ticket = enteredTicket;
    }
    process.stderr.write(
      `\nPathfinder target mode: ${info.mode}\n` +
        `Target host: ${info.host}\n` +
        `Auto-scope expiry: ${info.expiryDays} day(s) (exact host only, no wildcards)\n` +
        (ticket ? `Ticket: ${ticket}\n` : ''),
    );
    const answer = (await rl.question(`${info.statement} (${info.host}). Type "yes" to proceed: `))
      .trim()
      .toLowerCase();
    return { confirmed: answer === 'yes' || answer === 'y', ticket };
  } finally {
    rl.close();
  }
}

/**
 * Resolves a target mode (`local`, `lab`, or `owned`) into concrete safety options (`scope`, `hardAllowlist`)
 * and an explicit `TargetAuthorizationRecord` for reports.
 *
 * - Manual `--scope` always takes precedence and preserves the existing manual flow unchanged.
 * - `local` mode allows loopback by default and refuses non-loopback without a manual scope file.
 * - `lab` and `owned` modes require explicit confirmation (via flag or interactive TTY prompt),
 *   generate a short-lived (7d) or staging (90d) exact-host scope file in the local state dir,
 *   and populate `--allow-host` automatically.
 */
export async function resolveTargetMode(
  options: ResolveTargetModeOptions,
): Promise<ResolvedTargetAuthorization> {
  const now = options.now ?? new Date();
  const host = extractExactHost(options.rawTarget);
  const baseAllowlist = (options.hardAllowlist ?? []).map((s) => s.trim()).filter(Boolean);

  // Preserve manual scope file flow unchanged
  if (options.manualScope && options.manualScope.trim()) {
    const loaded = loadScopeFile(options.manualScope.trim(), now);
    return {
      mode: options.mode,
      scope: options.manualScope.trim(),
      hardAllowlist: baseAllowlist,
      authorization: {
        mode: options.mode,
        authorizedBy: 'scope+allowlist',
        target: options.rawTarget.trim(),
        host,
        confirmed: true,
        confirmedAt: now.toISOString(),
        expiresAt: loaded.expiresAt,
        ...(loaded.ticket ? { ticket: loaded.ticket } : {}),
        scopeSource: 'manual',
        scopeFile: options.manualScope.trim(),
      },
    };
  }

  // Local mode: loopback allowed with no scope file; non-loopback fails closed with guidance
  if (options.mode === 'local') {
    if (!isLoopbackHost(host)) {
      throw new SafetyRefusalError(
        `Refusing non-localhost target "${host}" in local mode. Use --mode lab (7-day auto-scope), --mode owned (90-day auto-scope), or provide a manual --scope file and --allow-host ${host}.`,
      );
    }
    return {
      mode: 'local',
      hardAllowlist: baseAllowlist,
      authorization: {
        mode: 'local',
        authorizedBy: 'loopback-default',
        target: options.rawTarget.trim(),
        host,
        confirmed: true,
        confirmedAt: now.toISOString(),
      },
    };
  }

  // Lab or Owned mode: explicit confirmation required
  const expiryDays = options.expiryDays ?? defaultExpiryDaysForMode(options.mode);
  let confirmed = Boolean(options.confirmAuthorized);
  let ticket = options.ticket?.trim() || undefined;

  if (!confirmed) {
    if (options.promptConfirm) {
      const answer = await options.promptConfirm({
        mode: options.mode,
        host,
        statement: CONFIRMATION_STATEMENTS[options.mode],
        expiryDays,
        ticket,
      });
      confirmed = answer.confirmed;
      if (answer.ticket?.trim()) ticket = answer.ticket.trim();
    } else if (process.stdin.isTTY) {
      const answer = await defaultInteractivePrompt({
        mode: options.mode,
        host,
        statement: CONFIRMATION_STATEMENTS[options.mode],
        expiryDays,
        ticket,
      });
      confirmed = answer.confirmed;
      if (answer.ticket?.trim()) ticket = answer.ticket.trim();
    } else {
      throw new SafetyRefusalError(
        `Refusing "${options.mode}" mode target "${host}" without explicit confirmation. Re-run interactively or pass --confirm-authorized.`,
      );
    }
  }

  if (!confirmed) {
    throw new SafetyRefusalError(
      `Authorization declined for "${options.mode}" mode target "${host}". No scope file was created.`,
    );
  }

  const generated = generateAutoScopeFile({
    mode: options.mode,
    rawTarget: options.rawTarget,
    confirmed: true,
    confirmedAt: now,
    ticket,
    expiryDays,
    stateDir: options.stateDir,
    allowAnyPort: options.allowAnyPort,
  });

  // Always enforce the exact target host allowlist automatically (plus any caller entries).
  const allowlistSet = new Set(baseAllowlist.map((h) => normalizeHostname(h)));
  allowlistSet.add(generated.allowHost);

  // If caller passed a wildcard in hardAllowlist, preserve original array so enforceTargetSafety rejects it.
  const hasWildcard = baseAllowlist.some((h) => h.includes('*'));
  const finalAllowlist = hasWildcard ? [...baseAllowlist, generated.allowHost] : Array.from(allowlistSet);

  return {
    mode: options.mode,
    scope: generated.scopeFilePath,
    hardAllowlist: finalAllowlist,
    authorization: generated.authorization,
  };
}
