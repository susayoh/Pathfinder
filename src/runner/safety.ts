import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

const DEFAULT_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

const ScopeTargetSchema = z.object({
  host: z
    .string()
    .min(1)
    .refine((h) => !h.includes('*'), { message: 'Wildcard hosts are forbidden in scope files' })
    .refine((h) => !h.includes('/') && !h.includes(' '), {
      message: 'Scope target host must be a bare hostname or IP literal',
    }),
  scheme: z.enum(['http', 'https']).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  pathPrefixes: z.array(z.string().startsWith('/')).optional(),
});

export const ScopeFileSchema = z.object({
  schemaVersion: z.string().default('1.0.0'),
  ownershipConfirmed: z.literal(true, {
    errorMap: () => ({ message: 'scope.ownershipConfirmed must be explicitly set to true' }),
  }),
  owner: z.string().min(2),
  ticket: z.string().min(1).optional(),
  expiresAt: z.string().datetime({ offset: true }),
  authorizedTargets: z.array(ScopeTargetSchema).min(1),
  notes: z.string().optional(),
});

export type ScopeFile = z.infer<typeof ScopeFileSchema>;
export type ScopeTarget = z.infer<typeof ScopeTargetSchema>;

export class SafetyRefusalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SafetyRefusalError';
  }
}

export function normalizeHostname(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  if (lower.startsWith('[') && lower.endsWith(']')) {
    return lower.slice(1, -1);
  }
  return lower;
}

export function isLoopbackHost(hostname: string): boolean {
  const norm = normalizeHostname(hostname);
  if (DEFAULT_LOOPBACK_HOSTS.has(norm)) return true;
  // IPv4-mapped IPv6 loopback (::ffff:127.0.0.1)
  if (norm === '::ffff:127.0.0.1') return true;
  return false;
}

export function parseAndValidateTargetUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SafetyRefusalError(`Invalid target URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SafetyRefusalError(
      `Unsupported target protocol "${parsed.protocol}". Only http: and https: are permitted.`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new SafetyRefusalError('Target URL must not embed credentials.');
  }
  return parsed;
}

function effectivePort(url: URL): number {
  if (url.port) return Number.parseInt(url.port, 10);
  return url.protocol === 'https:' ? 443 : 80;
}

export function loadScopeFile(filePath: string, now: Date = new Date()): ScopeFile {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new SafetyRefusalError(`Scope file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const ext = path.extname(resolved).toLowerCase();
  let parsed: unknown;
  if (ext === '.json') {
    parsed = JSON.parse(raw) as unknown;
  } else if (ext === '.yaml' || ext === '.yml') {
    parsed = parseYaml(raw) as unknown;
  } else {
    throw new SafetyRefusalError(`Unsupported scope file extension "${ext}". Use .json, .yaml, or .yml.`);
  }

  const result = ScopeFileSchema.safeParse(parsed);
  if (!result.success) {
    const details = result.error.issues
      .map((i) => `  - ${i.path.join('.') || '<root>'}: ${i.message}`)
      .join('\n');
    throw new SafetyRefusalError(`Invalid scope file ${resolved}:\n${details}`);
  }

  const expiry = new Date(result.data.expiresAt);
  if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= now.getTime()) {
    throw new SafetyRefusalError(
      `Scope file ${resolved} expired at ${result.data.expiresAt}. Renew ownership authorization before testing.`,
    );
  }

  return result.data;
}

export interface TargetSafetyOptions {
  /** Loaded scope file OR path to a JSON/YAML scope file. */
  scope?: ScopeFile | string;
  /** Explicit hard host allowlist (exact hostnames, no wildcards). Required for non-loopback targets. */
  hardAllowlist?: readonly string[];
  now?: Date;
}

export interface VerifiedTarget {
  url: URL;
  hostname: string;
  port: number;
  scheme: 'http' | 'https';
  isLoopback: boolean;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  scopeOwner?: string;
}

export function enforceTargetSafety(rawUrl: string, options: TargetSafetyOptions = {}): VerifiedTarget {
  const url = parseAndValidateTargetUrl(rawUrl);
  const hostname = normalizeHostname(url.hostname);
  const port = effectivePort(url);
  const scheme = url.protocol === 'https:' ? 'https' : 'http';

  const normalizedAllowlist = new Set<string>();
  for (const entry of options.hardAllowlist ?? []) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    if (trimmed.includes('*')) {
      throw new SafetyRefusalError(`Wildcard entry "${entry}" is forbidden in hard host allowlist.`);
    }
    normalizedAllowlist.add(normalizeHostname(trimmed));
  }

  if (isLoopbackHost(hostname)) {
    // Even for loopback, if caller supplied a non-empty hardAllowlist, respect it strictly.
    if (normalizedAllowlist.size > 0 && !normalizedAllowlist.has(hostname)) {
      throw new SafetyRefusalError(
        `Target host "${hostname}" is not listed in the hard host allowlist (${Array.from(normalizedAllowlist).join(', ')}).`,
      );
    }
    return {
      url,
      hostname,
      port,
      scheme,
      isLoopback: true,
      authorizedBy: 'loopback-default',
    };
  }

  // Non-loopback target: fail closed unless BOTH valid scope file AND hard host allowlist approve it.
  if (!options.scope) {
    throw new SafetyRefusalError(
      `Refusing non-localhost target "${url.origin}". Provide an explicit ownership scope file (--scope) and matching hard host allowlist (--allow-host ${hostname}).`,
    );
  }

  const scope =
    typeof options.scope === 'string'
      ? loadScopeFile(options.scope, options.now)
      : options.scope;

  const expiry = new Date(scope.expiresAt);
  const now = options.now ?? new Date();
  if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= now.getTime()) {
    throw new SafetyRefusalError(`Scope file expired at ${scope.expiresAt}. Refusing non-localhost target.`);
  }

  const scopeMatch = scope.authorizedTargets.find((entry) => {
    if (normalizeHostname(entry.host) !== hostname) return false;
    if (entry.scheme && entry.scheme !== scheme) return false;
    if (entry.port && entry.port !== port) return false;
    return true;
  });

  if (!scopeMatch) {
    throw new SafetyRefusalError(
      `Target "${scheme}://${hostname}:${port}" is not authorized in scope file (owner: ${scope.owner}).`,
    );
  }

  if (normalizedAllowlist.size === 0 || !normalizedAllowlist.has(hostname)) {
    throw new SafetyRefusalError(
      `Non-localhost target "${hostname}" requires an explicit hard host allowlist entry (--allow-host ${hostname}).`,
    );
  }

  return {
    url,
    hostname,
    port,
    scheme,
    isLoopback: false,
    authorizedBy: 'scope+allowlist',
    scopeOwner: scope.owner,
  };
}

export function assertSameOrigin(base: URL, candidate: URL): void {
  if (base.origin !== candidate.origin) {
    throw new SafetyRefusalError(
      `Cross-origin navigation refused: candidate "${candidate.origin}" differs from target "${base.origin}".`,
    );
  }
}
