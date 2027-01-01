import {
  isLoopbackHost,
  loadScopeFile,
  normalizeHostname,
  SafetyRefusalError,
  type ScopeFile,
  type TargetSafetyOptions,
} from '../runner/safety.js';

export interface VerifiedReconTarget {
  /** Normalized bare hostname or IP literal (no scheme, no port). */
  host: string;
  /** Original input string passed by caller. */
  rawTarget: string;
  isLoopback: boolean;
  authorizedBy: 'loopback-default' | 'scope+allowlist';
  scopeOwner?: string;
}

/**
 * Extracts a bare hostname or IP literal from either a URL (`http://127.0.0.1:8080`)
 * or a plain host (`127.0.0.1`, `localhost`, `[::1]`). Rejects wildcards and credentials.
 */
export function parseReconHost(rawTarget: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new SafetyRefusalError('Recon target must not be empty.');
  }
  if (trimmed.includes('*')) {
    throw new SafetyRefusalError(`Wildcard recon target "${rawTarget}" is forbidden.`);
  }
  if (trimmed.includes('://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new SafetyRefusalError(`Invalid recon target URL: "${rawTarget}"`);
    }
    if (parsed.username || parsed.password) {
      throw new SafetyRefusalError('Recon target URL must not embed credentials.');
    }
    return normalizeHostname(parsed.hostname);
  }
  if (trimmed.includes('/') || trimmed.includes(' ') || trimmed.includes('@')) {
    throw new SafetyRefusalError(
      `Invalid recon target "${rawTarget}". Provide a bare hostname/IP literal or http(s):// URL.`,
    );
  }
  // Handle bare IPv6 literal with optional brackets (e.g. [::1] or ::1)
  if (trimmed.startsWith('[') && trimmed.includes(']')) {
    const end = trimmed.indexOf(']');
    return normalizeHostname(trimmed.slice(0, end + 1));
  }
  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount > 1) {
    // Raw IPv6 address without brackets
    return normalizeHostname(trimmed);
  }
  // host:port -> strip port
  const hostPart = colonCount === 1 ? trimmed.slice(0, trimmed.indexOf(':')) : trimmed;
  if (!hostPart) {
    throw new SafetyRefusalError(`Invalid recon target "${rawTarget}".`);
  }
  return normalizeHostname(hostPart);
}

/**
 * Enforces identical safety rails to Pathfinder's web runner:
 * - Loopback targets (localhost, 127.0.0.1, ::1) are allowed by default unless excluded by an explicit hardAllowlist.
 * - Any non-loopback target requires BOTH an unexpired scope file with `ownershipConfirmed: true`
 *   matching the exact hostname AND a matching `--allow-host <host>` entry.
 */
export function enforceReconTargetSafety(
  rawTarget: string,
  options: TargetSafetyOptions = {},
): VerifiedReconTarget {
  const host = parseReconHost(rawTarget);

  const normalizedAllowlist = new Set<string>();
  for (const entry of options.hardAllowlist ?? []) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    if (trimmed.includes('*')) {
      throw new SafetyRefusalError(`Wildcard entry "${entry}" is forbidden in hard host allowlist.`);
    }
    normalizedAllowlist.add(normalizeHostname(trimmed));
  }

  if (isLoopbackHost(host)) {
    if (normalizedAllowlist.size > 0 && !normalizedAllowlist.has(host)) {
      throw new SafetyRefusalError(
        `Recon target "${host}" is not listed in the hard host allowlist (${Array.from(normalizedAllowlist).join(', ')}).`,
      );
    }
    return {
      host,
      rawTarget,
      isLoopback: true,
      authorizedBy: 'loopback-default',
    };
  }

  if (!options.scope) {
    throw new SafetyRefusalError(
      `Refusing non-localhost recon target "${host}". Provide an explicit ownership scope file (--scope) and matching hard host allowlist (--allow-host ${host}).`,
    );
  }

  const scope: ScopeFile =
    typeof options.scope === 'string'
      ? loadScopeFile(options.scope, options.now)
      : options.scope;

  const expiry = new Date(scope.expiresAt);
  const now = options.now ?? new Date();
  if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= now.getTime()) {
    throw new SafetyRefusalError(`Scope file expired at ${scope.expiresAt}. Refusing non-localhost recon target.`);
  }

  const scopeMatch = scope.authorizedTargets.find((entry) => normalizeHostname(entry.host) === host);
  if (!scopeMatch) {
    throw new SafetyRefusalError(
      `Recon target "${host}" is not authorized in scope file (owner: ${scope.owner}).`,
    );
  }

  if (normalizedAllowlist.size === 0 || !normalizedAllowlist.has(host)) {
    throw new SafetyRefusalError(
      `Non-localhost recon target "${host}" requires an explicit hard host allowlist entry (--allow-host ${host}).`,
    );
  }

  return {
    host,
    rawTarget,
    isLoopback: false,
    authorizedBy: 'scope+allowlist',
    scopeOwner: scope.owner,
  };
}
