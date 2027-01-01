import type { HttpMethod, RawHeader } from '../corpus/schema.js';
import { assertSameOrigin, type ScopeFile, type VerifiedTarget } from '../runner/safety.js';
import type { BrainProposal } from './schema.js';

export const DESTRUCTIVE_METHODS = new Set<HttpMethod>(['DELETE', 'PUT', 'PATCH']);

const DESTRUCTIVE_PATH_PATTERNS = [
  /\/logout\b/i,
  /\/signout\b/i,
  /\/log-out\b/i,
  /\/sign-out\b/i,
  /\/delete\b/i,
  /\/destroy\b/i,
  /\/drop\b/i,
  /\/reset\b/i,
  /\/purge\b/i,
  /\/unsubscribe\b/i,
  /\/shutdown\b/i,
];

const BLOCKED_MODEL_HEADERS = new Set([
  'host',
  'authorization',
  'proxy-authorization',
  'cookie',
  'content-length',
  'transfer-encoding',
]);

export interface ProposalSafetyOptions {
  allowDestructive?: boolean;
  scope?: ScopeFile;
}

export type ProposalSafetyReason =
  | 'out-of-scope'
  | 'destructive-method'
  | 'destructive-path'
  | 'invalid-path'
  | 'duplicate'
  | 'budget-exhausted';

export interface ApprovedProposal {
  proposal: BrainProposal;
  normalizedPath: string;
  rawPath: string;
  sanitizedHeaders: RawHeader[];
  fingerprint: string;
}

export interface DroppedProposal {
  proposal: BrainProposal;
  reasonCode: ProposalSafetyReason;
  reason: string;
}

export function buildProposalFingerprint(method: string, rawPath: string, body?: string): string {
  return `${method.toUpperCase()} ${rawPath} :: ${body ?? ''}`;
}

/**
 * Checks a single model-proposed follow-up request against Pathfinder's safety rails:
 * - Same-origin & scope path-prefix enforcement
 * - Non-destructive method & path protection (unless explicitly allowed)
 * - Sensitive header stripping (model cannot inject auth/cookie/host/framing headers)
 */
export function evaluateProposalSafety(
  proposal: BrainProposal,
  target: VerifiedTarget,
  options: ProposalSafetyOptions = {},
): { approved: true; item: ApprovedProposal } | { approved: false; dropped: DroppedProposal } {
  const allowDestructive = options.allowDestructive === true;

  // 1. Method safety check
  if (!allowDestructive && DESTRUCTIVE_METHODS.has(proposal.method)) {
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'destructive-method',
        reason: `Method ${proposal.method} is blocked by default (enable --brain-allow-destructive to permit).`,
      },
    };
  }

  // 2. Reject protocol-relative / unsafe scheme / invalid paths
  const rawCandidate = proposal.path.trim();
  if (/^(javascript|data|file|ftp|gopher):/i.test(rawCandidate)) {
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'out-of-scope',
        reason: `Disallowed URL scheme in proposal path "${rawCandidate}".`,
      },
    };
  }

  let resolvedUrl: URL;
  try {
    resolvedUrl = new URL(rawCandidate, target.url);
  } catch {
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'invalid-path',
        reason: `Invalid proposal path "${rawCandidate}".`,
      },
    };
  }

  // 3. Reject embedded credentials in candidate URL
  if (resolvedUrl.username || resolvedUrl.password) {
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'out-of-scope',
        reason: 'Proposal URL must not embed credentials.',
      },
    };
  }

  // 4. Same-origin check (catches absolute external URLs and //evil.example)
  try {
    assertSameOrigin(target.url, resolvedUrl);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'out-of-scope',
        reason: msg,
      },
    };
  }

  // 5. Scope pathPrefixes check (when a ScopeFile defines prefix restrictions)
  if (options.scope) {
    const targetEntry = options.scope.authorizedTargets.find(
      (e) =>
        e.host.toLowerCase().replace(/^\[|\]$/g, '') === target.hostname &&
        (!e.scheme || e.scheme === target.scheme) &&
        (!e.port || e.port === target.port),
    );
    if (targetEntry?.pathPrefixes && targetEntry.pathPrefixes.length > 0) {
      const allowedByPrefix = targetEntry.pathPrefixes.some((prefix) =>
        resolvedUrl.pathname.startsWith(prefix),
      );
      if (!allowedByPrefix) {
        return {
          approved: false,
          dropped: {
            proposal,
            reasonCode: 'out-of-scope',
            reason: `Path "${resolvedUrl.pathname}" is outside authorized scope pathPrefixes (${targetEntry.pathPrefixes.join(', ')}).`,
          },
        };
      }
    }
  }

  // 6. Destructive path check
  if (!allowDestructive && DESTRUCTIVE_PATH_PATTERNS.some((re) => re.test(resolvedUrl.pathname))) {
    return {
      approved: false,
      dropped: {
        proposal,
        reasonCode: 'destructive-path',
        reason: `Path "${resolvedUrl.pathname}" matches destructive/logout route guard.`,
      },
    };
  }

  // 7. Merge query params (if provided) cleanly onto the resolved URL
  if (proposal.params) {
    for (const [k, v] of Object.entries(proposal.params)) {
      resolvedUrl.searchParams.set(k, v);
    }
  }

  const rawPath = `${resolvedUrl.pathname}${resolvedUrl.search}`;

  // 8. Strip dangerous/sensitive headers proposed by the model
  const sanitizedHeaders: RawHeader[] = [];
  if (proposal.headers) {
    for (const [name, value] of Object.entries(proposal.headers)) {
      if (BLOCKED_MODEL_HEADERS.has(name.toLowerCase())) continue;
      sanitizedHeaders.push({ name, value });
    }
  }
  if (
    proposal.contentType &&
    !sanitizedHeaders.some((h) => h.name.toLowerCase() === 'content-type')
  ) {
    sanitizedHeaders.push({ name: 'Content-Type', value: proposal.contentType });
  }

  return {
    approved: true,
    item: {
      proposal,
      normalizedPath: resolvedUrl.pathname,
      rawPath,
      sanitizedHeaders,
      fingerprint: buildProposalFingerprint(proposal.method, rawPath, proposal.body),
    },
  };
}

/**
 * Filters a batch of validated proposals through safety rails, deduplication, and remaining budget.
 */
export function filterProposals(
  proposals: readonly BrainProposal[],
  target: VerifiedTarget,
  options: ProposalSafetyOptions & {
    remainingBudget: number;
    seenFingerprints?: Set<string>;
  },
): { approved: ApprovedProposal[]; dropped: DroppedProposal[] } {
  const seen = options.seenFingerprints ?? new Set<string>();
  const approved: ApprovedProposal[] = [];
  const dropped: DroppedProposal[] = [];

  for (const proposal of proposals) {
    const check = evaluateProposalSafety(proposal, target, options);
    if (!check.approved) {
      dropped.push(check.dropped);
      continue;
    }

    if (seen.has(check.item.fingerprint)) {
      dropped.push({
        proposal,
        reasonCode: 'duplicate',
        reason: `Duplicate proposal skipped (${proposal.method} ${check.item.rawPath}).`,
      });
      continue;
    }

    if (approved.length >= options.remainingBudget) {
      dropped.push({
        proposal,
        reasonCode: 'budget-exhausted',
        reason: `Proposal budget exhausted (limit reached before ${proposal.method} ${check.item.rawPath}).`,
      });
      continue;
    }

    seen.add(check.item.fingerprint);
    approved.push(check.item);
  }

  return { approved, dropped };
}
