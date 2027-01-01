import type { TestCase } from '../corpus/schema.js';
import { applyVariationToCase, requestFingerprint, serializeBaseRequest, type ResolvedRequest } from './generator.js';
import {
  BUILTIN_TRANSFORMS,
  composeTransforms,
  DEFAULT_COMPOSED_SPECS,
  type VariationTransform,
} from './transforms.js';

export const DEFAULT_RETRY_BUDGET = 20;
export const DEFAULT_RETRY_MAX_CHAIN_LENGTH = 3;

export interface TransformChainCandidate {
  id: string;
  label: string;
  length: number;
  transform: VariationTransform;
}

export interface RetryCandidate {
  chainId: string;
  chainLabel: string;
  chainLength: number;
  request: ResolvedRequest;
  fingerprint: string;
}

export interface GenerateRetryChainsOptions {
  /** Maximum number of retry attempts to return (default: 20). */
  budget?: number;
  /** Maximum number of transforms composed in a single chain (default: 3). */
  maxChainLength?: number;
  /** Optional explicit base transform pool. Defaults to built-in non-identity transforms. */
  baseTransforms?: readonly VariationTransform[];
  /** Wire fingerprints already sent (for deduplication). */
  seenFingerprints?: ReadonlySet<string>;
}

export interface RetryCandidatePlan {
  candidates: RetryCandidate[];
  dedupedCount: number;
  skippedCount: number;
}

function resolveRetryTargetCase(tc: TestCase): TestCase | null {
  if (tc.variations?.enabled === false) return null;
  if (tc.variationTarget) {
    return tc.variationTarget.location === 'none' ? null : tc;
  }
  if (tc.request.query) {
    const firstKey = Object.keys(tc.request.query)[0];
    if (firstKey) {
      return { ...tc, variationTarget: { location: 'query', key: firstKey } };
    }
  }
  if (tc.request.body && tc.request.body.length > 0) {
    return { ...tc, variationTarget: { location: 'body' } };
  }
  if (tc.request.path.length > 1) {
    return { ...tc, variationTarget: { location: 'path' } };
  }
  return null;
}

function getEligibleBaseTransforms(
  tc: TestCase,
  baseTransforms?: readonly VariationTransform[],
): VariationTransform[] {
  const targetCase = resolveRetryTargetCase(tc);
  if (!targetCase || !targetCase.variationTarget) return [];

  const location = targetCase.variationTarget.location;
  const excludeSet = new Set(targetCase.variations?.exclude ?? []);
  const pool = baseTransforms ?? BUILTIN_TRANSFORMS;

  return pool.filter((t) => {
    if (t.id === 'identity') return false;
    if (excludeSet.has(t.id)) return false;
    if (t.excludedLocations?.includes(location)) return false;
    if (!baseTransforms && t.defaultCategories && !t.defaultCategories.includes(targetCase.category)) {
      return false;
    }
    return true;
  });
}

function isRedundantPair(prev: VariationTransform, next: VariationTransform): boolean {
  // Repeating the exact same transform back-to-back rarely adds distinct signal.
  if (prev.id === next.id) return true;
  // double-url-encode already percent-encodes; applying url-encode right before it is redundant.
  if (prev.id === 'url-encode' && next.id === 'double-url-encode') return true;
  return false;
}

/**
 * Generates ordered transform chains of increasing length (1, 2, ..., maxChainLength)
 * without reusing the same transform twice inside a single chain.
 *
 * When maxChainLength >= 2, matching DEFAULT_COMPOSED_SPECS are prioritized at the start
 * of the length-2 tier so well-known evasion combinations are probed early.
 */
export function generateTransformChains(
  tc: TestCase,
  options: Pick<GenerateRetryChainsOptions, 'maxChainLength' | 'baseTransforms'> = {},
): TransformChainCandidate[] {
  const maxChainLength = Math.max(1, options.maxChainLength ?? DEFAULT_RETRY_MAX_CHAIN_LENGTH);
  const eligible = getEligibleBaseTransforms(tc, options.baseTransforms);
  if (eligible.length === 0) return [];

  const byId = new Map(eligible.map((t) => [t.id, t]));
  const excludeSet = new Set(tc.variations?.exclude ?? []);
  const emitted = new Set<string>();
  const chains: TransformChainCandidate[] = [];

  const pushChain = (parts: VariationTransform[]): void => {
    const composed = composeTransforms(...parts);
    if (emitted.has(composed.id) || excludeSet.has(composed.id)) return;
    emitted.add(composed.id);
    chains.push({
      id: composed.id,
      label: composed.name,
      length: parts.length,
      transform: composed,
    });
  };

  // Tier 1: individual transforms
  let currentLevel: VariationTransform[][] = eligible.map((t) => [t]);
  for (const parts of currentLevel) {
    pushChain(parts);
  }

  // Prioritized composed defaults at start of tier 2 when eligible
  if (maxChainLength >= 2) {
    for (const spec of DEFAULT_COMPOSED_SPECS) {
      const partIds = spec.split('+').map((p) => p.trim()).filter(Boolean);
      if (partIds.length !== 2) continue;
      const resolvedParts = partIds.map((id) => byId.get(id));
      if (resolvedParts.every((p): p is VariationTransform => p !== undefined)) {
        pushChain(resolvedParts);
      }
    }
  }

  // Tiers 2..maxChainLength in strict BFS (increasing length) order
  for (let len = 2; len <= maxChainLength; len += 1) {
    const nextLevel: VariationTransform[][] = [];
    for (const prefix of currentLevel) {
      const usedIds = new Set(prefix.map((t) => t.id));
      const last = prefix[prefix.length - 1]!;
      for (const candidate of eligible) {
        if (usedIds.has(candidate.id)) continue;
        if (isRedundantPair(last, candidate)) continue;
        const nextParts = [...prefix, candidate];
        nextLevel.push(nextParts);
        pushChain(nextParts);
      }
    }
    if (nextLevel.length === 0) break;
    currentLevel = nextLevel;
  }

  return chains;
}

/**
 * Expands transform chains into deduplicated wire-request retry candidates,
 * stopping once the per-case retry budget is filled.
 */
export function generateRetryCandidates(
  tc: TestCase,
  options: GenerateRetryChainsOptions = {},
): RetryCandidatePlan {
  const budget = Math.max(0, options.budget ?? DEFAULT_RETRY_BUDGET);
  if (budget === 0) {
    return { candidates: [], dedupedCount: 0, skippedCount: 0 };
  }

  const targetCase = resolveRetryTargetCase(tc);
  if (!targetCase) {
    return { candidates: [], dedupedCount: 0, skippedCount: 0 };
  }

  const seen = new Set<string>(options.seenFingerprints);
  if (seen.size === 0) {
    seen.add(requestFingerprint(serializeBaseRequest(targetCase)));
  }

  const chains = generateTransformChains(targetCase, {
    maxChainLength: options.maxChainLength,
    baseTransforms: options.baseTransforms,
  });

  const candidates: RetryCandidate[] = [];
  let dedupedCount = 0;
  let skippedCount = 0;

  for (const chain of chains) {
    if (candidates.length >= budget) break;
    const req = applyVariationToCase(targetCase, chain.transform);
    if (!req) {
      skippedCount += 1;
      continue;
    }
    const fp = requestFingerprint(req);
    if (seen.has(fp)) {
      dedupedCount += 1;
      continue;
    }
    seen.add(fp);
    candidates.push({
      chainId: chain.id,
      chainLabel: chain.label,
      chainLength: chain.length,
      request: req,
      fingerprint: fp,
    });
  }

  return { candidates, dedupedCount, skippedCount };
}
