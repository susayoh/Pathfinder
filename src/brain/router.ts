import { z } from 'zod';
import {
  BRAIN_PROVIDERS,
  resolveBrainApiKey,
  resolveBrainConfig,
  sanitizeEndpointForReport,
  type BrainConfigInput,
  type BrainProvider,
  type ResolvedBrainConfig,
} from './providers.js';

export const BRAIN_EXPERT_ROLES = ['fast', 'strong', 'cloud', 'general'] as const;
export type BrainExpertRole = (typeof BRAIN_EXPERT_ROLES)[number];

export const BRAIN_TASK_TYPES = [
  'routine-proposals',
  'deep-analysis',
  'critical-second-opinion',
] as const;
export type BrainTaskType = (typeof BRAIN_TASK_TYPES)[number];

const EnvVarNameSchema = z
  .string()
  .min(1)
  .regex(/^[A-Z_][A-Z0-9_]*$/i, {
    message: 'apiKeyEnv must be an environment variable name (never a literal secret)',
  });

export const BrainExpertConfigSchema = z
  .object({
    name: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/, {
        message: 'Expert name may only contain letters, numbers, dots, underscores, and hyphens',
      }),
    role: z.enum(BRAIN_EXPERT_ROLES).default('general'),
    provider: z.enum(BRAIN_PROVIDERS).optional(),
    preset: z.string().min(1).optional(),
    baseUrl: z.string().min(1).optional(),
    model: z.string().min(1).optional(),
    apiKeyEnv: EnvVarNameSchema.optional(),
    budget: z.number().int().min(0).max(200).optional(),
    rounds: z.number().int().min(1).max(10).optional(),
    timeoutMs: z.number().int().min(1000).max(300_000).optional(),
    temperature: z.number().min(0).max(1).optional(),
    maxTokens: z.number().int().min(256).max(8192).optional(),
    extraHeaders: z.record(z.string(), z.string()).optional(),
  })
  .strict();

export type BrainExpertConfigInput = z.input<typeof BrainExpertConfigSchema>;

export const BrainRoutingConfigSchema = z
  .object({
    routineProposals: z.string().min(1).optional(),
    deepAnalysis: z.string().min(1).optional(),
    criticalSecondOpinion: z.string().min(1).optional(),
  })
  .strict();

export type BrainRoutingConfigInput = z.input<typeof BrainRoutingConfigSchema>;

export interface ResolvedBrainExpert extends ResolvedBrainConfig {
  name: string;
  role: BrainExpertRole;
}

export interface BrainRoutingMap {
  routineProposals: string;
  deepAnalysis: string;
  criticalSecondOpinion?: string;
}

export interface ResolvedBrainRouter {
  experts: ResolvedBrainExpert[];
  expertsByName: Map<string, ResolvedBrainExpert>;
  routing: BrainRoutingMap;
  totalBudget: number;
  allowDestructive: boolean;
  isMultiExpert: boolean;
}

export interface ExpertBudgetState {
  name: string;
  role: BrainExpertRole;
  provider: BrainProvider;
  preset?: string;
  model: string;
  endpoint: string;
  allocated: number;
  used: number;
  remaining: number;
  calls: number;
  proposalsGenerated: number;
  proposalsApproved: number;
  proposalsExecuted: number;
  proposalsDropped: number;
  findingsProduced: number;
  errors: number;
  skippedReason?: string;
}

export interface BrainExpertSummary {
  name: string;
  role: BrainExpertRole;
  provider: BrainProvider;
  preset?: string;
  model: string;
  endpoint: string;
  budgetAllocated: number;
  budgetUsed: number;
  calls: number;
  proposalsGenerated: number;
  proposalsApproved: number;
  proposalsExecuted: number;
  proposalsDropped: number;
  findingsProduced: number;
  errors: number;
  skippedReason?: string;
}

function defaultExpertName(config: ResolvedBrainConfig): string {
  return config.preset ?? config.provider;
}

function pickByRole(
  experts: readonly ResolvedBrainExpert[],
  preferredRoles: readonly BrainExpertRole[],
): ResolvedBrainExpert | undefined {
  for (const role of preferredRoles) {
    const match = experts.find((e) => e.role === role);
    if (match) return match;
  }
  return undefined;
}

/**
 * Resolves either a single legacy brain config or a multi-expert MoE config into a validated router.
 * Sensible defaults route:
 * - routine proposals -> first 'fast' expert (else 'general', else first expert)
 * - deep finding analysis -> first 'strong' expert (else 'cloud', else first expert)
 * - critical second opinion -> optional first 'cloud' expert (only when explicitly assigned or distinct)
 */
export function resolveBrainRouter(
  input: Partial<BrainConfigInput> & {
    experts?: BrainExpertConfigInput[];
    routing?: BrainRoutingConfigInput;
  } = {},
): ResolvedBrainRouter {
  const allowDestructive = input.allowDestructive ?? false;
  const globalBudget = input.budget ?? 30;
  const globalRounds = input.rounds ?? 1;

  if (!input.experts || input.experts.length === 0) {
    const single = resolveBrainConfig(input);
    const name = defaultExpertName(single);
    const role: BrainExpertRole = single.requiresApiKey ? 'cloud' : 'general';
    const expert: ResolvedBrainExpert = { ...single, name, role };
    const expertsByName = new Map([[expert.name, expert]]);
    return {
      experts: [expert],
      expertsByName,
      routing: {
        routineProposals: expert.name,
        deepAnalysis: expert.name,
      },
      totalBudget: single.budget,
      allowDestructive: single.allowDestructive,
      isMultiExpert: false,
    };
  }

  const experts: ResolvedBrainExpert[] = [];
  const expertsByName = new Map<string, ResolvedBrainExpert>();

  const perExpertDefaultBudget = Math.max(1, Math.floor(globalBudget / input.experts.length));

  for (const raw of input.experts) {
    const parsed = BrainExpertConfigSchema.parse(raw);
    if (expertsByName.has(parsed.name)) {
      throw new Error(`Duplicate brain expert name "${parsed.name}". Expert names must be unique.`);
    }
    const resolved = resolveBrainConfig({
      provider: parsed.provider,
      preset: parsed.preset,
      baseUrl: parsed.baseUrl,
      model: parsed.model,
      apiKeyEnv: parsed.apiKeyEnv,
      budget: parsed.budget ?? perExpertDefaultBudget,
      rounds: parsed.rounds ?? globalRounds,
      timeoutMs: parsed.timeoutMs ?? input.timeoutMs,
      temperature: parsed.temperature ?? input.temperature,
      maxTokens: parsed.maxTokens ?? input.maxTokens,
      allowDestructive,
      maxMalformedRetries: input.maxMalformedRetries,
      extraHeaders: parsed.extraHeaders ?? input.extraHeaders,
    });
    const expert: ResolvedBrainExpert = {
      ...resolved,
      name: parsed.name,
      role: parsed.role,
    };
    experts.push(expert);
    expertsByName.set(expert.name, expert);
  }

  const ensureExpert = (name: string | undefined, ruleLabel: string): string | undefined => {
    if (!name) return undefined;
    if (!expertsByName.has(name)) {
      throw new Error(
        `Brain routing rule "${ruleLabel}" references unknown expert "${name}". ` +
          `Defined experts: ${experts.map((e) => e.name).join(', ')}.`,
      );
    }
    return name;
  };

  const routineProposals =
    ensureExpert(input.routing?.routineProposals, 'routineProposals') ??
    pickByRole(experts, ['fast', 'general', 'strong', 'cloud'])!.name;

  const deepAnalysis =
    ensureExpert(input.routing?.deepAnalysis, 'deepAnalysis') ??
    pickByRole(experts, ['strong', 'cloud', 'general', 'fast'])!.name;

  const explicitSecondOpinion = ensureExpert(input.routing?.criticalSecondOpinion, 'criticalSecondOpinion');
  const inferredCloudExpert = pickByRole(experts, ['cloud']);
  const criticalSecondOpinion =
    explicitSecondOpinion ??
    (inferredCloudExpert &&
    inferredCloudExpert.name !== routineProposals &&
    inferredCloudExpert.name !== deepAnalysis
      ? inferredCloudExpert.name
      : inferredCloudExpert && inferredCloudExpert.name !== routineProposals
        ? inferredCloudExpert.name
        : undefined);

  const totalBudget =
    input.experts.every((e) => typeof e.budget === 'number')
      ? experts.reduce((sum, e) => sum + e.budget, 0)
      : Math.max(
          globalBudget,
          experts.reduce((sum, e) => sum + e.budget, 0),
        );

  return {
    experts,
    expertsByName,
    routing: {
      routineProposals,
      deepAnalysis,
      ...(criticalSecondOpinion ? { criticalSecondOpinion } : {}),
    },
    totalBudget,
    allowDestructive,
    isMultiExpert: experts.length > 1,
  };
}

export function createBudgetTracker(
  router: ResolvedBrainRouter,
  env: NodeJS.ProcessEnv = process.env,
): {
  states: Map<string, ExpertBudgetState>;
  apiKeys: Map<string, string | undefined>;
} {
  const states = new Map<string, ExpertBudgetState>();
  const apiKeys = new Map<string, string | undefined>();

  for (const expert of router.experts) {
    let key: string | undefined;
    let skippedReason: string | undefined;
    try {
      key = resolveBrainApiKey(expert, env);
    } catch (err) {
      skippedReason = err instanceof Error ? err.message : String(err);
    }
    apiKeys.set(expert.name, key);
    states.set(expert.name, {
      name: expert.name,
      role: expert.role,
      provider: expert.provider,
      preset: expert.preset,
      model: expert.model,
      endpoint: sanitizeEndpointForReport(expert.baseUrl),
      allocated: expert.budget,
      used: 0,
      remaining: expert.budget,
      calls: 0,
      proposalsGenerated: 0,
      proposalsApproved: 0,
      proposalsExecuted: 0,
      proposalsDropped: 0,
      findingsProduced: 0,
      errors: 0,
      skippedReason,
    });
  }

  return { states, apiKeys };
}

export function taskTypeToRoutingKey(taskType: BrainTaskType): keyof BrainRoutingMap {
  if (taskType === 'routine-proposals') return 'routineProposals';
  if (taskType === 'deep-analysis') return 'deepAnalysis';
  return 'criticalSecondOpinion';
}

/**
 * Selects the best available expert for a task type respecting per-expert budget and API key readiness.
 * Falls back to other eligible experts if the preferred expert has no budget or missing credentials.
 */
export function selectExpertForTask(
  router: ResolvedBrainRouter,
  taskType: BrainTaskType,
  states: Map<string, ExpertBudgetState>,
  options: { allowFallback?: boolean } = {},
): ResolvedBrainExpert | undefined {
  const allowFallback = options.allowFallback ?? true;
  const preferredName = router.routing[taskTypeToRoutingKey(taskType)];
  if (!preferredName) return undefined;

  const isEligible = (name: string): boolean => {
    const st = states.get(name);
    if (!st) return false;
    if (st.skippedReason) return false;
    if (st.remaining <= 0) return false;
    return true;
  };

  if (isEligible(preferredName)) {
    return router.expertsByName.get(preferredName);
  }

  if (!allowFallback) {
    return undefined;
  }

  // Fallback priority depends on task type
  const fallbackRoles: BrainExpertRole[] =
    taskType === 'routine-proposals'
      ? ['fast', 'general', 'strong', 'cloud']
      : ['strong', 'cloud', 'general', 'fast'];

  for (const role of fallbackRoles) {
    const candidate = router.experts.find((e) => e.role === role && isEligible(e.name));
    if (candidate) return candidate;
  }

  return undefined;
}

export function summarizeExpertBudgets(states: Map<string, ExpertBudgetState>): BrainExpertSummary[] {
  return [...states.values()].map((st) => ({
    name: st.name,
    role: st.role,
    provider: st.provider,
    preset: st.preset,
    model: st.model,
    endpoint: st.endpoint,
    budgetAllocated: st.allocated,
    budgetUsed: st.used,
    calls: st.calls,
    proposalsGenerated: st.proposalsGenerated,
    proposalsApproved: st.proposalsApproved,
    proposalsExecuted: st.proposalsExecuted,
    proposalsDropped: st.proposalsDropped,
    findingsProduced: st.findingsProduced,
    errors: st.errors,
    ...(st.skippedReason ? { skippedReason: st.skippedReason } : {}),
  }));
}
