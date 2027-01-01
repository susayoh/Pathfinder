import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

export const BRAIN_PROVIDERS = [
  'openai-compatible',
  'ollama',
  'anthropic',
  'gemini',
] as const;

export type BrainProvider = (typeof BRAIN_PROVIDERS)[number];

export interface BrainPresetDefinition {
  id: string;
  provider: BrainProvider;
  baseUrl: string;
  defaultModel?: string;
  apiKeyEnv?: string;
  requiresApiKey: boolean;
  description: string;
}

export const BRAIN_PROVIDER_PRESETS: Record<string, BrainPresetDefinition> = {
  openai: {
    id: 'openai',
    provider: 'openai-compatible',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    apiKeyEnv: 'OPENAI_API_KEY',
    requiresApiKey: true,
    description: 'OpenAI Chat Completions API',
  },
  openrouter: {
    id: 'openrouter',
    provider: 'openai-compatible',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'meta-llama/llama-3.3-70b-instruct:free',
    apiKeyEnv: 'OPENROUTER_API_KEY',
    requiresApiKey: true,
    description: 'OpenRouter OpenAI-compatible gateway (supports free models)',
  },
  nim: {
    id: 'nim',
    provider: 'openai-compatible',
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    defaultModel: 'meta/llama-3.3-70b-instruct',
    apiKeyEnv: 'NVIDIA_API_KEY',
    requiresApiKey: true,
    description: 'NVIDIA NIM hosted inference API',
  },
  lmstudio: {
    id: 'lmstudio',
    provider: 'openai-compatible',
    baseUrl: 'http://127.0.0.1:1234/v1',
    requiresApiKey: false,
    description: 'LM Studio local OpenAI-compatible server',
  },
  llamacpp: {
    id: 'llamacpp',
    provider: 'openai-compatible',
    baseUrl: 'http://127.0.0.1:8081/v1',
    requiresApiKey: false,
    description: 'llama.cpp local server (OpenAI-compatible endpoint)',
  },
  vllm: {
    id: 'vllm',
    provider: 'openai-compatible',
    baseUrl: 'http://127.0.0.1:8000/v1',
    requiresApiKey: false,
    description: 'vLLM local/self-hosted OpenAI-compatible server',
  },
  together: {
    id: 'together',
    provider: 'openai-compatible',
    baseUrl: 'https://api.together.xyz/v1',
    apiKeyEnv: 'TOGETHER_API_KEY',
    requiresApiKey: true,
    description: 'Together AI OpenAI-compatible API',
  },
  groq: {
    id: 'groq',
    provider: 'openai-compatible',
    baseUrl: 'https://api.groq.com/openai/v1',
    apiKeyEnv: 'GROQ_API_KEY',
    requiresApiKey: true,
    description: 'Groq OpenAI-compatible API',
  },
  deepseek: {
    id: 'deepseek',
    provider: 'openai-compatible',
    baseUrl: 'https://api.deepseek.com/v1',
    apiKeyEnv: 'DEEPSEEK_API_KEY',
    requiresApiKey: true,
    description: 'DeepSeek OpenAI-compatible API',
  },
  mistral: {
    id: 'mistral',
    provider: 'openai-compatible',
    baseUrl: 'https://api.mistral.ai/v1',
    apiKeyEnv: 'MISTRAL_API_KEY',
    requiresApiKey: true,
    description: 'Mistral AI OpenAI-compatible API',
  },
  xai: {
    id: 'xai',
    provider: 'openai-compatible',
    baseUrl: 'https://api.x.ai/v1',
    apiKeyEnv: 'XAI_API_KEY',
    requiresApiKey: true,
    description: 'xAI (Grok) OpenAI-compatible API',
  },
  ollama: {
    id: 'ollama',
    provider: 'ollama',
    baseUrl: 'http://127.0.0.1:11434',
    defaultModel: 'qwen2.5:7b',
    requiresApiKey: false,
    description: 'Ollama local native API',
  },
  anthropic: {
    id: 'anthropic',
    provider: 'anthropic',
    baseUrl: 'https://api.anthropic.com',
    defaultModel: 'claude-3-5-haiku-latest',
    apiKeyEnv: 'ANTHROPIC_API_KEY',
    requiresApiKey: true,
    description: 'Anthropic Messages API',
  },
  gemini: {
    id: 'gemini',
    provider: 'gemini',
    baseUrl: 'https://generativelanguage.googleapis.com',
    defaultModel: 'gemini-2.0-flash',
    apiKeyEnv: 'GEMINI_API_KEY',
    requiresApiKey: true,
    description: 'Google Gemini REST API',
  },
};

export const DEFAULT_BRAIN_BUDGET = 30;
export const DEFAULT_BRAIN_ROUNDS = 1;
export const DEFAULT_BRAIN_TIMEOUT_MS = 30_000;
export const DEFAULT_BRAIN_MAX_RETRIES = 2;

const EnvVarNameSchema = z
  .string()
  .min(1)
  .regex(/^[A-Z_][A-Z0-9_]*$/i, {
    message: 'apiKeyEnv must be an environment variable name (never a literal secret)',
  });

export const BrainConfigSchema = z
  .object({
    schemaVersion: z.string().default('1.0.0'),
    provider: z.enum(BRAIN_PROVIDERS).optional(),
    preset: z.string().min(1).optional(),
    baseUrl: z.string().min(1).optional(),
    model: z.string().min(1).optional(),
    apiKeyEnv: EnvVarNameSchema.optional(),
    budget: z.number().int().min(1).max(200).default(DEFAULT_BRAIN_BUDGET),
    rounds: z.number().int().min(1).max(10).default(DEFAULT_BRAIN_ROUNDS),
    timeoutMs: z.number().int().min(1000).max(300_000).default(DEFAULT_BRAIN_TIMEOUT_MS),
    temperature: z.number().min(0).max(1).default(0.1),
    maxTokens: z.number().int().min(256).max(8192).default(2048),
    allowDestructive: z.boolean().default(false),
    maxMalformedRetries: z.number().int().min(0).max(5).default(DEFAULT_BRAIN_MAX_RETRIES),
    extraHeaders: z.record(z.string(), z.string()).optional(),
    experts: z
      .array(
        z
          .object({
            name: z.string().min(1).max(64).regex(/^[a-zA-Z0-9._-]+$/),
            role: z.enum(['fast', 'strong', 'cloud', 'general']).default('general'),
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
          .strict(),
      )
      .optional(),
    routing: z
      .object({
        routineProposals: z.string().min(1).optional(),
        deepAnalysis: z.string().min(1).optional(),
        criticalSecondOpinion: z.string().min(1).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export type BrainConfigInput = z.input<typeof BrainConfigSchema>;

export interface ResolvedBrainConfig {
  provider: BrainProvider;
  preset?: string;
  baseUrl: string;
  model: string;
  apiKeyEnv?: string;
  requiresApiKey: boolean;
  budget: number;
  rounds: number;
  timeoutMs: number;
  temperature: number;
  maxTokens: number;
  allowDestructive: boolean;
  maxMalformedRetries: number;
  extraHeaders?: Record<string, string>;
}

export interface BrainMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface BuiltProviderRequest {
  url: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}

export class BrainProviderError extends Error {
  constructor(
    message: string,
    readonly provider: BrainProvider,
    readonly statusCode?: number,
  ) {
    super(message);
    this.name = 'BrainProviderError';
  }
}

export function isLocalEndpointUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '::ffff:127.0.0.1' ||
      host === '0.0.0.0'
    );
  } catch {
    return false;
  }
}

export function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

/**
 * Redacts a known secret value (if non-empty) plus common bearer/key patterns from text.
 */
export function redactSecretValue(text: string, secret?: string): string {
  let out = text;
  if (secret && secret.length >= 4) {
    out = out.replaceAll(secret, '[REDACTED]');
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]');
  out = out.replace(/(api[_-]?key|x-api-key|x-goog-api-key)(["'\s:=]+)[A-Za-z0-9._~+/=-]{6,}/gi, '$1$2[REDACTED]');
  return out;
}

/**
 * Strict parser for brain YAML/JSON configuration files.
 * Rejects unknown keys such as literal `apiKey` fields via `.strict()`.
 */
export function parseBrainConfig(raw: unknown): BrainConfigInput {
  const result = BrainConfigSchema.safeParse(raw);
  if (!result.success) {
    const details = result.error.issues
      .map((i) => `  - ${i.path.join('.') || '<root>'}: ${i.message}`)
      .join('\n');
    throw new Error(`Invalid brain configuration:\n${details}`);
  }
  return result.data;
}

export function loadBrainConfig(filePath: string): BrainConfigInput {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Brain config file not found: ${resolved}`);
  }
  const content = fs.readFileSync(resolved, 'utf8');
  const ext = path.extname(resolved).toLowerCase();
  const parsed = ext === '.json' ? (JSON.parse(content) as unknown) : (parseYaml(content) as unknown);
  return parseBrainConfig(parsed);
}

/**
 * Resolves presets, defaults, and endpoint rules into a concrete Brain config.
 * Supports passing a preset name directly in `provider` (e.g. `openrouter`, `nim`, `lmstudio`).
 */
export function resolveBrainConfig(input: Partial<BrainConfigInput> = {}): ResolvedBrainConfig {
  const presetKey = (input.preset ?? input.provider ?? 'ollama').trim().toLowerCase();
  const matchedPreset = BRAIN_PROVIDER_PRESETS[presetKey];

  let provider: BrainProvider;
  if (input.provider && (BRAIN_PROVIDERS as readonly string[]).includes(input.provider)) {
    provider = input.provider;
  } else if (matchedPreset) {
    provider = matchedPreset.provider;
  } else {
    throw new Error(
      `Unknown brain provider/preset "${input.provider ?? input.preset}". ` +
        `Valid providers: ${BRAIN_PROVIDERS.join(', ')}. ` +
        `Valid presets: ${Object.keys(BRAIN_PROVIDER_PRESETS).join(', ')}.`,
    );
  }

  const fallbackPreset =
    matchedPreset ??
    (provider === 'ollama'
      ? BRAIN_PROVIDER_PRESETS.ollama!
      : provider === 'anthropic'
        ? BRAIN_PROVIDER_PRESETS.anthropic!
        : provider === 'gemini'
          ? BRAIN_PROVIDER_PRESETS.gemini!
          : BRAIN_PROVIDER_PRESETS.openai!);

  const baseUrl = stripTrailingSlash(input.baseUrl?.trim() || fallbackPreset.baseUrl);
  try {
    const parsedUrl = new URL(baseUrl);
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(`Unsupported brain URL protocol "${parsedUrl.protocol}".`);
    }
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid brain base URL "${baseUrl}": ${detail}`);
  }

  const model = input.model?.trim() || fallbackPreset.defaultModel || '';
  if (!model) {
    throw new Error(
      `Brain provider "${matchedPreset?.id ?? provider}" requires a model name (--brain-model).`,
    );
  }

  const isLocal = isLocalEndpointUrl(baseUrl);
  const apiKeyEnv = input.apiKeyEnv ?? fallbackPreset.apiKeyEnv;
  const requiresApiKey = isLocal ? false : (matchedPreset?.requiresApiKey ?? provider !== 'ollama');

  return {
    provider,
    preset: matchedPreset?.id,
    baseUrl,
    model,
    apiKeyEnv,
    requiresApiKey,
    budget: input.budget ?? DEFAULT_BRAIN_BUDGET,
    rounds: input.rounds ?? DEFAULT_BRAIN_ROUNDS,
    timeoutMs: input.timeoutMs ?? DEFAULT_BRAIN_TIMEOUT_MS,
    temperature: input.temperature ?? 0.1,
    maxTokens: input.maxTokens ?? 2048,
    allowDestructive: input.allowDestructive ?? false,
    maxMalformedRetries: input.maxMalformedRetries ?? DEFAULT_BRAIN_MAX_RETRIES,
    extraHeaders: input.extraHeaders,
  };
}

/**
 * Resolves the provider API key from environment variables only.
 * Never logs or returns key values inside errors.
 */
export function resolveBrainApiKey(
  config: ResolvedBrainConfig,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const candidates: string[] = [];
  if (config.apiKeyEnv) candidates.push(config.apiKeyEnv);
  if (config.apiKeyEnv !== 'PATHFINDER_BRAIN_API_KEY') {
    candidates.push('PATHFINDER_BRAIN_API_KEY');
  }
  if (config.provider === 'gemini' && !candidates.includes('GOOGLE_API_KEY')) {
    candidates.push('GOOGLE_API_KEY');
  }

  for (const name of candidates) {
    const value = env[name]?.trim();
    if (value) return value;
  }

  if (config.requiresApiKey) {
    const primary = config.apiKeyEnv ?? 'PATHFINDER_BRAIN_API_KEY';
    throw new BrainProviderError(
      `Missing API key for brain provider "${config.preset ?? config.provider}". ` +
        `Set environment variable ${primary} (or PATHFINDER_BRAIN_API_KEY).`,
      config.provider,
    );
  }
  return undefined;
}

/**
 * Pure request builder for all four supported provider protocols.
 */
export function buildProviderRequest(
  config: ResolvedBrainConfig,
  messages: readonly BrainMessage[],
  apiKey?: string,
): BuiltProviderRequest {
  const baseUrl = stripTrailingSlash(config.baseUrl);
  const safeExtraHeaders: Record<string, string> = {};
  if (config.extraHeaders) {
    for (const [k, v] of Object.entries(config.extraHeaders)) {
      const lower = k.toLowerCase();
      if (lower === 'authorization' || lower === 'x-api-key' || lower === 'x-goog-api-key') {
        continue;
      }
      safeExtraHeaders[k] = v;
    }
  }

  if (config.provider === 'openai-compatible') {
    const endpoint = baseUrl.endsWith('/chat/completions')
      ? baseUrl
      : baseUrl.endsWith('/v1')
        ? `${baseUrl}/chat/completions`
        : `${baseUrl}/v1/chat/completions`;
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      ...safeExtraHeaders,
    };
    if (apiKey) {
      headers.authorization = `Bearer ${apiKey}`;
    }
    return {
      url: endpoint,
      headers,
      body: {
        model: config.model,
        messages: messages.map((m) => ({ role: m.role, content: m.content })),
        temperature: config.temperature,
        max_tokens: config.maxTokens,
        response_format: { type: 'json_object' },
      },
    };
  }

  if (config.provider === 'ollama') {
    const endpoint = baseUrl.endsWith('/api/chat') ? baseUrl : `${baseUrl}/api/chat`;
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      ...safeExtraHeaders,
    };
    if (apiKey) {
      headers.authorization = `Bearer ${apiKey}`;
    }
    return {
      url: endpoint,
      headers,
      body: {
        model: config.model,
        messages: messages.map((m) => ({ role: m.role, content: m.content })),
        format: 'json',
        stream: false,
        options: {
          temperature: config.temperature,
          num_predict: config.maxTokens,
        },
      },
    };
  }

  if (config.provider === 'anthropic') {
    const endpoint = baseUrl.endsWith('/v1/messages')
      ? baseUrl
      : baseUrl.endsWith('/v1')
        ? `${baseUrl}/messages`
        : `${baseUrl}/v1/messages`;
    const systemParts = messages.filter((m) => m.role === 'system').map((m) => m.content);
    const chatMessages = messages
      .filter((m) => m.role !== 'system')
      .map((m) => ({ role: m.role, content: m.content }));
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'anthropic-version': '2023-06-01',
      ...safeExtraHeaders,
    };
    if (apiKey) {
      headers['x-api-key'] = apiKey;
    }
    const body: Record<string, unknown> = {
      model: config.model,
      max_tokens: config.maxTokens,
      temperature: config.temperature,
      messages: chatMessages,
    };
    if (systemParts.length > 0) {
      body.system = systemParts.join('\n\n');
    }
    return { url: endpoint, headers, body };
  }

  // Google Gemini REST API (key passed in header, never in URL query string)
  const modelId = encodeURIComponent(config.model);
  const endpoint = baseUrl.includes(':generateContent')
    ? baseUrl
    : baseUrl.endsWith('/v1beta')
      ? `${baseUrl}/models/${modelId}:generateContent`
      : `${baseUrl}/v1beta/models/${modelId}:generateContent`;
  const systemParts = messages.filter((m) => m.role === 'system').map((m) => m.content);
  const contents = messages
    .filter((m) => m.role !== 'system')
    .map((m) => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: m.content }],
    }));
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...safeExtraHeaders,
  };
  if (apiKey) {
    headers['x-goog-api-key'] = apiKey;
  }
  const body: Record<string, unknown> = {
    contents,
    generationConfig: {
      temperature: config.temperature,
      maxOutputTokens: config.maxTokens,
      responseMimeType: 'application/json',
    },
  };
  if (systemParts.length > 0) {
    body.systemInstruction = {
      parts: [{ text: systemParts.join('\n\n') }],
    };
  }
  return { url: endpoint, headers, body };
}

/**
 * Pure response extractor across all four provider response JSON payloads.
 */
export function extractProviderText(provider: BrainProvider, payload: unknown): string {
  if (!payload || typeof payload !== 'object') {
    throw new BrainProviderError(`Invalid JSON response payload from provider "${provider}".`, provider);
  }
  const obj = payload as Record<string, unknown>;

  if (provider === 'openai-compatible') {
    const choices = obj.choices;
    if (!Array.isArray(choices) || choices.length === 0) {
      throw new BrainProviderError('OpenAI-compatible response missing choices[0].', provider);
    }
    const msg = (choices[0] as Record<string, unknown> | undefined)?.message as
      | Record<string, unknown>
      | undefined;
    const content = msg?.content;
    if (typeof content === 'string') return content;
    if (Array.isArray(content)) {
      const joined = content
        .map((part) => {
          if (typeof part === 'string') return part;
          if (part && typeof part === 'object' && typeof (part as Record<string, unknown>).text === 'string') {
            return (part as Record<string, unknown>).text as string;
          }
          return '';
        })
        .join('');
      if (joined) return joined;
    }
    throw new BrainProviderError('OpenAI-compatible response missing message.content text.', provider);
  }

  if (provider === 'ollama') {
    const msg = obj.message as Record<string, unknown> | undefined;
    if (typeof msg?.content === 'string') return msg.content;
    if (typeof obj.response === 'string') return obj.response;
    throw new BrainProviderError('Ollama response missing message.content.', provider);
  }

  if (provider === 'anthropic') {
    const content = obj.content;
    if (!Array.isArray(content) || content.length === 0) {
      throw new BrainProviderError('Anthropic response missing content blocks.', provider);
    }
    const text = content
      .filter((b): b is { type: string; text: string } => {
        if (!b || typeof b !== 'object') return false;
        const rec = b as Record<string, unknown>;
        return rec.type === 'text' && typeof rec.text === 'string';
      })
      .map((b) => b.text)
      .join('');
    if (text) return text;
    throw new BrainProviderError('Anthropic response contained no text content block.', provider);
  }

  // Gemini
  const candidates = obj.candidates;
  if (!Array.isArray(candidates) || candidates.length === 0) {
    throw new BrainProviderError('Gemini response missing candidates[0].', provider);
  }
  const parts = ((candidates[0] as Record<string, unknown> | undefined)?.content as
    | Record<string, unknown>
    | undefined)?.parts;
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new BrainProviderError('Gemini response missing candidate content.parts.', provider);
  }
  const text = parts
    .map((p) =>
      p && typeof p === 'object' && typeof (p as Record<string, unknown>).text === 'string'
        ? ((p as Record<string, unknown>).text as string)
        : '',
    )
    .join('');
  if (text) return text;
  throw new BrainProviderError('Gemini response contained no text part.', provider);
}

/**
 * Calls the configured LLM provider endpoint with timeout and secret-safe error messages.
 */
export async function callBrainProvider(
  config: ResolvedBrainConfig,
  messages: readonly BrainMessage[],
  options: {
    apiKey?: string;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<string> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new BrainProviderError('Global fetch API is not available in this Node.js runtime.', config.provider);
  }

  const req = buildProviderRequest(config, messages, options.apiKey);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);

  try {
    const res = await fetchFn(req.url, {
      method: 'POST',
      headers: req.headers,
      body: JSON.stringify(req.body),
      signal: controller.signal,
    });
    const rawBody = await res.text();

    if (!res.ok) {
      const safeSnippet = redactSecretValue(rawBody.slice(0, 300), options.apiKey).replace(/\s+/g, ' ').trim();
      throw new BrainProviderError(
        `Brain provider "${config.preset ?? config.provider}" returned HTTP ${res.status}: ${safeSnippet || res.statusText}`,
        config.provider,
        res.status,
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody) as unknown;
    } catch {
      throw new BrainProviderError(
        `Brain provider "${config.preset ?? config.provider}" returned non-JSON response.`,
        config.provider,
        res.status,
      );
    }

    return extractProviderText(config.provider, parsed);
  } catch (err) {
    if (err instanceof BrainProviderError) throw err;
    const rawMessage = err instanceof Error ? err.message : String(err);
    const safeMessage = redactSecretValue(rawMessage, options.apiKey);
    throw new BrainProviderError(
      `Failed to reach brain provider "${config.preset ?? config.provider}" (${safeMessage}).`,
      config.provider,
    );
  } finally {
    clearTimeout(timer);
  }
}

export function sanitizeEndpointForReport(baseUrl: string): string {
  try {
    const parsed = new URL(baseUrl);
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  } catch {
    return '[invalid-url]';
  }
}
