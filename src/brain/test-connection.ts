import {
  BrainProviderError,
  redactSecretValue,
  resolveBrainApiKey,
  sanitizeEndpointForReport,
  stripTrailingSlash,
  type BrainProvider,
  type ResolvedBrainConfig,
} from './providers.js';

export type BrainConnectionStatus = 'ok' | 'model-missing' | 'auth-error' | 'unreachable' | 'error';

export interface BrainConnectionTestResult {
  ok: boolean;
  status: BrainConnectionStatus;
  provider: BrainProvider;
  preset?: string;
  model: string;
  endpoint: string;
  latencyMs: number;
  message: string;
  installedModels?: string[];
  modelInstalled?: boolean;
  pullCommand?: string;
  apiKeyEnv?: string;
  requiresApiKey: boolean;
  apiKeyPresent: boolean;
  statusCode?: number;
}

export interface BrainConnectionTestOptions {
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function safeSnippet(raw: string, apiKey?: string): string {
  return redactSecretValue(raw.slice(0, 260), apiKey).replace(/\s+/g, ' ').trim();
}

function normalizeModelName(name: string): string {
  return name.trim().toLowerCase();
}

/**
 * Checks whether an Ollama model name matches any tag returned by `/api/tags`.
 * Treats unqualified names like `llama3.2` as matching `llama3.2:latest`.
 */
export function isOllamaModelInstalled(requestedModel: string, installedModels: readonly string[]): boolean {
  const req = normalizeModelName(requestedModel);
  if (!req) return false;
  const reqWithLatest = req.includes(':') ? req : `${req}:latest`;

  return installedModels.some((m) => {
    const cand = normalizeModelName(m);
    if (cand === req || cand === reqWithLatest) return true;
    if (!cand.includes(':') && `${cand}:latest` === reqWithLatest) return true;
    return false;
  });
}

function openaiModelsUrl(baseUrl: string): string {
  const clean = stripTrailingSlash(baseUrl);
  if (clean.endsWith('/chat/completions')) {
    return `${clean.slice(0, -'/chat/completions'.length)}/models`;
  }
  if (clean.endsWith('/v1')) return `${clean}/models`;
  return `${clean}/v1/models`;
}

function openaiChatUrl(baseUrl: string): string {
  const clean = stripTrailingSlash(baseUrl);
  if (clean.endsWith('/chat/completions')) return clean;
  if (clean.endsWith('/v1')) return `${clean}/chat/completions`;
  return `${clean}/v1/chat/completions`;
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function classifyNetworkError(err: unknown, apiKey?: string): string {
  if (err && typeof err === 'object' && 'name' in err && (err as { name?: string }).name === 'AbortError') {
    return 'Connection timed out.';
  }
  const msg = err instanceof Error ? err.message : String(err);
  return redactSecretValue(msg, apiKey) || 'Network request failed.';
}

/**
 * Verifies provider reachability, credentials (from env vars only), and model availability
 * without running any WAF test scan. Never returns or logs API key values.
 */
export async function testBrainConnection(
  config: ResolvedBrainConfig,
  options: BrainConnectionTestOptions = {},
): Promise<BrainConnectionTestResult> {
  const env = options.env ?? process.env;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = Math.max(1000, Math.min(30_000, options.timeoutMs ?? 8000));
  const endpoint = sanitizeEndpointForReport(config.baseUrl);
  const start = nowMs();
  const elapsed = () => Math.max(0, Math.round(nowMs() - start));

  const base = {
    provider: config.provider,
    preset: config.preset,
    model: config.model,
    endpoint,
    apiKeyEnv: config.apiKeyEnv,
    requiresApiKey: config.requiresApiKey,
  };

  if (typeof fetchFn !== 'function') {
    return {
      ...base,
      ok: false,
      status: 'error',
      latencyMs: elapsed(),
      apiKeyPresent: false,
      message: 'Global fetch API is not available in this runtime.',
    };
  }

  let apiKey: string | undefined;
  try {
    apiKey = resolveBrainApiKey(config, env);
  } catch (err) {
    const msg =
      err instanceof BrainProviderError
        ? err.message
        : err instanceof Error
          ? err.message
          : String(err);
    return {
      ...base,
      ok: false,
      status: 'auth-error',
      latencyMs: elapsed(),
      apiKeyPresent: false,
      message: redactSecretValue(msg),
    };
  }

  const apiKeyPresent = Boolean(apiKey);
  const cleanBase = stripTrailingSlash(config.baseUrl);

  // ── Ollama native API: GET /api/tags ─────────────────────────────────────
  if (config.provider === 'ollama') {
    const tagsUrl = cleanBase.endsWith('/api/tags') ? cleanBase : `${cleanBase}/api/tags`;
    const headers: Record<string, string> = {};
    if (apiKey) headers.authorization = `Bearer ${apiKey}`;

    try {
      const res = await fetchWithTimeout(fetchFn, tagsUrl, { method: 'GET', headers }, timeoutMs);
      const raw = await res.text();
      if (res.status === 401 || res.status === 403) {
        return {
          ...base,
          ok: false,
          status: 'auth-error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Authentication failed (HTTP ${res.status}): ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }
      if (!res.ok) {
        return {
          ...base,
          ok: false,
          status: 'error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Ollama returned HTTP ${res.status}: ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(raw) as unknown;
      } catch {
        return {
          ...base,
          ok: false,
          status: 'error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: 'Ollama returned a non-JSON response from /api/tags.',
        };
      }

      const rawModels =
        parsed && typeof parsed === 'object' && Array.isArray((parsed as { models?: unknown }).models)
          ? (parsed as { models: unknown[] }).models
          : [];
      const installedModels = rawModels
        .map((m) => {
          if (!m || typeof m !== 'object') return '';
          const rec = m as Record<string, unknown>;
          return typeof rec.name === 'string'
            ? rec.name
            : typeof rec.model === 'string'
              ? rec.model
              : '';
        })
        .filter(Boolean);

      const installed = isOllamaModelInstalled(config.model, installedModels);
      if (!installed) {
        return {
          ...base,
          ok: false,
          status: 'model-missing',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          installedModels,
          modelInstalled: false,
          pullCommand: `ollama pull ${config.model}`,
          message: `Ollama is reachable, but model "${config.model}" is not installed.`,
        };
      }

      return {
        ...base,
        ok: true,
        status: 'ok',
        statusCode: res.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        installedModels,
        modelInstalled: true,
        message: `Ollama reachable (${installedModels.length} model${installedModels.length === 1 ? '' : 's'}) · "${config.model}" confirmed.`,
      };
    } catch (err) {
      return {
        ...base,
        ok: false,
        status: 'unreachable',
        latencyMs: elapsed(),
        apiKeyPresent,
        message: `Cannot reach Ollama at ${endpoint}: ${classifyNetworkError(err, apiKey)}`,
      };
    }
  }

  // ── Google Gemini REST API: GET /v1beta/models (header key only) ─────────
  if (config.provider === 'gemini') {
    const modelsUrl = cleanBase.endsWith('/v1beta')
      ? `${cleanBase}/models`
      : `${cleanBase}/v1beta/models`;
    const headers: Record<string, string> = {};
    if (apiKey) headers['x-goog-api-key'] = apiKey;

    try {
      const res = await fetchWithTimeout(fetchFn, modelsUrl, { method: 'GET', headers }, timeoutMs);
      const raw = await res.text();
      if (res.status === 401 || res.status === 403) {
        return {
          ...base,
          ok: false,
          status: 'auth-error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Gemini authentication failed (HTTP ${res.status}): ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }
      if (!res.ok) {
        return {
          ...base,
          ok: false,
          status: 'error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Gemini returned HTTP ${res.status}: ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }
      let installedModels: string[] | undefined;
      try {
        const parsed = JSON.parse(raw) as { models?: Array<{ name?: string }> };
        if (Array.isArray(parsed.models)) {
          installedModels = parsed.models
            .map((m) => (typeof m.name === 'string' ? m.name.replace(/^models\//, '') : ''))
            .filter(Boolean);
        }
      } catch {
        // Ignore model list parse failure if HTTP 200 confirmed auth & reachability
      }
      const modelFound = installedModels
        ? installedModels.some((m) => m.toLowerCase() === config.model.toLowerCase())
        : undefined;
      return {
        ...base,
        ok: true,
        status: 'ok',
        statusCode: res.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        installedModels,
        modelInstalled: modelFound,
        message:
          modelFound === false
            ? `Gemini reachable, auth OK (model "${config.model}" not listed in /models).`
            : `Gemini reachable · "${config.model}" confirmed.`,
      };
    } catch (err) {
      return {
        ...base,
        ok: false,
        status: 'unreachable',
        latencyMs: elapsed(),
        apiKeyPresent,
        message: `Cannot reach Gemini at ${endpoint}: ${classifyNetworkError(err, apiKey)}`,
      };
    }
  }

  // ── Anthropic Messages API: minimal 1-token completion ping ──────────────
  if (config.provider === 'anthropic') {
    const pingUrl = cleanBase.endsWith('/v1/messages')
      ? cleanBase
      : cleanBase.endsWith('/v1')
        ? `${cleanBase}/messages`
        : `${cleanBase}/v1/messages`;
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'anthropic-version': '2023-06-01',
    };
    if (apiKey) headers['x-api-key'] = apiKey;

    try {
      const res = await fetchWithTimeout(
        fetchFn,
        pingUrl,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            model: config.model,
            max_tokens: 1,
            messages: [{ role: 'user', content: 'ping' }],
          }),
        },
        timeoutMs,
      );
      const raw = await res.text();
      if (res.status === 401 || res.status === 403) {
        return {
          ...base,
          ok: false,
          status: 'auth-error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Anthropic authentication failed (HTTP ${res.status}): ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }
      if (!res.ok) {
        return {
          ...base,
          ok: false,
          status: 'error',
          statusCode: res.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Anthropic returned HTTP ${res.status}: ${safeSnippet(raw, apiKey) || res.statusText}`,
        };
      }
      return {
        ...base,
        ok: true,
        status: 'ok',
        statusCode: res.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        modelInstalled: true,
        message: `Anthropic reachable · "${config.model}" confirmed.`,
      };
    } catch (err) {
      return {
        ...base,
        ok: false,
        status: 'unreachable',
        latencyMs: elapsed(),
        apiKeyPresent,
        message: `Cannot reach Anthropic at ${endpoint}: ${classifyNetworkError(err, apiKey)}`,
      };
    }
  }

  // ── OpenAI-compatible API: GET /models with 1-token chat fallback ────────
  const headers: Record<string, string> = {};
  if (apiKey) headers.authorization = `Bearer ${apiKey}`;

  try {
    const res = await fetchWithTimeout(
      fetchFn,
      openaiModelsUrl(cleanBase),
      { method: 'GET', headers },
      timeoutMs,
    );
    const raw = await res.text();

    if (res.status === 401 || res.status === 403) {
      return {
        ...base,
        ok: false,
        status: 'auth-error',
        statusCode: res.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        message: `Authentication failed (HTTP ${res.status}): ${safeSnippet(raw, apiKey) || res.statusText}`,
      };
    }

    if (res.ok) {
      let installedModels: string[] | undefined;
      try {
        const parsed = JSON.parse(raw) as { data?: Array<{ id?: string }> };
        if (Array.isArray(parsed.data)) {
          installedModels = parsed.data
            .map((m) => (typeof m.id === 'string' ? m.id : ''))
            .filter(Boolean);
        }
      } catch {
        // Ignore parse issues on 200 OK
      }
      const modelFound = installedModels
        ? installedModels.some((m) => m.toLowerCase() === config.model.toLowerCase())
        : undefined;
      return {
        ...base,
        ok: true,
        status: 'ok',
        statusCode: res.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        installedModels,
        modelInstalled: modelFound,
        message:
          modelFound === false
            ? `Provider reachable, auth OK (model "${config.model}" not listed in /models).`
            : `Provider reachable · "${config.model}" confirmed.`,
      };
    }

    // Fall back to a minimal 1-token completion ping if /models is unsupported
    if (res.status === 404 || res.status === 405 || res.status === 501) {
      const pingRes = await fetchWithTimeout(
        fetchFn,
        openaiChatUrl(cleanBase),
        {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/json' },
          body: JSON.stringify({
            model: config.model,
            max_tokens: 1,
            messages: [{ role: 'user', content: 'ping' }],
          }),
        },
        timeoutMs,
      );
      const pingRaw = await pingRes.text();
      if (pingRes.status === 401 || pingRes.status === 403) {
        return {
          ...base,
          ok: false,
          status: 'auth-error',
          statusCode: pingRes.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Authentication failed (HTTP ${pingRes.status}): ${safeSnippet(pingRaw, apiKey) || pingRes.statusText}`,
        };
      }
      if (!pingRes.ok) {
        return {
          ...base,
          ok: false,
          status: 'error',
          statusCode: pingRes.status,
          latencyMs: elapsed(),
          apiKeyPresent,
          message: `Provider returned HTTP ${pingRes.status}: ${safeSnippet(pingRaw, apiKey) || pingRes.statusText}`,
        };
      }
      return {
        ...base,
        ok: true,
        status: 'ok',
        statusCode: pingRes.status,
        latencyMs: elapsed(),
        apiKeyPresent,
        modelInstalled: true,
        message: `Provider reachable via 1-token ping · "${config.model}" confirmed.`,
      };
    }

    return {
      ...base,
      ok: false,
      status: 'error',
      statusCode: res.status,
      latencyMs: elapsed(),
      apiKeyPresent,
      message: `Provider returned HTTP ${res.status}: ${safeSnippet(raw, apiKey) || res.statusText}`,
    };
  } catch (err) {
    return {
      ...base,
      ok: false,
      status: 'unreachable',
      latencyMs: elapsed(),
      apiKeyPresent,
      message: `Cannot reach provider at ${endpoint}: ${classifyNetworkError(err, apiKey)}`,
    };
  }
}

export function formatBrainConnectionResult(result: BrainConnectionTestResult): string {
  const lines = [
    `[${result.ok ? 'OK' : result.status.toUpperCase()}] ${result.preset ?? result.provider} / ${result.model} (${result.latencyMs}ms)`,
    `  Endpoint: ${result.endpoint}`,
    `  ${result.message}`,
  ];
  if (result.pullCommand) {
    lines.push(`  Install with: ${result.pullCommand}`);
  }
  if (result.installedModels && result.installedModels.length > 0 && result.provider === 'ollama') {
    const preview = result.installedModels.slice(0, 12).join(', ');
    const more = result.installedModels.length > 12 ? ` (+${result.installedModels.length - 12} more)` : '';
    lines.push(`  Installed models: ${preview}${more}`);
  }
  return `${lines.join('\n')}\n`;
}
