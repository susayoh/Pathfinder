import { describe, expect, it, vi } from 'vitest';
import {
  BRAIN_SYSTEM_PROMPT,
  buildBrainSummary,
  buildProviderRequest,
  callBrainProvider,
  extractJsonFromText,
  extractProviderText,
  filterProposals,
  isOllamaModelInstalled,
  parseBrainConfig,
  parseBrainProposals,
  redactPromptText,
  resolveBrainApiKey,
  resolveBrainConfig,
  testBrainConnection,
} from '../../src/brain/index.js';
import { buildReport, renderMarkdownReport } from '../../src/report/index.js';
import { enforceTargetSafety, type ScopeFile } from '../../src/runner/safety.js';

function sampleReport() {
  const target = enforceTargetSafety('http://127.0.0.1:8080');
  return buildReport({
    target,
    dryRun: false,
    startedAt: '2027-01-01T00:00:00.000Z',
    finishedAt: '2027-01-01T00:00:01.000Z',
    durationMs: 1000,
    results: [
      {
        id: 'sqli-001',
        baseCaseId: 'sqli-001',
        name: 'UNION comment bypass',
        category: 'sqli',
        variationId: 'identity',
        variationLabel: 'Baseline',
        expectedVerdict: 'blocked',
        actualOutcome: 'allowed',
        passed: false,
        failureKind: 'miss',
        reason: 'Expected blocked, got 200',
        statusCode: 200,
        latencyMs: 18,
        notes: 'Signature check',
        tags: [],
        request: {
          method: 'GET',
          rawPath: '/api/items?search=1%20UNION%20SELECT%201&token=supersecretvalue',
          headers: [{ name: 'Authorization', value: '[REDACTED]' }],
          transport: 'http',
        },
        bodyPreview: 'SQL syntax error near UNION; session_id=abc123def456',
        analysis: {
          baselineRoute: '/api/items',
          errorMatches: [
            {
              id: 'pg-syntax',
              category: 'database',
              label: 'PostgreSQL syntax error',
              matchedText: 'PostgreSQL syntax error',
              index: 0,
              excerpt: 'PostgreSQL syntax error near UNION',
            },
          ],
          reflection: {
            input: '1 UNION SELECT 1',
            reflected: true,
            count: 1,
            encodings: ['raw'],
            contexts: ['plain-text'],
            occurrences: [
              {
                encoding: 'raw',
                matchedValue: '1 UNION SELECT 1',
                index: 0,
                length: 16,
                context: 'plain-text',
                excerpt: '1 UNION SELECT 1',
              },
            ],
          },
        },
      },
    ],
  });
}

describe('brain proposal schema validation', () => {
  it('parses strict JSON, markdown fences, prose fallback, and snake_case expected_signal', () => {
    const fenced = 'Here is the plan:\n```json\n{"proposals":[{"method":"post","path":"/api/items","body":{"q":"test"},"category":"sqli","rationale":"Verify JSON body filter","expected_signal":"HTTP 403 block"}]}\n```';
    const res = parseBrainProposals(fenced);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.proposals).toHaveLength(1);
    expect(res.proposals[0]!.method).toBe('POST');
    expect(res.proposals[0]!.contentType).toBe('application/json');
    expect(res.proposals[0]!.expectedSignal).toBe('HTTP 403 block');
    expect(res.proposals[0]!.expectedVerdict).toBe('blocked');
  });

  it('extracts bare JSON array and wraps into proposals', () => {
    const raw = 'Sure! [{"method":"GET","path":"/search","params":{"q":"test"},"category":"clean","rationale":"Check false positive","expectedSignal":"HTTP 200 allowed"}]';
    expect(extractJsonFromText(raw)).toContain('"method":"GET"');
    const res = parseBrainProposals(raw);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.proposals[0]!.expectedVerdict).toBe('allowed');
  });

  it('rejects malformed JSON, missing expectedSignal, and unknown fields', () => {
    expect(parseBrainProposals('not json at all').ok).toBe(false);
    expect(parseBrainProposals('{"wrong":[]}').ok).toBe(false);
    expect(
      parseBrainProposals(
        JSON.stringify({
          proposals: [{ method: 'GET', path: '/a', rationale: 'missing signal field' }],
        }),
      ).ok,
    ).toBe(false);
    expect(
      parseBrainProposals(
        JSON.stringify({
          proposals: [
            {
              method: 'GET',
              path: '/a',
              rationale: 'has extra key',
              expectedSignal: '403',
              evilField: true,
            },
          ],
        }),
      ).ok,
    ).toBe(false);
  });
});

describe('brain safety rails, scope filtering, and budget enforcement', () => {
  const target = enforceTargetSafety('http://127.0.0.1:8080');

  it('approves safe relative checks and drops out-of-scope, destructive, and duplicate proposals', () => {
    const scope: ScopeFile = {
      schemaVersion: '1.0.0',
      ownershipConfirmed: true,
      owner: 'QA Team',
      expiresAt: '2030-01-01T00:00:00Z',
      authorizedTargets: [{ host: '127.0.0.1', scheme: 'http', port: 8080, pathPrefixes: ['/api/', '/search'] }],
    };

    const filtered = filterProposals(
      [
        {
          method: 'GET',
          path: '/api/items',
          params: { search: 'verify' },
          headers: { Authorization: 'Bearer hijack', Cookie: 'sid=1', Host: 'evil.com', 'X-Test': 'ok' },
          category: 'sqli',
          expectedVerdict: 'blocked',
          rationale: 'Verify normalized query rule',
          expectedSignal: 'HTTP 403',
        },
        {
          method: 'GET',
          path: '/api/items',
          params: { search: 'verify' },
          category: 'sqli',
          expectedVerdict: 'blocked',
          rationale: 'Duplicate of first',
          expectedSignal: 'HTTP 403',
        },
        {
          method: 'GET',
          path: 'https://evil.example/steal',
          category: 'ssrf',
          expectedVerdict: 'blocked',
          rationale: 'Cross-origin attempt',
          expectedSignal: 'blocked',
        },
        {
          method: 'GET',
          path: '//evil.example/proto-rel',
          category: 'open-redirect',
          expectedVerdict: 'blocked',
          rationale: 'Protocol-relative external',
          expectedSignal: 'blocked',
        },
        {
          method: 'GET',
          path: '/admin/secret',
          category: 'sensitive-file-probes',
          expectedVerdict: 'blocked',
          rationale: 'Outside prefix scope',
          expectedSignal: '403',
        },
        {
          method: 'DELETE',
          path: '/api/items/1',
          category: 'sqli',
          expectedVerdict: 'blocked',
          rationale: 'Destructive method',
          expectedSignal: '403',
        },
        {
          method: 'GET',
          path: '/api/logout',
          category: 'clean',
          expectedVerdict: 'allowed',
          rationale: 'Logout route check',
          expectedSignal: '200',
        },
      ],
      target,
      { scope, remainingBudget: 5 },
    );

    expect(filtered.approved).toHaveLength(1);
    expect(filtered.approved[0]!.sanitizedHeaders).toEqual([{ name: 'X-Test', value: 'ok' }]);
    const codes = filtered.dropped.map((d) => d.reasonCode);
    expect(codes).toContain('duplicate');
    expect(codes).toContain('out-of-scope');
    expect(codes).toContain('destructive-method');
    expect(codes).toContain('destructive-path');
  });

  it('enforces proposal budget cap strictly', () => {
    const proposals = [1, 2, 3, 4].map((i) => ({
      method: 'GET' as const,
      path: `/search?q=case-${i}`,
      category: 'xss' as const,
      expectedVerdict: 'blocked' as const,
      rationale: `Budget check ${i}`,
      expectedSignal: 'HTTP 403',
    }));

    const filtered = filterProposals(proposals, target, { remainingBudget: 2 });
    expect(filtered.approved).toHaveLength(2);
    expect(filtered.dropped).toHaveLength(2);
    expect(filtered.dropped.every((d) => d.reasonCode === 'budget-exhausted')).toBe(true);
  });
});

describe('brain prompt design and redaction', () => {
  it('redacts cookies, bearer tokens, JWTs, passwords, and explicit secrets', () => {
    const raw = [
      'Cookie: session=abc123456',
      'Authorization: Bearer my.secret.tokenvalue',
      'url=https://admin:hunter2@internal.local/api?api_key=sk_live_99999&password=pwvalue',
      'token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123',
      'custom=MY_CUSTOM_SECRET_XYZ',
    ].join('\n');

    const redacted = redactPromptText(raw, ['MY_CUSTOM_SECRET_XYZ']);
    expect(redacted).not.toContain('abc123456');
    expect(redacted).not.toContain('my.secret.tokenvalue');
    expect(redacted).not.toContain('hunter2');
    expect(redacted).not.toContain('sk_live_99999');
    expect(redacted).not.toContain('pwvalue');
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(redacted).not.toContain('MY_CUSTOM_SECRET_XYZ');
  });

  it('frames defensive analyst role and builds a redacted run summary', () => {
    expect(BRAIN_SYSTEM_PROMPT.toLowerCase()).toContain('defensive security analyst');
    expect(BRAIN_SYSTEM_PROMPT.toLowerCase()).toContain('owner\'s own web application');
    const summary = buildBrainSummary(sampleReport());
    const serialized = JSON.stringify(summary);
    expect(serialized).not.toContain('supersecretvalue');
    expect(serialized).not.toContain('abc123def456');
    expect(summary.findings).toHaveLength(1);
    expect(summary.findings[0]!.errorSignatures[0]).toContain('database');
    expect(summary.findings[0]!.reflectionContexts).toContain('plain-text');
  });
});

describe('brain provider config, request shaping, and mocked HTTP', () => {
  it('resolves presets and rejects literal apiKey in config files', () => {
    expect(() => parseBrainConfig({ preset: 'openrouter', apiKey: 'sk-nope' })).toThrow();

    const orCfg = resolveBrainConfig({ preset: 'openrouter', model: 'meta-llama/llama-3.3-70b-instruct:free' });
    expect(orCfg.provider).toBe('openai-compatible');
    expect(orCfg.baseUrl).toBe('https://openrouter.ai/api/v1');
    expect(orCfg.requiresApiKey).toBe(true);
    expect(resolveBrainApiKey(orCfg, { OPENROUTER_API_KEY: 'or-key' })).toBe('or-key');

    const nimCfg = resolveBrainConfig({ preset: 'nim', model: 'meta/llama-3.3-70b-instruct' });
    expect(nimCfg.baseUrl).toBe('https://integrate.api.nvidia.com/v1');

    const localCfg = resolveBrainConfig({ preset: 'lmstudio', model: 'local-model' });
    expect(localCfg.requiresApiKey).toBe(false);
    expect(resolveBrainApiKey(localCfg, {})).toBeUndefined();

    const ollamaCfg = resolveBrainConfig({ provider: 'ollama' });
    expect(ollamaCfg.baseUrl).toBe('http://127.0.0.1:11434');
    expect(ollamaCfg.requiresApiKey).toBe(false);
  });

  it('shapes requests and extracts responses across all 4 provider protocols', () => {
    const msgs = [
      { role: 'system' as const, content: 'sys' },
      { role: 'user' as const, content: 'usr' },
    ];

    const openaiReq = buildProviderRequest(
      resolveBrainConfig({ provider: 'openai-compatible', model: 'gpt-4o-mini' }),
      msgs,
      'sk-test',
    );
    expect(openaiReq.url).toBe('https://api.openai.com/v1/chat/completions');
    expect(openaiReq.headers.authorization).toBe('Bearer sk-test');
    expect(openaiReq.body.response_format).toEqual({ type: 'json_object' });
    expect(extractProviderText('openai-compatible', { choices: [{ message: { content: '{"proposals":[]}' } }] })).toBe(
      '{"proposals":[]}',
    );

    const ollamaReq = buildProviderRequest(resolveBrainConfig({ provider: 'ollama', model: 'qwen2.5:7b' }), msgs);
    expect(ollamaReq.url).toBe('http://127.0.0.1:11434/api/chat');
    expect(ollamaReq.body.format).toBe('json');
    expect(ollamaReq.body.stream).toBe(false);
    expect(extractProviderText('ollama', { message: { content: '{"proposals":[]}' } })).toBe('{"proposals":[]}');

    const antReq = buildProviderRequest(
      resolveBrainConfig({ provider: 'anthropic', model: 'claude-3-5-haiku-latest' }),
      msgs,
      'sk-ant-test',
    );
    expect(antReq.url).toBe('https://api.anthropic.com/v1/messages');
    expect(antReq.headers['x-api-key']).toBe('sk-ant-test');
    expect(antReq.body.system).toBe('sys');
    expect(extractProviderText('anthropic', { content: [{ type: 'text', text: '{"proposals":[]}' }] })).toBe(
      '{"proposals":[]}',
    );

    const gemReq = buildProviderRequest(
      resolveBrainConfig({ provider: 'gemini', model: 'gemini-2.0-flash' }),
      msgs,
      'AIza-secret-key',
    );
    expect(gemReq.url).toBe('https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent');
    expect(gemReq.url).not.toContain('AIza-secret-key');
    expect(gemReq.headers['x-goog-api-key']).toBe('AIza-secret-key');
    expect(gemReq.body.generationConfig).toEqual(expect.objectContaining({ responseMimeType: 'application/json' }));
    expect(
      extractProviderText('gemini', {
        candidates: [{ content: { parts: [{ text: '{"proposals":[]}' }] } }],
      }),
    ).toBe('{"proposals":[]}');
  });

  it('redacts API keys in HTTP error responses', async () => {
    const fakeFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response('Invalid key: secret-token-99999', { status: 401 }),
    );
    const cfg = resolveBrainConfig({ preset: 'openai', model: 'gpt-4o-mini' });
    await expect(
      callBrainProvider(cfg, [{ role: 'user', content: 'hi' }], {
        apiKey: 'secret-token-99999',
        fetchImpl: fakeFetch,
      }),
    ).rejects.toThrow(/\[REDACTED\]/);
  });

  it('renders LLM Brain section in markdown only when present', () => {
    const plain = sampleReport();
    expect(renderMarkdownReport(plain)).not.toContain('LLM Brain Follow-Up Analysis');

    plain.brainSummary = {
      enabled: true,
      status: 'completed',
      provider: 'ollama',
      preset: 'ollama',
      model: 'qwen2.5:7b',
      endpoint: 'http://127.0.0.1:11434',
      budget: 30,
      roundsConfigured: 1,
      roundsCompleted: 1,
      proposalsGenerated: 2,
      proposalsApproved: 1,
      proposalsExecuted: 1,
      proposalsDropped: 1,
      malformedRetries: 0,
      findingsProduced: 1,
      budgetExhausted: false,
      records: [
        {
          id: 'brain-r1-p1',
          round: 1,
          method: 'GET',
          path: '/api/items?search=test',
          category: 'sqli',
          expectedVerdict: 'blocked',
          rationale: 'Re-check SQLi comment normalization',
          expectedSignal: 'HTTP 403 block',
          statusCode: 200,
          actualOutcome: 'allowed',
          passed: false,
          failureKind: 'miss',
          severityLevel: 'critical',
          modelGenerated: true,
          request: {
            method: 'GET',
            rawPath: '/api/items?search=test',
            headers: [],
            transport: 'http',
          },
        },
      ],
      dropped: [
        {
          round: 1,
          method: 'GET',
          path: 'https://evil.example/x',
          category: 'ssrf',
          rationale: 'Out of scope test',
          reasonCode: 'out-of-scope',
          reason: 'Cross-origin navigation refused',
        },
      ],
    };

    const md = renderMarkdownReport(plain);
    expect(md).toContain('LLM Brain Follow-Up Analysis (Model-Generated)');
    expect(md).toContain('Re-check SQLi comment normalization');
    expect(md).toContain('out-of-scope');
    expect(md).toContain('qwen2.5:7b');
  });
});

describe('brain connection testing', () => {
  it('detects installed vs missing Ollama models via GET /api/tags', async () => {
    expect(isOllamaModelInstalled('llama3.2', ['llama3.2:latest'])).toBe(true);
    expect(isOllamaModelInstalled('qwen2.5:7b', ['llama3.2:latest'])).toBe(false);

    const fetchOk = vi.fn<typeof fetch>().mockImplementation(async () =>
      new Response(JSON.stringify({ models: [{ name: 'qwen2.5:7b' }, { name: 'mistral:7b' }] }), { status: 200 }),
    );
    const cfg = resolveBrainConfig({ preset: 'ollama', model: 'qwen2.5:7b' });
    const okRes = await testBrainConnection(cfg, { fetchImpl: fetchOk });
    expect(okRes.ok).toBe(true);
    expect(okRes.status).toBe('ok');
    expect(okRes.installedModels).toEqual(['qwen2.5:7b', 'mistral:7b']);
    expect(fetchOk).toHaveBeenCalledWith('http://127.0.0.1:11434/api/tags', expect.objectContaining({ method: 'GET' }));

    const missingCfg = resolveBrainConfig({ preset: 'ollama', model: 'llama3.1:8b' });
    const missingRes = await testBrainConnection(missingCfg, { fetchImpl: fetchOk });
    expect(missingRes.ok).toBe(false);
    expect(missingRes.status).toBe('model-missing');
    expect(missingRes.pullCommand).toBe('ollama pull llama3.1:8b');
  });

  it('distinguishes missing key, auth failure, and unreachable provider without leaking secrets', async () => {
    const cloudCfg = resolveBrainConfig({ preset: 'openrouter', model: 'meta-llama/llama-3.3-70b-instruct:free' });
    const missingKey = await testBrainConnection(cloudCfg, { env: {} });
    expect(missingKey.ok).toBe(false);
    expect(missingKey.status).toBe('auth-error');
    expect(missingKey.apiKeyPresent).toBe(false);

    const fetch401 = vi.fn<typeof fetch>().mockResolvedValue(
      new Response('Bad key sk-or-supersecret123', { status: 401 }),
    );
    const badAuth = await testBrainConnection(cloudCfg, {
      env: { OPENROUTER_API_KEY: 'sk-or-supersecret123' },
      fetchImpl: fetch401,
    });
    expect(badAuth.ok).toBe(false);
    expect(badAuth.status).toBe('auth-error');
    expect(badAuth.message).not.toContain('sk-or-supersecret123');
    expect(badAuth.message).toContain('[REDACTED]');

    const fetchFail = vi.fn<typeof fetch>().mockRejectedValue(new Error('ECONNREFUSED'));
    const unreach = await testBrainConnection(resolveBrainConfig({ preset: 'ollama' }), { fetchImpl: fetchFail });
    expect(unreach.ok).toBe(false);
    expect(unreach.status).toBe('unreachable');
  });

  it('falls back to 1-token completion ping when /models returns 404 and checks Anthropic/Gemini', async () => {
    const fetchOpenAi = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response('not found', { status: 404 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 }));
    const openAiRes = await testBrainConnection(resolveBrainConfig({ preset: 'openai', model: 'gpt-4o-mini' }), {
      env: { OPENAI_API_KEY: 'sk-openai-test' },
      fetchImpl: fetchOpenAi,
    });
    expect(openAiRes.ok).toBe(true);
    expect(fetchOpenAi).toHaveBeenCalledTimes(2);

    const fetchGemini = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ models: [{ name: 'models/gemini-2.0-flash' }] }), { status: 200 }),
    );
    const gemRes = await testBrainConnection(resolveBrainConfig({ preset: 'gemini', model: 'gemini-2.0-flash' }), {
      env: { GEMINI_API_KEY: 'AIza-test-key' },
      fetchImpl: fetchGemini,
    });
    expect(gemRes.ok).toBe(true);
    expect(String(fetchGemini.mock.calls[0]?.[0])).not.toContain('AIza-test-key');

    const fetchAnt = vi.fn<typeof fetch>().mockResolvedValue(new Response('{}', { status: 200 }));
    const antRes = await testBrainConnection(resolveBrainConfig({ preset: 'anthropic', model: 'claude-3-5-haiku-latest' }), {
      env: { ANTHROPIC_API_KEY: 'sk-ant-test' },
      fetchImpl: fetchAnt,
    });
    expect(antRes.ok).toBe(true);
  });
});

