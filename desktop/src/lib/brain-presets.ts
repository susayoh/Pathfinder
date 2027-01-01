export interface BrainPresetOption {
  id: string;
  label: string;
  envHint: string;
  defaultModel: string;
  defaultUrl: string;
  isOllama?: boolean;
  requiresKey: boolean;
}

export const BRAIN_PRESETS: BrainPresetOption[] = [
  { id: 'ollama', label: 'Ollama (Local Native)', envHint: 'No API key required', defaultModel: 'qwen2.5:7b', defaultUrl: 'http://127.0.0.1:11434', isOllama: true, requiresKey: false },
  { id: 'openrouter', label: 'OpenRouter (OpenAI-compatible)', envHint: 'Reads OPENROUTER_API_KEY from env', defaultModel: 'meta-llama/llama-3.3-70b-instruct:free', defaultUrl: 'https://openrouter.ai/api/v1', requiresKey: true },
  { id: 'nim', label: 'NVIDIA NIM (OpenAI-compatible)', envHint: 'Reads NVIDIA_API_KEY from env', defaultModel: 'meta/llama-3.3-70b-instruct', defaultUrl: 'https://integrate.api.nvidia.com/v1', requiresKey: true },
  { id: 'lmstudio', label: 'LM Studio (Local)', envHint: 'No API key required', defaultModel: 'local-model', defaultUrl: 'http://127.0.0.1:1234/v1', requiresKey: false },
  { id: 'llamacpp', label: 'llama.cpp Server (Local)', envHint: 'No API key required', defaultModel: 'local-model', defaultUrl: 'http://127.0.0.1:8081/v1', requiresKey: false },
  { id: 'vllm', label: 'vLLM (OpenAI-compatible)', envHint: 'No API key required on localhost', defaultModel: 'local-model', defaultUrl: 'http://127.0.0.1:8000/v1', requiresKey: false },
  { id: 'openai', label: 'OpenAI', envHint: 'Reads OPENAI_API_KEY from env', defaultModel: 'gpt-4o-mini', defaultUrl: 'https://api.openai.com/v1', requiresKey: true },
  { id: 'anthropic', label: 'Anthropic Messages API', envHint: 'Reads ANTHROPIC_API_KEY from env', defaultModel: 'claude-3-5-haiku-latest', defaultUrl: 'https://api.anthropic.com', requiresKey: true },
  { id: 'gemini', label: 'Google Gemini API', envHint: 'Reads GEMINI_API_KEY from env', defaultModel: 'gemini-2.0-flash', defaultUrl: 'https://generativelanguage.googleapis.com', requiresKey: true },
  { id: 'groq', label: 'Groq', envHint: 'Reads GROQ_API_KEY from env', defaultModel: 'llama-3.3-70b-versatile', defaultUrl: 'https://api.groq.com/openai/v1', requiresKey: true },
  { id: 'together', label: 'Together AI', envHint: 'Reads TOGETHER_API_KEY from env', defaultModel: 'meta-llama/Llama-3.3-70B-Instruct-Turbo', defaultUrl: 'https://api.together.xyz/v1', requiresKey: true },
  { id: 'deepseek', label: 'DeepSeek', envHint: 'Reads DEEPSEEK_API_KEY from env', defaultModel: 'deepseek-chat', defaultUrl: 'https://api.deepseek.com/v1', requiresKey: true },
  { id: 'mistral', label: 'Mistral', envHint: 'Reads MISTRAL_API_KEY from env', defaultModel: 'mistral-small-latest', defaultUrl: 'https://api.mistral.ai/v1', requiresKey: true },
  { id: 'xai', label: 'xAI (Grok)', envHint: 'Reads XAI_API_KEY from env', defaultModel: 'grok-2-latest', defaultUrl: 'https://api.x.ai/v1', requiresKey: true },
  { id: 'openai-compatible', label: 'Custom OpenAI-compatible', envHint: 'Reads PATHFINDER_BRAIN_API_KEY if non-local', defaultModel: '', defaultUrl: '', requiresKey: false },
];

export function findBrainPreset(id: string): BrainPresetOption {
  return BRAIN_PRESETS.find((p) => p.id === id) ?? BRAIN_PRESETS[0]!;
}
