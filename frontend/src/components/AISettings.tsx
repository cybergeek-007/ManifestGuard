import { useState, useEffect, useRef } from 'react';
import { request } from '../transport';

// ── Types ────────────────────────────────────────────────────
export interface AIConfig {
  provider: string;
  apiKey: string;
  model: string;
  baseUrl: string;
  accountId?: string;
}

interface AIProvider {
  id: string;
  name: string;
  icon: string;
  keyPlaceholder: string;
  docsUrl: string;
  needsAccountId?: boolean;
}

// ── Provider presets ─────────────────────────────────────────
const PROVIDERS: AIProvider[] = [
  {
    id: 'groq', name: 'Groq', icon: '⚡',
    keyPlaceholder: 'gsk_...', docsUrl: 'https://console.groq.com/keys',
  },
  {
    id: 'gemini', name: 'Google Gemini', icon: '💎',
    keyPlaceholder: 'AIza...', docsUrl: 'https://aistudio.google.com/apikey',
  },
  {
    id: 'openai', name: 'OpenAI', icon: '🤖',
    keyPlaceholder: 'sk-...', docsUrl: 'https://platform.openai.com/api-keys',
  },
  {
    id: 'openrouter', name: 'OpenRouter', icon: '🔀',
    keyPlaceholder: 'sk-or-...', docsUrl: 'https://openrouter.ai/keys',
  },
  {
    id: 'together', name: 'Together AI', icon: '🤝',
    keyPlaceholder: 'API key', docsUrl: 'https://api.together.ai/settings/api-keys',
  },
  {
    id: 'mistral', name: 'Mistral AI', icon: '🌊',
    keyPlaceholder: 'API key', docsUrl: 'https://console.mistral.ai/api-keys',
  },
  {
    id: 'deepseek', name: 'DeepSeek', icon: '🔍',
    keyPlaceholder: 'sk-...', docsUrl: 'https://platform.deepseek.com/api_keys',
  },
  {
    id: 'huggingface', name: 'Hugging Face', icon: '🤗',
    keyPlaceholder: 'hf_...', docsUrl: 'https://huggingface.co/settings/tokens',
  },
  {
    id: 'xai', name: 'xAI (Grok)', icon: '𝕏',
    keyPlaceholder: 'xai-...', docsUrl: 'https://console.x.ai',
  },
  {
    id: 'cerebras', name: 'Cerebras', icon: '🧠',
    keyPlaceholder: 'API key', docsUrl: 'https://cloud.cerebras.ai',
  },
  {
    id: 'sambanova', name: 'SambaNova', icon: '🚀',
    keyPlaceholder: 'API key', docsUrl: 'https://cloud.sambanova.ai',
  },
  {
    id: 'cloudflare', name: 'Cloudflare Workers AI', icon: '☁️',
    keyPlaceholder: 'API token', docsUrl: 'https://dash.cloudflare.com/profile/api-tokens',
    needsAccountId: true,
  },
  {
    id: 'custom', name: 'Custom Provider', icon: '🔧',
    keyPlaceholder: 'Your API key', docsUrl: '',
  },
];

const STORAGE_KEY = 'mg-ai-config';

// ── Public helpers ───────────────────────────────────────────
export function getAIConfig(): AIConfig | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const config = JSON.parse(raw) as AIConfig;
    if (!config.apiKey) return null;
    return config;
  } catch { return null; }
}

export function getAIHeaders(): Record<string, string> {
  const config = getAIConfig();
  if (!config || !config.apiKey) return {};
  const headers: Record<string, string> = {
    'X-AI-Provider': config.provider,
    'X-AI-Api-Key': config.apiKey,
    'X-AI-Model': config.model,
    'X-AI-Base-Url': config.baseUrl,
  };
  if (config.accountId) headers['X-AI-Account-Id'] = config.accountId;
  return headers;
}

// ── Component ────────────────────────────────────────────────
interface Props {
  isOpen: boolean;
  onClose: () => void;
}

export default function AISettings({ isOpen, onClose }: Props) {
  const [selectedProvider, setSelectedProvider] = useState('groq');
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [accountId, setAccountId] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const [modelResult, setModelResult] = useState<{ models: string[]; message: string } | null>(null);
  const [defaults, setDefaults] = useState<Record<string, string>>({});
  const [pending, setPending] = useState<'models' | 'test' | null>(null);
  const [saved, setSaved] = useState(false);
  const activeRequest = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const config = getAIConfig();
    setSelectedProvider(config?.provider || 'groq');
    setApiKey(config?.apiKey || '');
    setModel(config?.model || '');
    setBaseUrl(config?.baseUrl || '');
    setAccountId(config?.accountId || '');
    setSaved(Boolean(config));
    setShowKey(false);
    setTestResult(null);
    setModelResult(null);
    setPending(null);

    const controller = new AbortController();
    request<{ id: string; defaultModel: string }[]>('/settings/ai/providers', { signal: controller.signal })
      .then(presets => setDefaults(Object.fromEntries(presets.map(p => [p.id, p.defaultModel]))))
      .catch(() => { /* Catalog lookup and manual IDs remain available. */ });
    return () => {
      controller.abort();
      activeRequest.current?.abort();
      activeRequest.current = null;
    };
  }, [isOpen]);

  const provider = PROVIDERS.find(p => p.id === selectedProvider) || PROVIDERS[0];
  const defaultModel = defaults[selectedProvider];
  const connectionReady = Boolean(apiKey.trim())
    && (!provider.needsAccountId || /^[a-f0-9]{32}$/i.test(accountId.trim()))
    && (selectedProvider !== 'custom' || Boolean(baseUrl.trim()));
  const modelReady = connectionReady && (selectedProvider !== 'custom' || Boolean(model.trim()));

  function resetResults(connectionChanged: boolean) {
    activeRequest.current?.abort();
    activeRequest.current = null;
    setPending(null);
    setTestResult(null);
    setSaved(false);
    if (connectionChanged) setModelResult(null);
  }

  function handleProviderSelect(id: string) {
    if (id === selectedProvider) return;
    resetResults(true);
    setSelectedProvider(id);
    setApiKey('');
    setShowKey(false);
    setModel('');
    setBaseUrl('');
    setAccountId('');
  }

  function currentForm(): AIConfig {
    return {
      provider: selectedProvider,
      apiKey: apiKey.trim(),
      model: model.trim(),
      baseUrl: baseUrl.trim(),
      accountId: provider.needsAccountId ? accountId.trim() : undefined,
    };
  }

  function handleSave() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(currentForm()));
    setSaved(true);
  }

  function handleClear() {
    localStorage.removeItem(STORAGE_KEY);
    resetResults(true);
    setApiKey('');
    setShowKey(false);
    setModel('');
    setBaseUrl('');
    setAccountId('');
  }

  async function handleProviderRequest(action: 'models' | 'test') {
    const controller = new AbortController();
    activeRequest.current = controller;
    setPending(action);
    if (action === 'test') setTestResult(null);
    if (action === 'models') setModelResult(null);
    const options = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(currentForm()),
      signal: controller.signal,
    };
    try {
      if (action === 'models') {
        const result = await request<{ models: string[]; message: string }>('/settings/ai/models', options);
        if (!controller.signal.aborted) setModelResult(result);
      } else {
        const result = await request<{ success: boolean; message: string }>('/settings/ai/test', options);
        if (!controller.signal.aborted) setTestResult(result);
      }
    } catch (error) {
      if (controller.signal.aborted) return;
      const message = error instanceof Error ? error.message : 'Could not reach the backend server.';
      if (action === 'models') setModelResult({ models: [], message });
      else setTestResult({ success: false, message });
    } finally {
      if (activeRequest.current === controller) {
        activeRequest.current = null;
        setPending(null);
      }
    }
  }

  if (!isOpen) return null;

  const currentConfig = getAIConfig();
  const activeModel = currentConfig && (currentConfig.model || defaults[currentConfig.provider] || 'default model');
  const providerName = PROVIDERS.find(p => p.id === currentConfig?.provider)?.name || currentConfig?.provider;
  const statusText = currentConfig ? 'Using ' + providerName + ' (' + activeModel + ')' : 'No AI provider configured';

  return (
    <div className="ai-settings-overlay" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="ai-settings-modal" role="dialog" aria-modal="true" aria-label="AI Provider Settings">
        {/* Header */}
        <div className="ai-settings-header">
          <div>
            <h2>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{ verticalAlign: 'middle', marginRight: 8 }}>
                <circle cx="12" cy="12" r="3" /><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" />
              </svg>
              AI Provider Settings
            </h2>
            <p className="ai-status">{statusText}</p>
          </div>
          <button className="ai-close-btn" onClick={onClose} aria-label="Close settings">&times;</button>
        </div>

        {/* Provider Grid */}
        <div className="ai-provider-grid">
          {PROVIDERS.map(p => (
            <button
              key={p.id}
              className={`ai-provider-card${selectedProvider === p.id ? ' selected' : ''}`}
              onClick={() => handleProviderSelect(p.id)}
              aria-pressed={selectedProvider === p.id}
            >
              <span className="provider-icon">{p.icon}</span>
              <span className="provider-name">{p.name}</span>

            </button>
          ))}
        </div>

        {/* Form */}
        <div className="ai-settings-form">
          {/* API Key */}
          <div className="ai-field-label">
            <label htmlFor="ai-provider-key">API Key</label>
            {provider.docsUrl && (
              <a href={provider.docsUrl} target="_blank" rel="noopener noreferrer" className="ai-docs-link">
                Get your API key →
              </a>
            )}
          </div>
          <div className="ai-key-input-wrapper">
            <input
              id="ai-provider-key"
              type={showKey ? 'text' : 'password'}
              value={apiKey}
              onChange={e => { setApiKey(e.target.value); resetResults(true); }}
              placeholder={provider.keyPlaceholder}
              className="ai-input"
              autoComplete="off"
              spellCheck={false}
            />
            <button
              type="button"
              className="ai-key-toggle"
              onClick={() => setShowKey(!showKey)}
              aria-label={showKey ? 'Hide API key' : 'Show API key'}
            >
              {showKey ? '🙈' : '👁️'}
            </button>
          </div>

          {selectedProvider === 'custom' && (
            <>
              <label className="ai-field-label" htmlFor="ai-provider-base">Backend-approved base URL</label>
              <input
                id="ai-provider-base"
                type="url"
                value={baseUrl}
                onChange={e => { setBaseUrl(e.target.value); resetResults(true); }}
                placeholder="https://your-api.com/v1"
                className="ai-input"
              />
            </>
          )}

          {provider.needsAccountId && (
            <>
              <label className="ai-field-label" htmlFor="ai-provider-account">Cloudflare Account ID</label>
              <input
                id="ai-provider-account"
                type="text"
                value={accountId}
                onChange={e => { setAccountId(e.target.value); resetResults(true); }}
                placeholder="32-character account ID"
                className="ai-input"
              />
            </>
          )}

          <label className="ai-field-label" htmlFor="ai-provider-model">Model ID</label>
          <div className="ai-model-controls">
            <input
              id="ai-provider-model"
              value={model}
              placeholder={defaultModel || 'Enter a model ID'}
              onChange={e => { setModel(e.target.value); resetResults(false); }}
              className="ai-input"
              spellCheck={false}
            />
            <button
              type="button"
              className="ai-btn ai-btn-test"
              onClick={() => handleProviderRequest('models')}
              disabled={!connectionReady || pending !== null}
            >
              {pending === 'models' ? 'Loading…' : 'Load models'}
            </button>
          </div>
          {modelResult && (
            <>
              {modelResult.models.length > 0 && (
                <select
                  className="ai-input ai-select"
                  aria-label="Models returned by the provider"
                  value={modelResult.models.includes(model) ? model : ''}
                  onChange={e => { setModel(e.target.value); resetResults(false); }}
                >
                  <option value="" disabled>Choose from {modelResult.models.length} models</option>
                  {modelResult.models.map(id => <option key={id} value={id}>{id}</option>)}
                </select>
              )}
              <p className="ai-model-message" role="status">{modelResult.message}</p>
            </>
          )}

          {/* Test Result */}
          {testResult && (
            <div role="status" className={`ai-test-result ${testResult.success ? 'success' : 'error'}`}>
              {testResult.success ? '✅' : '❌'} {testResult.message}
            </div>
          )}
        </div>

        {/* Actions */}
        <div className="ai-settings-actions">
          <button
            className="ai-btn ai-btn-test"
            onClick={() => handleProviderRequest('test')}
            disabled={!modelReady || pending !== null}
          >
            {pending === 'test' ? (
              <><span className="ai-spinner" /> Testing...</>
            ) : (
              '🔌 Test Connection'
            )}
          </button>
          <div className="ai-actions-right">
            <button className="ai-btn ai-btn-clear" onClick={handleClear}>
              Clear
            </button>
            <button
              className="ai-btn ai-btn-save"
              onClick={handleSave}
              disabled={!modelReady}
            >
              {saved ? '✓ Saved' : 'Save'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
