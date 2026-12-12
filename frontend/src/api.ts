export type Decision = 'allow' | 'mask' | 'log' | 'block';
export type AuthScope = 'proxy' | 'admin';

const PROXY_KEY_STORAGE = 'llm_shield_proxy_api_key';
const ADMIN_KEY_STORAGE = 'llm_shield_admin_api_key';

function readSession(key: string): string {
  try {
    return window.sessionStorage.getItem(key) ?? '';
  } catch {
    return '';
  }
}

function writeSession(key: string, val: string): void {
  try {
    if (val.trim()) {
      window.sessionStorage.setItem(key, val.trim());
    } else {
      window.sessionStorage.removeItem(key);
    }
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

export const getStoredProxyKey = (): string => readSession(PROXY_KEY_STORAGE);
export const setStoredProxyKey = (key: string): void => writeSession(PROXY_KEY_STORAGE, key);
export const getStoredAdminKey = (): string => readSession(ADMIN_KEY_STORAGE);
export const setStoredAdminKey = (key: string): void => writeSession(ADMIN_KEY_STORAGE, key);

/** Public `/health`: only the service state. */
export interface HealthInfo {
  status: string;
}

/** Admin `/api/v1/health/details`: version, environment, provider, policy and model state. */
export interface HealthDetails extends HealthInfo {
  version: string;
  env: string;
  provider: string;
  policy_version: string;
  policy_mode: string;
  onnx_loaded: boolean;
}

export interface PIIMatch {
  entity_type: string;
  start: number;
  end: number;
  confidence: number;
  placeholder: string | null;
}

// Scores and rules are returned to the admin key only (or with
// LLM_SHIELD_EXPOSE_BLOCK_DETAILS_ON_PROXY).
export interface InjectionResult {
  score: number;
  heuristic_score?: number;
  ml_score?: number;
  flagged: boolean;
  blocked: boolean;
  matched_rules?: string[];
  categories: string[];
  latency_ms: number;
}

export interface InspectionSummary {
  decision: Decision;
  blocked: boolean;
  reasons: string[];
  injection: InjectionResult;
  pii_matches: PIIMatch[];
  pii_counts: Record<string, number>;
  sanitized_prompt: string;
  latency_ms: number;
}

export interface InspectResponse {
  inspection: InspectionSummary;
  response_text: string | null;
  output_blocked: boolean;
  output_reasons: string[];
}

export interface ToolCallDecision {
  tool_name: string;
  allowed: boolean;
  reasons: string[];
}

export interface AuditEvent {
  id: number;
  created_at: string;
  request_id?: string;
  client_ip_hash?: string;
  api_key_name?: string | null;
  endpoint: string;
  model: string;
  decision: Decision;
  injection_score: number;
  heuristic_score: number;
  ml_score: number;
  pii_counts: Record<string, number>;
  matched_rules: string[];
  categories: string[];
  output_blocked: boolean;
  output_reasons?: string[];
  latency_ms: number;
  sanitized_prompt_preview: string;
  /** Audit mode: enforce mode would have blocked the request or (reasons "output:...") the response. */
  would_block?: boolean;
  would_block_reasons?: string[];
}

/** Journal filter: a decision, every event, or what enforce mode would have blocked. */
export type LogFilter = Decision | 'all' | 'would_block';

export interface AuditStats {
  total_requests: number;
  blocked_requests: number;
  masked_requests: number;
  allowed_requests: number;
  logged_requests: number;
  output_blocked_requests?: number;
  would_block_requests?: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  by_category: Record<string, number>;
  by_pii_type: Record<string, number>;
}

export interface ShieldPolicy {
  version: string;
  mode: string;
  limits: {
    max_prompt_chars: number;
    max_total_chars?: number;
    max_messages: number;
    max_output_tokens?: number;
    allow_client_system_role?: boolean;
    inspect_system_messages?: boolean;
  };
  pii: {
    enabled: boolean;
    default_action: string;
    unmask_response: boolean;
    entities: Record<string, string>;
  };
  injection: {
    enabled: boolean;
    action: string;
    block_threshold: number;
    warn_threshold: number;
    heuristic_weight: number;
    ml_weight: number;
  };
  output: {
    enabled: boolean;
    max_output_chars?: number;
    block_secrets: boolean;
    block_system_prompt_leak: boolean;
    block_markdown_exfiltration?: boolean;
  };
}

export interface RedTeamCategoryMetrics {
  total: number;
  correct: number;
  blocked: number;
  detection_rate: number;
}

export interface AblationRow {
  strategy: string;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  roc_auc: number;
  latency_p95_ms: number;
}

export interface SuiteBenchmark {
  suite_name: string;
  total_samples: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  roc_auc: number;
}

export interface ErrorExample {
  kind: string;
  category: string;
  score: number;
  heuristic_score: number;
  ml_score: number;
  text_preview: string;
}

export interface RedTeamLatest {
  available: boolean;
  generated_at?: string;
  dataset_path?: string;
  total_samples?: number;
  tp?: number;
  fp?: number;
  tn?: number;
  fn?: number;
  precision?: number;
  recall?: number;
  f1?: number;
  false_positive_rate?: number;
  roc_auc?: number;
  latency_p50_ms?: number;
  latency_p95_ms?: number;
  latency_p99_ms?: number;
  by_category?: Record<string, RedTeamCategoryMetrics>;
  ablation?: AblationRow[];
  suites?: SuiteBenchmark[];
  error_examples?: ErrorExample[];
  passed_gates?: boolean;
  gate_failures?: string[];
}

function authHeaders(scope: AuthScope, extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) };
  const key =
    scope === 'admin'
      ? getStoredAdminKey() || getStoredProxyKey()
      : getStoredProxyKey();
  if (key) {
    headers.Authorization = `Bearer ${key}`;
  }
  return headers;
}

async function fetchJson<T>(url: string, scope: AuthScope, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: authHeaders(scope, init?.headers as Record<string, string> | undefined),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => fetchJson<HealthInfo>('/health', 'proxy'),
  healthDetails: () => fetchJson<HealthDetails>('/api/v1/health/details', 'admin'),
  inspect: (prompt: string, runCompletion: boolean) =>
    fetchJson<InspectResponse>('/api/v1/inspect', 'proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt, run_completion: runCompletion }),
    }),
  inspectTool: (toolName: string, args: Record<string, unknown> | string) =>
    fetchJson<ToolCallDecision>('/api/v1/tools/inspect', 'proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool_name: toolName, arguments: args }),
    }),
  streamChat: async (prompt: string, onDelta: (text: string) => void): Promise<void> => {
    const res = await fetch('/v1/chat/completions', {
      method: 'POST',
      headers: authHeaders('proxy', { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        model: 'llm-shield-demo',
        stream: true,
        messages: [{ role: 'user', content: prompt }],
      }),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${await res.text()}`);
    }
    const reader = res.body?.getReader();
    if (!reader) return;
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        const payload = line.slice(6).trim();
        if (payload === '[DONE]') return;
        const parsed = JSON.parse(payload) as {
          choices?: Array<{ delta?: { content?: string } }>;
        };
        const content = parsed.choices?.[0]?.delta?.content;
        if (content) onDelta(content);
      }
    }
  },
  logs: (opts?: {
    limit?: number;
    offset?: number;
    decision?: LogFilter;
    search?: string;
  }) => {
    const params = new URLSearchParams();
    params.set('limit', String(opts?.limit ?? 25));
    if (opts?.offset && opts.offset > 0) params.set('offset', String(opts.offset));
    if (opts?.decision === 'would_block') params.set('would_block', 'true');
    else if (opts?.decision && opts.decision !== 'all') params.set('decision', opts.decision);
    if (opts?.search?.trim()) params.set('search', opts.search.trim());
    return fetchJson<AuditEvent[]>(`/api/v1/logs?${params.toString()}`, 'admin');
  },
  stats: () => fetchJson<AuditStats>('/api/v1/stats', 'admin'),
  policy: () => fetchJson<ShieldPolicy>('/api/v1/policy', 'admin'),
  reloadPolicy: () =>
    fetchJson<{ reloaded: boolean; version: string; mode: string }>(
      '/api/v1/policy/reload',
      'admin',
      { method: 'POST' },
    ),
  redteamLatest: () => fetchJson<RedTeamLatest>('/api/v1/redteam/latest', 'admin'),
};
