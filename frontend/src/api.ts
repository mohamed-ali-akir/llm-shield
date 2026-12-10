export type Decision = 'allow' | 'mask' | 'log' | 'block';

export interface HealthInfo {
  status: string;
  version: string;
  provider: string;
  onnx_loaded: boolean;
  policy_version: string;
}

export interface PIIMatch {
  entity_type: string;
  start: number;
  end: number;
  confidence: number;
  placeholder: string | null;
}

export interface InjectionResult {
  score: number;
  heuristic_score: number;
  ml_score: number;
  flagged: boolean;
  blocked: boolean;
  matched_rules: string[];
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

export interface AuditEvent {
  id: number;
  created_at: string;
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
  latency_ms: number;
  sanitized_prompt_preview: string;
}

export interface AuditStats {
  total_requests: number;
  blocked_requests: number;
  masked_requests: number;
  allowed_requests: number;
  logged_requests: number;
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
    max_messages: number;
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
    block_secrets: boolean;
    block_system_prompt_leak: boolean;
  };
}

export interface RedTeamCategoryMetrics {
  total: number;
  correct: number;
  blocked: number;
  detection_rate: number;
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
  latency_p50_ms?: number;
  latency_p95_ms?: number;
  latency_p99_ms?: number;
  by_category?: Record<string, RedTeamCategoryMetrics>;
  passed_gates?: boolean;
  gate_failures?: string[];
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => fetchJson<HealthInfo>('/health'),
  inspect: (prompt: string, runCompletion: boolean) =>
    fetchJson<InspectResponse>('/api/v1/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt, run_completion: runCompletion }),
    }),
  logs: (decision?: Decision | 'all') =>
    fetchJson<AuditEvent[]>(
      decision && decision !== 'all' ? `/api/v1/logs?limit=50&decision=${decision}` : '/api/v1/logs?limit=50',
    ),
  stats: () => fetchJson<AuditStats>('/api/v1/stats'),
  policy: () => fetchJson<ShieldPolicy>('/api/v1/policy'),
  redteamLatest: () => fetchJson<RedTeamLatest>('/api/v1/redteam/latest'),
};
