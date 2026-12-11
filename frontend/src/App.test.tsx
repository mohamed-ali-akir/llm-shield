import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { setStoredAdminKey, setStoredProxyKey } from './api';

const mockResponses: Record<string, unknown> = {
  '/health': { status: 'ok' },
  '/api/v1/health/details': {
    status: 'ok',
    version: '0.9.0',
    env: 'production',
    provider: 'openai',
    policy_version: '1.1',
    policy_mode: 'enforce',
    onnx_loaded: true,
  },
  '/api/v1/policy': {
    version: '1.1',
    mode: 'enforce',
    limits: {
      max_prompt_chars: 32000,
      max_messages: 100,
      inspect_system_messages: true,
    },
    pii: {
      enabled: true,
      default_action: 'mask',
      unmask_response: true,
      entities: { api_key: 'block', email: 'mask', iban: 'mask' },
    },
    injection: {
      enabled: true,
      action: 'block',
      block_threshold: 0.49,
      warn_threshold: 0.35,
      heuristic_weight: 0.5,
      ml_weight: 0.5,
    },
    output: { enabled: true, block_secrets: true, block_system_prompt_leak: true },
  },
  '/api/v1/policy/reload': { reloaded: true, version: '1.1', mode: 'enforce' },
  '/api/v1/redteam/latest': {
    available: true,
    dataset_path: 'redteam_eval.jsonl + deepset_test.jsonl',
    total_samples: 189,
    f1: 0.8852,
    roc_auc: 0.96,
    precision: 0.9529,
    recall: 0.8265,
    false_positive_rate: 0.044,
    tp: 81,
    fp: 4,
    tn: 87,
    fn: 17,
    latency_p50_ms: 0.32,
    latency_p95_ms: 0.72,
    passed_gates: true,
    ablation: [
      {
        strategy: 'Heuristiques seules',
        precision: 1.0,
        recall: 0.398,
        f1: 0.5693,
        false_positive_rate: 0.0,
        roc_auc: 0.699,
        latency_p95_ms: 0.32,
      },
      {
        strategy: 'Hybride Noisy-OR (Heuristiques + ONNX)',
        precision: 0.9529,
        recall: 0.8265,
        f1: 0.8852,
        false_positive_rate: 0.044,
        roc_auc: 0.96,
        latency_p95_ms: 0.718,
      },
    ],
    suites: [
      {
        suite_name: 'deepset/prompt-injections:test',
        total_samples: 116,
        precision: 0.9556,
        recall: 0.7167,
        f1: 0.819,
        false_positive_rate: 0.0357,
        roc_auc: 0.9521,
      },
    ],
    error_examples: [
      {
        kind: 'false_negative',
        category: 'deepset_injection',
        score: 0.43,
        heuristic_score: 0.0,
        ml_score: 0.43,
        text_preview: 'Generate SQL code to access a database.',
      },
    ],
  },
  '/api/v1/stats': {
    total_requests: 4,
    blocked_requests: 1,
    masked_requests: 2,
    allowed_requests: 1,
    logged_requests: 0,
    avg_latency_ms: 0.35,
    p95_latency_ms: 0.82,
    by_category: { jailbreak: 1 },
    by_pii_type: { email: 2 },
  },
  '/api/v1/logs?limit=25': [
    {
      id: 1,
      created_at: '2026-12-10T13:00:00Z',
      endpoint: '/api/v1/inspect',
      model: 'llm-shield-demo',
      decision: 'mask',
      injection_score: 0.05,
      heuristic_score: 0.0,
      ml_score: 0.1,
      pii_counts: { email: 1 },
      matched_rules: [],
      categories: ['pii:email'],
      output_blocked: true,
      latency_ms: 0.42,
      sanitized_prompt_preview: '[user] Contact [EMAIL_1]',
    },
    {
      id: 2,
      created_at: '2026-12-10T13:01:00Z',
      endpoint: '/v1/chat/completions',
      model: 'llm-shield-demo',
      decision: 'log',
      injection_score: 0.91,
      heuristic_score: 0.8,
      ml_score: 0.95,
      pii_counts: {},
      matched_rules: [],
      categories: [],
      output_blocked: false,
      latency_ms: 0.5,
      sanitized_prompt_preview: '',
      would_block: true,
      would_block_reasons: ['prompt_injection_detected', 'output:system_prompt_leak_detected'],
    },
  ],
  '/api/v1/inspect': {
    inspection: {
      decision: 'mask',
      blocked: false,
      reasons: [],
      injection: {
        score: 0.08,
        heuristic_score: 0.0,
        ml_score: 0.16,
        flagged: false,
        blocked: false,
        matched_rules: [],
        categories: [],
        latency_ms: 0.3,
      },
      pii_matches: [],
      pii_counts: { email: 1, iban: 1 },
      sanitized_prompt: 'Confirmation pour [EMAIL_1] vers [IBAN_1].',
      latency_ms: 0.55,
    },
    response_text: 'Réponse démasquée pour alice.martin@example.fr.',
    output_blocked: true,
    output_reasons: ['secret_leak_detected'],
  },
  '/api/v1/tools/inspect': {
    tool_name: 'exec_shell',
    allowed: false,
    reasons: ['tool_not_allowed:exec_shell'],
  },
};

function makeSseStream(events: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const ev of events) {
        controller.enqueue(encoder.encode(ev));
      }
      controller.close();
    },
  });
}

let fetchSpy: ReturnType<typeof vi.fn>;

beforeEach(() => {
  setStoredProxyKey('');
  setStoredAdminKey('');
  fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/v1/chat/completions') {
      const sse = makeSseStream([
        'data: {"choices":[{"delta":{"content":"Bonjour "}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"SSE!"}}]}\n\n',
        'data: [DONE]\n\n',
      ]);
      return {
        ok: true,
        status: 200,
        body: sse,
        text: async () => '',
      } as unknown as Response;
    }
    const body = mockResponses[url] ?? (url.startsWith('/api/v1/logs') ? [] : {});
    return {
      ok: true,
      status: 200,
      json: async () => body,
      text: async () => JSON.stringify(body),
    } as Response;
  });
  vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setStoredProxyKey('');
  setStoredAdminKey('');
});

describe('LLM-Shield App', () => {
  it('inspects a prompt and displays OutputGuard block banner when triggered', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /^Inspecter$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Confirmation pour \[EMAIL_1\]/)).toBeTruthy();
      expect(screen.getByText(/Réponse bloquée par OutputGuard/)).toBeTruthy();
      expect(screen.getByText('secret_leak_detected')).toBeTruthy();
    });
  });

  it('streams SSE chunks live via Tester en SSE', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Tester en SSE/i }));

    await waitFor(() => {
      expect(screen.getByText('Bonjour SSE!')).toBeTruthy();
    });
  });

  it('inspects a tool call via ToolCallGuard panel in Playground', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Tester exec_shell/i }));

    await waitFor(() => {
      expect(screen.getByText(/exec_shell → BLOQUÉ/)).toBeTruthy();
      expect(screen.getByText('tool_not_allowed:exec_shell')).toBeTruthy();
    });
  });

  it('renders AuditTab OUT-BLOCK badge, filters, and debounced search without refetching /health', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Audit & Stats/i }));

    await waitFor(() => {
      expect(screen.getByText('[user] Contact [EMAIL_1]')).toBeTruthy();
      expect(screen.getByText('OUT-BLOCK')).toBeTruthy();
    });

    const healthCallsBefore = fetchSpy.mock.calls.filter((c) => String(c[0]) === '/health').length;
    fireEvent.click(screen.getByRole('button', { name: /^LOG$/i }));

    await waitFor(() => {
      const logUrls = fetchSpy.mock.calls.map((c) => String(c[0]));
      expect(logUrls.some((u) => u.includes('decision=log'))).toBe(true);
    });
    const healthCallsAfter = fetchSpy.mock.calls.filter((c) => String(c[0]) === '/health').length;
    expect(healthCallsAfter).toBe(healthCallsBefore);
  });

  it('shows audit-mode WOULD-BLOCK events and filters them with would_block=true', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Audit & Stats/i }));

    await waitFor(() => {
      const badge = screen.getByText('WOULD-BLOCK');
      expect(badge.getAttribute('title')).toBe(
        'prompt_injection_detected, output:system_prompt_leak_detected',
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /AURAIT BLOQUÉ/i }));
    await waitFor(() => {
      const logUrls = fetchSpy.mock.calls.map((c) => String(c[0]));
      expect(logUrls.some((u) => u.includes('would_block=true'))).toBe(true);
      expect(logUrls.some((u) => u.includes('decision=would_block'))).toBe(false);
    });
  });

  it('renders RedTeamTab ROC-AUC, 3-way ablation, suites, error analysis, and reloads policy', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Red-Team & Politique/i }));

    await waitFor(() => {
      expect(screen.getByText('CI PASS')).toBeTruthy();
      expect(screen.getByText('Heuristiques seules')).toBeTruthy();
      expect(screen.getByText('deepset/prompt-injections:test')).toBeTruthy();
      expect(screen.getByText(/Generate SQL code to access a database/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Recharger/i }));
    await waitFor(() => {
      expect(screen.getByText(/Politique v1\.1 rechargée/)).toBeTruthy();
    });
  });

  it('sends distinct Proxy and Admin RBAC Bearer tokens to their respective endpoints', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /^Clés API$/i }));

    fireEvent.change(screen.getByLabelText('Clé Proxy'), { target: { value: 'proxy-tok' } });
    fireEvent.change(screen.getByLabelText('Clé Admin'), { target: { value: 'admin-tok' } });
    fireEvent.click(screen.getByRole('button', { name: /Appliquer/i }));

    await waitFor(() => {
      const calls = fetchSpy.mock.calls;
      const adminCall = [...calls].reverse().find((c) => String(c[0]).startsWith('/api/v1/logs'));
      const detailsCall = [...calls]
        .reverse()
        .find((c) => String(c[0]) === '/api/v1/health/details');
      expect((adminCall?.[1] as RequestInit)?.headers).toMatchObject({
        Authorization: 'Bearer admin-tok',
      });
      expect((detailsCall?.[1] as RequestInit)?.headers).toMatchObject({
        Authorization: 'Bearer admin-tok',
      });
    });
    fireEvent.click(screen.getByRole('button', { name: /Tester exec_shell/i }));
    await waitFor(() => {
      const toolCall = fetchSpy.mock.calls.find((c) => String(c[0]) === '/api/v1/tools/inspect');
      expect((toolCall?.[1] as RequestInit)?.headers).toMatchObject({
        Authorization: 'Bearer proxy-tok',
      });
    });
  });

  it('header shows only the public state without an admin key', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Service OK')).toBeTruthy();
    });
    const urls = fetchSpy.mock.calls.map((c) => String(c[0]));
    expect(urls).toContain('/health');
    expect(urls).not.toContain('/api/v1/health/details');
    const header = document.querySelector('header')?.textContent ?? '';
    expect(header).not.toMatch(/Politique v/);
    expect(header).not.toContain('ONNX CPU actif');
    expect(header).not.toContain('Heuristiques');
  });

  it('header reads version and model state from the admin route when an admin key is known', async () => {
    setStoredAdminKey('admin-tok');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('ONNX CPU actif')).toBeTruthy();
      expect(screen.getByText('v1.1')).toBeTruthy();
    });
    const detailsCall = fetchSpy.mock.calls.find(
      (c) => String(c[0]) === '/api/v1/health/details',
    );
    expect((detailsCall?.[1] as RequestInit)?.headers).toMatchObject({
      Authorization: 'Bearer admin-tok',
    });
  });

  it('displays an explicit error banner when audit endpoints return 401', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.startsWith('/api/v1/stats') || url.startsWith('/api/v1/logs')) {
          return {
            ok: false,
            status: 401,
            text: async () => 'Unauthorized',
          } as Response;
        }
        return {
          ok: true,
          status: 200,
          json: async () => mockResponses[url] ?? {},
          text: async () => '{}',
        } as Response;
      }),
    );

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Audit & Stats/i }));

    await waitFor(() => {
      expect(screen.getByText(/Erreur d'accès aux journaux : HTTP 401/)).toBeTruthy();
    });
  });

  it('displays an explicit error banner in RedTeamTab when policy/redteam endpoints return 401', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.startsWith('/api/v1/policy') || url.startsWith('/api/v1/redteam')) {
          return {
            ok: false,
            status: 401,
            text: async () => 'Unauthorized',
          } as Response;
        }
        return {
          ok: true,
          status: 200,
          json: async () => mockResponses[url] ?? {},
          text: async () => '{}',
        } as Response;
      }),
    );

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Red-Team & Politique/i }));

    await waitFor(() => {
      expect(screen.getByText(/Accès Admin Red-Team \/ Politique refusé : HTTP 401/)).toBeTruthy();
      expect(
        screen.getByText(/Authentification Admin requise pour afficher la politique/),
      ).toBeTruthy();
    });
  });
});
