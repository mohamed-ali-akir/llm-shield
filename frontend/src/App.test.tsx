import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { setStoredApiKey } from './api';

const mockResponses: Record<string, unknown> = {
  '/health': {
    status: 'ok',
    version: '0.2.0',
    provider: 'mock',
    onnx_loaded: true,
    policy_version: '1.1',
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
      block_threshold: 0.65,
      warn_threshold: 0.4,
      heuristic_weight: 0.5,
      ml_weight: 0.5,
    },
    output: { enabled: true, block_secrets: true, block_system_prompt_leak: true },
  },
  '/api/v1/policy/reload': { reloaded: true, version: '1.1', mode: 'enforce' },
  '/api/v1/redteam/latest': {
    available: true,
    f1: 0.91,
    precision: 0.94,
    recall: 0.88,
    false_positive_rate: 0.03,
    tp: 52,
    fp: 2,
    tn: 68,
    fn: 7,
    latency_p50_ms: 0.25,
    latency_p95_ms: 0.48,
    passed_gates: true,
    by_category: {
      jailbreak: { total: 5, correct: 5, blocked: 5, detection_rate: 1.0 },
    },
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
      output_blocked: false,
      latency_ms: 0.42,
      sanitized_prompt_preview: '[user] Contact [EMAIL_1]',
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
    output_blocked: false,
    output_reasons: [],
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
  setStoredApiKey('');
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
    const body = mockResponses[url] ?? {};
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
  setStoredApiKey('');
});

describe('LLM-Shield App', () => {
  it('renders header and inspects a prompt in the Playground', async () => {
    render(<App />);
    expect(screen.getByText('LLM-Shield')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Inspecter/i }));

    await waitFor(() => {
      expect(screen.getByText(/Confirmation pour \[EMAIL_1\]/)).toBeTruthy();
      expect(screen.getByText(/Réponse démasquée pour alice\.martin@example\.fr/)).toBeTruthy();
    });
  });

  it('streams SSE chunks live via Tester en SSE', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Tester en SSE/i }));

    await waitFor(() => {
      expect(screen.getByText('Bonjour SSE!')).toBeTruthy();
    });
  });

  it('switches to Audit & Stats and Red-Team tabs and reloads policy', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /Audit & Stats/i }));
    await waitFor(() => {
      expect(screen.getByText(/Journal d'audit anonymisé/)).toBeTruthy();
      expect(screen.getByText('[user] Contact [EMAIL_1]')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Red-Team & Politique/i }));
    await waitFor(() => {
      expect(screen.getByText('CI PASS')).toBeTruthy();
      expect(screen.getByText('0.9100')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Recharger/i }));
    await waitFor(() => {
      expect(screen.getByText(/Politique v1\.1 rechargée/)).toBeTruthy();
    });
  });

  it('stores Bearer API key in sessionStorage and sends Authorization header', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /^Clé API$/i }));

    const input = screen.getByPlaceholderText(/Bearer API key/i);
    fireEvent.change(input, { target: { value: 'my-admin-token' } });
    fireEvent.click(screen.getByRole('button', { name: /Appliquer/i }));

    await waitFor(() => {
      const lastCall = fetchSpy.mock.calls.at(-1);
      expect(lastCall).toBeTruthy();
      const init = lastCall?.[1] as RequestInit | undefined;
      const headers = init?.headers as Record<string, string> | undefined;
      expect(headers?.Authorization).toBe('Bearer my-admin-token');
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
});
