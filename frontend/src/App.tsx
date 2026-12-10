import { useCallback, useEffect, useState } from 'react';
import {
  api,
  getStoredApiKey,
  setStoredApiKey,
  type AuditEvent,
  type AuditStats,
  type Decision,
  type HealthInfo,
  type InspectResponse,
  type RedTeamLatest,
  type ShieldPolicy,
} from './api';
import { AuditTab } from './components/AuditTab';
import { Header, type Tab } from './components/Header';
import { PRESETS, PlaygroundTab } from './components/PlaygroundTab';
import { RedTeamTab } from './components/RedTeamTab';

const PAGE_SIZE = 25;

export default function App() {
  const [tab, setTab] = useState<Tab>('playground');
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState(() => getStoredApiKey());
  const [showKeyInput, setShowKeyInput] = useState(false);

  const [prompt, setPrompt] = useState(PRESETS[1].prompt);
  const [runCompletion, setRunCompletion] = useState(true);
  const [inspecting, setInspecting] = useState(false);
  const [streaming, setStreaming] = useState(false);
  const [streamedText, setStreamedText] = useState<string | null>(null);
  const [result, setResult] = useState<InspectResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [stats, setStats] = useState<AuditStats | null>(null);
  const [logs, setLogs] = useState<AuditEvent[]>([]);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [decisionFilter, setDecisionFilter] = useState<Decision | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [pageOffset, setPageOffset] = useState(0);

  const [policy, setPolicy] = useState<ShieldPolicy | null>(null);
  const [redteam, setRedteam] = useState<RedTeamLatest | null>(null);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);

  const loadObservability = useCallback(
    async (filter: Decision | 'all', offset: number, search: string) => {
      try {
        setAuditError(null);
        const [statsData, logsData] = await Promise.all([
          api.stats(),
          api.logs({ limit: PAGE_SIZE, offset, decision: filter, search }),
        ]);
        setStats(statsData);
        setLogs(logsData);
      } catch (err) {
        setAuditError(err instanceof Error ? err.message : 'Erreur de chargement des logs');
      }
    },
    [],
  );

  const loadAll = useCallback(() => {
    api.health().then(setHealth).catch(() => null);
    api.policy().then(setPolicy).catch(() => null);
    api.redteamLatest().then(setRedteam).catch(() => null);
    void loadObservability(decisionFilter, pageOffset, searchQuery);
  }, [decisionFilter, loadObservability, pageOffset, searchQuery]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleSaveApiKey = () => {
    setStoredApiKey(apiKeyInput);
    setShowKeyInput(false);
    loadAll();
  };

  const handleInspect = async () => {
    if (!prompt.trim()) return;
    setInspecting(true);
    setError(null);
    setStreamedText(null);
    try {
      const data = await api.inspect(prompt, runCompletion);
      setResult(data);
      await loadObservability(decisionFilter, pageOffset, searchQuery);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur inconnue');
    } finally {
      setInspecting(false);
    }
  };

  const handleStreamTest = async () => {
    if (!prompt.trim()) return;
    setStreaming(true);
    setError(null);
    setStreamedText('');
    try {
      await api.streamChat(prompt, (delta) => {
        setStreamedText((prev) => (prev ?? '') + delta);
      });
      await loadObservability(decisionFilter, pageOffset, searchQuery);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur streaming SSE');
    } finally {
      setStreaming(false);
    }
  };

  const handleReloadPolicy = async () => {
    setPolicyNotice(null);
    try {
      const res = await api.reloadPolicy();
      const fresh = await api.policy();
      setPolicy(fresh);
      setPolicyNotice(`Politique v${res.version} rechargée (${res.mode}).`);
    } catch (err) {
      setPolicyNotice(err instanceof Error ? err.message : 'Échec du rechargement');
    }
  };

  const handleExportLogs = () => {
    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'llm-shield-audit-logs.json';
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Header
        tab={tab}
        onTabChange={setTab}
        health={health}
        apiKeyInput={apiKeyInput}
        onApiKeyChange={setApiKeyInput}
        showKeyInput={showKeyInput}
        onToggleKeyInput={() => setShowKeyInput((v) => !v)}
        onSaveApiKey={handleSaveApiKey}
      />

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        {tab === 'playground' && (
          <PlaygroundTab
            prompt={prompt}
            onPromptChange={setPrompt}
            runCompletion={runCompletion}
            onRunCompletionChange={setRunCompletion}
            inspecting={inspecting}
            streaming={streaming}
            streamedText={streamedText}
            result={result}
            error={error}
            blockThreshold={policy?.injection.block_threshold ?? 0.55}
            warnThreshold={policy?.injection.warn_threshold ?? 0.35}
            onInspect={() => void handleInspect()}
            onStreamTest={() => void handleStreamTest()}
          />
        )}

        {tab === 'audit' && (
          <AuditTab
            stats={stats}
            logs={logs}
            auditError={auditError}
            decisionFilter={decisionFilter}
            onDecisionFilterChange={(f) => {
              setDecisionFilter(f);
              setPageOffset(0);
            }}
            searchQuery={searchQuery}
            onSearchChange={(q) => {
              setSearchQuery(q);
              setPageOffset(0);
            }}
            pageOffset={pageOffset}
            pageSize={PAGE_SIZE}
            onPageChange={setPageOffset}
            onRefresh={() => void loadObservability(decisionFilter, pageOffset, searchQuery)}
            onExportLogs={handleExportLogs}
          />
        )}

        {tab === 'redteam' && (
          <RedTeamTab
            redteam={redteam}
            policy={policy}
            policyNotice={policyNotice}
            onReloadPolicy={() => void handleReloadPolicy()}
          />
        )}
      </main>
    </div>
  );
}
