import { Download, RefreshCw, Search } from 'lucide-react';
import type { AuditEvent, AuditStats, LogFilter } from '../api';
import { decisionBadge } from './ui';

interface AuditTabProps {
  stats: AuditStats | null;
  logs: AuditEvent[];
  auditError: string | null;
  decisionFilter: LogFilter;
  onDecisionFilterChange: (f: LogFilter) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  pageOffset: number;
  pageSize: number;
  onPageChange: (offset: number) => void;
  onRefresh: () => void;
  onExportLogs: () => void;
}

export function AuditTab({
  stats,
  logs,
  auditError,
  decisionFilter,
  onDecisionFilterChange,
  searchQuery,
  onSearchChange,
  pageOffset,
  pageSize,
  onPageChange,
  onRefresh,
  onExportLogs,
}: AuditTabProps) {
  return (
    <section className="space-y-6">
      {auditError && (
        <div className="rounded-lg bg-rose-500/10 border border-rose-500/40 p-3 text-xs text-rose-300">
          Erreur d&apos;accès aux journaux : {auditError}
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Requêtes analysées', value: stats?.total_requests ?? 0, accent: 'text-white' },
          { label: 'Bloquées', value: stats?.blocked_requests ?? 0, accent: 'text-rose-400' },
          { label: 'Masquées (PII)', value: stats?.masked_requests ?? 0, accent: 'text-amber-300' },
          ...(stats?.would_block_requests
            ? [
                {
                  label: 'Auraient été bloquées (audit)',
                  value: stats.would_block_requests,
                  accent: 'text-orange-300',
                },
              ]
            : []),
          {
            label: 'Latence p95',
            value: `${(stats?.p95_latency_ms ?? 0).toFixed(2)} ms`,
            accent: 'text-emerald-400',
          },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1"
          >
            <div className="text-xs text-slate-400">{kpi.label}</div>
            <div className={`text-2xl font-semibold font-mono ${kpi.accent}`}>{kpi.value}</div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">Journal d&apos;audit anonymisé</h2>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Rechercher..."
                className="pl-8 pr-2.5 py-1 rounded-md bg-slate-950 border border-slate-700 text-xs text-slate-200 w-40"
              />
            </div>
            {(['all', 'block', 'would_block', 'mask', 'log', 'allow'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => onDecisionFilterChange(f)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium cursor-pointer ${
                  decisionFilter === f
                    ? 'bg-emerald-500 text-slate-950'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
              >
                {f === 'all' ? 'Toutes' : f === 'would_block' ? 'AUDIT : AURAIT BLOQUÉ' : f.toUpperCase()}
              </button>
            ))}
            <button
              type="button"
              onClick={onExportLogs}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export page (JSON)
            </button>
            <button
              type="button"
              onClick={onRefresh}
              className="p-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
              aria-label="Rafraîchir"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {logs.length === 0 ? (
          <p className="text-xs text-slate-500 py-4 text-center">
            Aucun événement enregistré pour ce filtre.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Décision</th>
                  <th className="py-2 pr-3">Endpoint</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Latence</th>
                  <th className="py-2">Aperçu anonymisé</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {logs.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase border ${decisionBadge(
                            ev.decision,
                          )}`}
                        >
                          {ev.decision}
                        </span>
                        {ev.output_blocked && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-rose-500/20 text-rose-300 border border-rose-500/40">
                            OUT-BLOCK
                          </span>
                        )}
                        {ev.would_block && (
                          <span
                            title={(ev.would_block_reasons ?? []).join(', ')}
                            className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-orange-500/20 text-orange-300 border border-orange-500/40"
                          >
                            WOULD-BLOCK
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.endpoint}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {(ev.injection_score * 100).toFixed(0)}%
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {ev.latency_ms.toFixed(2)} ms
                    </td>
                    <td className="py-2.5 font-mono text-slate-300 max-w-md truncate">
                      {ev.sanitized_prompt_preview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs text-slate-400">
          <span>
            Page {Math.floor(pageOffset / pageSize) + 1} ({logs.length} lignes)
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={pageOffset === 0}
              onClick={() => onPageChange(Math.max(0, pageOffset - pageSize))}
              className="px-2.5 py-1 rounded bg-slate-800 disabled:opacity-40 text-slate-200 cursor-pointer"
            >
              Précédent
            </button>
            <button
              type="button"
              disabled={logs.length < pageSize}
              onClick={() => onPageChange(pageOffset + pageSize)}
              className="px-2.5 py-1 rounded bg-slate-800 disabled:opacity-40 text-slate-200 cursor-pointer"
            >
              Suivant
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
