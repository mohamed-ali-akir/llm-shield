import { AlertTriangle, CheckCircle2, Lock, RefreshCw } from 'lucide-react';
import type { RedTeamLatest, ShieldPolicy } from '../api';

interface RedTeamTabProps {
  redteam: RedTeamLatest | null;
  policy: ShieldPolicy | null;
  error: string | null;
  policyNotice: string | null;
  onReloadPolicy: () => void;
}

export function RedTeamTab({
  redteam,
  policy,
  error,
  policyNotice,
  onReloadPolicy,
}: RedTeamTabProps) {
  return (
    <section className="space-y-4">
      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200 flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>
            Accès Admin Red-Team / Politique refusé : {error}. Renseigne une clé Admin valide dans{' '}
            <strong>Clés API</strong>.
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-8 space-y-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Benchmark Red-Team &amp; Étude d&apos;ablation
              </h2>
              {redteam?.dataset_path && (
                <p className="text-xs text-slate-400 font-mono">
                  {redteam.dataset_path} ({redteam.total_samples} échantillons held-out)
                </p>
              )}
            </div>
            {redteam?.available && (
              <span
                className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                  redteam.passed_gates
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-rose-500/15 text-rose-300'
                }`}
              >
                {redteam.passed_gates ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5" />
                )}
                {redteam.passed_gates ? 'CI PASS' : 'CI FAIL'}
              </span>
            )}
          </div>

          {!redteam?.available ? (
            <p className="text-xs text-slate-400">
              {error
                ? 'Authentification Admin requise pour afficher le rapport Red-Team.'
                : 'Lance make redteam pour générer le rapport.'}
            </p>
          ) : (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                {[
                  { label: 'F1-Score', val: (redteam.f1 ?? 0).toFixed(4) },
                  { label: 'ROC-AUC', val: (redteam.roc_auc ?? 0).toFixed(4) },
                  { label: 'Précision', val: (redteam.precision ?? 0).toFixed(4) },
                  { label: 'Rappel', val: (redteam.recall ?? 0).toFixed(4) },
                  { label: 'FPR', val: (redteam.false_positive_rate ?? 0).toFixed(4) },
                ].map((m) => (
                  <div
                    key={m.label}
                    className="rounded-lg bg-slate-950 border border-slate-800 p-3"
                  >
                    <div className="text-[11px] text-slate-400">{m.label}</div>
                    <div className="text-base font-mono font-semibold text-emerald-300">
                      {m.val}
                    </div>
                  </div>
                ))}
              </div>

              <div className="text-xs text-slate-400 flex flex-wrap gap-4 font-mono">
                <span>
                  Matrice : TP={redteam.tp} · FP={redteam.fp} · TN={redteam.tn} · FN={redteam.fn}
                </span>
                <span>
                  Latence CPU : p50={redteam.latency_p50_ms}ms · p95={redteam.latency_p95_ms}ms
                </span>
              </div>

              {redteam.ablation && redteam.ablation.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    Ablation — 3 stratégies comparées (latences CPU mesurées)
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 text-slate-400">
                        <tr>
                          <th className="py-2 pr-3">Stratégie</th>
                          <th className="py-2 pr-3">F1</th>
                          <th className="py-2 pr-3">Rappel</th>
                          <th className="py-2 pr-3">FPR</th>
                          <th className="py-2 pr-3">ROC-AUC</th>
                          <th className="py-2">p95 CPU</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {redteam.ablation.map((row) => (
                          <tr key={row.strategy}>
                            <td className="py-2 pr-3 text-slate-200 font-medium">{row.strategy}</td>
                            <td className="py-2 pr-3 font-mono text-emerald-300">
                              {row.f1.toFixed(4)}
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-300">
                              {row.recall.toFixed(4)}
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-400">
                              {row.false_positive_rate.toFixed(4)}
                            </td>
                            <td className="py-2 pr-3 font-mono text-sky-300">
                              {row.roc_auc.toFixed(4)}
                            </td>
                            <td className="py-2 font-mono text-slate-300">
                              {row.latency_p95_ms} ms
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {redteam.suites && redteam.suites.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    Détail par suite held-out
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 text-slate-400">
                        <tr>
                          <th className="py-2 pr-3">Suite</th>
                          <th className="py-2 pr-3">N</th>
                          <th className="py-2 pr-3">F1</th>
                          <th className="py-2 pr-3">FPR</th>
                          <th className="py-2">ROC-AUC</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {redteam.suites.map((suite) => (
                          <tr key={suite.suite_name}>
                            <td className="py-2 pr-3 font-mono text-slate-200">
                              {suite.suite_name}
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-400">
                              {suite.total_samples}
                            </td>
                            <td className="py-2 pr-3 font-mono text-emerald-300">
                              {suite.f1.toFixed(4)}
                            </td>
                            <td className="py-2 pr-3 font-mono text-slate-400">
                              {suite.false_positive_rate.toFixed(4)}
                            </td>
                            <td className="py-2 font-mono text-sky-300">
                              {suite.roc_auc.toFixed(4)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {redteam.error_examples && redteam.error_examples.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    Analyse d&apos;erreurs (échantillon)
                  </h3>
                  <div className="space-y-1.5">
                    {redteam.error_examples.slice(0, 4).map((err, idx) => (
                      <div
                        key={`${err.kind}-${idx}`}
                        className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2"
                      >
                        <span className="font-mono text-amber-300">
                          {err.kind} · {err.category} (score {err.score.toFixed(2)})
                        </span>
                        <span className="font-mono text-slate-400 truncate max-w-md">
                          {err.text_preview}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      <div className="lg:col-span-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4 h-fit">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Politique active</h2>
          </div>
          <button
            type="button"
            onClick={onReloadPolicy}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
          >
            <RefreshCw className="w-3 h-3" />
            Recharger
          </button>
        </div>
        {policyNotice && <p className="text-xs text-emerald-300 font-mono">{policyNotice}</p>}
        {policy ? (
          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Mode</span>
              <span className="font-mono text-emerald-300 uppercase">{policy.mode}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Seuil blocage injection</span>
              <span className="font-mono text-slate-200">{policy.injection.block_threshold}</span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Réinjection PII en sortie</span>
              <span className="font-mono text-slate-200">
                {policy.pii.unmask_response ? 'activée' : 'désactivée'}
              </span>
            </div>
            <div className="flex justify-between py-1 border-b border-slate-800">
              <span className="text-slate-400">Inspection rôle system</span>
              <span className="font-mono text-slate-200">
                {policy.limits.inspect_system_messages ? 'activée' : 'désactivée'}
              </span>
            </div>
            <div className="space-y-1.5 pt-1">
              <div className="text-slate-400">Actions par entité PII</div>
              <div className="grid grid-cols-2 gap-1.5">
                {Object.entries(policy.pii.entities).map(([entity, action]) => (
                  <div
                    key={entity}
                    className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 font-mono"
                  >
                    <span className="text-slate-300">{entity}</span>
                    <span className="text-emerald-400">{action}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-500">
            {error
              ? 'Authentification Admin requise pour afficher la politique.'
              : 'Chargement de la politique…'}
          </p>
        )}
      </div>
      </div>
    </section>
  );
}
