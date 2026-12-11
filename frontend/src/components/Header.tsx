import { Activity, Cpu, FileCode2, KeyRound, Play, Shield } from 'lucide-react';
import type { HealthDetails, HealthInfo } from '../api';

export type Tab = 'playground' | 'audit' | 'redteam';

interface HeaderProps {
  tab: Tab;
  onTabChange: (tab: Tab) => void;
  health: HealthInfo | HealthDetails | null;
  proxyKeyInput: string;
  onProxyKeyChange: (val: string) => void;
  adminKeyInput: string;
  onAdminKeyChange: (val: string) => void;
  showKeyInput: boolean;
  onToggleKeyInput: () => void;
  onSaveApiKeys: () => void;
}

export function Header({
  tab,
  onTabChange,
  health,
  proxyKeyInput,
  onProxyKeyChange,
  adminKeyInput,
  onAdminKeyChange,
  showKeyInput,
  onToggleKeyInput,
  onSaveApiKeys,
}: HeaderProps) {
  const hasAnyKey = Boolean(proxyKeyInput || adminKeyInput);
  const details = health && 'policy_version' in health ? health : null;

  return (
    <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur sticky top-0 z-10">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-white">LLM-Shield</h1>
            <p className="text-xs text-slate-400">
              Pare-feu LLM · Masquage PII · ONNX CPU · Red-Teaming
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-emerald-400" />
            {details
              ? details.onnx_loaded
                ? 'ONNX CPU actif'
                : 'Heuristiques'
              : health?.status === 'ok'
                ? 'Service OK'
                : 'Service dégradé'}
          </span>
          {details && (
            <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-slate-300">
              Politique <strong className="text-white">v{details.policy_version}</strong>
            </span>
          )}
          <button
            type="button"
            onClick={onToggleKeyInput}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 cursor-pointer"
            title="Configurer les clés RBAC Proxy & Admin (sessionStorage)"
          >
            <KeyRound className="w-3.5 h-3.5 text-amber-300" />
            {hasAnyKey ? 'Clés actives' : 'Clés API'}
          </button>
        </div>
      </div>

      {showKeyInput && (
        <div className="border-t border-slate-800 bg-slate-900/90 px-4 sm:px-6 py-2.5">
          <div className="max-w-6xl mx-auto flex flex-wrap items-center gap-2 text-xs">
            <input
              type="password"
              value={proxyKeyInput}
              onChange={(e) => onProxyKeyChange(e.target.value)}
              placeholder="Clé Proxy (/v1/*, /inspect)"
              aria-label="Clé Proxy"
              className="flex-1 min-w-48 rounded-md bg-slate-950 border border-slate-700 px-3 py-1.5 text-slate-100 font-mono"
            />
            <input
              type="password"
              value={adminKeyInput}
              onChange={(e) => onAdminKeyChange(e.target.value)}
              placeholder="Clé Admin (/logs, /stats, /policy)"
              aria-label="Clé Admin"
              className="flex-1 min-w-48 rounded-md bg-slate-950 border border-slate-700 px-3 py-1.5 text-slate-100 font-mono"
            />
            <button
              type="button"
              onClick={onSaveApiKeys}
              className="px-3 py-1.5 rounded-md bg-emerald-500 text-slate-950 font-semibold cursor-pointer"
            >
              Appliquer
            </button>
          </div>
        </div>
      )}

      <div className="max-w-6xl mx-auto px-4 sm:px-6 flex gap-1">
        {[
          { id: 'playground' as const, label: 'Playground', icon: Play },
          { id: 'audit' as const, label: 'Audit & Stats', icon: Activity },
          { id: 'redteam' as const, label: 'Red-Team & Politique', icon: FileCode2 },
        ].map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => onTabChange(id)}
            className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
              tab === id
                ? 'border-emerald-400 text-emerald-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Icon className="w-4 h-4" />
            {label}
          </button>
        ))}
      </div>
    </header>
  );
}
