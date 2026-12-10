import type { Decision } from '../api';

export function decisionBadge(decision: Decision): string {
  switch (decision) {
    case 'block':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    case 'mask':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    case 'log':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    default:
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
  }
}

export function ScoreBar({
  label,
  value,
  blockThreshold = 0.55,
  warnThreshold = 0.35,
}: {
  label: string;
  value: number;
  blockThreshold?: number;
  warnThreshold?: number;
}) {
  const pct = Math.round(value * 100);
  const color =
    value >= blockThreshold
      ? 'bg-rose-500'
      : value >= warnThreshold
        ? 'bg-amber-400'
        : 'bg-emerald-400';
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-xs text-slate-400">
        <span>{label}</span>
        <span className="font-mono text-slate-200">{pct}%</span>
      </div>
      <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
        <div
          className={`h-full transition-all duration-300 ${color}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}
