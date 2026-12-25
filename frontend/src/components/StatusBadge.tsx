import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { Classification, Severity } from '../types/phishnet';

export function ClassificationBadge({
  classification,
  size = 'sm',
}: {
  classification: Classification;
  size?: 'sm' | 'md';
}) {
  const styles: Record<Classification, string> = {
    'HIGH RISK': 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    SUSPICIOUS: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    SAFE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  };

  const icons = {
    'HIGH RISK': ShieldAlert,
    SUSPICIOUS: AlertTriangle,
    SAFE: CheckCircle2,
  };

  const Icon = icons[classification];
  const sizeClass = size === 'md' ? 'px-3 py-1.5 text-xs gap-1.5' : 'px-2.5 py-1 text-[11px] gap-1';

  return (
    <span
      className={`inline-flex items-center rounded-full border font-semibold tracking-wide ${styles[classification]} ${sizeClass}`}
    >
      <Icon className={size === 'md' ? 'h-3.5 w-3.5' : 'h-3 w-3'} />
      {classification}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, string> = {
    CRITICAL: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
    HIGH: 'bg-orange-500/20 text-orange-200 border-orange-500/40',
    MEDIUM: 'bg-amber-500/15 text-amber-200 border-amber-500/35',
    LOW: 'bg-sky-500/15 text-sky-200 border-sky-500/35',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}
