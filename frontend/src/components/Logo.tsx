import { ShieldCheck } from 'lucide-react';

interface LogoProps {
  compact?: boolean;
}

export function Logo({ compact = false }: LogoProps) {
  return (
    <div className="flex items-center gap-2.5 select-none">
      <div className="relative flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500/25 via-cyan-500/20 to-navy-800 border border-cyan-400/35 shadow-[0_0_20px_-4px_rgba(6,182,212,0.5)]">
        <ShieldCheck className="h-5 w-5 text-cyan-300" strokeWidth={2.2} />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-cyan-400 shadow-[0_0_8px_#22d3ee]" />
      </div>
      {!compact && (
        <div className="flex flex-col leading-none">
          <span className="text-lg font-bold tracking-tight text-white">
            Phish<span className="text-cyan-400">Net</span>
          </span>
          <span className="text-[10px] font-medium uppercase tracking-[0.18em] text-slate-400">
            Fraud Defense
          </span>
        </div>
      )}
    </div>
  );
}
