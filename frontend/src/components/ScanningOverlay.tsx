import { motion } from 'framer-motion';
import { Loader2, Shield } from 'lucide-react';

interface ScanningOverlayProps {
  title?: string;
  subtitle?: string;
}

export function ScanningOverlay({
  title = 'Running Multi-Layer Security Analysis',
  subtitle = 'Extracting indicators, checking heuristics, and consulting AI reasoning...',
}: ScanningOverlayProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass-panel relative overflow-hidden rounded-2xl p-8 text-center"
    >
      <motion.div
        animate={{ y: ['-100%', '220%'] }}
        transition={{ repeat: Infinity, duration: 2.2, ease: 'linear' }}
        className="pointer-events-none absolute inset-x-0 top-0 h-20 bg-gradient-to-b from-transparent via-cyan-400/10 to-transparent"
      />
      <div className="relative mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-cyan-400/30 bg-cyan-500/10">
        <Shield className="h-8 w-8 text-cyan-300" />
        <Loader2 className="absolute h-14 w-14 animate-spin text-cyan-400/50" strokeWidth={1.5} />
      </div>
      <h3 className="text-base font-semibold text-white">{title}</h3>
      <p className="mt-1.5 text-sm text-slate-400">{subtitle}</p>
      <div className="mx-auto mt-5 flex max-w-md justify-center gap-2 text-[11px] font-mono text-cyan-300/80">
        <span className="rounded-md bg-navy-800/80 px-2.5 py-1 border border-cyan-500/20">
          Sanitizing
        </span>
        <span className="rounded-md bg-navy-800/80 px-2.5 py-1 border border-cyan-500/20">
          Heuristics
        </span>
        <span className="rounded-md bg-navy-800/80 px-2.5 py-1 border border-cyan-500/20">
          AI Reasoning
        </span>
      </div>
    </motion.div>
  );
}
