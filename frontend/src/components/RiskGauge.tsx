import { motion } from 'framer-motion';

interface RiskGaugeProps {
  score: number;
  size?: number;
}

export function RiskGauge({ score, size = 148 }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const stroke = 11;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const color =
    clamped >= 65 ? '#ef4444' : clamped >= 30 ? '#f59e0b' : '#10b981';
  const label =
    clamped >= 65 ? 'HIGH RISK' : clamped >= 30 ? 'SUSPICIOUS' : 'LOW RISK';

  return (
    <div
      className="relative flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth={stroke}
        />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: offset }}
          transition={{ duration: 0.9, ease: 'easeOut' }}
          style={{ filter: `drop-shadow(0 0 8px ${color}80)` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <motion.span
          initial={{ opacity: 0, scale: 0.8 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.4 }}
          className="text-3xl font-extrabold tracking-tight text-white font-mono"
        >
          {clamped}
        </motion.span>
        <span className="text-[10px] font-semibold tracking-widest uppercase text-slate-400">
          / 100 Risk
        </span>
        <span
          className="mt-0.5 text-[9px] font-bold uppercase tracking-wider"
          style={{ color }}
        >
          {label}
        </span>
      </div>
    </div>
  );
}
