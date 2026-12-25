import { motion } from 'framer-motion';
import {
  AlertOctagon,
  Building2,
  CheckCircle2,
  Cpu,
  Eye,
  FileText,
  Globe,
  Info,
  Link2,
  Phone,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import type { ScanResult } from '../types/phishnet';
import { RiskGauge } from './RiskGauge';
import { ClassificationBadge, SeverityBadge } from './StatusBadge';

interface ScanReportCardProps {
  result: ScanResult;
  originalText?: string;
}

function renderHighlightedText(text: string, spans: ScanResult['highlighted_spans']) {
  if (!spans || spans.length === 0) {
    return <span>{text}</span>;
  }

  // Highlight unique phrases case-insensitively without mutating HTML directly
  const escaped = spans
    .map((s) => s.text.trim())
    .filter((s) => s.length >= 3)
    .sort((a, b) => b.length - a.length)
    .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));

  if (escaped.length === 0) return <span>{text}</span>;

  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return (
    <>
      {parts.map((part, idx) => {
        const match = spans.find((s) => s.text.toLowerCase() === part.toLowerCase());
        if (!match) return <span key={idx}>{part}</span>;
        const colorClass =
          match.severity === 'CRITICAL'
            ? 'bg-rose-500/25 text-rose-200 border-b border-rose-400'
            : match.severity === 'HIGH'
              ? 'bg-orange-500/20 text-orange-200 border-b border-orange-400'
              : 'bg-amber-500/20 text-amber-200 border-b border-amber-400';
        return (
          <mark
            key={idx}
            title={`${match.category}: ${match.reason}`}
            className={`rounded px-1 py-0.5 cursor-help ${colorClass}`}
          >
            {part}
          </mark>
        );
      })}
    </>
  );
}

const BREAKDOWN_LABELS: { key: keyof ScanResult['risk_breakdown']; label: string }[] = [
  { key: 'urgency_pressure', label: 'Urgency & Pressure' },
  { key: 'credential_risk', label: 'Credential / OTP Risk' },
  { key: 'impersonation_risk', label: 'Brand Impersonation' },
  { key: 'link_domain_risk', label: 'Link & Domain Risk' },
  { key: 'payment_fraud_risk', label: 'Payment Fraud Signals' },
  { key: 'social_engineering', label: 'Social Engineering' },
];

export function ScanReportCard({ result, originalText }: ScanReportCardProps) {
  const confidencePct = Math.round(result.confidence * 100);
  const textToHighlight = originalText || result.extracted_text || '';

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35 }}
      className="space-y-5"
    >
      {/* Top Verdict Card */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-col items-center gap-6 sm:flex-row sm:items-start">
            <RiskGauge score={result.risk_score} />
            <div className="space-y-2.5 text-center sm:text-left">
              <div className="flex flex-wrap items-center justify-center gap-2 sm:justify-start">
                <ClassificationBadge classification={result.classification} size="md" />
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-navy-800/80 px-2.5 py-1 text-[11px] font-medium text-slate-300">
                  {result.analysis_mode === 'gemini_ai' ? (
                    <>
                      <Sparkles className="h-3 w-3 text-cyan-400" />
                      Gemini AI + Heuristics
                    </>
                  ) : (
                    <>
                      <Cpu className="h-3 w-3 text-amber-400" />
                      Deterministic Engine
                    </>
                  )}
                </span>
                {result.is_demo && (
                  <span className="rounded-full border border-blue-500/35 bg-blue-500/15 px-2.5 py-1 text-[11px] font-semibold text-blue-300">
                    DEMO DATA
                  </span>
                )}
              </div>

              <h3 className="text-xl font-bold text-white">{result.threat_type}</h3>
              <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
                {result.summary}
              </p>

              <div className="flex flex-wrap items-center justify-center gap-4 pt-1 text-xs text-slate-400 sm:justify-start">
                <span>
                  Confidence:{' '}
                  <strong className="font-mono text-slate-200">{confidencePct}%</strong>
                </span>
                {result.impersonated_org && (
                  <span className="inline-flex items-center gap-1 text-amber-300">
                    <Building2 className="h-3.5 w-3.5" />
                    Likely Impersonated: <strong>{result.impersonated_org}</strong>
                  </span>
                )}
                {result.prompt_injection_detected && (
                  <span className="inline-flex items-center gap-1 text-rose-300">
                    <AlertOctagon className="h-3.5 w-3.5" />
                    Prompt Injection Blocked
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>

        {result.ai_warning && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
            <span>{result.ai_warning}</span>
          </div>
        )}
      </div>

      {/* Risk Factor Breakdown + Recommended Actions */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="glass-card rounded-2xl p-5">
          <h4 className="mb-4 flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldAlert className="h-4 w-4 text-cyan-400" />
            Risk Factor Breakdown
          </h4>
          <div className="space-y-3.5">
            {BREAKDOWN_LABELS.map(({ key, label }) => {
              const value = result.risk_breakdown[key] ?? 0;
              const barColor =
                value >= 65
                  ? 'bg-rose-500'
                  : value >= 30
                    ? 'bg-amber-500'
                    : value > 0
                      ? 'bg-cyan-500'
                      : 'bg-slate-700';
              return (
                <div key={key}>
                  <div className="mb-1 flex justify-between text-xs">
                    <span className="text-slate-300">{label}</span>
                    <span className="font-mono font-medium text-slate-400">{value}%</span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-navy-800">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${value}%` }}
                      transition={{ duration: 0.6, ease: 'easeOut' }}
                      className={`h-full rounded-full ${barColor}`}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h4 className="mb-4 flex items-center gap-2 text-sm font-semibold text-white">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            Recommended Safety Actions
          </h4>
          <ul className="space-y-2.5">
            {result.recommended_actions.map((action, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-navy-900/60 p-3 text-sm text-slate-200"
              >
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 text-[11px] font-bold text-cyan-300">
                  {idx + 1}
                </span>
                <span>{action}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Explainable Highlighted Text */}
      {textToHighlight && result.highlighted_spans.length > 0 && (
        <div className="glass-card rounded-2xl p-5">
          <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <FileText className="h-4 w-4 text-cyan-400" />
            Explainable AI Phrase Highlights
          </h4>
          <p className="mb-3 text-xs text-slate-400">
            Hover over any highlighted phrase to see why it triggered a warning.
          </p>
          <div className="whitespace-pre-wrap rounded-xl border border-slate-800 bg-navy-950/75 p-4 font-mono text-xs leading-relaxed text-slate-200">
            {renderHighlightedText(textToHighlight, result.highlighted_spans)}
          </div>
        </div>
      )}

      {/* Visual Findings (Screenshot Scanner) */}
      {result.visual_findings.length > 0 && (
        <div className="glass-card rounded-2xl p-5">
          <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Eye className="h-4 w-4 text-cyan-400" />
            Detected Visual Fraud Elements
          </h4>
          <ul className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {result.visual_findings.map((finding, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs text-amber-100"
              >
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400" />
                {finding}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* URL Structural Details */}
      {result.url_details && (
        <div className="glass-card rounded-2xl p-5">
          <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Globe className="h-4 w-4 text-cyan-400" />
            Static Domain & URL Intelligence
          </h4>
          <div className="grid grid-cols-2 gap-3 text-xs md:grid-cols-4">
            <div className="rounded-lg bg-navy-900/70 p-3 border border-slate-800">
              <div className="text-slate-500">Registered Domain</div>
              <div className="mt-1 font-mono text-slate-200 break-all">
                {result.url_details.domain || result.url_details.hostname || 'N/A'}
              </div>
            </div>
            <div className="rounded-lg bg-navy-900/70 p-3 border border-slate-800">
              <div className="text-slate-500">HTTPS Encryption</div>
              <div
                className={`mt-1 font-semibold ${
                  result.url_details.has_https ? 'text-cyan-300' : 'text-amber-300'
                }`}
              >
                {result.url_details.has_https ? 'Yes (Not Proof of Safety)' : 'No (HTTP)'}
              </div>
            </div>
            <div className="rounded-lg bg-navy-900/70 p-3 border border-slate-800">
              <div className="text-slate-500">Subdomains / Entropy</div>
              <div className="mt-1 font-mono text-slate-200">
                {result.url_details.subdomain_count} / {result.url_details.hostname_entropy}
              </div>
            </div>
            <div className="rounded-lg bg-navy-900/70 p-3 border border-slate-800">
              <div className="text-slate-500">Safe Browsing</div>
              <div className="mt-1 font-semibold capitalize text-slate-200">
                {result.url_details.safe_browsing_status.replace(/_/g, ' ')}
              </div>
            </div>
          </div>
          {result.url_details.redirect_chain.length > 1 && (
            <div className="mt-3 rounded-lg border border-slate-800 bg-navy-950/70 p-3 text-xs">
              <div className="mb-1 text-slate-400">Redirect Chain:</div>
              <div className="break-all font-mono text-cyan-200">
                {result.url_details.redirect_chain.join('  →  ')}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Detected Warning Signs */}
      <div className="glass-card rounded-2xl p-5">
        <h4 className="mb-4 flex items-center gap-2 text-sm font-semibold text-white">
          <AlertOctagon className="h-4 w-4 text-rose-400" />
          Detected Warning Signs ({result.indicators.length})
        </h4>
        {result.indicators.length === 0 ? (
          <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4 text-sm text-emerald-200">
            No suspicious warning signs were detected in this submission.
          </div>
        ) : (
          <div className="space-y-3">
            {result.indicators.map((ind, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-navy-900/65 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white text-sm">{ind.name}</div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono uppercase text-slate-500">
                      {ind.source.replace(/_/g, ' ')}
                    </span>
                    <SeverityBadge severity={ind.severity} />
                  </div>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                  {ind.explanation}
                </p>
                {ind.evidence && (
                  <div className="mt-2 inline-block rounded bg-navy-950 px-2 py-1 font-mono text-[11px] text-cyan-300 border border-slate-800 break-all">
                    Evidence: {ind.evidence}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Extracted Artifacts (URLs & Phones) */}
      {(result.extracted_urls.length > 0 || result.extracted_phones.length > 0) && (
        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          {result.extracted_urls.length > 0 && (
            <div className="glass-card rounded-2xl p-5">
              <h4 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Link2 className="h-3.5 w-3.5 text-cyan-400" />
                Extracted URLs (Not Auto-Opened)
              </h4>
              <ul className="space-y-1.5">
                {result.extracted_urls.map((u, i) => (
                  <li
                    key={i}
                    className="rounded-lg bg-navy-950 px-3 py-2 font-mono text-[11px] text-amber-200 border border-slate-800 break-all select-all"
                  >
                    {u}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {result.extracted_phones.length > 0 && (
            <div className="glass-card rounded-2xl p-5">
              <h4 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Phone className="h-3.5 w-3.5 text-cyan-400" />
                Extracted Phone Numbers
              </h4>
              <ul className="space-y-1.5">
                {result.extracted_phones.map((p, i) => (
                  <li
                    key={i}
                    className="rounded-lg bg-navy-950 px-3 py-2 font-mono text-[11px] text-slate-200 border border-slate-800 select-all"
                  >
                    {p}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </motion.div>
  );
}
