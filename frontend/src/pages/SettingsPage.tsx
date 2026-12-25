import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  RefreshCw,
  ScanLine,
  Settings,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { api } from '../lib/api';
import type { SystemStatus } from '../types/phishnet';

export function SettingsPage() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getStatus();
      setStatus(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const ServiceRow = ({
    label,
    detail,
    ok,
    icon: Icon,
  }: {
    label: string;
    detail: string;
    ok: boolean;
    icon: typeof ShieldCheck;
  }) => (
    <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-800 bg-navy-900/65 p-4">
      <div className="flex items-center gap-3">
        <div className="rounded-lg border border-slate-700 bg-navy-950 p-2 text-cyan-300">
          <Icon className="h-4 w-4" />
        </div>
        <div>
          <div className="text-sm font-semibold text-white">{label}</div>
          <div className="text-xs text-slate-400">{detail}</div>
        </div>
      </div>
      <span
        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
          ok
            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
        }`}
      >
        {ok ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
        {ok ? 'Configured' : 'Fallback / Missing'}
      </span>
    </div>
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <Settings className="h-6 w-6 text-cyan-400" />
            System Settings & Diagnostics
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect active AI engines, database backend, threat intelligence integrations, and
            security guardrails. API keys are kept strictly on the backend.
          </p>
        </div>
        <button
          onClick={loadStatus}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-navy-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-cyan-500/40 hover:text-white transition"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Recheck Status
        </button>
      </div>

      {loading ? (
        <div className="glass-card h-48 animate-pulse rounded-2xl" />
      ) : error || !status ? (
        <div className="glass-panel rounded-2xl p-6 text-sm text-rose-300">
          Could not load backend diagnostics: {error}
        </div>
      ) : (
        <>
          <div className="glass-panel space-y-3 rounded-2xl p-6">
            <h2 className="mb-3 text-sm font-semibold text-white">Integrations & Engines</h2>
            <ServiceRow
              icon={Sparkles}
              label="Gemini AI Contextual Engine"
              detail={
                status.gemini_configured
                  ? `Active model: ${status.gemini_model}`
                  : 'Set GEMINI_API_KEY in backend/.env to enable AI reasoning.'
              }
              ok={status.gemini_configured}
            />
            <ServiceRow
              icon={Database}
              label="Scan History Database"
              detail={
                status.supabase_configured
                  ? 'Connected to Supabase PostgreSQL.'
                  : 'Using local JSON fallback (set SUPABASE_URL & key in backend/.env).'
              }
              ok={status.supabase_configured}
            />
            <ServiceRow
              icon={ShieldCheck}
              label="Google Safe Browsing API"
              detail={
                status.safe_browsing_configured
                  ? 'Live threat-intelligence lookup enabled for URLs.'
                  : 'Optional: set GOOGLE_SAFE_BROWSING_API_KEY for reputation checks.'
              }
              ok={status.safe_browsing_configured}
            />
            <ServiceRow
              icon={ScanLine}
              label="Local Tesseract OCR"
              detail={
                status.ocr_available
                  ? 'Local OCR binary detected for screenshot text extraction.'
                  : 'Not detected on PATH. Gemini Vision can still extract text when configured.'
              }
              ok={status.ocr_available}
            />
          </div>

          <div className="glass-card rounded-2xl p-6">
            <h2 className="mb-4 text-sm font-semibold text-white">Active Security Safeguards</h2>
            <div className="grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-navy-900/60 p-4">
                <div className="font-semibold text-cyan-300">Backend API Key Isolation</div>
                <p className="mt-1 text-slate-400">
                  Zero secrets are shipped to the React bundle. All AI and database calls execute
                  solely inside FastAPI.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-900/60 p-4">
                <div className="font-semibold text-cyan-300">Prompt-Injection Defense</div>
                <p className="mt-1 text-slate-400">
                  Untrusted messages are wrapped in delimiter tags and cross-checked with
                  deterministic risk floors.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-900/60 p-4">
                <div className="font-semibold text-cyan-300">Rate Limiting</div>
                <p className="mt-1 text-slate-400">
                  {status.rate_limit_per_minute} scan requests per minute per client IP.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-900/60 p-4">
                <div className="font-semibold text-cyan-300">Upload Restrictions</div>
                <p className="mt-1 text-slate-400">
                  PNG/JPG/JPEG magic-byte verification, max {status.max_upload_size_mb} MB per file.
                </p>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
