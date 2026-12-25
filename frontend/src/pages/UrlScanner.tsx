import { useState } from 'react';
import { AlertCircle, Globe, Link2, Lock, Search } from 'lucide-react';
import { ScanReportCard } from '../components/ScanReportCard';
import { ScanningOverlay } from '../components/ScanningOverlay';
import { api } from '../lib/api';
import type { ScanResult } from '../types/phishnet';

const SAMPLE_URLS = [
  { label: 'Lookalike Bank', url: 'http://sbi-kyc-update-secure.xyz/login?ref=9921' },
  { label: 'Spoofed PayPal', url: 'https://paypa1-security-check.online/signin/auth' },
  { label: 'Raw IP URL', url: 'http://192.168.45.12:8080/verify/account' },
  { label: 'Official Site', url: 'https://www.google.com' },
];

export function UrlScanner() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  const runScan = async (targetUrl: string, isDemo = false, demoLabel?: string) => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await api.scanUrl({
        url: targetUrl.trim(),
        is_demo: isDemo,
        demo_label: demoLabel,
      });
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to inspect URL.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    runScan(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <Link2 className="h-6 w-6 text-cyan-400" />
          AI URL Scanner
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Inspect suspicious domains statically for lookalikes, homographs, high-risk TLDs, IP
          hosts, and threat-intelligence matches without opening the website.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="glass-panel rounded-2xl p-6 space-y-5">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">
            Enter Suspicious URL
          </label>
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                required
                placeholder="https://example-login-check.xyz/verify"
                className="w-full rounded-xl border border-slate-800 bg-navy-950/80 py-3 pl-10 pr-4 font-mono text-sm text-white placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading || url.trim().length < 3}
              className="glow-cyan inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-6 py-3 text-sm font-semibold text-white transition hover:brightness-110 disabled:opacity-50"
            >
              <Search className="h-4 w-4" />
              {loading ? 'Inspecting...' : 'Inspect URL'}
            </button>
          </div>
          <div className="mt-2.5 flex items-center gap-2 text-[11px] text-slate-500">
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            <span>
              Safe static analysis only — PhishNet never visits submitted URLs from your browser,
              and HTTPS alone does not prove legitimacy.
            </span>
          </div>
        </div>

        <div className="space-y-2">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Quick Demo Samples (Demo Data)
          </div>
          <div className="flex flex-wrap gap-2">
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample.label}
                type="button"
                disabled={loading}
                onClick={() => {
                  setUrl(sample.url);
                  runScan(sample.url, true, `Demo URL: ${sample.label}`);
                }}
                className="rounded-lg border border-slate-800 bg-navy-900 px-3 py-1.5 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-white transition"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>
      </form>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-sm text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <ScanningOverlay
          title="Inspecting Domain & URL Structure"
          subtitle="Evaluating hostname entropy, lookalike edit distance, TLD risk, and threat intelligence..."
        />
      )}

      {result && !loading && <ScanReportCard result={result} />}
    </div>
  );
}
