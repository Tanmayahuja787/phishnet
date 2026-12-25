import { useEffect, useState } from 'react';
import {
  AlertCircle,
  FlaskConical,
  MessageSquareWarning,
  Send,
  Trash2,
} from 'lucide-react';
import { ScanReportCard } from '../components/ScanReportCard';
import { ScanningOverlay } from '../components/ScanningOverlay';
import { api } from '../lib/api';
import type { DemoScenario, MessageChannel, ScanResult } from '../types/phishnet';

const CHANNELS: { id: MessageChannel; label: string }[] = [
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'whatsapp', label: 'WhatsApp' },
  { id: 'social', label: 'Social Media' },
];

export function MessageScanner() {
  const [channel, setChannel] = useState<MessageChannel>('sms');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [demos, setDemos] = useState<DemoScenario[]>([]);

  useEffect(() => {
    api
      .getDemoScenarios()
      .then(setDemos)
      .catch(() => setDemos([]));
  }, []);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await api.scanMessage({
        content: content.trim(),
        channel,
        sender: sender.trim() || undefined,
        subject: subject.trim() || undefined,
      });
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze message.');
    } finally {
      setLoading(false);
    }
  };

  const handleRunDemo = async (scenario: DemoScenario) => {
    setChannel(scenario.channel);
    setSender(scenario.sender);
    setSubject(scenario.subject || '');
    setContent(scenario.content);
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await api.runDemoScenario(scenario.id);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run demo scenario.');
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setSender('');
    setSubject('');
    setContent('');
    setResult(null);
    setError(null);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <MessageSquareWarning className="h-6 w-6 text-cyan-400" />
          AI Message Scanner
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Paste suspicious SMS, emails, WhatsApp, or social messages to detect urgency tactics,
          credential harvesting, impersonation, and fraudulent links.
        </p>
      </div>

      {/* Hackathon Demo Mode Bar */}
      {demos.length > 0 && (
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-blue-300">
              <FlaskConical className="h-4 w-4" />
              Hackathon Demo Mode — Preloaded Scenarios (Demo Data)
            </h2>
            <span className="text-[11px] text-slate-400">
              Runs through the live backend analysis pipeline
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            {demos.map((scenario) => {
              const badgeColor =
                scenario.expected_level === 'SAFE'
                  ? 'text-emerald-300 bg-emerald-500/10 border-emerald-500/25'
                  : 'text-rose-300 bg-rose-500/10 border-rose-500/25';
              return (
                <button
                  key={scenario.id}
                  type="button"
                  disabled={loading}
                  onClick={() => handleRunDemo(scenario)}
                  className="flex flex-col justify-between rounded-xl border border-slate-800 bg-navy-900/75 p-3 text-left transition hover:border-cyan-500/45 hover:bg-navy-800 disabled:opacity-50"
                >
                  <div>
                    <span
                      className={`inline-block rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase ${badgeColor}`}
                    >
                      {scenario.expected_level === 'SAFE' ? 'Legitimate' : 'Fraud Sample'}
                    </span>
                    <div className="mt-2 text-xs font-semibold text-white leading-snug">
                      {scenario.title}
                    </div>
                  </div>
                  <div className="mt-2 text-[10px] font-mono uppercase text-slate-500">
                    {scenario.channel} · Demo
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Input Form */}
      <form onSubmit={handleScan} className="glass-panel rounded-2xl p-6 space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          {CHANNELS.map((ch) => (
            <button
              key={ch.id}
              type="button"
              onClick={() => setChannel(ch.id)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                channel === ch.id
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                  : 'bg-navy-900 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              {ch.label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Sender (Optional)
            </label>
            <input
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="e.g. security-alerts@gmail.com or +91-98765..."
              className="w-full rounded-xl border border-slate-800 bg-navy-950/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none"
            />
          </div>
          {channel === 'email' && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Email Subject (Optional)
              </label>
              <input
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="e.g. Action Required: Account Suspended"
                className="w-full rounded-xl border border-slate-800 bg-navy-950/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
            </div>
          )}
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">
            Suspicious Message Content
          </label>
          <textarea
            value={content}
            onChange={(e) => setContent(e.target.value)}
            rows={6}
            required
            placeholder="Paste the full SMS, email body, WhatsApp message, or social media DM here..."
            className="w-full rounded-xl border border-slate-800 bg-navy-950/80 p-4 font-mono text-xs leading-relaxed text-white placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none"
          />
          <p className="mt-1.5 text-[11px] text-slate-500">
            Submitted text is treated as untrusted data and isolated from system instructions to
            prevent prompt injection.
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-400 hover:border-slate-700 hover:text-white transition"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear
          </button>
          <button
            type="submit"
            disabled={loading || content.trim().length < 3}
            className="glow-cyan inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-6 py-2.5 text-sm font-semibold text-white transition hover:brightness-110 disabled:opacity-50"
          >
            <Send className="h-4 w-4" />
            {loading ? 'Analyzing...' : 'Analyze Message'}
          </button>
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
          title="Analyzing Communication Patterns"
          subtitle="Running NLP heuristics, URL inspection, prompt-injection guards, and Gemini AI reasoning..."
        />
      )}

      {result && !loading && <ScanReportCard result={result} originalText={content} />}
    </div>
  );
}
