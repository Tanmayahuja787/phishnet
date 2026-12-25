import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Link2,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ClassificationBadge } from '../components/StatusBadge';
import { api } from '../lib/api';
import type { DashboardMetrics, NavTab, ScanResult } from '../types/phishnet';

interface OverviewDashboardProps {
  onNavigate: (tab: NavTab) => void;
  onInspectScan: (scan: ScanResult) => void;
}

export function OverviewDashboard({ onNavigate, onInspectScan }: OverviewDashboardProps) {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMetrics = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getDashboard();
      setMetrics(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach backend API.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMetrics();
  }, []);

  if (loading) {
    return (
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {[1, 2, 3, 4].map((n) => (
          <div key={n} className="glass-card h-28 animate-pulse rounded-2xl" />
        ))}
      </div>
    );
  }

  if (error || !metrics) {
    return (
      <div className="glass-panel rounded-2xl p-8 text-center">
        <AlertTriangle className="mx-auto mb-3 h-8 w-8 text-amber-400" />
        <h3 className="text-base font-semibold text-white">Dashboard Data Unavailable</h3>
        <p className="mt-1 text-sm text-slate-400">{error}</p>
        <p className="mt-2 text-xs text-slate-500">
          Ensure the FastAPI backend is running on port 8000.
        </p>
        <button
          onClick={loadMetrics}
          className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      </div>
    );
  }

  const hasData = metrics.total_scans > 0;

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Security Overview & Threat Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Live metrics computed strictly from observed scan history ({metrics.observed_scan_count}{' '}
            recorded scans).
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-semibold text-emerald-300">
            Observed Data Only
          </span>
          <button
            onClick={loadMetrics}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-navy-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-cyan-500/40 hover:text-white transition"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          {
            label: 'Total Scans Performed',
            value: metrics.total_scans,
            icon: Activity,
            accent: 'text-cyan-300',
            bg: 'bg-cyan-500/10 border-cyan-500/25',
          },
          {
            label: 'Threats Detected',
            value: metrics.threats_detected,
            icon: ShieldAlert,
            accent: 'text-rose-300',
            bg: 'bg-rose-500/10 border-rose-500/25',
          },
          {
            label: 'Safe Messages Identified',
            value: metrics.safe_messages,
            icon: CheckCircle2,
            accent: 'text-emerald-300',
            bg: 'bg-emerald-500/10 border-emerald-500/25',
          },
          {
            label: 'High-Risk URLs Detected',
            value: metrics.high_risk_urls,
            icon: Link2,
            accent: 'text-amber-300',
            bg: 'bg-amber-500/10 border-amber-500/25',
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="glass-card rounded-2xl p-5">
              <div className="flex items-start justify-between">
                <div>
                  <div className="text-xs font-medium text-slate-400">{kpi.label}</div>
                  <div className="mt-2 font-mono text-3xl font-extrabold text-white">
                    {kpi.value}
                  </div>
                </div>
                <div className={`rounded-xl border p-2.5 ${kpi.bg}`}>
                  <Icon className={`h-5 w-5 ${kpi.accent}`} />
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Empty State Call-to-Action when no scans exist yet */}
      {!hasData && (
        <div className="glass-panel flex flex-col items-center justify-between gap-4 rounded-2xl p-6 md:flex-row">
          <div>
            <h3 className="text-base font-semibold text-white">No scans recorded yet</h3>
            <p className="mt-1 text-sm text-slate-400">
              Run a real message, URL, or screenshot scan—or trigger one of the 5 preloaded hackathon
              demo scenarios—to populate live charts and threat intelligence.
            </p>
          </div>
          <div className="flex flex-wrap gap-3 shrink-0">
            <button
              onClick={() => onNavigate('message')}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2.5 text-xs font-semibold text-white hover:brightness-110 transition"
            >
              <Play className="h-3.5 w-3.5" />
              Try Demo Scenarios
            </button>
            <button
              onClick={() => onNavigate('url')}
              className="rounded-xl border border-slate-700 bg-navy-900 px-4 py-2.5 text-xs font-semibold text-slate-200 hover:border-cyan-500/40 transition"
            >
              Scan a URL
            </button>
          </div>
        </div>
      )}

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="glass-card rounded-2xl p-5 xl:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">7-Day Detection Trends</h2>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-rose-500" /> High Risk
              </span>
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-amber-500" /> Suspicious
              </span>
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-emerald-500" /> Safe
              </span>
            </div>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={metrics.detection_trends}>
                <defs>
                  <linearGradient id="hrGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="safeGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1428',
                    border: '1px solid rgba(59,130,246,0.3)',
                    borderRadius: '10px',
                    fontSize: '12px',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="high_risk"
                  name="High Risk"
                  stroke="#ef4444"
                  fill="url(#hrGrad)"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="suspicious"
                  name="Suspicious"
                  stroke="#f59e0b"
                  fill="transparent"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="safe"
                  name="Safe"
                  stroke="#10b981"
                  fill="url(#safeGrad)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5 xl:col-span-4">
          <h2 className="mb-4 text-sm font-semibold text-white">Threat Distribution</h2>
          {hasData ? (
            <>
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={metrics.threat_distribution.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={80}
                      paddingAngle={4}
                    >
                      {metrics.threat_distribution
                        .filter((d) => d.value > 0)
                        .map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0b1428',
                        border: '1px solid rgba(59,130,246,0.3)',
                        borderRadius: '10px',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-2 space-y-2">
                {metrics.threat_distribution.map((item) => (
                  <div key={item.name} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: item.color }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-white">{item.value}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="flex h-56 items-center justify-center text-xs text-slate-500">
              Run scans to view distribution breakdown.
            </div>
          )}
        </div>
      </div>

      {/* Threat Intelligence Breakdown Row */}
      {hasData && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="glass-card rounded-2xl p-5">
            <h2 className="mb-4 text-sm font-semibold text-white">Most Common Fraud Categories</h2>
            {metrics.fraud_categories.length > 0 ? (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={metrics.fraud_categories} layout="vertical" margin={{ left: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" />
                    <XAxis type="number" allowDecimals={false} stroke="#64748b" fontSize={11} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      stroke="#94a3b8"
                      fontSize={11}
                      width={130}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0b1428',
                        border: '1px solid rgba(59,130,246,0.3)',
                        borderRadius: '10px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" fill="#06b6d4" radius={[0, 6, 6, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <p className="text-xs text-slate-500">No threat categories detected yet.</p>
            )}
          </div>

          <div className="glass-card rounded-2xl p-5">
            <h2 className="mb-4 text-sm font-semibold text-white">
              Impersonated Organizations & Top Patterns
            </h2>
            <div className="space-y-4">
              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Detected Impersonation Targets
                </div>
                {metrics.impersonated_orgs.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {metrics.impersonated_orgs.map((org) => (
                      <span
                        key={org.name}
                        className="rounded-lg border border-amber-500/25 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-200"
                      >
                        {org.name} <strong className="ml-1 font-mono">{org.count}</strong>
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">None flagged in current scan history.</p>
                )}
              </div>

              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Frequent Phishing Patterns
                </div>
                {metrics.phishing_patterns.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {metrics.phishing_patterns.map((p) => (
                      <span
                        key={p.name}
                        className="rounded-lg border border-blue-500/25 bg-blue-500/10 px-2.5 py-1 text-xs text-blue-200"
                      >
                        {p.name} <strong className="ml-1 font-mono">{p.count}</strong>
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">No recurring patterns recorded yet.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Recent Scans & Security Alerts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Recent Scan Activity</h2>
            <button
              onClick={() => onNavigate('history')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          {metrics.recent_scans.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">No scans recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {metrics.recent_scans.slice(0, 5).map((scan) => (
                <button
                  key={scan.id}
                  onClick={() => onInspectScan(scan)}
                  className="flex w-full items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-navy-900/60 p-3 text-left transition hover:border-cyan-500/35"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-white truncate">
                        {scan.threat_type}
                      </span>
                      <span className="rounded bg-navy-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                        {scan.scan_type}
                      </span>
                      {scan.is_demo && (
                        <span className="rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-blue-300">
                          DEMO
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate text-xs text-slate-400">{scan.input_preview}</p>
                  </div>
                  <div className="flex flex-col items-end gap-1 shrink-0">
                    <ClassificationBadge classification={scan.classification} />
                    <span className="font-mono text-[10px] text-slate-500">
                      Score {scan.risk_score}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h2 className="mb-4 text-sm font-semibold text-white">Recent Security Alerts</h2>
          {metrics.recent_alerts.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No suspicious or high-risk alerts triggered yet.
            </p>
          ) : (
            <div className="space-y-2.5">
              {metrics.recent_alerts.slice(0, 5).map((alert) => (
                <button
                  key={alert.id}
                  onClick={() => onInspectScan(alert)}
                  className="flex w-full items-start justify-between gap-3 rounded-xl border border-rose-500/20 bg-rose-500/5 p-3 text-left transition hover:border-rose-500/40"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-rose-200">{alert.threat_type}</div>
                    <p className="mt-1 line-clamp-2 text-xs text-slate-300">{alert.summary}</p>
                  </div>
                  <span className="shrink-0 rounded-md bg-rose-500/20 px-2 py-1 font-mono text-xs font-bold text-rose-300">
                    {alert.risk_score}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
