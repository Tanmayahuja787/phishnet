import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Eye,
  History,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { ScanReportCard } from '../components/ScanReportCard';
import { ClassificationBadge } from '../components/StatusBadge';
import { api } from '../lib/api';
import type { ScanResult } from '../types/phishnet';

interface ScanHistoryProps {
  initialSelected?: ScanResult | null;
  onClearSelected?: () => void;
}

export function ScanHistory({ initialSelected = null, onClearSelected }: ScanHistoryProps) {
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [classificationFilter, setClassificationFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<ScanResult | null>(initialSelected);

  useEffect(() => {
    if (initialSelected) setSelected(initialSelected);
  }, [initialSelected]);

  const loadHistory = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getHistory({
        classification: classificationFilter,
        scan_type: typeFilter,
        search,
      });
      setScans(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch scan history.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(loadHistory, 200);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [classificationFilter, typeFilter, search]);

  const handleDelete = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.id !== scanId));
      if (selected?.id === scanId) {
        setSelected(null);
        onClearSelected?.();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete record.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
            <History className="h-6 w-6 text-cyan-400" />
            Scan History
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Search, filter, audit, and manage previously analyzed messages, URLs, and screenshots.
          </p>
        </div>
        <button
          onClick={loadHistory}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-navy-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-cyan-500/40 hover:text-white transition"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="glass-card flex flex-col gap-3 rounded-2xl p-4 md:flex-row md:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search threat type, preview, organization..."
            className="w-full rounded-xl border border-slate-800 bg-navy-950/80 py-2 pl-9 pr-3 text-sm text-white placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none"
          />
        </div>
        <select
          value={classificationFilter}
          onChange={(e) => setClassificationFilter(e.target.value)}
          className="rounded-xl border border-slate-800 bg-navy-950/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-500/60 focus:outline-none"
        >
          <option value="ALL">All Classifications</option>
          <option value="HIGH RISK">High Risk</option>
          <option value="SUSPICIOUS">Suspicious</option>
          <option value="SAFE">Safe</option>
        </select>
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="rounded-xl border border-slate-800 bg-navy-950/80 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-500/60 focus:outline-none"
        >
          <option value="all">All Scan Types</option>
          <option value="message">Message</option>
          <option value="url">URL</option>
          <option value="screenshot">Screenshot</option>
        </select>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-sm text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Records Table */}
      <div className="glass-panel overflow-hidden rounded-2xl">
        {loading ? (
          <div className="p-10 text-center text-sm text-slate-400">Loading scan records...</div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center text-sm text-slate-500">
            No matching scan records found.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-navy-900/90 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3.5">Type</th>
                  <th className="px-4 py-3.5">Threat & Preview</th>
                  <th className="px-4 py-3.5">Status</th>
                  <th className="px-4 py-3.5">Score</th>
                  <th className="px-4 py-3.5">Date</th>
                  <th className="px-4 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-navy-800/45 transition">
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <span className="rounded bg-navy-800 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                        {scan.scan_type}
                      </span>
                      {scan.is_demo && (
                        <span className="ml-1.5 rounded bg-blue-500/15 px-1.5 py-0.5 text-[9px] font-bold text-blue-300">
                          DEMO
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 max-w-md">
                      <div className="font-semibold text-white">{scan.threat_type}</div>
                      <div className="mt-0.5 truncate text-slate-400">{scan.input_preview}</div>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <ClassificationBadge classification={scan.classification} />
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap font-mono font-bold text-slate-200">
                      {scan.risk_score}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-slate-400">
                      {new Date(scan.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => setSelected(scan)}
                          className="rounded-lg border border-slate-700 p-1.5 text-cyan-300 hover:border-cyan-500/50 hover:bg-cyan-500/10 transition"
                          title="View full report"
                        >
                          <Eye className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => handleDelete(scan.id)}
                          className="rounded-lg border border-slate-700 p-1.5 text-rose-300 hover:border-rose-500/50 hover:bg-rose-500/10 transition"
                          title="Delete scan"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Detailed Report Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/75 p-4 backdrop-blur-sm md:p-8">
          <div className="relative w-full max-w-4xl rounded-3xl border border-slate-700 bg-navy-950 p-5 md:p-7 shadow-2xl">
            <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-lg font-bold text-white">Detailed Security Report</h2>
                <p className="font-mono text-[11px] text-slate-400">Scan ID: {selected.id}</p>
              </div>
              <button
                onClick={() => {
                  setSelected(null);
                  onClearSelected?.();
                }}
                className="rounded-lg border border-slate-700 p-2 text-slate-300 hover:border-slate-500 hover:text-white transition"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <ScanReportCard result={selected} originalText={selected.input_preview} />
          </div>
        </div>
      )}
    </div>
  );
}
