import { useRef, useState } from 'react';
import {
  AlertCircle,
  FileImage,
  ScanLine,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { ScanReportCard } from '../components/ScanReportCard';
import { ScanningOverlay } from '../components/ScanningOverlay';
import { api } from '../lib/api';
import type { ScanResult } from '../types/phishnet';

const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/jpg'];
const MAX_SIZE_BYTES = 5 * 1024 * 1024;

export function ScreenshotScanner() {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  const handleSelectedFile = (selected: File) => {
    setError(null);
    setResult(null);
    if (!ALLOWED_TYPES.includes(selected.type)) {
      setError('Unsupported file format. Please upload a PNG, JPG, or JPEG screenshot.');
      return;
    }
    if (selected.size > MAX_SIZE_BYTES) {
      setError('File exceeds the 5 MB limit. Please upload a smaller screenshot.');
      return;
    }
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setFile(selected);
    setPreviewUrl(URL.createObjectURL(selected));
  };

  const handleClear = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setFile(null);
    setPreviewUrl(null);
    setResult(null);
    setError(null);
    if (inputRef.current) inputRef.current.value = '';
  };

  const handleAnalyze = async () => {
    if (!file) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await api.scanScreenshot(file);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze screenshot.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <ScanLine className="h-6 w-6 text-cyan-400" />
          Multimodal Screenshot Scanner
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Upload screenshots of suspicious chats, emails, payment requests, or fake login pages.
          PhishNet extracts text via OCR and checks visual fraud indicators.
        </p>
      </div>

      <div className="glass-panel rounded-2xl p-6 space-y-5">
        {/* Drop Zone */}
        {!file ? (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              const dropped = e.dataTransfer.files?.[0];
              if (dropped) handleSelectedFile(dropped);
            }}
            onClick={() => inputRef.current?.click()}
            className={`cursor-pointer rounded-2xl border-2 border-dashed p-10 text-center transition ${
              dragActive
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-slate-700 bg-navy-950/60 hover:border-cyan-500/50 hover:bg-navy-900/70'
            }`}
          >
            <UploadCloud className="mx-auto mb-3 h-10 w-10 text-cyan-400" />
            <div className="text-sm font-semibold text-white">
              Drag & drop a screenshot here, or click to browse
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Supports PNG, JPG, JPEG · Maximum file size 5 MB
            </p>
            <input
              ref={inputRef}
              type="file"
              accept=".png,.jpg,.jpeg,image/png,image/jpeg"
              className="hidden"
              onChange={(e) => {
                const picked = e.target.files?.[0];
                if (picked) handleSelectedFile(picked);
              }}
            />
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-navy-900/70 p-3.5">
              <div className="flex items-center gap-3 min-w-0">
                <FileImage className="h-5 w-5 text-cyan-400 shrink-0" />
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-white">{file.name}</div>
                  <div className="text-xs text-slate-400">
                    {(file.size / 1024).toFixed(1)} KB · {file.type}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:border-rose-500/50 hover:text-rose-300 transition"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Remove
              </button>
            </div>

            {previewUrl && (
              <div className="overflow-hidden rounded-xl border border-slate-800 bg-navy-950 p-3 flex justify-center">
                <img
                  src={previewUrl}
                  alt="Uploaded screenshot preview"
                  className="max-h-96 rounded-lg object-contain"
                />
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                disabled={loading}
                onClick={handleAnalyze}
                className="glow-cyan inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-6 py-2.5 text-sm font-semibold text-white transition hover:brightness-110 disabled:opacity-50"
              >
                <ScanLine className="h-4 w-4" />
                {loading ? 'Analyzing Screenshot...' : 'Extract Text & Analyze'}
              </button>
            </div>
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-sm text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <ScanningOverlay
          title="Performing OCR & Multimodal Image Analysis"
          subtitle="Extracting visible text, phone numbers, URLs, and inspecting visual spoofing indicators..."
        />
      )}

      {result && !loading && (
        <div className="space-y-5">
          {result.extracted_text && (
            <div className="glass-card rounded-2xl p-5">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Extracted Text (OCR)</h3>
                {result.ocr_engine && (
                  <span className="rounded bg-navy-800 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                    Engine: {result.ocr_engine}
                  </span>
                )}
              </div>
              <pre className="whitespace-pre-wrap rounded-xl border border-slate-800 bg-navy-950/75 p-4 font-mono text-xs text-slate-300 max-h-60 overflow-y-auto">
                {result.extracted_text}
              </pre>
            </div>
          )}
          <ScanReportCard result={result} />
        </div>
      )}
    </div>
  );
}
