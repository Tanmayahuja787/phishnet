import type {
  DashboardMetrics,
  DemoScenario,
  MessageChannel,
  ScanResult,
  SystemStatus,
} from '../types/phishnet';

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      ...(options?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(options?.headers || {}),
    },
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (data?.detail) {
        message = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // Keep default status error
    }
    throw new Error(message);
  }

  return response.json() as Promise<T>;
}

export const api = {
  getStatus: () => request<SystemStatus>('/status'),

  getDashboard: () => request<DashboardMetrics>('/analytics/dashboard'),

  getDemoScenarios: () => request<DemoScenario[]>('/demo/scenarios'),

  runDemoScenario: (scenarioId: string) =>
    request<ScanResult>(`/demo/run/${encodeURIComponent(scenarioId)}`, {
      method: 'POST',
    }),

  scanMessage: (payload: {
    content: string;
    channel: MessageChannel;
    sender?: string;
    subject?: string;
    is_demo?: boolean;
    demo_label?: string;
  }) =>
    request<ScanResult>('/scan/message', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  scanUrl: (payload: { url: string; is_demo?: boolean; demo_label?: string }) =>
    request<ScanResult>('/scan/url', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  scanScreenshot: (file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    return request<ScanResult>('/scan/screenshot', {
      method: 'POST',
      body: formData,
    });
  },

  getHistory: (params?: { classification?: string; scan_type?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.classification && params.classification !== 'ALL') {
      qs.set('classification', params.classification);
    }
    if (params?.scan_type && params.scan_type !== 'all') {
      qs.set('scan_type', params.scan_type);
    }
    if (params?.search?.trim()) {
      qs.set('search', params.search.trim());
    }
    const query = qs.toString();
    return request<ScanResult[]>(`/history${query ? `?${query}` : ''}`);
  },

  getScanDetail: (scanId: string) => request<ScanResult>(`/history/${encodeURIComponent(scanId)}`),

  deleteScan: (scanId: string) =>
    request<{ deleted: boolean; id: string }>(`/history/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
    }),
};
