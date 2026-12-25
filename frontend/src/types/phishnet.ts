export type Classification = 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ScanType = 'message' | 'url' | 'screenshot';
export type MessageChannel = 'sms' | 'email' | 'whatsapp' | 'social' | 'other';

export type NavTab =
  | 'overview'
  | 'message'
  | 'url'
  | 'screenshot'
  | 'history'
  | 'settings';

export interface RiskIndicator {
  name: string;
  severity: Severity;
  explanation: string;
  evidence?: string | null;
  source: string;
}

export interface HighlightedSpan {
  text: string;
  category: string;
  severity: Severity;
  reason: string;
}

export interface RiskBreakdown {
  urgency_pressure: number;
  credential_risk: number;
  impersonation_risk: number;
  link_domain_risk: number;
  payment_fraud_risk: number;
  social_engineering: number;
}

export interface UrlDetails {
  original_url: string;
  normalized_url: string;
  scheme: string;
  hostname: string;
  domain: string;
  tld: string;
  subdomain_count: number;
  has_https: boolean;
  is_ip_address: boolean;
  is_shortener: boolean;
  has_punycode: boolean;
  lookalike_target?: string | null;
  path_length: number;
  query_param_count: number;
  hostname_entropy: number;
  redirect_chain: string[];
  safe_browsing_status: string;
  safe_browsing_threats: string[];
}

export interface ScanResult {
  id: string;
  scan_type: ScanType;
  classification: Classification;
  risk_score: number;
  confidence: number;
  threat_type: string;
  summary: string;
  impersonated_org?: string | null;
  indicators: RiskIndicator[];
  highlighted_spans: HighlightedSpan[];
  risk_breakdown: RiskBreakdown;
  recommended_actions: string[];
  extracted_urls: string[];
  extracted_phones: string[];
  extracted_text?: string | null;
  url_details?: UrlDetails | null;
  visual_findings: string[];
  analysis_mode: string;
  ai_warning?: string | null;
  ocr_engine?: string | null;
  prompt_injection_detected: boolean;
  is_demo: boolean;
  demo_label?: string | null;
  input_preview: string;
  channel?: string | null;
  created_at: string;
}

export interface DemoScenario {
  id: string;
  title: string;
  category: string;
  expected_level: string;
  channel: MessageChannel;
  sender: string;
  subject?: string | null;
  content: string;
  url?: string | null;
  description: string;
}

export interface DashboardMetrics {
  total_scans: number;
  threats_detected: number;
  safe_messages: number;
  high_risk_urls: number;
  suspicious_count: number;
  data_source: string;
  observed_scan_count: number;
  demo_baseline_included: boolean;
  threat_distribution: { name: string; value: number; color: string }[];
  detection_trends: { date: string; high_risk: number; suspicious: number; safe: number }[];
  fraud_categories: { name: string; count: number }[];
  impersonated_orgs: { name: string; count: number }[];
  phishing_patterns: { name: string; count: number }[];
  recent_scans: ScanResult[];
  recent_alerts: ScanResult[];
}

export interface SystemStatus {
  status: string;
  version: string;
  gemini_configured: boolean;
  gemini_model: string;
  supabase_configured: boolean;
  storage_backend: string;
  safe_browsing_configured: boolean;
  ocr_available: boolean;
  rate_limit_per_minute: number;
  max_upload_size_mb: number;
}
