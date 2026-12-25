from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class Classification(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK = "HIGH RISK"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ScanType(str, Enum):
    MESSAGE = "message"
    URL = "url"
    SCREENSHOT = "screenshot"


class MessageChannel(str, Enum):
    SMS = "sms"
    EMAIL = "email"
    WHATSAPP = "whatsapp"
    SOCIAL = "social"
    OTHER = "other"


class RiskIndicator(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    severity: Severity
    explanation: str = Field(..., min_length=1, max_length=600)
    evidence: Optional[str] = Field(default=None, max_length=300)
    source: str = Field(default="heuristic", max_length=40)


class HighlightedSpan(BaseModel):
    text: str
    category: str
    severity: Severity
    reason: str


class RiskBreakdown(BaseModel):
    urgency_pressure: int = Field(0, ge=0, le=100)
    credential_risk: int = Field(0, ge=0, le=100)
    impersonation_risk: int = Field(0, ge=0, le=100)
    link_domain_risk: int = Field(0, ge=0, le=100)
    payment_fraud_risk: int = Field(0, ge=0, le=100)
    social_engineering: int = Field(0, ge=0, le=100)


class UrlDetails(BaseModel):
    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    tld: str
    subdomain_count: int
    has_https: bool
    is_ip_address: bool
    is_shortener: bool
    has_punycode: bool
    lookalike_target: Optional[str] = None
    path_length: int
    query_param_count: int
    hostname_entropy: float
    redirect_chain: List[str] = Field(default_factory=list)
    safe_browsing_status: str = "not_configured"
    safe_browsing_threats: List[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    id: str
    scan_type: ScanType
    classification: Classification
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    threat_type: str
    summary: str
    impersonated_org: Optional[str] = None
    indicators: List[RiskIndicator] = Field(default_factory=list)
    highlighted_spans: List[HighlightedSpan] = Field(default_factory=list)
    risk_breakdown: RiskBreakdown = Field(default_factory=RiskBreakdown)
    recommended_actions: List[str] = Field(default_factory=list)
    extracted_urls: List[str] = Field(default_factory=list)
    extracted_phones: List[str] = Field(default_factory=list)
    extracted_text: Optional[str] = None
    url_details: Optional[UrlDetails] = None
    visual_findings: List[str] = Field(default_factory=list)
    analysis_mode: str = "deterministic_only"  # "gemini_ai" | "deterministic_only"
    ai_warning: Optional[str] = None
    ocr_engine: Optional[str] = None
    prompt_injection_detected: bool = False
    is_demo: bool = False
    demo_label: Optional[str] = None
    input_preview: str = ""
    channel: Optional[str] = None
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @field_validator("risk_score")
    @classmethod
    def clamp_risk_score(cls, v: int) -> int:
        return max(0, min(100, int(v)))

    @field_validator("confidence")
    @classmethod
    def clamp_confidence(cls, v: float) -> float:
        return round(max(0.0, min(1.0, float(v))), 2)


class MessageScanRequest(BaseModel):
    content: str = Field(..., min_length=3, max_length=10000)
    channel: MessageChannel = MessageChannel.SMS
    sender: Optional[str] = Field(default=None, max_length=200)
    subject: Optional[str] = Field(default=None, max_length=300)
    is_demo: bool = False
    demo_label: Optional[str] = None


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    is_demo: bool = False
    demo_label: Optional[str] = None


class DemoScenario(BaseModel):
    id: str
    title: str
    category: str
    expected_level: str
    channel: MessageChannel
    sender: str
    subject: Optional[str] = None
    content: str
    url: Optional[str] = None
    description: str


class GeminiStructuredOutput(BaseModel):
    """Schema used to validate JSON returned by Gemini."""

    risk_score: int = Field(..., ge=0, le=100)
    classification: Classification
    confidence: float = Field(..., ge=0.0, le=1.0)
    threat_type: str = Field(..., min_length=1, max_length=100)
    summary: str = Field(..., min_length=1, max_length=1200)
    impersonated_org: Optional[str] = None
    indicators: List[RiskIndicator] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    visual_findings: List[str] = Field(default_factory=list)
    extracted_text: Optional[str] = None
    extracted_urls: List[str] = Field(default_factory=list)
    extracted_phones: List[str] = Field(default_factory=list)


class DashboardMetrics(BaseModel):
    total_scans: int
    threats_detected: int
    safe_messages: int
    high_risk_urls: int
    suspicious_count: int
    data_source: str
    observed_scan_count: int
    demo_baseline_included: bool
    threat_distribution: List[Dict[str, Any]]
    detection_trends: List[Dict[str, Any]]
    fraud_categories: List[Dict[str, Any]]
    impersonated_orgs: List[Dict[str, Any]]
    phishing_patterns: List[Dict[str, Any]]
    recent_scans: List[ScanResult]
    recent_alerts: List[ScanResult]


class SystemStatus(BaseModel):
    status: str
    version: str
    gemini_configured: bool
    gemini_model: str
    supabase_configured: bool
    storage_backend: str
    safe_browsing_configured: bool
    ocr_available: bool
    rate_limit_per_minute: int
    max_upload_size_mb: int
