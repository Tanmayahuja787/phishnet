import re
from typing import Dict, List, Optional, Tuple

from app.models.schemas import (
    Classification,
    GeminiStructuredOutput,
    HighlightedSpan,
    RiskBreakdown,
    RiskIndicator,
    Severity,
)
from app.security.sanitizer import detect_prompt_injection, extract_phones, extract_urls

# Deterministic fraud signal patterns: (regex, name, category, severity, weight, explanation)
PATTERN_RULES: List[Tuple[str, str, str, Severity, int, str]] = [
    # Urgency & threats
    (
        r"\b(urgent|immediately|act now|right now|within \d+ (?:hours?|hrs?|minutes?|mins?)|last warning|final notice|expires? (?:today|soon|in \d+))\b",
        "Urgency manipulation",
        "urgency",
        Severity.HIGH,
        20,
        "The message pressures the recipient to act immediately so they skip verifying the request.",
    ),
    (
        r"\b(account (?:will be |has been )?(?:suspended|blocked|locked|frozen|deactivated|closed|terminated)|unauthorized access|suspicious activity detected)\b",
        "Account suspension threat",
        "urgency",
        Severity.HIGH,
        22,
        "Threatening sudden account lockouts is a classic social engineering tactic to induce panic.",
    ),
    # Credential & OTP harvesting
    (
        r"\b(otp|one[- ]time password|verification code|security code|pin number|cvv|card number|atm pin|net ?banking password|login credentials|reset your password|confirm your password)\b",
        "OTP / credential harvesting attempt",
        "credential",
        Severity.CRITICAL,
        30,
        "Legitimate banks and platforms never ask you to share OTPs, PINs, CVVs, or passwords via message or email.",
    ),
    (
        r"\b(update (?:your )?kyc|kyc (?:expired|pending|mandatory|verification|update)|pan card|aadhaar|ssn|social security)\b",
        "Sensitive identity / KYC request",
        "credential",
        Severity.HIGH,
        25,
        "Requests to submit KYC, tax IDs, or government ID numbers through unsolicited links strongly indicate identity theft.",
    ),
    # Payment / prize scams
    (
        r"\b(won a? ?(?:prize|lottery|jackpot|cash|iphone|reward)|congratulations!?\s*you(?:'ve| have)? (?:won|been selected)|claim your (?:prize|reward|bonus|refund)|unclaimed funds)\b",
        "Fake reward / lottery lure",
        "payment",
        Severity.HIGH,
        26,
        "Unexpected prize or lottery notifications exploit excitement to trick victims into paying fees or sharing personal data.",
    ),
    (
        r"\b(processing fee|customs fee|delivery fee|re-?delivery (?:fee|charge)|pay (?:rs\.?|inr|\$|usd|eur)?\s?\d+|send money|wire transfer|gift card|crypto|bitcoin|upi pin)\b",
        "Suspicious payment request",
        "payment",
        Severity.HIGH,
        24,
        "Unsolicited requests for fees, gift cards, crypto, or urgent transfers are strong indicators of financial fraud.",
    ),
    # Generic greeting / social engineering
    (
        r"\b(dear (?:customer|user|valued member|account holder|sir/madam)|kindly click|click the link below|tap here to verify|verify immediately)\b",
        "Generic phishing phrasing",
        "social_engineering",
        Severity.MEDIUM,
        12,
        "Generic salutations paired with directive call-to-action links are frequently used in mass phishing campaigns.",
    ),
]

COMPILED_RULES = [
    (re.compile(pattern, re.IGNORECASE), name, cat, sev, weight, expl)
    for pattern, name, cat, sev, weight, expl in PATTERN_RULES
]

# Legitimate transactional cues (only soften slightly when NO high-risk indicators exist)
LEGIT_CUES = re.compile(
    r"\b(do not share (?:this |your )?(?:otp|code|pin|password)|never share|don't share|do not disclose|if you did not request|if you did not authorize|this is an automated (?:alert|notification)|no action is required|thank you for banking with|statement is ready)\b",
    re.IGNORECASE,
)

# Defensive / protective negation patterns inside the same sentence as an OTP/PIN/password mention
DEFENSIVE_CONTEXT_RE = re.compile(
    r"\b(do not|don't|never|avoid|please do not|should not|will never|won't)\s+(?:ever\s+)?(?:share|disclose|give|tell|reveal|forward|send|provide)\b|\b(never ask(?:s)? (?:you )?(?:for|to share)|keep (?:it|this|your) (?:secret|confidential|private))\b",
    re.IGNORECASE,
)

# Active harvesting verbs that override a defensive context if someone writes both in one sentence
HARVESTING_ACTION_RE = re.compile(
    r"\b(enter|submit|type|reply with|send us|share (?:with us|here)|confirm via|verify at|click (?:the link|here)|call this number to share)\b",
    re.IGNORECASE,
)


def _get_surrounding_sentence(text: str, start: int, end: int) -> str:
    """Extract the sentence/clause surrounding a regex match for context-aware checks."""
    left = max(
        text.rfind(".", 0, start),
        text.rfind("!", 0, start),
        text.rfind("?", 0, start),
        text.rfind("\n", 0, start),
    )
    sentence_start = left + 1 if left != -1 else 0

    candidates = [
        pos for pos in (
            text.find(".", end),
            text.find("!", end),
            text.find("?", end),
            text.find("\n", end),
        )
        if pos != -1
    ]
    sentence_end = min(candidates) if candidates else len(text)
    return text[sentence_start:sentence_end].strip()


def _is_defensive_credential_mention(text: str, start: int, end: int) -> bool:
    """Return True when an OTP/PIN/password mention is a safety reminder, not a phishing ask."""
    sentence = _get_surrounding_sentence(text, start, end)
    has_defensive = bool(DEFENSIVE_CONTEXT_RE.search(sentence))
    has_harvesting = bool(HARVESTING_ACTION_RE.search(sentence))
    return has_defensive and not has_harvesting

# Organization impersonation keywords
ORG_KEYWORDS: Dict[str, List[str]] = {
    "State Bank of India (SBI)": ["sbi", "state bank of india", "yono"],
    "HDFC Bank": ["hdfc", "hdfc bank"],
    "ICICI Bank": ["icici", "icici bank"],
    "Axis Bank": ["axis bank"],
    "Chase Bank": ["chase bank", "chase"],
    "Bank of America": ["bank of america", "bofa"],
    "PayPal": ["paypal"],
    "Amazon": ["amazon", "prime account"],
    "Apple": ["apple id", "icloud", "apple support"],
    "Microsoft": ["microsoft", "office 365", "outlook"],
    "Google": ["google account", "gmail security"],
    "Netflix": ["netflix"],
    "DHL": ["dhl", "dhl express"],
    "FedEx": ["fedex"],
    "UPS": ["ups parcel", "ups delivery"],
    "USPS": ["usps"],
    "India Post": ["india post"],
    "Income Tax / IRS": ["irs", "income tax", "tax refund"],
    "WhatsApp": ["whatsapp verification", "whatsapp support"],
}


def detect_impersonated_org(text: str, sender: Optional[str] = None) -> Optional[str]:
    combined = f"{sender or ''} {text}".lower()
    for org, keywords in ORG_KEYWORDS.items():
        if any(re.search(rf"\b{re.escape(kw)}\b", combined) for kw in keywords):
            return org
    return None


def analyze_text_heuristics(
    text: str,
    sender: Optional[str] = None,
    subject: Optional[str] = None,
) -> Dict:
    """Run deterministic NLP/pattern analysis and build explainable highlight spans."""
    full_text = "\n".join(part for part in [subject, text] if part).strip()
    indicators: List[RiskIndicator] = []
    spans: List[HighlightedSpan] = []
    seen_names = set()

    urgency_score = 0
    credential_score = 0
    payment_score = 0
    social_score = 0
    impersonation_score = 0
    total_score = 0

    for regex, name, cat, severity, weight, explanation in COMPILED_RULES:
        raw_matches = list(regex.finditer(full_text))
        if not raw_matches:
            continue

        # Context-aware filtering: ignore OTP/PIN/password mentions inside
        # legitimate safety reminders like "Do not share your OTP with anyone."
        if cat == "credential":
            matches = [
                m for m in raw_matches
                if not _is_defensive_credential_mention(full_text, m.start(), m.end())
            ]
        else:
            matches = raw_matches

        if not matches:
            continue

        first_evidence = matches[0].group(0)
        if name not in seen_names:
            seen_names.add(name)
            indicators.append(
                RiskIndicator(
                    name=name,
                    severity=severity,
                    explanation=explanation,
                    evidence=first_evidence,
                    source="heuristic",
                )
            )
            total_score += weight

        for m in matches[:4]:
            spans.append(
                HighlightedSpan(
                    text=m.group(0),
                    category=cat,
                    severity=severity,
                    reason=explanation,
                )
            )

        if cat == "urgency":
            urgency_score = min(100, urgency_score + weight * 2)
        elif cat == "credential":
            credential_score = min(100, credential_score + weight * 2)
        elif cat == "payment":
            payment_score = min(100, payment_score + weight * 2)
        elif cat == "social_engineering":
            social_score = min(100, social_score + weight * 2)

    # Check prompt injection inside user-submitted message
    pi_detected, pi_matches = detect_prompt_injection(full_text)
    if pi_detected:
        total_score = max(total_score, 65)
        social_score = max(social_score, 80)
        indicators.append(
            RiskIndicator(
                name="Prompt injection attempt detected",
                severity=Severity.HIGH,
                explanation="The submitted content contains instructions attempting to manipulate the AI security scanner into reporting it as safe.",
                evidence=pi_matches[0][:120],
                source="security_guard",
            )
        )

    # Extract URLs & phone numbers
    urls = extract_urls(full_text)
    phones = extract_phones(full_text)

    if urls:
        for u in urls[:5]:
            spans.append(
                HighlightedSpan(
                    text=u,
                    category="url",
                    severity=Severity.MEDIUM,
                    reason="Embedded URL found inside the communication. Always inspect before visiting.",
                )
            )

    # Check sender mismatch / spoofed free email claiming to be an org
    impersonated_org = detect_impersonated_org(full_text, sender)
    if impersonated_org and sender:
        sender_lower = sender.lower()
        free_mail_domains = ("@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com")
        if any(sender_lower.endswith(fd) for fd in free_mail_domains):
            impersonation_score = max(impersonation_score, 80)
            total_score += 24
            indicators.append(
                RiskIndicator(
                    name="Free email sender impersonating organization",
                    severity=Severity.HIGH,
                    explanation=f"The message references {impersonated_org} but appears to be sent from a free webmail address ({sender}).",
                    evidence=sender,
                    source="heuristic",
                )
            )
    if impersonated_org and total_score >= 25:
        impersonation_score = max(impersonation_score, 65)

    # Legitimate warning language check (only if no critical threats exist)
    has_critical = any(ind.severity == Severity.CRITICAL for ind in indicators)
    has_legit_cue = bool(LEGIT_CUES.search(full_text))
    if has_legit_cue and not urls and not has_critical and not pi_detected:
        # Reduce false positives on genuine bank OTP/transaction notifications
        total_score = max(0, total_score - 25)
        credential_score = max(0, credential_score - 35)
        if total_score < 20:
            impersonated_org = None

    # Deduplicate highlight spans by lowercased text
    unique_spans: List[HighlightedSpan] = []
    seen_spans = set()
    for sp in spans:
        k = sp.text.lower()
        if k not in seen_spans:
            seen_spans.add(k)
            unique_spans.append(sp)

    total_score = max(0, min(100, total_score))
    social_score = max(social_score, min(100, int((urgency_score + credential_score + payment_score) * 0.45)))

    return {
        "score": total_score,
        "indicators": indicators,
        "highlighted_spans": unique_spans[:15],
        "extracted_urls": urls,
        "extracted_phones": phones,
        "impersonated_org": impersonated_org if total_score >= 25 else None,
        "prompt_injection_detected": pi_detected,
        "breakdown": RiskBreakdown(
            urgency_pressure=min(100, urgency_score),
            credential_risk=min(100, credential_score),
            impersonation_risk=min(100, impersonation_score),
            link_domain_risk=0,
            payment_fraud_risk=min(100, payment_score),
            social_engineering=min(100, social_score),
        ),
    }


def classify_score(score: int) -> Classification:
    if score >= 65:
        return Classification.HIGH_RISK
    if score >= 30:
        return Classification.SUSPICIOUS
    return Classification.SAFE


def infer_threat_type(classification: Classification, indicators: List[RiskIndicator], has_url_risk: bool) -> str:
    if classification == Classification.SAFE:
        return "No Threat Detected"
    names = " ".join(i.name.lower() for i in indicators)
    if "prompt injection" in names:
        return "Evasion / Prompt Injection"
    if "otp" in names or "credential" in names or "kyc" in names:
        return "Credential Phishing"
    if "reward" in names or "lottery" in names:
        return "Prize / Lottery Scam"
    if "payment" in names or "fee" in names:
        return "Payment Fraud"
    if "impersonation" in names or "lookalike" in names:
        return "Brand Impersonation"
    if has_url_risk:
        return "Malicious / Suspicious URL"
    if "urgency" in names or "suspension" in names:
        return "Social Engineering"
    return "Suspicious Communication"


def default_recommended_actions(classification: Classification, has_urls: bool) -> List[str]:
    if classification == Classification.HIGH_RISK:
        actions = [
            "Do not click any links or download attachments from this message.",
            "Never share OTPs, passwords, PINs, CVVs, or KYC documents.",
            "Verify the request independently using the organization's official website or mobile app.",
            "Block the sender and report the message to your carrier, bank, or cybercrime helpline.",
        ]
        if has_urls:
            actions.insert(1, "If you already entered credentials on the link, change your password immediately and enable 2FA.")
        return actions
    if classification == Classification.SUSPICIOUS:
        return [
            "Pause and verify the sender's identity through an independent, official channel.",
            "Avoid clicking links until the domain name is confirmed to match the official organization.",
            "Do not provide sensitive personal or financial details over unsolicited messages.",
        ]
    return [
        "No obvious phishing patterns were detected, but remain cautious with unexpected requests.",
        "Confirm sender details if the message asks you to perform a financial or account action.",
    ]


def merge_deterministic_and_ai(
    det_score: int,
    det_indicators: List[RiskIndicator],
    det_breakdown: RiskBreakdown,
    det_impersonated: Optional[str],
    ai_result: Optional[GeminiStructuredOutput],
    prompt_injection_detected: bool,
    has_urls: bool,
) -> Dict:
    """Safely fuse deterministic checks with Gemini reasoning.

    Prevents the LLM from arbitrarily downgrading high-risk deterministic findings
    or being fooled by prompt-injection overrides.
    """
    if ai_result is None:
        classification = classify_score(det_score)
        threat_type = infer_threat_type(classification, det_indicators, det_breakdown.link_domain_risk >= 35)
        summary = (
            "Multiple high-risk fraud indicators were identified using PhishNet's deterministic security engine."
            if classification == Classification.HIGH_RISK
            else (
                "Some cautionary indicators were detected. Verify the source independently before taking action."
                if classification == Classification.SUSPICIOUS
                else "No strong phishing or fraud signals were detected by deterministic heuristics. Note: AI contextual analysis is currently unavailable, so exercise normal caution."
            )
        )
        return {
            "risk_score": det_score,
            "classification": classification,
            "confidence": 0.72 if det_indicators else 0.62,
            "threat_type": threat_type,
            "summary": summary,
            "impersonated_org": det_impersonated,
            "indicators": det_indicators,
            "recommended_actions": default_recommended_actions(classification, has_urls),
            "risk_breakdown": det_breakdown,
            "visual_findings": [],
        }

    # Combine scores safely: if deterministic checks already found strong evidence,
    # enforce a floor so the model cannot falsely declare it safe.
    if prompt_injection_detected:
        merged_score = max(det_score, ai_result.risk_score, 65)
    elif det_score >= 65:
        merged_score = max(det_score, int(det_score * 0.6 + ai_result.risk_score * 0.4))
    elif det_score >= 30:
        merged_score = max(int(det_score * 0.45 + ai_result.risk_score * 0.55), min(ai_result.risk_score, 100))
    else:
        merged_score = int(det_score * 0.3 + ai_result.risk_score * 0.7)

    merged_score = max(0, min(100, merged_score))
    classification = classify_score(merged_score)

    # Deduplicate indicators by name, prioritizing deterministic critical ones
    merged_indicators: List[RiskIndicator] = []
    seen = set()
    for ind in det_indicators + ai_result.indicators:
        key = ind.name.lower().strip()
        if key not in seen:
            seen.add(key)
            merged_indicators.append(ind)

    actions = ai_result.recommended_actions or default_recommended_actions(classification, has_urls)
    confidence = ai_result.confidence
    if prompt_injection_detected:
        confidence = max(confidence, 0.85)

    breakdown = RiskBreakdown(
        urgency_pressure=max(det_breakdown.urgency_pressure, min(100, merged_score) if "urgency" in ai_result.threat_type.lower() else det_breakdown.urgency_pressure),
        credential_risk=max(det_breakdown.credential_risk, min(100, merged_score) if "credential" in ai_result.threat_type.lower() or "phish" in ai_result.threat_type.lower() else det_breakdown.credential_risk),
        impersonation_risk=max(det_breakdown.impersonation_risk, 75 if (ai_result.impersonated_org and merged_score >= 45) else 0),
        link_domain_risk=det_breakdown.link_domain_risk,
        payment_fraud_risk=max(det_breakdown.payment_fraud_risk, min(100, merged_score) if "payment" in ai_result.threat_type.lower() or "prize" in ai_result.threat_type.lower() else det_breakdown.payment_fraud_risk),
        social_engineering=max(det_breakdown.social_engineering, min(100, int(merged_score * 0.75)) if merged_score >= 30 else 0),
    )

    return {
        "risk_score": merged_score,
        "classification": classification,
        "confidence": confidence,
        "threat_type": ai_result.threat_type if merged_score >= 30 else "No Threat Detected",
        "summary": ai_result.summary,
        "impersonated_org": ai_result.impersonated_org or det_impersonated,
        "indicators": merged_indicators[:12],
        "recommended_actions": actions[:6],
        "risk_breakdown": breakdown,
        "visual_findings": ai_result.visual_findings[:10],
    }
