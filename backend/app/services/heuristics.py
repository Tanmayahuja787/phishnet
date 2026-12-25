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
        r"\b(urgent|immediately|act now|right now|asap|within \d+ (?:hours?|hrs?|minutes?|mins?|days?)|today only|last warning|final (?:notice|warning|reminder)|expires? (?:today|tonight|soon|in \d+)|time sensitive|limited time|before (?:it is|it's) too late|tonight at \d+)\b",
        "Urgency manipulation",
        "urgency",
        Severity.HIGH,
        22,
        "The message pressures the recipient to act immediately so they skip verifying the request.",
    ),
    (
        r"\b((?:account|card|debit card|credit card|wallet|upi|sim|number|connection|power|electricity|service|membership|subscription|access) (?:will be |has been |is )?(?:suspended|blocked|locked|frozen|deactivated|closed|terminated|disconnected|cut off|restricted|disabled|on hold|put on hold)|unauthorized (?:access|login|transaction|activity)|suspicious (?:activity|login|attempt|transaction)|compromised)\b",
        "Account / service suspension threat",
        "urgency",
        Severity.HIGH,
        28,
        "Threatening sudden account lockouts, SIM deactivation, or utility disconnection is a classic social engineering tactic to induce panic.",
    ),
    # Credential & OTP harvesting
    (
        r"\b(otp|one[- ]time password|verification code|security code|auth(?:entication)? code|login code|6[- ]digit code|4[- ]digit code|pin number|cvv|cvc|card number|atm pin|net ?banking password|login credentials|reset your password|confirm your password|enter your password|share (?:the|your|this) code|send (?:me )?(?:the|your|this) code|tell me the (?:code|number))\b",
        "OTP / credential harvesting attempt",
        "credential",
        Severity.CRITICAL,
        36,
        "Legitimate banks and platforms never ask you to share OTPs, codes, PINs, CVVs, or passwords via message, call, or email.",
    ),
    (
        r"\b(update (?:your )?kyc|kyc (?:expired|pending|mandatory|verification|update|suspended|incomplete)|re-?kyc|pan (?:card|update|link)|aadhaar|ssn|social security|verify your (?:identity|account|details|card|bank|wallet|email)|confirm your (?:details|identity|account|information|billing))\b",
        "Sensitive identity / KYC request",
        "credential",
        Severity.HIGH,
        30,
        "Requests to submit KYC, tax IDs, government IDs, or personal details through unsolicited links strongly indicate identity theft.",
    ),
    # Utility / Telecom / Government / Legal / Digital Arrest scams
    (
        r"\b(electricity bill|power bill|unpaid bill|bill (?:is )?(?:overdue|pending|unpaid)|electricity (?:will be )?(?:disconnected|cut)|power (?:will be )?(?:disconnected|cut)|gas connection|water supply|e-?challan|traffic (?:fine|challan|violation)|fastag|income tax (?:notice|refund|department)|tax refund|court notice|arrest warrant|digital arrest|money laundering|cbi|narcotics|police case|legal action (?:will be )?taken|warrant issued|sim (?:will be )?blocked|5g upgrade|esim upgrade)\b",
        "Authority / utility / legal intimidation scam",
        "impersonation",
        Severity.HIGH,
        34,
        "Impersonating government agencies, police, courts, telecoms, or utility providers to threaten disconnection or legal action is a widespread scam.",
    ),
    # Job / Task / Investment / Crypto scams
    (
        r"\b(part[- ]?time job|work from home|wfh job|earn (?:\$|rs\.?|inr)?\s?\d[\d,]*(?:\s*(?:per|a|/)?\s*(?:day|hr|hour|week|month))?|daily (?:income|payout|earning|profit)|like and subscribe|youtube task|telegram (?:task|group|channel)|simple task|guaranteed returns?|double your money|risk[- ]?free (?:profit|investment|trading)|crypto (?:signal|profit|giveaway|investment)|stock tips|join (?:our )?(?:whatsapp|telegram) (?:vip )?group|pre-?approved loan|instant loan|no credit check|0% interest|processing fee)\b",
        "Job, task, loan, or investment scam lure",
        "payment",
        Severity.HIGH,
        32,
        "Unsolicited offers of easy daily income, paid online tasks, guaranteed investment returns, or instant loans are hallmarks of advance-fee and pig-butchering scams.",
    ),
    # Payment / prize scams
    (
        r"\b(won a? ?(?:prize|lottery|jackpot|cash|iphone|car|reward|gift|bonus)|congratulations!?\s*you(?:'ve| have)? (?:won|been selected|been chosen)|claim your (?:prize|reward|bonus|refund|cashback|gift|free)|free (?:iphone|gift|voucher|cash|recharge|data)|lucky draw|lucky winner|unclaimed (?:funds|money|amount|balance|reward)|mystery box)\b",
        "Fake reward / lottery lure",
        "payment",
        Severity.HIGH,
        32,
        "Unexpected prize, cashback, or lottery notifications exploit excitement to trick victims into paying fees or sharing personal data.",
    ),
    (
        r"\b(processing fee|customs (?:fee|duty|charge|clearance)|delivery (?:fee|charge)|re-?delivery (?:fee|charge)|clearance fee|release fee|registration fee|pay (?:rs\.?|inr|\$|usd|eur|gbp)?\s?\d+|send (?:\$|rs\.?|inr|money|cash|payment)|transfer (?:money|funds|now)|wire transfer|gift card|google play card|apple card|itunes card|steam card|crypto|bitcoin|usdt|upi pin|scan (?:this |the )?qr|approve (?:the )?(?:payment|request|mandate)|payment (?:declined|failed|pending)|auto-?debit|renewal failed)\b",
        "Suspicious payment / fee request",
        "payment",
        Severity.HIGH,
        30,
        "Unsolicited requests for fees, gift cards, crypto, QR scans, UPI approvals, or urgent transfers are strong indicators of financial fraud.",
    ),
    # Delivery / Parcel scams
    (
        r"\b((?:parcel|package|shipment|courier|order|delivery) (?:is )?(?:held|stuck|on hold|pending|delayed|undelivered|returned|waiting|cannot be delivered|could not be delivered|failed)|incomplete (?:address|delivery)|missing address|reschedule (?:your )?delivery|update (?:your )?(?:delivery )?address|customs hold|confiscated|illegal items? (?:found|in your parcel))\b",
        "Fake parcel / delivery scam",
        "social_engineering",
        Severity.HIGH,
        28,
        "Scammers send fake delivery-failure or customs-hold messages to push victims onto phishing payment pages or into calling fake support numbers.",
    ),
    # Family / Emergency / Boss / Romance impersonation
    (
        r"\b((?:hi|hey|hello) (?:mom|mum|dad|mama|papa)|this is my new number|lost my phone|broke my phone|my phone (?:is |got )?(?:broken|stolen|lost)|stuck (?:at|in) (?:the airport|hospital|traffic|an emergency)|need (?:money|cash|help) urgently|don't tell (?:anyone|mom|dad)|keep this between us|can you buy (?:me )?(?:a )?gift card|are you (?:at your desk|available|free right now))\b",
        "Personal / emergency impersonation scam",
        "impersonation",
        Severity.HIGH,
        30,
        "Messages claiming a lost phone, new number, or sudden emergency often impersonate friends, family, or executives to pressure quick transfers.",
    ),
    # Tech support / Remote access / Malware APK
    (
        r"\b(anydesk|teamviewer|quicksupport|rustdesk|remote access|screen share|download (?:this |the )?(?:app|apk|file)|\.apk\b|install (?:this |the )?(?:app|update)|virus (?:detected|found)|device (?:is )?(?:infected|hacked)|malware detected|call (?:microsoft|apple|tech) support|helpline number)\b",
        "Remote access / malware / tech-support scam",
        "credential",
        Severity.CRITICAL,
        36,
        "Legitimate companies never ask you to install APK files or remote-access apps like AnyDesk/TeamViewer via an unsolicited message.",
    ),
    # Generic greeting / directive call-to-action
    (
        r"\b(dear (?:customer|user|valued (?:member|customer|user)|account holder|sir/madam|winner|applicant)|kindly (?:click|verify|update|pay|call|contact|submit|reply|check)|click (?:the link|here|below)|tap (?:the link|here)|open (?:the )?link|follow (?:the|this) link|verify immediately|call (?:us )?(?:immediately|now|urgently) (?:on|at))\b",
        "Generic phishing phrasing / urgent CTA",
        "social_engineering",
        Severity.MEDIUM,
        18,
        "Generic salutations paired with urgent directives to click links or call immediately are frequently used in mass phishing campaigns.",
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
        elif cat == "impersonation":
            impersonation_score = min(100, impersonation_score + weight * 2)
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

    # Legitimate warning language check (only if no critical threats, URLs, or suspicious phone CTAs exist)
    has_critical = any(ind.severity == Severity.CRITICAL for ind in indicators)
    has_legit_cue = bool(LEGIT_CUES.search(full_text))
    has_suspicious_phone_cta = bool(
        phones and re.search(r"\b(call|whatsapp|contact|dial|sms)\b", full_text, re.IGNORECASE)
    )
    if (
        has_legit_cue
        and not urls
        and not has_critical
        and not pi_detected
        and not has_suspicious_phone_cta
        and total_score < 45
    ):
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
    if "remote access" in names or "malware" in names:
        return "Tech Support / Malware Scam"
    if "otp" in names or "credential" in names or "kyc" in names:
        return "Credential Phishing"
    if "authority" in names or "utility" in names or "legal" in names:
        return "Authority / Utility Scam"
    if "personal / emergency" in names:
        return "Emergency Impersonation Scam"
    if "job" in names or "investment" in names or "loan" in names:
        return "Job / Investment Scam"
    if "parcel" in names or "delivery" in names:
        return "Parcel / Delivery Scam"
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

    # Combine scores safely:
    # - Never let the LLM downgrade strong deterministic evidence or prompt injections.
    # - Never let a low/zero deterministic score dilute a scam caught by Gemini AI!
    if prompt_injection_detected:
        merged_score = max(det_score, ai_result.risk_score, 65)
    elif det_score >= 65:
        merged_score = max(det_score, ai_result.risk_score)
    elif ai_result.risk_score >= 30:
        # AI detected meaningful contextual fraud risk — do not drag it down toward 0.
        merged_score = max(det_score, ai_result.risk_score)
    elif det_score >= 30:
        # Deterministic checks found meaningful risk even if AI was lenient.
        merged_score = max(int(det_score * 0.75 + ai_result.risk_score * 0.25), 30 if det_score >= 35 else 0)
    else:
        merged_score = max(det_score, ai_result.risk_score)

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
