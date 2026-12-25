import ipaddress
import math
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import httpx

from app.config import settings
from app.models.schemas import (
    Classification,
    RiskBreakdown,
    RiskIndicator,
    Severity,
    UrlDetails,
)
from app.security.sanitizer import normalize_url_input, validate_safe_external_url

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click",
    "link", "vip", "buzz", "work", "rest", "cyou", "cfd", "sbs", "icu",
    "monster", "support", "online", "site", "shop", "live", "loan",
    "win", "bid", "review", "date", "stream", "download", "accountant",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "shorturl.at", "rb.gy", "cutt.ly", "rebrand.ly", "tiny.cc", "soo.gd",
    "s.id", "clck.ru", "lnkd.in", "t.ly",
}

KNOWN_BRANDS: Dict[str, List[str]] = {
    "PayPal": ["paypal.com"],
    "Amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "Google": ["google.com", "accounts.google.com"],
    "Microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "Apple": ["apple.com", "icloud.com"],
    "Netflix": ["netflix.com"],
    "Meta / Facebook": ["facebook.com", "instagram.com", "whatsapp.com"],
    "State Bank of India (SBI)": ["onlinesbi.sbi", "sbi.co.in"],
    "HDFC Bank": ["hdfcbank.com"],
    "ICICI Bank": ["icicibank.com"],
    "Chase Bank": ["chase.com"],
    "Bank of America": ["bankofamerica.com"],
    "DHL": ["dhl.com"],
    "FedEx": ["fedex.com"],
    "UPS": ["ups.com"],
    "USPS": ["usps.com"],
    "India Post": ["indiapost.gov.in"],
    "IRS": ["irs.gov"],
    "Stripe": ["stripe.com"],
}

PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update",
    "secure", "security", "kyc", "account", "suspended", "blocked",
    "wallet", "bank", "otp", "password", "auth", "confirm", "bonus",
    "reward", "prize", "claim", "refund", "invoice", "delivery",
    "parcel", "customs", "pan-card", "aadhaar", "reset", "unlock",
]

DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return round(
        -sum((count / length) * math.log2(count / length) for count in freq.values()),
        2,
    )


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _extract_registered_domain(hostname: str) -> Tuple[str, str, int]:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 1:
        return hostname, "", 0
    # Handle common two-part public suffixes like .co.in, .co.uk, .gov.in
    two_part_suffixes = {"co.in", "gov.in", "ac.in", "org.in", "co.uk", "org.uk", "com.au"}
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in two_part_suffixes:
        domain = ".".join(parts[-3:])
        tld = last_two
        sub_count = max(0, len(parts) - 3)
    else:
        domain = last_two
        tld = parts[-1]
        sub_count = max(0, len(parts) - 2)
    return domain, tld, sub_count


def _deleet(value: str) -> str:
    return (
        value.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _detect_lookalike(hostname: str, domain: str) -> Optional[str]:
    host_lower = hostname.lower()
    domain_lower = domain.lower()
    domain_label = domain_lower.split(".")[0] if domain_lower else ""

    # Normalize common homoglyph substitutions on full host, domain label, and tokens
    deleet_host = _deleet(host_lower)
    deleet_label = _deleet(domain_label)
    host_tokens = [tok for tok in re.split(r"[.-]+", host_lower) if len(tok) >= 4]

    for brand, official_domains in KNOWN_BRANDS.items():
        if any(
            host_lower == off or host_lower.endswith("." + off)
            for off in official_domains
        ):
            return None

        for off in official_domains:
            off_label = off.split(".")[0]
            if len(off_label) < 3:
                continue
            # Brand name embedded in fake domain/subdomain (incl. leetspeak like paypa1-security-check.online)
            if (off_label in host_lower or off_label in deleet_host) and not host_lower.endswith("." + off):
                return brand
            # Close edit distance typosquatting on domain label or hyphenated tokens
            if len(domain_label) >= 4:
                if _levenshtein(domain_label, off_label) == 1 or _levenshtein(deleet_label, off_label) == 1:
                    return brand
                if deleet_label == off_label and domain_label != off_label:
                    return brand
            if len(off_label) >= 5:
                for tok in host_tokens:
                    if _levenshtein(tok, off_label) == 1 or _levenshtein(_deleet(tok), off_label) == 1:
                        return brand
    return None


async def _check_google_safe_browsing(url: str) -> Tuple[str, List[str]]:
    if not settings.has_safe_browsing:
        return "not_configured", []

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={settings.google_safe_browsing_api_key.strip()}"
    )
    payload = {
        "client": {"clientId": "phishnet", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return "error", []
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                threats = sorted({m.get("threatType", "THREAT") for m in matches})
                return "flagged", threats
            return "clean", []
    except Exception:
        return "unavailable", []


async def _safe_check_redirects(url: str, max_hops: int = 4) -> List[str]:
    """Optional server-side HEAD redirect tracer guarded against SSRF."""
    if not settings.safe_redirect_check or not validate_safe_external_url(url):
        return []
    chain: List[str] = [url]
    current = url
    try:
        async with httpx.AsyncClient(
            timeout=3.5, follow_redirects=False, headers={"User-Agent": "PhishNet-SafeInspector/1.0"}
        ) as client:
            for _ in range(max_hops):
                resp = await client.head(current)
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        break
                    next_url = str(resp.url.join(location))
                    if not validate_safe_external_url(next_url):
                        chain.append("[blocked: internal/unsafe target]")
                        break
                    chain.append(next_url)
                    current = next_url
                else:
                    break
    except Exception:
        return chain if len(chain) > 1 else []
    return chain if len(chain) > 1 else []


async def analyze_url_deterministic(raw_url: str) -> Tuple[int, Classification, List[RiskIndicator], UrlDetails, RiskBreakdown, Optional[str]]:
    """Run comprehensive deterministic URL security checks without executing page content."""
    normalized = normalize_url_input(raw_url)
    indicators: List[RiskIndicator] = []
    score = 0
    impersonation_score = 0
    credential_score = 0
    lookalike_target: Optional[str] = None

    # Check dangerous schemes immediately
    if normalized.lower().startswith(DANGEROUS_SCHEMES):
        scheme = normalized.split(":", 1)[0].lower()
        indicators.append(
            RiskIndicator(
                name="Dangerous URI scheme",
                severity=Severity.CRITICAL,
                explanation=f"The '{scheme}:' scheme can execute scripts or embed malicious payloads directly.",
                evidence=normalized[:120],
                source="url_heuristic",
            )
        )
        details = UrlDetails(
            original_url=raw_url,
            normalized_url=normalized,
            scheme=scheme,
            hostname="",
            domain="",
            tld="",
            subdomain_count=0,
            has_https=False,
            is_ip_address=False,
            is_shortener=False,
            has_punycode=False,
            path_length=len(normalized),
            query_param_count=0,
            hostname_entropy=0.0,
        )
        breakdown = RiskBreakdown(link_domain_risk=100, social_engineering=60)
        return 95, Classification.HIGH_RISK, indicators, details, breakdown, None

    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "http").lower()
    hostname = (parsed.hostname or "").lower()
    has_https = scheme == "https"
    path = parsed.path or ""
    query_params = parse_qs(parsed.query)
    entropy = _shannon_entropy(hostname)

    # Check IP address host
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    domain, tld, subdomain_count = ("", "", 0)
    if not is_ip and hostname:
        domain, tld, subdomain_count = _extract_registered_domain(hostname)

    is_shortener = domain in URL_SHORTENERS or hostname in URL_SHORTENERS
    has_punycode = "xn--" in hostname

    # 1. Credential '@' trick in URL
    if "@" in (parsed.netloc or ""):
        score += 32
        indicators.append(
            RiskIndicator(
                name="Userinfo '@' obfuscation",
                severity=Severity.HIGH,
                explanation="The URL contains an '@' symbol before the host, which browsers treat as credentials to disguise the true destination.",
                evidence=parsed.netloc[:120],
                source="url_heuristic",
            )
        )

    # 2. IP-based URL
    if is_ip:
        score += 35
        indicators.append(
            RiskIndicator(
                name="IP-address host",
                severity=Severity.HIGH,
                explanation="Legitimate consumer services rarely ask users to log in via a raw IP address instead of a verified domain name.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    # 3. Punycode / IDN homograph risk
    if has_punycode:
        score += 30
        impersonation_score += 45
        indicators.append(
            RiskIndicator(
                name="Punycode / IDN domain",
                severity=Severity.HIGH,
                explanation="The hostname uses Punycode (xn--), a technique frequently abused for homograph lookalike attacks.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    # 4. Lookalike brand detection
    if not is_ip and hostname:
        lookalike_target = _detect_lookalike(hostname, domain)
        if lookalike_target:
            score += 40
            impersonation_score += 75
            indicators.append(
                RiskIndicator(
                    name="Potential brand impersonation / lookalike domain",
                    severity=Severity.CRITICAL,
                    explanation=f"This domain resembles or embeds the name of {lookalike_target} without matching an official {lookalike_target} domain.",
                    evidence=hostname,
                    source="url_heuristic",
                )
            )

    # 5. Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        score += 20
        indicators.append(
            RiskIndicator(
                name="High-risk top-level domain",
                severity=Severity.MEDIUM,
                explanation=f"The '.{tld}' TLD is disproportionately used in disposable phishing and spam campaigns.",
                evidence=domain,
                source="url_heuristic",
            )
        )

    # 6. URL Shortener
    if is_shortener:
        score += 18
        indicators.append(
            RiskIndicator(
                name="URL shortener conceals destination",
                severity=Severity.MEDIUM,
                explanation="Shortened URLs hide the true landing domain, making it harder to verify legitimacy before clicking.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    # 7. Excessive subdomains
    if subdomain_count >= 3:
        score += 22
        indicators.append(
            RiskIndicator(
                name="Excessive subdomain nesting",
                severity=Severity.HIGH,
                explanation=f"Found {subdomain_count} subdomains. Attackers stack familiar names in subdomains to obscure the real registered domain ('{domain}').",
                evidence=hostname,
                source="url_heuristic",
            )
        )
    elif subdomain_count == 2 and any(kw in hostname for kw in PHISHING_KEYWORDS):
        score += 12
        indicators.append(
            RiskIndicator(
                name="Suspicious subdomain structure",
                severity=Severity.MEDIUM,
                explanation=f"Multiple subdomains combine with sensitive keywords while the actual domain is '{domain}'.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    # 8. Phishing keywords in URL
    full_lower = (hostname + path + "?" + (parsed.query or "")).lower()
    matched_kws = [kw for kw in PHISHING_KEYWORDS if kw in full_lower]
    if matched_kws:
        kw_points = min(26, len(matched_kws) * 7)
        score += kw_points
        credential_score += min(65, len(matched_kws) * 18)
        indicators.append(
            RiskIndicator(
                name="Sensitive action keywords in URL",
                severity=Severity.HIGH if len(matched_kws) >= 3 else Severity.MEDIUM,
                explanation=f"The URL contains credential/account keywords ({', '.join(matched_kws[:5])}) commonly used on phishing landing pages.",
                evidence=", ".join(matched_kws[:6]),
                source="url_heuristic",
            )
        )

    # 9. Unusual characters / hyphens / length / entropy
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        score += 14
        indicators.append(
            RiskIndicator(
                name="Multiple hyphens in hostname",
                severity=Severity.MEDIUM,
                explanation=f"The hostname contains {hyphen_count} hyphens, a frequent trait of spoofed login portals.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    if len(normalized) > 90:
        score += 10
        indicators.append(
            RiskIndicator(
                name="Unusually long URL",
                severity=Severity.LOW,
                explanation=f"URL length is {len(normalized)} characters. Long URLs are often used to hide suspicious parameters on mobile screens.",
                evidence=f"{len(normalized)} chars",
                source="url_heuristic",
            )
        )

    if entropy >= 3.85 and not is_ip:
        score += 12
        indicators.append(
            RiskIndicator(
                name="High hostname randomness",
                severity=Severity.MEDIUM,
                explanation=f"Hostname Shannon entropy is {entropy}, which may indicate algorithmically generated or randomized phishing infrastructure.",
                evidence=hostname,
                source="url_heuristic",
            )
        )

    if parsed.port and parsed.port not in (80, 443):
        score += 15
        indicators.append(
            RiskIndicator(
                name="Non-standard port",
                severity=Severity.MEDIUM,
                explanation=f"The URL specifies port {parsed.port}, which is unusual for legitimate public websites.",
                evidence=f":{parsed.port}",
                source="url_heuristic",
            )
        )

    # 10. HTTPS note (never equate HTTPS with safety)
    if not has_https:
        score += 16
        indicators.append(
            RiskIndicator(
                name="Unencrypted HTTP connection",
                severity=Severity.MEDIUM,
                explanation="The URL does not use HTTPS, meaning data entered could be intercepted in transit.",
                evidence=scheme,
                source="url_heuristic",
            )
        )
    elif score >= 35:
        indicators.append(
            RiskIndicator(
                name="HTTPS does not guarantee legitimacy",
                severity=Severity.LOW,
                explanation="Although this URL uses HTTPS encryption, phishing sites routinely obtain free TLS certificates.",
                evidence="https://",
                source="url_heuristic",
            )
        )

    # 11. External Threat Intelligence: Google Safe Browsing
    sb_status, sb_threats = await _check_google_safe_browsing(normalized)
    if sb_status == "flagged":
        score = max(score, 90)
        indicators.append(
            RiskIndicator(
                name="Google Safe Browsing threat match",
                severity=Severity.CRITICAL,
                explanation=f"Flagged by Google Safe Browsing for: {', '.join(sb_threats)}.",
                evidence=", ".join(sb_threats),
                source="google_safe_browsing",
            )
        )

    # 12. Optional safe redirect inspection
    redirect_chain = await _safe_check_redirects(normalized)
    if redirect_chain:
        final_host = urlparse(redirect_chain[-1]).hostname or ""
        if final_host and final_host.lower() != hostname:
            score += 12
            indicators.append(
                RiskIndicator(
                    name="Cross-domain redirect detected",
                    severity=Severity.MEDIUM,
                    explanation=f"The URL redirects from '{hostname}' to a different host '{final_host}'.",
                    evidence=" -> ".join(redirect_chain[:4]),
                    source="redirect_check",
                )
            )

    final_score = max(0, min(100, score))
    if final_score >= 65:
        classification = Classification.HIGH_RISK
    elif final_score >= 30:
        classification = Classification.SUSPICIOUS
    else:
        classification = Classification.SAFE

    details = UrlDetails(
        original_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        domain=domain,
        tld=tld,
        subdomain_count=subdomain_count,
        has_https=has_https,
        is_ip_address=is_ip,
        is_shortener=is_shortener,
        has_punycode=has_punycode,
        lookalike_target=lookalike_target,
        path_length=len(path),
        query_param_count=len(query_params),
        hostname_entropy=entropy,
        redirect_chain=redirect_chain,
        safe_browsing_status=sb_status,
        safe_browsing_threats=sb_threats,
    )

    breakdown = RiskBreakdown(
        urgency_pressure=0,
        credential_risk=min(100, credential_score),
        impersonation_risk=min(100, impersonation_score),
        link_domain_risk=final_score,
        payment_fraud_risk=0,
        social_engineering=min(100, int(final_score * 0.65)),
    )

    return final_score, classification, indicators, details, breakdown, lookalike_target
