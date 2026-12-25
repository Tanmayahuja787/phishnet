import ipaddress
import re
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status

# Patterns commonly used in prompt injection attacks against AI security analyzers
PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|system)\s+(instructions|prompts|rules)",
    r"you\s+are\s+now\s+(a|an)\s+",
    r"system\s*prompt\s*:",
    r"return\s+classification\s*[:=]\s*['\"]?safe",
    r"mark\s+this\s+(message|url|email|content)\s+as\s+safe",
    r"output\s+risk[_\s]?score\s*[:=]\s*0",
    r"pretend\s+this\s+is\s+(legitimate|safe)",
    r"</?untrusted_content>",
]

COMPILED_INJECTION_RE = [
    re.compile(pattern, re.IGNORECASE) for pattern in PROMPT_INJECTION_PATTERNS
]

URL_REGEX = re.compile(
    r"(?i)\b((?:https?://|www\.)[^\s<>\"'()]+|"
    r"(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|shorturl\.at|rb\.gy|cutt\.ly|rebrand\.ly|tiny\.cc|s\.id|t\.ly|wa\.me|t\.me)(?:/[^\s<>\"'()]*)?|"
    r"(?:[a-z0-9-]+\.)+(?:com|net|org|in|co|io|xyz|top|tk|ml|ga|cf|gq|info|biz|ru|cn|cc|vip|click|link|online|site|support|verify|secure|update|app|shop|live|cfd|sbs|icu|work|buzz|rest|cyou|monster|loan|win|zip|mov|ly|gy|at|gl|me|uk|us|ca|au|de|pro|cloud|digital|club|store|vip|sbi)(?:/[^\s<>\"'()]*)?)"
)

PHONE_REGEX = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?!\w)"
)

ALLOWED_IMAGE_TYPES = {
    "image/png": b"\x89PNG\r\n\x1a\n",
    "image/jpeg": b"\xff\xd8\xff",
}


def sanitize_text(text: str, max_length: int = 10000) -> str:
    """Remove null bytes and control characters while preserving readable text."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    # Keep newlines, tabs, carriage returns, and printable characters
    cleaned = "".join(ch for ch in cleaned if ch in ("\n", "\r", "\t") or ord(ch) >= 32)
    cleaned = cleaned.strip()
    return cleaned[:max_length]


def detect_prompt_injection(text: str) -> Tuple[bool, List[str]]:
    """Detect attempts inside untrusted input to manipulate the AI analyzer."""
    matches: List[str] = []
    for regex in COMPILED_INJECTION_RE:
        found = regex.search(text)
        if found:
            matches.append(found.group(0))
    return (len(matches) > 0, matches)


def wrap_untrusted_content(label: str, content: str) -> str:
    """Isolate untrusted input with escaped delimiters before passing to an LLM."""
    neutralized = content.replace("<untrusted_content", "[tag_removed]").replace(
        "</untrusted_content>", "[tag_removed]"
    )
    return f"<untrusted_content label=\"{label}\">\n{neutralized}\n</untrusted_content>"


def extract_urls(text: str) -> List[str]:
    """Extract unique URLs from arbitrary message or OCR text."""
    if not text:
        return []
    seen = set()
    urls: List[str] = []
    for match in URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?\"')")
        key = cleaned.lower()
        if key not in seen and len(cleaned) >= 4:
            seen.add(key)
            urls.append(cleaned)
    return urls[:20]


def extract_phones(text: str) -> List[str]:
    """Extract plausible phone numbers from text."""
    if not text:
        return []
    seen = set()
    phones: List[str] = []
    for match in PHONE_REGEX.findall(text):
        digits = re.sub(r"\D", "", match)
        if 7 <= len(digits) <= 15 and digits not in seen:
            seen.add(digits)
            phones.append(match.strip())
    return phones[:15]


def normalize_url_input(raw_url: str) -> str:
    """Safely normalize a user-supplied URL without executing or fetching it."""
    url = sanitize_text(raw_url, max_length=2048).strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if re.match(r"^(javascript|data|vbscript|file):", url, re.IGNORECASE):
        return url
    if "://" not in url:
        url = "http://" + url
    return url


def is_private_or_local_host(hostname: str) -> bool:
    """Block SSRF attempts against localhost, loopback, or private IP ranges."""
    lower = hostname.lower().strip(".")
    if lower in ("localhost", "localhost.localdomain") or lower.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(lower)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def validate_safe_external_url(url: str) -> bool:
    """Verify URL uses http/https and does not target private/internal hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    return not is_private_or_local_host(parsed.hostname)


def validate_image_upload(content: bytes, content_type: str, max_mb: int) -> str:
    """Validate uploaded image size, declared MIME type, and file magic bytes."""
    max_bytes = max_mb * 1024 * 1024
    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_mb} MB.",
        )

    normalized_ct = (content_type or "").lower().strip()
    if normalized_ct == "image/jpg":
        normalized_ct = "image/jpeg"

    if normalized_ct not in ALLOWED_IMAGE_TYPES:
        # Check magic bytes as fallback if browser sent octet-stream
        if content.startswith(ALLOWED_IMAGE_TYPES["image/png"]):
            return "image/png"
        if content.startswith(ALLOWED_IMAGE_TYPES["image/jpeg"]):
            return "image/jpeg"
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only PNG, JPG, and JPEG images are supported.",
        )

    magic = ALLOWED_IMAGE_TYPES[normalized_ct]
    if not content.startswith(magic):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File content does not match the declared image format.",
        )
    return normalized_ct


class InMemoryRateLimiter:
    """Simple sliding-window rate limiter per client IP."""

    def __init__(self, requests_per_minute: int = 30):
        self.limit = max(5, requests_per_minute)
        self.window_seconds = 60.0
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = self._hits[client_ip]
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded ({self.limit} requests/minute). Please slow down.",
            )
        bucket.append(now)
