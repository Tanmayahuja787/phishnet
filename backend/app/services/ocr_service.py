import io
import shutil
from typing import Tuple

from PIL import Image


def is_tesseract_available() -> bool:
    """Check whether the Tesseract OCR executable is available on PATH."""
    return shutil.which("tesseract") is not None


def extract_text_from_image(image_bytes: bytes) -> Tuple[str, str]:
    """Extract text from PNG/JPEG bytes using Tesseract OCR when available.

    Returns (extracted_text, engine_name).
    """
    if not is_tesseract_available():
        return "", "unavailable"

    try:
        import pytesseract

        image = Image.open(io.BytesIO(image_bytes))
        if image.mode not in ("RGB", "L"):
            image = image.convert("RGB")
        text = pytesseract.image_to_string(image) or ""
        return text.strip(), "tesseract"
    except Exception:
        return "", "error"
