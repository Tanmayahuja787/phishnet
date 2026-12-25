from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BASE_DIR.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(str(BASE_DIR / ".env"), str(ROOT_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Gemini AI
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.8-flash"

    # Threat Intelligence
    google_safe_browsing_api_key: str = ""

    # Supabase
    supabase_url: str = ""
    supabase_service_role_key: str = ""

    # Server
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    rate_limit_per_minute: int = 30
    max_upload_size_mb: int = 5
    safe_redirect_check: bool = False

    # Local fallback storage path
    local_data_file: str = str(BASE_DIR / "data" / "local_scans.json")

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def has_gemini(self) -> bool:
        key = self.gemini_api_key.strip()
        return bool(key) and key != "your_gemini_api_key_here"

    @property
    def has_supabase(self) -> bool:
        url = self.supabase_url.strip()
        key = self.supabase_service_role_key.strip()
        return (
            bool(url)
            and bool(key)
            and "your-project-id" not in url
            and key != "your_supabase_service_role_key_here"
        )

    @property
    def has_safe_browsing(self) -> bool:
        return bool(self.google_safe_browsing_api_key.strip())


settings = Settings()
