"""Application configuration using Pydantic Settings v2."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict

    _HAS_PYDANTIC_SETTINGS = True
except ImportError:  # pragma: no cover - fallback for minimal offline test environments
    from pydantic import BaseModel as BaseSettings  # type: ignore[assignment]

    SettingsConfigDict = dict  # type: ignore[assignment,misc]
    _HAS_PYDANTIC_SETTINGS = False


class Settings(BaseSettings):
    """Runtime settings for the Onboarding Blocker Agent."""

    if _HAS_PYDANTIC_SETTINGS:
        model_config = SettingsConfigDict(
            env_file=".env",
            env_file_encoding="utf-8",
            extra="ignore",
        )

    app_name: str = Field(default="onboarding-blocker-agent")
    app_version: str = Field(default="1.0.0")
    environment: Literal["development", "staging", "production", "test"] = Field(
        default="development"
    )
    log_level: str = Field(default="INFO")

    # Gemini model tiering (consolidated langchain-google-genai>=4.6.1)
    google_api_key: str | None = Field(default=None)
    gemini_fast_model: str = Field(default="gemini-2.5-flash")
    gemini_pro_model: str = Field(default="gemini-2.5-pro")
    gemini_embedding_model: str = Field(default="models/gemini-embedding-001")

    # CAG (Gemini Context Cache)
    enable_cag_context_cache: bool = Field(default=True)
    cag_ttl_seconds: int = Field(default=3600, ge=300, le=86400)

    # Redis Stack + automatic fallback
    redis_url: str = Field(default="redis://localhost:6379/0")
    skip_redis: bool = Field(default=False)
    use_redis_fallback: bool = Field(default=True)
    vector_backend: Literal["auto", "redis", "chroma", "memory"] = Field(default="auto")
    chroma_persist_dir: str = Field(default=".chroma")
    semantic_cache_threshold: float = Field(default=0.88, ge=0.5, le=1.0)
    cache_ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    rag_top_k: int = Field(default=4, ge=1, le=10)

    # Documentation root
    docs_dir: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parent.parent / "docs"
    )

    # LangGraph checkpointer persistence
    checkpoint_backend: Literal["sqlite", "memory", "redis"] = Field(default="sqlite")
    checkpoint_sqlite_path: str = Field(default=".checkpoints/onboarding_agent.db")

    # Optional LangSmith observability
    langsmith_tracing: bool = Field(default=False)
    langsmith_api_key: str | None = Field(default=None)
    langsmith_project: str = Field(default="onboarding-blocker-agent")

    # Security middleware
    app_api_key: str | None = Field(default=None)
    admin_api_key: str | None = Field(default=None)
    rate_limit_rpm: int = Field(default=30, ge=1, le=600)

    @property
    def llm_enabled(self) -> bool:
        """True when a real Google API key is configured for live Gemini calls."""
        return bool(self.google_api_key and self.google_api_key.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    if _HAS_PYDANTIC_SETTINGS:
        return Settings()
    # Minimal env-var loader if pydantic-settings is not installed
    return Settings(
        google_api_key=os.getenv("GOOGLE_API_KEY") or None,
        gemini_fast_model=os.getenv("GEMINI_FAST_MODEL", "gemini-2.5-flash"),
        gemini_pro_model=os.getenv("GEMINI_PRO_MODEL", "gemini-2.5-pro"),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        skip_redis=os.getenv("SKIP_REDIS", "false").lower() == "true",
        use_redis_fallback=os.getenv("USE_REDIS_FALLBACK", "true").lower() == "true",
        vector_backend=os.getenv("VECTOR_BACKEND", "auto"),  # type: ignore[arg-type]
        chroma_persist_dir=os.getenv("CHROMA_PERSIST_DIR", ".chroma"),
    )
