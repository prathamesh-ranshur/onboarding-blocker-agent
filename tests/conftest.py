"""Isolate every test from the developer's .env keys and from on-disk state."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import app.graph as graph_module
from app.cache_rag import reset_rag_cache_manager
from app.config import get_settings


@pytest.fixture(autouse=True)
def isolated_app_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SKIP_REDIS", "true")
    for name in ("GOOGLE_API_KEY", "APP_API_KEY", "ADMIN_API_KEY"):
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("CHECKPOINT_SQLITE_PATH", str(tmp_path / "checkpoints.db"))
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma"))
    monkeypatch.setattr(graph_module, "_COMPILED_GRAPH", None)
    get_settings.cache_clear()
    reset_rag_cache_manager()
    yield
    get_settings.cache_clear()
    reset_rag_cache_manager()
