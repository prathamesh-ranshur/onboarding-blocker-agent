"""Tests for persistent local ChromaDB RAG backend and fallback behavior."""

from __future__ import annotations

from pathlib import Path

from app.cache_rag import HybridRAGCacheManager
from app.config import Settings


def test_chroma_persistent_indexing_retrieval_and_delete(tmp_path: Path) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    chroma_dir = tmp_path / "chroma"

    (docs_dir / "rate_limits_and_quotas.md").write_text(
        "# Rate Limits\n\n## HTTP 429\nrate_limit_exceeded retry_after_seconds backoff jitter\n",
        encoding="utf-8",
    )
    (docs_dir / "tls_certificates_and_dns.md").write_text(
        "# TLS\n\n## Chain Error\nUNABLE_TO_VERIFY_LEAF_SIGNATURE fullchain intermediate CA\n",
        encoding="utf-8",
    )

    cfg = Settings(
        skip_redis=True,
        vector_backend="chroma",
        docs_dir=docs_dir,
        chroma_persist_dir=str(chroma_dir),
        enable_cag_context_cache=False,
        google_api_key=None,
    )
    mgr = HybridRAGCacheManager(settings=cfg)
    mgr.initialize()

    assert mgr.backend == "chroma"
    assert chroma_dir.exists()

    hits = mgr.retrieve(
        "HTTP 429 rate_limit_exceeded retry_after_seconds",
        category="api_auth",
        top_k=2,
    )
    assert hits
    assert hits[0].retrieval_mode == "chroma_persistent"
    assert hits[0].source_file == "rate_limits_and_quotas.md"

    # Deleting a file and reindexing must clear stale vectors from ChromaDB.
    (docs_dir / "rate_limits_and_quotas.md").unlink()
    files, count, _ = mgr.reindex_docs()
    assert files == ["tls_certificates_and_dns.md"]
    assert count >= 1

    post_delete_hits = mgr.retrieve("rate_limit_exceeded", top_k=5)
    assert all(h.source_file != "rate_limits_and_quotas.md" for h in post_delete_hits)


def test_memory_backend_bypasses_chroma(tmp_path: Path) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "webhooks.md").write_text(
        "# Webhooks\n\n## HMAC\nERR_WEBHOOK_SIG_INVALID signature mismatch\n",
        encoding="utf-8",
    )

    cfg = Settings(
        skip_redis=True,
        vector_backend="memory",
        docs_dir=docs_dir,
        chroma_persist_dir=str(tmp_path / "unused_chroma"),
        enable_cag_context_cache=False,
        google_api_key=None,
    )
    mgr = HybridRAGCacheManager(settings=cfg)
    mgr.initialize()

    assert mgr.backend == "memory_fallback"
    assert not (tmp_path / "unused_chroma").exists()
    hits = mgr.retrieve("ERR_WEBHOOK_SIG_INVALID", category="webhooks", top_k=1)
    assert hits[0].retrieval_mode == "memory_bm25_cosine_rrf"
