"""Hybrid RAG (RedisVectorStore) + CAG (Gemini Context Cache).

Automatically falls back to an in-memory BM25 + cosine-similarity hybrid retriever
and a Python TTL exact/semantic cache whenever Redis is unreachable and
`USE_REDIS_FALLBACK=true`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config import Settings, get_settings
from app.grounding import relevance_score
from app.schemas import BlockerCategory, CacheStatsResponse, RetrievedChunk

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[a-z0-9_]+")

CATEGORY_FILE_MAP: dict[str, set[str]] = {
    "sso": {"sso_setup.md"},
    "webhooks": {"webhooks.md"},
    "api_auth": {"api_auth.md", "rate_limits_and_quotas.md"},
    "cors_networking": {"cors_and_networking.md", "tls_certificates_and_dns.md"},
}


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "overview"


@dataclass
class DocChunk:
    """Single heading-scoped chunk parsed from a Markdown setup guide."""

    chunk_id: str
    source_file: str
    section: str
    content: str
    tokens: list[str]


@dataclass(frozen=True)
class CacheScope:
    """Boundary a cached diagnosis never crosses: tenant, environment, hint, error codes."""

    customer_id: str
    environment: str
    integration_hint: str | None
    error_codes: tuple[str, ...]

    @property
    def digest(self) -> str:
        """Unambiguous, hashed so customer identifiers never appear in cache keys."""
        fields = [
            self.customer_id,
            self.environment,
            self.integration_hint,
            list(self.error_codes),
        ]
        return hashlib.sha256(json.dumps(fields).encode("utf-8")).hexdigest()


@dataclass
class _TTLCacheEntry:
    scope: CacheScope
    value: dict[str, Any]
    expires_at: float
    query_tokens: Counter[str]


class InMemoryTTLCache:
    """Thread-safe-enough Python TTL dict cache with exact and cosine semantic lookup."""

    def __init__(self, ttl_seconds: int = 1800, semantic_threshold: float = 0.88) -> None:
        self.ttl_seconds = ttl_seconds
        self.semantic_threshold = semantic_threshold
        self._store: dict[str, _TTLCacheEntry] = {}

    def _evict_expired(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self._store.items() if v.expires_at <= now]
        for k in expired:
            del self._store[k]

    @staticmethod
    def _cosine(a: Counter[str], b: Counter[str]) -> float:
        if not a or not b:
            return 0.0
        common = set(a.keys()) & set(b.keys())
        dot = sum(a[t] * b[t] for t in common)
        norm_a = math.sqrt(sum(v * v for v in a.values()))
        norm_b = math.sqrt(sum(v * v for v in b.values()))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return dot / (norm_a * norm_b)

    def get_exact(self, key: str) -> dict[str, Any] | None:
        self._evict_expired()
        entry = self._store.get(key)
        return dict(entry.value) if entry else None

    def get_semantic(self, scope: CacheScope, query_text: str) -> dict[str, Any] | None:
        """Return the closest entry in the same scope, or None.

        Without an error code, near-identical logs (401 vs 403) can have different causes,
        so those are only ever served from the exact cache.
        """
        if not scope.error_codes:
            return None
        self._evict_expired()
        q_tokens = Counter(_tokenize(query_text))
        best_score = 0.0
        best_val: dict[str, Any] | None = None
        for entry in self._store.values():
            if entry.scope != scope:
                continue
            sim = self._cosine(q_tokens, entry.query_tokens)
            if sim >= self.semantic_threshold and sim > best_score:
                best_score = sim
                best_val = dict(entry.value)
        return best_val

    def set(
        self, key: str, scope: CacheScope, query_text: str, value: dict[str, Any]
    ) -> None:
        self._evict_expired()
        self._store[key] = _TTLCacheEntry(
            scope=scope,
            value=dict(value),
            expires_at=time.monotonic() + self.ttl_seconds,
            query_tokens=Counter(_tokenize(query_text)),
        )

    def clear(self) -> None:
        self._store.clear()

    def __len__(self) -> int:
        self._evict_expired()
        return len(self._store)


class InMemoryHybridRetriever:
    """BM25 + TF-IDF cosine similarity hybrid retriever (Reciprocal Rank Fusion)."""

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.chunks: list[DocChunk] = []
        self._doc_freqs: Counter[str] = Counter()
        self._avg_dl: float = 1.0
        self._tf_idf_norms: list[float] = []
        self._tf_idf_vecs: list[dict[str, float]] = []

    def index(self, chunks: list[DocChunk]) -> None:
        self.chunks = chunks
        self._doc_freqs = Counter()
        for chunk in chunks:
            for term in set(chunk.tokens):
                self._doc_freqs[term] += 1

        n_docs = max(len(chunks), 1)
        self._avg_dl = sum(len(c.tokens) for c in chunks) / n_docs if chunks else 1.0

        self._tf_idf_vecs = []
        self._tf_idf_norms = []
        for chunk in chunks:
            counts = Counter(chunk.tokens)
            vec: dict[str, float] = {}
            for term, tf in counts.items():
                idf = math.log((n_docs + 1) / (self._doc_freqs[term] + 1)) + 1.0
                vec[term] = (1.0 + math.log(tf)) * idf
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self._tf_idf_vecs.append(vec)
            self._tf_idf_norms.append(norm)

    def idf(self, term: str) -> float:
        """Smoothed inverse document frequency over runbook chunks."""
        return math.log((len(self.chunks) + 1) / (self._doc_freqs.get(term, 0) + 1)) + 1.0

    def _bm25_scores(self, query_tokens: list[str]) -> list[float]:
        n_docs = max(len(self.chunks), 1)
        scores = [0.0] * len(self.chunks)
        for idx, chunk in enumerate(self.chunks):
            dl = len(chunk.tokens) or 1
            tf_map = Counter(chunk.tokens)
            score = 0.0
            for q in query_tokens:
                df = self._doc_freqs.get(q, 0)
                if df == 0:
                    continue
                tf = tf_map.get(q, 0)
                if tf == 0:
                    continue
                idf = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self._avg_dl))
                score += idf * (tf * (self.k1 + 1.0) / denom)
            scores[idx] = score
        return scores

    def _cosine_scores(self, query_tokens: list[str]) -> list[float]:
        n_docs = max(len(self.chunks), 1)
        q_counts = Counter(query_tokens)
        q_vec: dict[str, float] = {}
        for term, tf in q_counts.items():
            df = self._doc_freqs.get(term, 0)
            idf = math.log((n_docs + 1) / (df + 1)) + 1.0
            q_vec[term] = (1.0 + math.log(tf)) * idf
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

        scores: list[float] = []
        for vec, norm in zip(self._tf_idf_vecs, self._tf_idf_norms, strict=True):
            dot = sum(q_vec[t] * vec[t] for t in q_vec if t in vec)
            scores.append(dot / (q_norm * norm))
        return scores

    def search(
        self,
        query: str,
        top_k: int = 4,
        category: BlockerCategory | None = None,
    ) -> list[RetrievedChunk]:
        if not self.chunks:
            return []
        q_tokens = _tokenize(query)
        bm25 = self._bm25_scores(q_tokens)
        cosine = self._cosine_scores(q_tokens)

        bm25_ranks = {
            idx: rank
            for rank, idx in enumerate(
                sorted(range(len(self.chunks)), key=lambda i: bm25[i], reverse=True),
                start=1,
            )
        }
        cos_ranks = {
            idx: rank
            for rank, idx in enumerate(
                sorted(range(len(self.chunks)), key=lambda i: cosine[i], reverse=True),
                start=1,
            )
        }

        preferred_files = CATEGORY_FILE_MAP.get(category or "")
        fused: list[tuple[int, float]] = []
        for idx, chunk in enumerate(self.chunks):
            rrf = (1.0 / (60 + bm25_ranks[idx])) + (1.0 / (60 + cos_ranks[idx]))
            # Mild category affinity boost when triage narrowed the subsystem
            if preferred_files and chunk.source_file in preferred_files:
                rrf *= 1.35
            # Exact error-code boost (e.g. ERR_SAML_ACS_MISMATCH)
            for token in q_tokens:
                if token.startswith("err_") and token in chunk.tokens:
                    rrf *= 2.0
            fused.append((idx, rrf))

        fused.sort(key=lambda pair: pair[1], reverse=True)
        results: list[RetrievedChunk] = []
        for idx, score in fused[:top_k]:
            chunk = self.chunks[idx]
            results.append(
                RetrievedChunk(
                    chunk_id=chunk.chunk_id,
                    source_file=chunk.source_file,
                    section=chunk.section,
                    content=chunk.content,
                    score=round(score, 5),
                    retrieval_mode="memory_bm25_cosine_rrf",
                )
            )
        return results


class HybridRAGCacheManager:
    """Manages Redis Stack RAG + Semantic Cache + Gemini CAG with automatic fallback."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.docs_dir: Path = self.settings.docs_dir
        self.raw_docs: dict[str, str] = {}
        self.doc_sections: dict[str, list[str]] = {}
        self.chunks: list[DocChunk] = []

        self.redis_connected: bool = False
        self.backend: str = "memory_fallback"
        self.cag_status: str = "disabled"
        self.cag_cache_name: str | None = None

        self._redis_client: Any = None
        self._redis_vector_store: Any = None
        self._chroma_client: Any = None
        self._chroma_collection: Any = None

        self._memory_retriever = InMemoryHybridRetriever()
        self._memory_cache = InMemoryTTLCache(
            ttl_seconds=self.settings.cache_ttl_seconds,
            semantic_threshold=self.settings.semantic_cache_threshold,
        )

        # Telemetry counters
        self.exact_hits: int = 0
        self.semantic_hits: int = 0
        self.misses: int = 0
        self.last_reindexed_at: str | None = None

    def initialize(self) -> None:
        """Connect to Redis (or activate fallback), index docs, and warm CAG cache."""
        self._probe_redis()
        self.reindex_docs()

    def _probe_redis(self) -> None:
        """Attempt to reach Redis Stack; fall back cleanly if unavailable."""
        if self.settings.skip_redis:
            self.redis_connected = False
            self.backend = "memory_fallback"
            return
        try:
            import redis

            client = redis.Redis.from_url(
                self.settings.redis_url,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
                decode_responses=True,
            )
            if client.ping():
                self._redis_client = client
                self.redis_connected = True
                self.backend = "redis"
                logger.info("Connected to Redis Stack at %s", self.settings.redis_url)
                return
        except Exception as exc:
            logger.warning("Redis unavailable (%s); checking fallback policy.", exc)

        self.redis_connected = False
        if not self.settings.use_redis_fallback:
            raise RuntimeError(
                f"Redis at {self.settings.redis_url} is unreachable and USE_REDIS_FALLBACK=false."
            )
        self.backend = "memory_fallback"
        logger.info("Activated in-memory BM25/cosine RAG + Python TTL cache fallback.")

    def _load_and_chunk_docs(self) -> list[DocChunk]:
        """Parse all Markdown setup guides in `docs/` into heading-anchored chunks."""
        self.raw_docs = {}
        self.doc_sections = {}
        all_chunks: list[DocChunk] = []

        if not self.docs_dir.exists():
            logger.warning("Docs directory not found: %s", self.docs_dir)
            return all_chunks

        for md_path in sorted(self.docs_dir.glob("*.md")):
            text = md_path.read_text(encoding="utf-8")
            self.raw_docs[md_path.name] = text

            current_section = "Overview"
            buffer: list[str] = []
            sections_seen: list[str] = []

            def _flush(section_name: str, lines: list[str], source_file: str = md_path.name) -> None:
                body = "\n".join(lines).strip()
                if not body:
                    return
                slug = _slugify(section_name)
                all_chunks.append(
                    DocChunk(
                        chunk_id=f"{source_file}#{slug}",
                        source_file=source_file,
                        section=section_name,
                        content=body,
                        tokens=_tokenize(f"{source_file} {section_name} {body}"),
                    )
                )

            for line in text.splitlines():
                heading_match = re.match(r"^(#{1,3})\s+(.+)$", line.strip())
                if heading_match:
                    _flush(current_section, buffer)
                    current_section = heading_match.group(2).strip()
                    sections_seen.append(current_section)
                    buffer = [line]
                else:
                    buffer.append(line)

            _flush(current_section, buffer)
            self.doc_sections[md_path.name] = sections_seen

        return all_chunks

    def _init_redis_rag_and_caches(self) -> None:
        """Configure langchain-redis vector store and caches when Redis + Gemini are live."""
        if not (self.redis_connected and self.settings.llm_enabled):
            return

        try:
            from langchain_core.documents import Document
            from langchain_google_genai import GoogleGenerativeAIEmbeddings
            from langchain_redis import RedisConfig, RedisVectorStore

            embeddings = GoogleGenerativeAIEmbeddings(
                model=self.settings.gemini_embedding_model,
                google_api_key=self.settings.google_api_key,
            )
            config = RedisConfig(
                index_name="onboarding_blocker_docs",
                redis_url=self.settings.redis_url,
                metadata_schema=[
                    {"name": "source_file", "type": "tag"},
                    {"name": "section", "type": "text"},
                    {"name": "chunk_id", "type": "tag"},
                ],
            )
            self._redis_vector_store = RedisVectorStore(embeddings=embeddings, config=config)
            lc_docs = [
                Document(
                    page_content=c.content,
                    metadata={
                        "chunk_id": c.chunk_id,
                        "source_file": c.source_file,
                        "section": c.section,
                    },
                )
                for c in self.chunks
            ]
            if lc_docs:
                self._redis_vector_store.add_documents(lc_docs)

            # Deliberately no global LangChain LLM cache: it matches on prompt similarity alone,
            # so it would serve one tenant's model output to another.
            logger.info("Initialized RedisVectorStore.")
        except Exception as exc:
            logger.warning(
                "Could not initialize RedisVectorStore (%s); "
                "using in-memory hybrid retriever.",
                exc,
            )
            self._redis_vector_store = None

    def _refresh_gemini_cag_cache(self) -> bool:
        """Warm Gemini Context Cache (CAG) with core product setup guides."""
        if not self.settings.enable_cag_context_cache:
            self.cag_status = "disabled"
            self.cag_cache_name = None
            return False

        if not self.settings.llm_enabled:
            self.cag_status = "fallback_inline"
            self.cag_cache_name = None
            return False

        try:
            from langchain_core.messages import HumanMessage, SystemMessage
            from langchain_google_genai import ChatGoogleGenerativeAI, create_context_cache

            corpus = "\n\n---\n\n".join(
                f"# SOURCE_FILE: {name}\n{content}"
                for name, content in sorted(self.raw_docs.items())
            )
            pro_model = ChatGoogleGenerativeAI(
                model=self.settings.gemini_pro_model,
                google_api_key=self.settings.google_api_key,
                temperature=0.0,
            )
            cache_handle = create_context_cache(
                model=pro_model,
                messages=[
                    SystemMessage(
                        content=(
                            "You are a Principal Forward Deployed Engineer diagnosing B2B "
                            "onboarding blockers strictly from the cached AcmeCloud setup guides. "
                            "Cite exact source_file, section, and verbatim quote."
                        )
                    ),
                    HumanMessage(content=corpus),
                ],
                ttl=f"{self.settings.cag_ttl_seconds}s",
            )
            self.cag_cache_name = (
                cache_handle if isinstance(cache_handle, str) else getattr(cache_handle, "name", str(cache_handle))
            )
            self.cag_status = "active"
            logger.info("Warmed Gemini CAG context cache: %s", self.cag_cache_name)
            return True
        except Exception as exc:
            logger.warning("Gemini CAG context cache skipped (%s); falling back to inline RAG.", exc)
            self.cag_status = "fallback_inline"
            self.cag_cache_name = None
            return False

    def _hash_embed(self, text: str, dims: int = 256) -> list[float]:
        """Deterministic, zero-download L2-normalized token+bigram hash embedding."""
        vec = [0.0] * dims
        tokens = _tokenize(text)
        if not tokens:
            return vec
        features = list(tokens) + [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
        for feat in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % dims
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec

    def _should_use_chroma(self) -> bool:
        mode = self.settings.vector_backend
        return mode == "chroma" or (mode == "auto" and not self.redis_connected)

    def _sync_chroma_index(self) -> None:
        """Rebuild the persistent local ChromaDB collection cleanly from current chunks."""
        self._chroma_collection = None
        if not self._should_use_chroma():
            return
        try:
            import chromadb

            persist_path = Path(self.settings.chroma_persist_dir)
            persist_path.mkdir(parents=True, exist_ok=True)
            if self._chroma_client is None:
                self._chroma_client = chromadb.PersistentClient(path=str(persist_path))

            collection_name = "onboarding_docs"
            try:
                self._chroma_client.delete_collection(name=collection_name)
            except Exception as exc:
                logger.debug("Chroma collection %r did not exist before rebuild: %s", collection_name, exc)

            collection = self._chroma_client.get_or_create_collection(
                name=collection_name,
                metadata={"hnsw:space": "cosine"},
            )
            if self.chunks:
                ids = [c.chunk_id for c in self.chunks]
                documents = [c.content for c in self.chunks]
                metadatas = [
                    {
                        "chunk_id": c.chunk_id,
                        "source_file": c.source_file,
                        "section": c.section,
                    }
                    for c in self.chunks
                ]
                embeddings = [
                    self._hash_embed(f"{c.source_file} {c.section} {c.content}")
                    for c in self.chunks
                ]
                collection.add(
                    ids=ids,
                    documents=documents,
                    metadatas=metadatas,
                    embeddings=embeddings,
                )

            self._chroma_collection = collection
            if not self.redis_connected:
                self.backend = "chroma"
            logger.info(
                "Indexed %d chunks into persistent ChromaDB at %s",
                len(self.chunks),
                persist_path,
            )
        except Exception as exc:
            logger.warning("ChromaDB unavailable (%s); falling back to memory hybrid RAG.", exc)
            self._chroma_collection = None
            if not self.redis_connected:
                self.backend = "memory_fallback"

    def reindex_docs(self) -> tuple[list[str], int, bool]:
        """Reload all Markdown docs, rebuild indices, clear stale caches, and refresh CAG."""
        self.chunks = self._load_and_chunk_docs()
        self._memory_retriever.index(self.chunks)
        self._memory_cache.clear()
        self._init_redis_rag_and_caches()
        self._sync_chroma_index()
        cag_refreshed = self._refresh_gemini_cag_cache()
        self.last_reindexed_at = datetime.now(UTC).isoformat()
        return sorted(self.raw_docs.keys()), len(self.chunks), cag_refreshed

    def retrieve(
        self,
        query: str,
        category: BlockerCategory | None = None,
        top_k: int | None = None,
    ) -> list[RetrievedChunk]:
        """Retrieve grounded documentation chunks via Redis, ChromaDB, or hybrid fallback."""
        k = top_k or self.settings.rag_top_k
        if self._redis_vector_store is not None:
            try:
                docs_and_scores = self._redis_vector_store.similarity_search_with_score(query, k=k)
                return [
                    RetrievedChunk(
                        chunk_id=doc.metadata.get("chunk_id", "unknown"),
                        source_file=doc.metadata.get("source_file", "unknown"),
                        section=doc.metadata.get("section", "Overview"),
                        content=doc.page_content,
                        score=round(max(0.0, 1.0 - float(distance)), 5),
                        retrieval_mode="redis_vector_store",
                    )
                    for doc, distance in docs_and_scores
                ]
            except Exception as exc:
                logger.warning("Redis vector retrieval failed (%s); falling back.", exc)

        if self._chroma_collection is not None and self.chunks:
            try:
                n_candidates = min(len(self.chunks), max(k * 3, 12))
                q_tokens = _tokenize(query)
                res = self._chroma_collection.query(
                    query_embeddings=[self._hash_embed(query)],
                    n_results=n_candidates,
                    include=["documents", "metadatas", "distances"],
                )
                docs = (res.get("documents") or [[]])[0]
                metas = (res.get("metadatas") or [[]])[0]
                dists = (res.get("distances") or [[]])[0]
                preferred_files = CATEGORY_FILE_MAP.get(category or "")

                ranked: list[RetrievedChunk] = []
                for doc, meta, dist in zip(docs, metas, dists, strict=False):
                    src = str(meta.get("source_file", "unknown"))
                    sec = str(meta.get("section", "Overview"))
                    score = max(0.0, 1.0 - float(dist))
                    if preferred_files and src in preferred_files:
                        score *= 1.35
                    doc_tokens = set(_tokenize(f"{src} {sec} {doc}"))
                    for tok in q_tokens:
                        if tok.startswith("err_") and tok in doc_tokens:
                            score *= 2.0
                    ranked.append(
                        RetrievedChunk(
                            chunk_id=str(meta.get("chunk_id", "unknown")),
                            source_file=src,
                            section=sec,
                            content=doc,
                            score=round(score, 5),
                            retrieval_mode="chroma_persistent",
                        )
                    )
                ranked.sort(key=lambda c: c.score, reverse=True)
                return ranked[:k]
            except Exception as exc:
                logger.warning("ChromaDB retrieval failed (%s); falling back to memory hybrid.", exc)

        return self._memory_retriever.search(query=query, top_k=k, category=category)

    def retrieve_relevant(
        self, log: str, query: str, category: BlockerCategory | None = None
    ) -> list[RetrievedChunk]:
        """Retrieve chunks that plausibly address the log, best first; empty when none do.

        Keyword hits are merged in because vector ranking alone can miss an exact error code.
        """
        k = self.settings.rag_top_k
        candidates = {
            (c.source_file, c.section, c.content): c
            for c in (
                *self._memory_retriever.search(query=query, top_k=k, category=category),
                *self.retrieve(query=query, category=category),
            )
        }
        scored = [
            (relevance_score(log, c.content, self._memory_retriever.idf), c)
            for c in candidates.values()
        ]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [c for score, c in scored[:k] if score > 0]

    def lookup_cache(
        self, scope: CacheScope, log_sha256: str, query_text: str
    ) -> tuple[dict[str, Any] | None, str]:
        """Check exact cache first, then semantic cache. Returns (payload, layer)."""
        exact_key = f"{scope.digest}:{log_sha256}"
        if self._redis_client is not None:
            try:
                raw = self._redis_client.get(f"obo:exact:{exact_key}")
                if raw:
                    self.exact_hits += 1
                    return json.loads(raw), "exact"
            except Exception as exc:
                logger.warning("Redis exact cache read failed: %s", exc)

        exact = self._memory_cache.get_exact(exact_key)
        if exact is not None:
            self.exact_hits += 1
            return exact, "exact"

        semantic = self._memory_cache.get_semantic(scope, query_text)
        if semantic is not None:
            self.semantic_hits += 1
            return semantic, "semantic"

        self.misses += 1
        return None, "none"

    def store_cache(
        self, scope: CacheScope, log_sha256: str, query_text: str, payload: dict[str, Any]
    ) -> None:
        """Store verified diagnosis in both Redis (if connected) and local TTL cache."""
        exact_key = f"{scope.digest}:{log_sha256}"
        self._memory_cache.set(exact_key, scope, query_text, payload)
        if self._redis_client is not None:
            try:
                self._redis_client.setex(
                    f"obo:exact:{exact_key}",
                    self.settings.cache_ttl_seconds,
                    json.dumps(payload),
                )
            except Exception as exc:
                logger.warning("Redis exact cache write failed: %s", exc)

    def get_stats(self) -> CacheStatsResponse:
        total = self.exact_hits + self.semantic_hits + self.misses
        hit_rate = round((self.exact_hits + self.semantic_hits) / total, 4) if total else 0.0
        return CacheStatsResponse(
            backend=self.backend,  # type: ignore[arg-type]
            redis_connected=self.redis_connected,
            cag_status=self.cag_status,  # type: ignore[arg-type]
            cag_cache_name=self.cag_cache_name,
            exact_hits=self.exact_hits,
            semantic_hits=self.semantic_hits,
            misses=self.misses,
            hit_rate=hit_rate,
            cached_entries=len(self._memory_cache),
            indexed_chunks=len(self.chunks),
            last_reindexed_at=self.last_reindexed_at,
        )


_MANAGER: HybridRAGCacheManager | None = None


def get_rag_cache_manager(settings: Settings | None = None) -> HybridRAGCacheManager:
    """Return initialized singleton HybridRAGCacheManager."""
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = HybridRAGCacheManager(settings=settings)
        _MANAGER.initialize()
    return _MANAGER


def reset_rag_cache_manager() -> None:
    """Reset singleton manager (used by tests)."""
    global _MANAGER
    _MANAGER = None
