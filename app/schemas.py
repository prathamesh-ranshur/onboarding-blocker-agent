"""Flat Pydantic v2 contracts for API I/O, specialist outputs, and LangGraph state."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field

BlockerCategory = Literal["sso", "webhooks", "api_auth", "cors_networking", "unknown"]
SeverityLevel = Literal["critical", "high", "medium", "low"]
EnvironmentName = Literal["production", "staging", "sandbox"]
CacheLayer = Literal["none", "exact", "semantic", "cag"]


class DiagnoseRequest(BaseModel):
    """Incoming customer onboarding blocker payload (strict validation)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    customer_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Unique B2B tenant or customer identifier.",
    )
    raw_log: str = Field(
        ...,
        min_length=10,
        max_length=50000,
        description="Raw customer setup log or error trace (redacted deterministically before LLM calls).",
    )
    environment: EnvironmentName = Field(
        default="production",
        description="Target customer deployment environment.",
    )
    integration_hint: BlockerCategory | None = Field(
        default=None,
        description="Optional subsystem hint provided by the FDE or customer ticket.",
    )
    thread_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional LangGraph checkpointer thread ID for multi-turn persistence.",
    )


class RedactionEvent(BaseModel):
    """Audit record for a single deterministic PII/secret redaction rule."""

    rule_name: str
    placeholder: str
    count: int = Field(ge=1)


class RedactionResult(BaseModel):
    """Output of the deterministic regex PII/secret scrubber."""

    redacted_text: str
    total_redactions: int = Field(ge=0)
    events: list[RedactionEvent] = Field(default_factory=list)
    sha256_redacted: str


class RetrievedChunk(BaseModel):
    """A grounded documentation chunk retrieved via Redis or in-memory hybrid RAG."""

    chunk_id: str
    source_file: str
    section: str
    content: str
    score: float = Field(ge=0.0)
    retrieval_mode: str = Field(default="hybrid")


class CitationItem(BaseModel):
    """A verifiable documentation citation attached to a diagnosis."""

    source_file: str = Field(..., min_length=1)
    section: str = Field(..., min_length=1)
    quote: str = Field(..., min_length=5)
    verified: bool = Field(default=False)


class TriageResult(BaseModel):
    """Structured output produced by the fast-tier triage agent."""

    category: BlockerCategory
    severity: SeverityLevel
    error_codes: list[str] = Field(default_factory=list)
    summary: str = Field(..., min_length=5)
    needs_deep_diagnosis: bool = Field(default=True)


class SpecialistDiagnosis(BaseModel):
    """Structured output produced by a domain specialist agent."""

    root_cause: str = Field(..., min_length=10)
    remediation_steps: list[str] = Field(..., min_length=1)
    verification_command: str = Field(default="")
    citations: list[CitationItem] = Field(default_factory=list)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)


class DiagnoseResponse(BaseModel):
    """Final verified API and MCP response for an onboarding blocker diagnosis."""

    request_id: str
    thread_id: str
    customer_id: str
    environment: EnvironmentName
    category: BlockerCategory
    severity: SeverityLevel
    error_codes: list[str] = Field(default_factory=list)
    redacted_log_preview: str
    redaction_count: int = Field(ge=0)
    root_cause: str
    remediation_steps: list[str]
    verification_command: str
    citations: list[CitationItem]
    all_citations_verified: bool
    cache_hit: bool
    cache_layer: CacheLayer
    model_used: str
    confidence: float = Field(ge=0.0, le=1.0)
    escalate_to_human: bool = Field(default=False)


class HealthResponse(BaseModel):
    """Service health and backend capability report."""

    status: Literal["ok", "degraded"]
    app_name: str
    version: str
    redis_connected: bool
    rag_backend: Literal["redis", "chroma", "memory_fallback"]
    cag_status: Literal["active", "fallback_inline", "disabled"]
    llm_mode: Literal["gemini_live", "offline_deterministic"]
    indexed_chunks: int
    fast_model: str
    pro_model: str


class ReindexResponse(BaseModel):
    """Result of POST /docs/reindex."""

    status: Literal["reindexed"]
    files_loaded: list[str]
    chunks_indexed: int
    rag_backend: Literal["redis", "chroma", "memory_fallback"]
    cag_refreshed: bool


class CacheStatsResponse(BaseModel):
    """Result of GET /cache/stats."""

    backend: Literal["redis", "chroma", "memory_fallback"]
    redis_connected: bool
    cag_status: Literal["active", "fallback_inline", "disabled"]
    cag_cache_name: str | None = None
    exact_hits: int
    semantic_hits: int
    misses: int
    hit_rate: float
    cached_entries: int
    indexed_chunks: int
    last_reindexed_at: str | None = None


class AgentGraphState(TypedDict, total=False):
    """Typed state passed through the LangGraph StateGraph."""

    request_id: str
    thread_id: str
    customer_id: str
    environment: EnvironmentName
    integration_hint: BlockerCategory | None

    # Redaction outputs (the raw log is deliberately absent: state is persisted to disk)
    redacted_log: str
    redaction_count: int
    redaction_sha256: str

    # Cache state
    cache_hit: bool
    cache_layer: CacheLayer

    # Triage & retrieval
    category: BlockerCategory
    severity: SeverityLevel
    error_codes: list[str]
    triage_summary: str
    needs_deep_diagnosis: bool
    retrieved_chunks: list[dict]

    # Specialist diagnosis & verification
    root_cause: str
    remediation_steps: list[str]
    verification_command: str
    citations: list[dict]
    all_citations_verified: bool
    verification_feedback: str
    retry_count: int
    model_used: str
    confidence: float
    escalate_to_human: bool
