"""LangGraph StateGraph orchestration with conditional routing and checkpointer persistence."""

from __future__ import annotations

import logging
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from app.agents import (
    api_auth_specialist_node,
    cache_lookup_node,
    cache_store_node,
    citation_verifier_node,
    cors_network_specialist_node,
    general_specialist_node,
    retrieve_node,
    sso_specialist_node,
    triage_node,
    webhooks_specialist_node,
)
from app.config import Settings, get_settings
from app.redactor import redact_text
from app.schemas import AgentGraphState, CitationItem, DiagnoseRequest, DiagnoseResponse

logger = logging.getLogger(__name__)


def route_after_cache(state: AgentGraphState) -> str:
    """Short-circuit graph on exact or semantic cache hit."""
    return "hit" if state.get("cache_hit") else "miss"


def route_after_triage(state: AgentGraphState) -> str:
    """Short-circuit graph when input guardrails flag escalation before RAG/LLM calls."""
    if state.get("escalate_to_human"):
        return "blocked"
    return "continue"


def route_to_specialist(state: AgentGraphState) -> str:
    """Route triaged onboarding blocker to the matching domain specialist node."""
    mapping = {
        "sso": "sso_specialist",
        "webhooks": "webhooks_specialist",
        "api_auth": "api_auth_specialist",
        "cors_networking": "cors_network_specialist",
    }
    return mapping.get(state.get("category", "unknown"), "general_specialist")


def route_after_verification(state: AgentGraphState) -> str:
    """Loop back once if citation verification fails; otherwise store or escalate."""
    if state.get("all_citations_verified"):
        return "verified"
    if state.get("retry_count", 0) <= 1 and not state.get("escalate_to_human"):
        return "retry"
    return "escalate"


def _build_checkpointer(settings: Settings) -> Any:
    """Instantiate LangGraph checkpointer (SQLite default, Redis optional, Memory fallback)."""
    if settings.checkpoint_backend == "redis":
        try:
            from langgraph.checkpoint.redis import RedisSaver  # type: ignore[import-not-found]

            saver = RedisSaver.from_conn_string(settings.redis_url)
            logger.info("Using LangGraph RedisSaver checkpointer.")
            return saver
        except Exception as exc:
            logger.warning("RedisSaver unavailable (%s); falling back to SqliteSaver.", exc)

    if settings.checkpoint_backend in ("sqlite", "redis"):
        try:
            from langgraph.checkpoint.sqlite import SqliteSaver

            db_path = Path(settings.checkpoint_sqlite_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path), check_same_thread=False)
            logger.info("Using LangGraph SqliteSaver at %s", db_path)
            return SqliteSaver(conn)
        except Exception as exc:
            logger.warning("SqliteSaver unavailable (%s); falling back to MemorySaver.", exc)

    from langgraph.checkpoint.memory import MemorySaver

    return MemorySaver()


class _FallbackCompiledGraph:
    """Minimal state-machine runner used only if `langgraph` is not installed."""

    def invoke(self, state: AgentGraphState, config: dict[str, Any] | None = None) -> AgentGraphState:
        current: dict[str, Any] = dict(state)
        current.update(cache_lookup_node(current))  # type: ignore[arg-type]
        if route_after_cache(current) == "hit":  # type: ignore[arg-type]
            return current  # type: ignore[return-value]

        current.update(triage_node(current))  # type: ignore[arg-type]
        if route_after_triage(current) == "blocked":  # type: ignore[arg-type]
            return current  # type: ignore[return-value]
        specialist_map = {
            "sso_specialist": sso_specialist_node,
            "webhooks_specialist": webhooks_specialist_node,
            "api_auth_specialist": api_auth_specialist_node,
            "cors_network_specialist": cors_network_specialist_node,
            "general_specialist": general_specialist_node,
        }
        for _ in range(2):
            current.update(retrieve_node(current))  # type: ignore[arg-type]
            node_name = route_to_specialist(current)  # type: ignore[arg-type]
            current.update(specialist_map[node_name](current))  # type: ignore[arg-type]
            current.update(citation_verifier_node(current))  # type: ignore[arg-type]
            decision = route_after_verification(current)  # type: ignore[arg-type]
            if decision == "verified":
                current.update(cache_store_node(current))  # type: ignore[arg-type]
                break
            if decision == "escalate":
                break
        return current  # type: ignore[return-value]


def build_onboarding_graph(settings: Settings | None = None) -> Any:
    """Compile the multi-agent LangGraph StateGraph with checkpointer persistence."""
    cfg = settings or get_settings()
    try:
        from langgraph.graph import END, START, StateGraph

        builder: StateGraph[AgentGraphState] = StateGraph(AgentGraphState)
        builder.add_node("cache_lookup", cache_lookup_node)
        builder.add_node("triage", triage_node)
        builder.add_node("retrieve", retrieve_node)
        builder.add_node("sso_specialist", sso_specialist_node)
        builder.add_node("webhooks_specialist", webhooks_specialist_node)
        builder.add_node("api_auth_specialist", api_auth_specialist_node)
        builder.add_node("cors_network_specialist", cors_network_specialist_node)
        builder.add_node("general_specialist", general_specialist_node)
        builder.add_node("verify_citations", citation_verifier_node)
        builder.add_node("cache_store", cache_store_node)

        builder.add_edge(START, "cache_lookup")
        builder.add_conditional_edges(
            "cache_lookup",
            route_after_cache,
            {"hit": END, "miss": "triage"},
        )
        builder.add_conditional_edges(
            "triage",
            route_after_triage,
            {"blocked": END, "continue": "retrieve"},
        )
        builder.add_conditional_edges(
            "retrieve",
            route_to_specialist,
            {
                "sso_specialist": "sso_specialist",
                "webhooks_specialist": "webhooks_specialist",
                "api_auth_specialist": "api_auth_specialist",
                "cors_network_specialist": "cors_network_specialist",
                "general_specialist": "general_specialist",
            },
        )
        for spec_node in (
            "sso_specialist",
            "webhooks_specialist",
            "api_auth_specialist",
            "cors_network_specialist",
            "general_specialist",
        ):
            builder.add_edge(spec_node, "verify_citations")

        builder.add_conditional_edges(
            "verify_citations",
            route_after_verification,
            {"verified": "cache_store", "retry": "retrieve", "escalate": END},
        )
        builder.add_edge("cache_store", END)

        checkpointer = _build_checkpointer(cfg)
        return builder.compile(checkpointer=checkpointer)
    except ImportError:  # pragma: no cover - fallback when langgraph is absent
        logger.warning("langgraph not installed; using fallback state-machine runner.")
        return _FallbackCompiledGraph()


_COMPILED_GRAPH: Any = None


def get_onboarding_graph() -> Any:
    """Return compiled singleton LangGraph instance."""
    global _COMPILED_GRAPH
    if _COMPILED_GRAPH is None:
        _COMPILED_GRAPH = build_onboarding_graph()
    return _COMPILED_GRAPH


def _initial_state(request: DiagnoseRequest, request_id: str, thread_id: str) -> AgentGraphState:
    """Redact the log and build the graph input.

    SECURITY: the checkpointer writes graph state to disk, so the raw log must never enter it.
    Every result field is reset because a reused thread_id resumes from its last checkpoint.
    """
    redaction = redact_text(request.raw_log)
    return {
        "request_id": request_id,
        "thread_id": thread_id,
        "customer_id": request.customer_id,
        "environment": request.environment,
        "integration_hint": request.integration_hint,
        "redacted_log": redaction.redacted_text,
        "redaction_count": redaction.total_redactions,
        "redaction_sha256": redaction.sha256_redacted,
        "cache_hit": False,
        "cache_layer": "none",
        "category": "unknown",
        "severity": "medium",
        "error_codes": [],
        "triage_summary": "",
        "needs_deep_diagnosis": True,
        "retrieved_chunks": [],
        "root_cause": "",
        "remediation_steps": [],
        "verification_command": "",
        "citations": [],
        "all_citations_verified": False,
        "verification_feedback": "",
        "retry_count": 0,
        "model_used": "offline-deterministic-fallback",
        "confidence": 0.0,
        "escalate_to_human": False,
    }


def run_diagnosis(request: DiagnoseRequest) -> DiagnoseResponse:
    """Execute the multi-agent graph end-to-end and return a typed DiagnoseResponse."""
    graph = get_onboarding_graph()
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    thread_id = request.thread_id or f"thr_{request.customer_id}_{uuid.uuid4().hex[:8]}"

    initial_state = _initial_state(request, request_id, thread_id)

    final_state: AgentGraphState = graph.invoke(
        initial_state,
        config={"configurable": {"thread_id": thread_id}},
    )

    redacted_preview = final_state.get("redacted_log", "")[:300]
    citations = [CitationItem(**c) for c in final_state.get("citations", [])]

    return DiagnoseResponse(
        request_id=request_id,
        thread_id=thread_id,
        customer_id=request.customer_id,
        environment=request.environment,
        category=final_state.get("category", "unknown"),
        severity=final_state.get("severity", "medium"),
        error_codes=final_state.get("error_codes", []),
        redacted_log_preview=redacted_preview,
        redaction_count=final_state.get("redaction_count", 0),
        root_cause=final_state.get("root_cause", ""),
        remediation_steps=final_state.get("remediation_steps", []),
        verification_command=final_state.get("verification_command", ""),
        citations=citations,
        all_citations_verified=final_state.get("all_citations_verified", False),
        cache_hit=final_state.get("cache_hit", False),
        cache_layer=final_state.get("cache_layer", "none"),
        model_used=final_state.get("model_used", "offline-deterministic-fallback"),
        confidence=final_state.get("confidence", 0.0),
        escalate_to_human=final_state.get("escalate_to_human", False),
    )


def stream_diagnosis(request: DiagnoseRequest):
    """Yield real-time LangGraph node completion events followed by final DiagnoseResponse."""
    graph = get_onboarding_graph()
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    thread_id = request.thread_id or f"thr_{request.customer_id}_{uuid.uuid4().hex[:8]}"

    started = time.perf_counter()
    initial_state = _initial_state(request, request_id, thread_id)
    config = {"configurable": {"thread_id": thread_id}}
    merged: dict[str, Any] = dict(initial_state)
    node_to_step = {
        "cache_lookup": "cache",
        "triage": "triage",
        "retrieve": "rag",
        "sso_specialist": "specialist",
        "webhooks_specialist": "specialist",
        "api_auth_specialist": "specialist",
        "cors_network_specialist": "specialist",
        "general_specialist": "specialist",
        "verify_citations": "verify",
    }
    last_ts = time.perf_counter()
    redact_ms = max(0, round((last_ts - started) * 1000))
    stage_timings_ms: dict[str, int] = {"redact": redact_ms}
    yield {"event": "stage", "node": "redact", "elapsed_ms": redact_ms}

    for update in graph.stream(initial_state, config=config, stream_mode="updates"):
        now = time.perf_counter()
        elapsed_ms = max(0, round((now - last_ts) * 1000))
        last_ts = now
        for node_name, delta in update.items():
            if isinstance(delta, dict):
                merged.update(delta)
            step_key = node_to_step.get(node_name)
            if step_key is not None:
                stage_timings_ms[step_key] = stage_timings_ms.get(step_key, 0) + elapsed_ms
            yield {"event": "stage", "node": node_name, "elapsed_ms": elapsed_ms}

    citations = [CitationItem(**c) for c in merged.get("citations", [])]
    response = DiagnoseResponse(
        request_id=request_id,
        thread_id=thread_id,
        customer_id=request.customer_id,
        environment=request.environment,
        category=merged.get("category", "unknown"),
        severity=merged.get("severity", "medium"),
        error_codes=merged.get("error_codes", []),
        redacted_log_preview=merged.get("redacted_log", "")[:300],
        redaction_count=merged.get("redaction_count", 0),
        root_cause=merged.get("root_cause", ""),
        remediation_steps=merged.get("remediation_steps", []),
        verification_command=merged.get("verification_command", ""),
        citations=citations,
        all_citations_verified=merged.get("all_citations_verified", False),
        cache_hit=merged.get("cache_hit", False),
        cache_layer=merged.get("cache_layer", "none"),
        model_used=merged.get("model_used", "offline-deterministic-fallback"),
        confidence=merged.get("confidence", 0.0),
        escalate_to_human=merged.get("escalate_to_human", False),
    )
    yield {"event": "result", "data": response.model_dump(), "stage_timings_ms": stage_timings_ms}
