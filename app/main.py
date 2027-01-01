"""FastAPI REST API for the B2B Onboarding Blocker Agent."""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import SESSION_COOKIE, SESSION_TTL_SECONDS, AccessPolicy
from app.cache_rag import get_rag_cache_manager
from app.config import get_settings
from app.graph import get_onboarding_graph, run_diagnosis, stream_diagnosis
from app.schemas import (
    CacheStatsResponse,
    DiagnoseRequest,
    DiagnoseResponse,
    HealthResponse,
    ReindexResponse,
)
from app.security import SecurityMiddleware

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize hybrid RAG index, Redis/fallback cache, and compiled LangGraph."""
    get_rag_cache_manager()
    get_onboarding_graph()
    yield


class DocUploadRequest(BaseModel):
    filename: str = Field(..., min_length=4, max_length=80)
    content: str = Field(..., min_length=20, max_length=200_000)


class LoginRequest(BaseModel):
    key: str = Field(..., min_length=1, max_length=512)


def create_app() -> FastAPI:
    """FastAPI application factory."""
    settings = get_settings()
    app = FastAPI(
        title="B2B Onboarding Blocker Agent",
        version=settings.app_version,
        description=(
            "Multi-agent B2B onboarding diagnostics with deterministic PII/secret redaction, "
            "hybrid RAG + CAG (Redis Stack + Gemini Context Cache), LangGraph orchestration, "
            "and Python citation verification."
        ),
        lifespan=lifespan,
    )
    policy = AccessPolicy.from_keys(settings.app_api_key, settings.admin_api_key)
    app.add_middleware(
        SecurityMiddleware,
        policy=policy,
        rate_limit_rpm=settings.rate_limit_rpm,
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


    @app.get("/", include_in_schema=False)
    def web_ui() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/auth/session", tags=["auth"])
    def auth_session(request: Request) -> dict[str, object]:
        """Tell the UI who is signed in and what this deployment requires."""
        return {
            "role": policy.role_for_session(request.cookies.get(SESSION_COOKIE, "")),
            "login_required": policy.user_key is not None,
            "admin_enabled": policy.admin_key is not None,
        }

    @app.post("/auth/login", tags=["auth"])
    def auth_login(payload: LoginRequest, request: Request, response: Response) -> dict[str, str]:
        role = policy.role_for_key(payload.key.strip())
        if role is None:
            raise HTTPException(status_code=401, detail="Invalid key.")
        # TLS usually ends at the host's proxy (Render, Cloud Run), so check its header too.
        scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
        response.set_cookie(
            SESSION_COOKIE,
            policy.issue_session(role),
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=scheme.split(",")[0].strip() == "https",
            samesite="strict",
        )
        return {"role": role}

    @app.post("/auth/logout", status_code=204, tags=["auth"])
    def auth_logout(response: Response) -> None:
        response.delete_cookie(SESSION_COOKIE, httponly=True, samesite="strict")

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        cfg = get_settings()
        manager = get_rag_cache_manager()
        return HealthResponse(
            status="ok",
            app_name=cfg.app_name,
            version=cfg.app_version,
            redis_connected=manager.redis_connected,
            rag_backend=manager.backend,  # type: ignore[arg-type]
            cag_status=manager.cag_status,  # type: ignore[arg-type]
            llm_mode="gemini_live" if cfg.llm_enabled else "offline_deterministic",
            indexed_chunks=len(manager.chunks),
            fast_model=cfg.gemini_fast_model,
            pro_model=cfg.gemini_pro_model,
        )

    @app.post("/diagnose", response_model=DiagnoseResponse, tags=["diagnostics"])
    def diagnose(payload: DiagnoseRequest) -> DiagnoseResponse:
        return run_diagnosis(payload)

    @app.post("/diagnose/stream", tags=["diagnostics"])
    def diagnose_stream(payload: DiagnoseRequest) -> StreamingResponse:
        def event_gen():
            for evt in stream_diagnosis(payload):
                yield f"data: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/docs/reindex", response_model=ReindexResponse, tags=["knowledge"])
    def reindex_docs() -> ReindexResponse:
        manager = get_rag_cache_manager()
        files, count, cag_refreshed = manager.reindex_docs()
        return ReindexResponse(
            status="reindexed",
            files_loaded=files,
            chunks_indexed=count,
            rag_backend=manager.backend,  # type: ignore[arg-type]
            cag_refreshed=cag_refreshed,
        )

    @app.get("/docs/list", tags=["knowledge"])
    def list_docs() -> dict[str, object]:
        manager = get_rag_cache_manager()
        chunk_counts: dict[str, int] = {}
        for chunk in manager.chunks:
            chunk_counts[chunk.source_file] = chunk_counts.get(chunk.source_file, 0) + 1

        files = []
        if manager.docs_dir.exists():
            for path in sorted(manager.docs_dir.glob("*.md")):
                text = path.read_text(encoding="utf-8", errors="replace")
                sections = [line for line in text.splitlines() if line.startswith("## ")]
                files.append({
                    "filename": path.name,
                    "size_kb": round(path.stat().st_size / 1024, 1),
                    "sections": len(sections),
                    "chunks": chunk_counts.get(path.name, 0),
                })
        return {"files": files, "total_files": len(files)}

    @app.post("/docs/upload", response_model=ReindexResponse, tags=["knowledge"])
    def upload_doc(payload: DocUploadRequest) -> ReindexResponse:
        safe_name = Path(payload.filename).name
        if not safe_name.endswith(".md"):
            safe_name = f"{Path(safe_name).stem}.md"
        if not re.fullmatch(r"[A-Za-z0-9._\-]+\.md", safe_name):
            raise HTTPException(
                status_code=400,
                detail="Invalid filename. Use letters, numbers, -, _, or . only.",
            )

        manager = get_rag_cache_manager()
        manager.docs_dir.mkdir(parents=True, exist_ok=True)
        (manager.docs_dir / safe_name).write_text(payload.content, encoding="utf-8")
        files, count, cag_refreshed = manager.reindex_docs()
        return ReindexResponse(
            status="reindexed",
            files_loaded=files,
            chunks_indexed=count,
            rag_backend=manager.backend,  # type: ignore[arg-type]
            cag_refreshed=cag_refreshed,
        )

    @app.delete("/docs/{filename}", tags=["knowledge"])
    def delete_doc(filename: str) -> dict[str, object]:
        if Path(filename).name != filename or not re.fullmatch(r"[A-Za-z0-9._\-]+\.md", filename):
            raise HTTPException(status_code=400, detail="Invalid markdown filename.")

        manager = get_rag_cache_manager()
        docs_root = manager.docs_dir.resolve()
        target = (docs_root / filename).resolve()
        if target.parent != docs_root or not target.exists():
            raise HTTPException(status_code=404, detail="Document not found.")

        target.unlink()
        files, count, cag_refreshed = manager.reindex_docs()
        return {
            "deleted": filename,
            "status": "deleted",
            "files_loaded": files,
            "chunks_indexed": count,
            "cag_refreshed": cag_refreshed,
        }

    @app.get("/cache/stats", response_model=CacheStatsResponse, tags=["cache"])
    def cache_stats() -> CacheStatsResponse:
        manager = get_rag_cache_manager()
        return manager.get_stats()

    return app


app = create_app()


def run_server() -> None:
    """CLI entry point for `uv run onboarding-api`."""
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    run_server()
