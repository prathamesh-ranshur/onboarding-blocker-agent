"""Sync Markdown runbooks from a shared Google Drive folder into docs/ and trigger reindex."""

from __future__ import annotations

import logging
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)

DOCS_DIR = Path(__file__).resolve().parent.parent / "docs"
SCOPES = ["https://www.googleapis.com/auth/drive.readonly"]
_FOLDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_FILENAME_RE = re.compile(r"^[A-Za-z0-9._\-]+\.md$")


def _require_folder_id() -> str:
    folder_id = os.getenv("GOOGLE_DRIVE_FOLDER_ID", "").strip()
    if not folder_id or not _FOLDER_ID_RE.fullmatch(folder_id):
        raise ValueError("GOOGLE_DRIVE_FOLDER_ID must be set to a valid Drive folder ID.")
    return folder_id


def sync_markdown_docs() -> list[str]:
    """Download valid *.md files from the configured Google Drive folder into docs/."""
    started = time.perf_counter()
    folder_id = _require_folder_id()
    creds_file = os.getenv("GOOGLE_DRIVE_CREDENTIALS", "gdrive-service-account.json")

    creds = service_account.Credentials.from_service_account_file(creds_file, scopes=SCOPES)
    service = build("drive", "v3", credentials=creds, cache_discovery=False)

    query = f"'{folder_id}' in parents and trashed = false"
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    docs_root = DOCS_DIR.resolve()
    synced: list[str] = []
    page_token: str | None = None

    while True:
        res = (
            service.files()
            .list(
                q=query,
                fields="nextPageToken, files(id, name, mimeType)",
                pageToken=page_token,
                pageSize=100,
            )
            .execute()
        )
        for item in res.get("files", []):
            name = item.get("name", "")
            mime_type = item.get("mimeType", "")
            if mime_type.startswith("application/vnd.google-apps."):
                continue
            if Path(name).name != name or not _FILENAME_RE.fullmatch(name):
                logger.warning("Skipping invalid/non-markdown Drive file: %r", name)
                continue

            dest = (docs_root / name).resolve()
            if dest.parent != docs_root:
                continue

            request = service.files().get_media(fileId=item["id"])
            with dest.open("wb") as fh:
                downloader = MediaIoBaseDownload(fh, request)
                done = False
                while not done:
                    _, done = downloader.next_chunk()
            synced.append(name)

        page_token = res.get("nextPageToken")
        if not page_token:
            break

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    logger.info("Synced %d markdown file(s) from Drive in %.1f ms: %s", len(synced), elapsed_ms, synced)
    return synced


def trigger_reindex() -> dict[str, Any] | None:
    """Trigger POST /docs/reindex on the running API server (warns cleanly if offline)."""
    base_url = os.getenv("APP_BASE_URL", "http://127.0.0.1:8090").rstrip("/")
    admin_api_key = os.getenv("ADMIN_API_KEY", "").strip()
    headers = {"X-API-Key": admin_api_key} if admin_api_key else {}

    started = time.perf_counter()
    try:
        resp = httpx.post(f"{base_url}/docs/reindex", headers=headers, timeout=30.0)
        resp.raise_for_status()
    except httpx.ConnectError:
        logger.warning(
            "API server not reachable at %s — files are saved in docs/ and will be indexed "
            "automatically when uvicorn starts (or click Reindex Docs once running).",
            base_url,
        )
        return None
    payload: dict[str, Any] = resp.json()
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    logger.info("Triggered /docs/reindex in %.1f ms: %s", elapsed_ms, payload)
    return payload


def main() -> None:
    load_dotenv()
    updated = sync_markdown_docs()
    if updated:
        trigger_reindex()


if __name__ == "__main__":
    main()
