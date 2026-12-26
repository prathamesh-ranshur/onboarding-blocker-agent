# Google Drive Sync Test Runbook

Temporary verification document used to confirm automatic Google Drive to `docs/` syncing and RAG reindexing.

## 1. Test Error Signature (`ERR_DRIVE_SYNC_CHECK`)

**Error signature**
- `ERR_DRIVE_SYNC_CHECK: verifying live sync from Google Drive`

**Root cause**
This file is a harmless smoke-test runbook uploaded to confirm that `scripts/sync_drive_docs.py` downloads `.md` files into `docs/` and triggers `POST /docs/reindex`.

**Fix**
1. Confirm the top bar chunk count increased after running `sync_drive_docs.py`.
2. Delete this file from the Drive folder and via **Manage Docs** once verification succeeds.

**Verification command**
```powershell
uv run python scripts\sync_drive_docs.py
```
