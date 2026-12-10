# AI Engineering Log (`PROMPTS.md`)

## Entry 1 — 2026-12-06 | Server-Side Authorization & Private File Streaming (Access Control)
- **Commit:** `3cddd0a` *(verify earlier view/download commit from `git log --oneline` if separate)*
- **What I asked:** Create Django REST Framework endpoints to upload documents and allow authorized users to view or download them.
- **What the AI produced:** Initially suggested saving files under `MEDIA_ROOT` and returning direct file URLs in the document serializer so the frontend could open or download files straight from URLs.
- **What was wrong with it:** Direct media URLs bypass server-side authorization checks—anyone with a document ID or URL (including an unauthorized user or someone accessing an old link after revocation) could read the file without permission enforcement (**G1 / G2 risk**).
- **What I did instead:** Stored files outside public paths under `VAULT_STORAGE_ROOT` and routed both `/api/documents/<uuid>/view/` and `/api/documents/<uuid>/download/` through authenticated views that verify ownership or active share permissions on every request before returning the file (`403 Forbidden` when unauthorized).

## Entry 2 — 2026-12-07 | View vs. Download Permission Enforcement & Immediate Revocation (Authorization)
- **Commit:** `3cddd0a` *(verify earlier share/revoke commit from `git log --oneline` if separate)*
- **What I asked:** Add sharing with `view` and `download` permission levels plus immediate revocation.
- **What the AI produced:** Generated a single permission helper checking only whether a share existed for the user, and used that same check for both viewing and downloading.
- **What was wrong with it:** A user granted `view`-only access could call the download endpoint directly and download the file (**G3 violation**), and share revocation needed to take effect immediately on subsequent requests (**G2**).
- **What I did instead:** Enforced separate server-side permission checks so `view` allows viewing while `download` (or document ownership) is required to download, and updated revocation so revoking access immediately blocks subsequent view/download requests (`403 Forbidden`).

## Entry 3 — 2026-12-08 | Append-Only Audit Log Integrity (Audit Trail)
- **Commit:** `3cddd0a` *(verify earlier AuditLog commit from `git log --oneline` if separate)*
- **What I asked:** Implement an audit log endpoint to record security events (`login`, `upload`, `share`, `revoke`, `view`, `download`, `delete`) and support filtering by `document_id`.
- **What the AI produced:** Used a standard DRF `ModelViewSet` for `AuditLog`, exposing default edit and delete routes and allowing audit entries to be modified or removed.
- **What was wrong with it:** Allowing edits or deletions on audit records breaks audit trail integrity (**G5 violation**), and non-owners should not be able to read another user's document audit trail (**G4**).
- **What I did instead:** Restricted audit log reads to authorized owners/admins, added `ValidationError` guards in `AuditLog.save()` and `AuditLog.delete()` to prevent tampering, and recorded a single audit entry per verified action.

## Entry 4 — 2026-12-09 | PostgreSQL Connection & Build Dependencies on Render
- **Commit:** `d8f1eee`
- **What I asked:** Configure `config/settings.py` to use PostgreSQL via `DATABASE_URL` on Render while keeping local development working.
- **What the AI produced:** Updated `config/settings.py` to parse `DATABASE_URL` using `dj_database_url` without adding `dj-database-url` to `requirements.txt`.
- **What was wrong with it:** The Render build failed because `dj-database-url` was missing from `requirements.txt`.
- **What I did instead:** Added `dj-database-url` to `requirements.txt` and verified the build and migration pipeline against PostgreSQL.

## Entry 5 — 2026-12-09 | Production `ALLOWED_HOSTS` & Render Hostname Resolution
- **Commit:** `80545a5`
- **What I asked:** Fix `DisallowedHost` / `400` errors on `https://trustvault-snovasys-2026.onrender.com`.
- **What the AI produced:** Relied on placeholder host settings that did not account for Render's deployed hostname environment variable.
- **What was wrong with it:** Requests to `trustvault-snovasys-2026.onrender.com` were rejected with `DisallowedHost`.
- **What I did instead:** Updated `config/settings.py` to configure `ALLOWED_HOSTS` cleanly and include `RENDER_EXTERNAL_HOSTNAME`, then verified the live deployment.

## Entry 6 — 2026-12-10 | Workbench UI, Upload/Share Hardening & Security Gate Tests
- **Commit:** `3da56e2` *(or your final commit hash from `git rev-parse --short HEAD` after committing docs/tests)*
- **What I asked:** Refine the web UI into a two-column workbench, tighten upload validation and owner-only `active_shares` visibility, and add automated tests covering `G1`–`G5`.
- **What the AI produced:** Drafted UI structure, upload/share refinements, and `APITestCase` tests (`TrustVaultSecurityGatesTests`) that needed verification against actual views, status codes, and threat documentation.
- **What was wrong with it:** Unverified test assumptions or stale placeholders in `THREATS.md` would not accurately reflect the final codebase unless checked directly against `vault/tests.py` and the views.
- **What I did instead:** Verified the UI and backend behavior, ran `TrustVaultSecurityGatesTests` in `vault/tests.py`, and aligned `THREATS.md` with the exact test method names and status codes.