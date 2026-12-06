# Threat Model & Mitigations (TrustVault)

- **T1 (IDOR / Guessing Document IDs - G1):** An authenticated user requests another user's document ID or URL.
  - *Mitigation:* Server checks ownership or an active non-revoked share on every request; never rely on UI hiding or ID obscurity.
- **T2 (Stale Access After Revocation - G2):** A user tries an existing link or endpoint after the owner revokes access.
  - *Mitigation:* Revocation marks the share inactive immediately (revoked_at set) and every access check queries active shares live.
- **T3 (view Escalating to download - G3):** A user with view permission calls the download endpoint or direct file route.
  - *Mitigation:* Separate view and download checks on the server so download requires explicit download permission.
- **T4 (Unauthorized Share / Revoke / Delete - G4):** A non-owner attempts to share, revoke, delete, or read another user's document audit log.
  - *Mitigation:* Enforce owner/admin checks server-side before mutating or returning audit logs.
- **T5 (Audit Trail Tampering or Duplicates - G5):** Someone tries to edit/delete audit entries or trigger duplicate entries for one action.
  - *Mitigation:* Expose no update/delete routes for audit logs, enforce append-only model guards, and record one entry per verified action.

## Security Hardening & Threat Mitigations

### 1. Malicious, Empty, or Oversized File Uploads
* **Threat:** Attackers upload executables/disallowed file types, empty payloads, or oversized files to exhaust disk space or introduce unsafe files.
* **Mitigation:** Enforced validation in `vault/services.py` (`upload_document`) rejecting empty files, files larger than **10 MB**, and extensions outside the configured allowlist (such as `.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, etc.), verified by automated tests in `vault/tests.py`.

### 2. Request Flooding & Abuse
* **Threat:** Unauthenticated scanners or authenticated clients flood API endpoints with high-rate requests.
* **Mitigation:** Configured Django REST Framework throttling in `config/settings.py` with rate limits of **60 requests/hour** for anonymous users (`anon`) and **600 requests/hour** for authenticated users (`user`).

### 3. Share Metadata Exposure
* **Threat:** Non-owners or shared viewers inspect active sharing relationships on documents they do not own.
* **Mitigation:** Updated `DocumentListCreateView.get` in `vault/views.py` to populate `active_shares` (`username`, `permission`, `granted_at` for non-revoked shares) exclusively for documents owned by `request.user`.