# Threat Model & Mitigations (TrustVault)

This document outlines the security threats considered for **TrustVault**, how server-side controls mitigate each threat across Hard Gates **G1–G5**, and the tests that verify them.

## Core Threat Model (Hard Gates G1–G5)

- **T1 (IDOR / Guessing Document IDs — G1):** An authenticated user requests another user's document ID or URL directly via the UI or API.
  - *Mitigation:* Server verifies document ownership or an active, non-revoked share for `request.user` on every request (returning `403 Forbidden` when unauthorized); never relies on UI button hiding or UUID obscurity.
  - *Verification:* Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_g1_unauthorized_idor_blocked`).

- **T2 (Stale Access After Revocation — G2):** A previously shared user attempts to view or download a document using an existing ID, route, or session after access is revoked.
  - *Mitigation:* Revocation immediately marks the share inactive (`revoked_at` set) on the server, and every view/download check queries active shares live at request time (returning `403 Forbidden` after revocation).
  - *Verification:* Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_g2_revocation_takes_effect_immediately`).

- **T3 (`view` Escalating to `download` — G3):** A user granted `view`-only access calls the download endpoint or direct file route directly.
  - *Mitigation:* View and download permissions are enforced separately on the server so downloading requires explicit `download` permission (or document ownership), returning `403 Forbidden` for `view`-only users.
  - *Verification:* Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_g3_view_permission_cannot_download`).

- **T4 (Unauthorized Share / Revoke / Delete / Audit Access — G4):** A non-owner attempts to share, revoke, delete a document, or read audit logs for a document they do not own.
  - *Mitigation:* Server enforces owner/admin authorization checks before mutating shares/documents or returning audit log records, returning `403 Forbidden` and leaving the document intact.
  - *Verification:* Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_g4_non_owner_cannot_share_revoke_delete_or_read_doc_audit`).

- **T5 (Audit Trail Tampering or Duplicates — G5):** Someone attempts to edit or delete audit log entries, or trigger duplicate entries for a single action.
  - *Mitigation:* No update or delete endpoints are exposed for audit logs, model-level `save()` and `delete()` guards raise `ValidationError` on mutation attempts, and each verified security event writes a single entry with actor, action, document, and timestamp.
  - *Verification:* Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_g5_audit_trail_append_only_and_single_entry_per_action`).

## Additional Security Hardening & Threat Mitigations

### 1. Malicious, Empty, or Oversized File Uploads
- **Threat:** Users upload empty payloads, oversized files that strain storage, or disallowed/executable file extensions.
- **Mitigation:** Enforced validation in `vault/services.py` (`upload_document`) rejecting empty files, files larger than **10 MB**, and extensions outside the configured allowlist (such as `.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`) with `400 Bad Request`.
- **Verification:** Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_upload_rejects_disallowed_extension_empty_or_oversized_file`).

### 2. Request Flooding & Abuse
- **Threat:** Unauthenticated scanners or authenticated clients send high-volume requests against API endpoints.
- **Mitigation:** Configured Django REST Framework throttling in `config/settings.py` (`60/hour` for `anon` and `600/hour` for `user`).
- **Verification:** Verified via DRF throttle settings in `config/settings.py`.

### 3. Share Metadata Exposure
- **Threat:** Non-owners or shared recipients inspect active share lists on documents they do not own.
- **Mitigation:** Updated `DocumentListCreateView.get` in `vault/views.py` so `active_shares` (`username`, `permission`, `granted_at` for active/non-revoked shares) is included only for documents owned by `request.user`.
- **Verification:** Tested in `vault/tests.py` (`TrustVaultSecurityGatesTests.test_owned_document_includes_active_shares_only_for_owner`).