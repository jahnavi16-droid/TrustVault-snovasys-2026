# TrustVault

Zero-trust document sharing backend and UI built with Django, Django REST Framework, PostgreSQL (with SQLite fallback for local development), and WhiteNoise.

## Security Design (G1-G5)
- **G1 (Authorization / IDOR Prevention):** Every document action checks ownership or an active, non-revoked `DocumentShare` server-side. Uploaded files live in `vault_files/` outside `/media/`.
- **G2 (Immediate Revocation):** Revoking a share sets `revoked_at` immediately and every access check queries active shares live.
- **G3 (View vs. Download Separation):** `view` and `download` use separate endpoints and permission checks; `view`-only shares cannot download.
- **G4 (Owner-Only Mutations & Audit Scopes):** Only the document owner can share, revoke, or delete a document, or view its document-scoped audit log.
- **G5 (Append-Only Audit Trail):** `AuditLog` entries cannot be updated or deleted at the model level, and no edit/delete API routes are exposed.

## Local Setup & Run

    python -m venv .venv
    .venv\Scripts\activate
    pip install django djangorestframework psycopg2-binary whitenoise python-dotenv dj-database-url
    python manage.py makemigrations
    python manage.py migrate
    python manage.py runserver

## Run Security Tests

    python manage.py test
