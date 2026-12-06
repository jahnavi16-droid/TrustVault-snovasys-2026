# AI Prompts & Corrections Log

## Entry 1 - 2026-12-05 - Project Setup & Access Control Design
- **What I asked:** How to structure TrustVault with Django and DRF to enforce G1-G5.
- **What AI produced / assumed:** Suggested a baseline model/service layout and separate view/download paths.
- **What I checked / changed:** Verified that no /media/ static route is exposed and every endpoint calls a single server-side authorization helper.

## Entry 2 - 2026-12-05 - Models, Services, API Views, Tests, and UI
- **What I asked:** Commands to implement settings, models, centralized services, API routes, G1-G5 security tests, and a minimal browser UI.
- **What AI produced / assumed:** Generated PowerShell file-creation commands for Django settings, Document/DocumentShare/AuditLog models, service authorization helpers, DRF views, APITestCase tests, and index.html.
- **What I checked / changed:** Ran migrations, executed `python manage.py test` (all 5 G1-G5 tests passing), and smoke-tested login, upload, and document management in the browser.
