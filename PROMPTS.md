# AI Prompts & Corrections Log

## Entry 1 - 2026-12-05 - Project Setup & Access Control Design
- **What I asked:** How to structure TrustVault with Django and DRF to enforce G1-G5.
- **What AI produced / assumed:** Suggested a baseline model/service layout and separate view/download paths.
- **What I checked / changed:** Verify that no /media/ static route is exposed and every endpoint calls a single server-side authorization helper.
