from django.urls import path
from .views import (
    AuditLogListView,
    CsrfTokenView,
    DocumentDetailDeleteView,
    DocumentDownloadView,
    DocumentListCreateView,
    DocumentRevokeView,
    DocumentShareView,
    DocumentViewContentView,
    LoginView,
    LogoutView,
    SignupView,
)

urlpatterns = [
    path("auth/csrf/", CsrfTokenView.as_view(), name="auth-csrf"),
    path("auth/signup/", SignupView.as_view(), name="auth-signup"),
    path("auth/login/", LoginView.as_view(), name="auth-login"),
    path("auth/logout/", LogoutView.as_view(), name="auth-logout"),
    path("documents/", DocumentListCreateView.as_view(), name="document-list-create"),
    path("documents/<uuid:doc_id>/", DocumentDetailDeleteView.as_view(), name="document-detail-delete"),
    path("documents/<uuid:doc_id>/share/", DocumentShareView.as_view(), name="document-share"),
    path("documents/<uuid:doc_id>/revoke/", DocumentRevokeView.as_view(), name="document-revoke"),
    path("documents/<uuid:doc_id>/view/", DocumentViewContentView.as_view(), name="document-view"),
    path("documents/<uuid:doc_id>/download/", DocumentDownloadView.as_view(), name="document-download"),
    path("audit-logs/", AuditLogListView.as_view(), name="audit-log-list"),
]
