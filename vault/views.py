import mimetypes
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.db.models import Q
from django.http import FileResponse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import AuditLog, Document, DocumentShare
from .services import (
    authorize_document,
    delete_document,
    get_document_file_path,
    record_audit,
    revoke_document_access,
    share_document,
    upload_document,
)

User = get_user_model()


@method_decorator(ensure_csrf_cookie, name="get")
class CsrfTokenView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"detail": "CSRF cookie set."})


class SignupView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        username = (request.data.get("username") or "").strip()
        password = request.data.get("password") or ""
        if not username or len(password) < 8:
            return Response(
                {"detail": "Username and password (min 8 chars) are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if User.objects.filter(username=username).exists():
            return Response(
                {"detail": "Username already exists."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        user = User.objects.create_user(username=username, password=password)
        login(request, user)
        return Response({"id": user.id, "username": user.username}, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        username = (request.data.get("username") or "").strip()
        password = request.data.get("password") or ""
        user = authenticate(request, username=username, password=password)
        if not user:
            return Response({"detail": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)
        login(request, user)
        return Response({"id": user.id, "username": user.username, "is_staff": user.is_staff})


class LogoutView(APIView):
    def post(self, request):
        logout(request)
        return Response({"detail": "Logged out."})


class DocumentListCreateView(APIView):
    def get(self, request):
        owned_docs = Document.objects.filter(owner=request.user).prefetch_related("shares__shared_with")
        active_shares = DocumentShare.objects.filter(
            shared_with=request.user,
            revoked_at__isnull=True,
        ).select_related("document", "document__owner")

        owned_data = []
        for doc in owned_docs:
            doc_active_shares = [
                {
                    "username": share.shared_with.username,
                    "permission": share.permission,
                    "granted_at": share.created_at.isoformat(),
                }
                for share in doc.shares.all()
                if share.revoked_at is None
            ]
            owned_data.append(
                {
                    "id": str(doc.id),
                    "title": doc.title,
                    "original_filename": doc.original_filename,
                    "file_size": doc.file_size,
                    "permission": "owner",
                    "created_at": doc.created_at,
                    "active_shares": doc_active_shares,
                }
            )

        shared_data = [
            {
                "id": str(share.document.id),
                "title": share.document.title,
                "original_filename": share.document.original_filename,
                "file_size": share.document.file_size,
                "owner": share.document.owner.username,
                "permission": share.permission,
                "created_at": share.document.created_at,
            }
            for share in active_shares
        ]

        return Response({"owned": owned_data, "shared_with_me": shared_data})

    def post(self, request):
        title = request.data.get("title", "")
        uploaded_file = request.FILES.get("file")
        doc = upload_document(owner=request.user, title=title, uploaded_file=uploaded_file)
        return Response(
            {
                "id": str(doc.id),
                "title": doc.title,
                "original_filename": doc.original_filename,
                "file_size": doc.file_size,
                "created_at": doc.created_at,
            },
            status=status.HTTP_201_CREATED,
        )


class DocumentDetailDeleteView(APIView):
    def delete(self, request, doc_id):
        delete_document(actor=request.user, doc_id=doc_id)
        return Response(status=status.HTTP_204_NO_CONTENT)


class DocumentShareView(APIView):
    def post(self, request, doc_id):
        target_username = (request.data.get("username") or "").strip()
        permission = (request.data.get("permission") or "").strip()
        share = share_document(
            actor=request.user,
            doc_id=doc_id,
            target_username=target_username,
            permission=permission,
        )
        return Response(
            {
                "share_id": str(share.id),
                "document_id": str(share.document.id),
                "shared_with": share.shared_with.username,
                "permission": share.permission,
                "created_at": share.created_at,
            },
            status=status.HTTP_201_CREATED,
        )


class DocumentRevokeView(APIView):
    def post(self, request, doc_id):
        target_username = (request.data.get("username") or "").strip()
        revoke_document_access(actor=request.user, doc_id=doc_id, target_username=target_username)
        return Response({"detail": "Access revoked immediately."})


class DocumentViewContentView(APIView):
    def get(self, request, doc_id):
        doc = authorize_document(request.user, doc_id, required_level="view")
        file_path = get_document_file_path(doc)
        record_audit(actor=request.user, action=AuditLog.Action.VIEW, document=doc)

        mime_type = doc.content_type or mimetypes.guess_type(doc.original_filename)[0] or "application/octet-stream"
        if mime_type.startswith("text/") or mime_type in {"application/json", "application/xml"}:
            with open(file_path, "rb") as f:
                text_content = f.read().decode("utf-8", errors="replace")
            return Response(
                {
                    "id": str(doc.id),
                    "title": doc.title,
                    "content_type": mime_type,
                    "content": text_content,
                }
            )

        response = FileResponse(open(file_path, "rb"), content_type=mime_type, as_attachment=False)
        response["Content-Disposition"] = f'inline; filename="{doc.original_filename}"'
        response["Cache-Control"] = "no-store, no-cache, must-revalidate"
        return response


class DocumentDownloadView(APIView):
    def get(self, request, doc_id):
        doc = authorize_document(request.user, doc_id, required_level="download")
        file_path = get_document_file_path(doc)
        record_audit(actor=request.user, action=AuditLog.Action.DOWNLOAD, document=doc)

        mime_type = doc.content_type or mimetypes.guess_type(doc.original_filename)[0] or "application/octet-stream"
        response = FileResponse(
            open(file_path, "rb"),
            content_type=mime_type,
            as_attachment=True,
            filename=doc.original_filename,
        )
        response["Cache-Control"] = "no-store"
        return response


class AuditLogListView(APIView):
    def get(self, request):
        doc_id = request.query_params.get("document_id")
        is_admin = bool(getattr(request.user, "is_staff", False) or getattr(request.user, "is_superuser", False))

        if doc_id:
            doc = authorize_document(request.user, doc_id, required_level="audit")
            logs = AuditLog.objects.filter(document=doc)
        elif is_admin:
            logs = AuditLog.objects.all()
        else:
            owned_doc_ids = Document.objects.filter(owner=request.user).values_list("id", flat=True)
            logs = AuditLog.objects.filter(Q(document_id__in=owned_doc_ids) | Q(actor=request.user))

        data = [
            {
                "id": log.id,
                "actor": log.actor.username,
                "action": log.action,
                "document_id": str(log.document_id) if log.document_id else None,
                "document_title": log.document_title,
                "target_user": log.target_user.username if log.target_user else None,
                "timestamp": log.timestamp,
            }
            for log in logs[:200]
        ]
        return Response({"results": data})