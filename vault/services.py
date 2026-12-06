import os
import uuid
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from .models import AuditLog, Document, DocumentShare

User = get_user_model()
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_UPLOAD_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".txt",
    ".csv",
    ".md",
    ".doc",
    ".docx",
}


def record_audit(actor, action, document=None, target_user=None):
    return AuditLog.objects.create(
        actor=actor,
        action=action,
        document=document,
        document_title=document.title if document else "",
        target_user=target_user,
    )


def get_active_share(user, document):
    return (
        DocumentShare.objects.filter(
            document=document,
            shared_with=user,
            revoked_at__isnull=True,
        )
        .order_by("-created_at")
        .first()
    )


def authorize_document(user, doc_id, required_level):
    """
    required_level:
      - 'view': owner or active share ('view' or 'download')
      - 'download': owner or active share ('download' only)
      - 'owner': owner only (share, revoke, delete)
      - 'audit': owner or staff/admin
    """
    if not user or not user.is_authenticated:
        raise PermissionDenied("Authentication required.")

    try:
        doc = Document.objects.get(id=doc_id)
    except (Document.DoesNotExist, ValueError):
        raise NotFound("Document not found.")

    is_owner = doc.owner_id == user.id
    is_admin = bool(getattr(user, "is_staff", False) or getattr(user, "is_superuser", False))

    if required_level == "owner":
        if not is_owner:
            raise PermissionDenied("Only the document owner can perform this action.")
        return doc

    if required_level == "audit":
        if not (is_owner or is_admin):
            raise PermissionDenied("Only the owner or an admin can view audit logs.")
        return doc

    if is_owner:
        return doc

    share = get_active_share(user, doc)
    if not share:
        raise PermissionDenied("You do not have access to this document.")

    if required_level == "download" and share.permission != DocumentShare.Permission.DOWNLOAD:
        raise PermissionDenied("Download permission is not granted for this document.")

    return doc


def get_document_file_path(doc):
    os.makedirs(settings.VAULT_STORAGE_ROOT, exist_ok=True)
    storage_root = os.path.realpath(settings.VAULT_STORAGE_ROOT)
    file_path = os.path.realpath(os.path.join(storage_root, doc.stored_filename))
    if not file_path.startswith(storage_root + os.sep):
        raise PermissionDenied("Invalid file path.")
    return file_path


@transaction.atomic
@transaction.atomic
def upload_document(owner, title, uploaded_file):
    if not uploaded_file:
        raise ValidationError("A file is required.")

    file_size = getattr(uploaded_file, "size", 0) or 0
    if file_size <= 0:
        raise ValidationError("Uploaded file is empty.")
    if file_size > MAX_UPLOAD_BYTES:
        raise ValidationError("File size exceeds the 10 MB limit.")

    ext = os.path.splitext(uploaded_file.name or "")[1].lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise ValidationError(f"Unsupported file type '{ext or 'unknown'}'.")

    os.makedirs(settings.VAULT_STORAGE_ROOT, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex}.bin"
    full_path = os.path.join(settings.VAULT_STORAGE_ROOT, stored_name)

    written_bytes = 0
    try:
        with open(full_path, "wb") as dest:
            for chunk in uploaded_file.chunks():
                written_bytes += len(chunk)
                if written_bytes > MAX_UPLOAD_BYTES:
                    raise ValidationError("File size exceeds the 10 MB limit.")
                dest.write(chunk)
    except Exception:
        if os.path.exists(full_path):
            os.remove(full_path)
        raise

    doc = Document.objects.create(
        owner=owner,
        title=(title or "").strip() or uploaded_file.name,
        stored_filename=stored_name,
        original_filename=uploaded_file.name,
        content_type=getattr(uploaded_file, "content_type", "") or "application/octet-stream",
        file_size=written_bytes,
    )
    record_audit(actor=owner, action=AuditLog.Action.UPLOAD, document=doc)
    return doc

@transaction.atomic
def share_document(actor, doc_id, target_username, permission):
    doc = authorize_document(actor, doc_id, required_level="owner")

    if permission not in DocumentShare.Permission.values:
        raise ValidationError("Permission must be 'view' or 'download'.")

    try:
        target_user = User.objects.get(username=target_username)
    except User.DoesNotExist:
        raise NotFound("Target user not found.")

    if target_user.id == doc.owner_id:
        raise ValidationError("Owner already has full access to their own document.")

    now = timezone.now()
    DocumentShare.objects.filter(
        document=doc,
        shared_with=target_user,
        revoked_at__isnull=True,
    ).update(revoked_at=now)

    share = DocumentShare.objects.create(
        document=doc,
        shared_with=target_user,
        permission=permission,
        granted_by=actor,
    )
    record_audit(actor=actor, action=AuditLog.Action.SHARE, document=doc, target_user=target_user)
    return share


@transaction.atomic
def revoke_document_access(actor, doc_id, target_username):
    doc = authorize_document(actor, doc_id, required_level="owner")

    try:
        target_user = User.objects.get(username=target_username)
    except User.DoesNotExist:
        raise NotFound("Target user not found.")

    now = timezone.now()
    updated_count = DocumentShare.objects.filter(
        document=doc,
        shared_with=target_user,
        revoked_at__isnull=True,
    ).update(revoked_at=now)

    if updated_count == 0:
        raise ValidationError("No active share exists for this user on this document.")

    record_audit(actor=actor, action=AuditLog.Action.REVOKE, document=doc, target_user=target_user)
    return updated_count


@transaction.atomic
def delete_document(actor, doc_id):
    doc = authorize_document(actor, doc_id, required_level="owner")
    file_path = get_document_file_path(doc)
    record_audit(actor=actor, action=AuditLog.Action.DELETE, document=doc)
    doc.delete()
    if os.path.exists(file_path):
        os.remove(file_path)
