import tempfile
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from rest_framework import status
from rest_framework.test import APITestCase
from .models import AuditLog, Document

User = get_user_model()


class TrustVaultSecurityGatesTests(APITestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.override = override_settings(VAULT_STORAGE_ROOT=self.temp_dir.name)
        self.override.enable()
        self.addCleanup(self.override.disable)

        self.owner = User.objects.create_user(username="alice", password="Password123!")
        self.viewer = User.objects.create_user(username="bob", password="Password123!")
        self.outsider = User.objects.create_user(username="mallory", password="Password123!")

        self.client.force_authenticate(user=self.owner)
        upload = SimpleUploadedFile("secret.txt", b"confidential payload", content_type="text/plain")
        res = self.client.post("/api/documents/", {"title": "Board Memo", "file": upload}, format="multipart")
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.doc_id = res.data["id"]

    def test_g1_unauthorized_idor_blocked(self):
        self.client.force_authenticate(user=self.outsider)
        view_res = self.client.get(f"/api/documents/{self.doc_id}/view/")
        dl_res = self.client.get(f"/api/documents/{self.doc_id}/download/")
        self.assertEqual(view_res.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(dl_res.status_code, status.HTTP_403_FORBIDDEN)

    def test_g2_revocation_takes_effect_immediately(self):
        self.client.force_authenticate(user=self.owner)
        share_res = self.client.post(
            f"/api/documents/{self.doc_id}/share/",
            {"username": "bob", "permission": "view"},
            format="json",
        )
        self.assertEqual(share_res.status_code, status.HTTP_201_CREATED)

        self.client.force_authenticate(user=self.viewer)
        ok_res = self.client.get(f"/api/documents/{self.doc_id}/view/")
        self.assertEqual(ok_res.status_code, status.HTTP_200_OK)

        self.client.force_authenticate(user=self.owner)
        revoke_res = self.client.post(
            f"/api/documents/{self.doc_id}/revoke/",
            {"username": "bob"},
            format="json",
        )
        self.assertEqual(revoke_res.status_code, status.HTTP_200_OK)

        self.client.force_authenticate(user=self.viewer)
        after_revoke = self.client.get(f"/api/documents/{self.doc_id}/view/")
        self.assertEqual(after_revoke.status_code, status.HTTP_403_FORBIDDEN)

    def test_g3_view_permission_cannot_download(self):
        self.client.force_authenticate(user=self.owner)
        self.client.post(
            f"/api/documents/{self.doc_id}/share/",
            {"username": "bob", "permission": "view"},
            format="json",
        )

        self.client.force_authenticate(user=self.viewer)
        view_res = self.client.get(f"/api/documents/{self.doc_id}/view/")
        dl_res = self.client.get(f"/api/documents/{self.doc_id}/download/")
        self.assertEqual(view_res.status_code, status.HTTP_200_OK)
        self.assertEqual(dl_res.status_code, status.HTTP_403_FORBIDDEN)

    def test_g4_non_owner_cannot_share_revoke_delete_or_read_doc_audit(self):
        self.client.force_authenticate(user=self.outsider)
        self.assertEqual(
            self.client.post(
                f"/api/documents/{self.doc_id}/share/",
                {"username": "bob", "permission": "view"},
                format="json",
            ).status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertEqual(
            self.client.post(
                f"/api/documents/{self.doc_id}/revoke/",
                {"username": "bob"},
                format="json",
            ).status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertEqual(
            self.client.delete(f"/api/documents/{self.doc_id}/").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertEqual(
            self.client.get(f"/api/audit-logs/?document_id={self.doc_id}").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertTrue(Document.objects.filter(id=self.doc_id).exists())

    def test_g5_audit_trail_append_only_and_single_entry_per_action(self):
        self.client.force_authenticate(user=self.owner)
        res = self.client.get(f"/api/documents/{self.doc_id}/view/")
        self.assertEqual(res.status_code, status.HTTP_200_OK)

        view_logs = AuditLog.objects.filter(
            document_id=self.doc_id,
            actor=self.owner,
            action=AuditLog.Action.VIEW,
        )
        self.assertEqual(view_logs.count(), 1)

        entry = view_logs.first()
        entry.action = AuditLog.Action.DELETE
        with self.assertRaises(ValidationError):
            entry.save()
        with self.assertRaises(ValidationError):
            entry.delete()
