"""Defensive regression checks for the vault's authorization and integrity controls."""

import secrets
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from vault.models import Document
from vault.security import audit, audit_connection, blob_path, verified_events


class SecurityControls(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.owner = users.objects.create_user("fixture-owner")
        cls.recipient = users.objects.create_user("fixture-recipient")
        cls.administrator = users.objects.create_user("fixture-admin", is_staff=True)

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        keys = root / "keys"
        keys.mkdir()
        for name in ("document-1.key", "audit.key"):
            (keys / name).write_text(secrets.token_hex(32), encoding="ascii")
        settings = self.settings(DATA_DIR=root, KEY_DIR=keys)
        settings.enable()
        self.addCleanup(settings.disable)
        self.sample = b"CS3002 synthetic confidential sample, with no personal data."
        self.client.force_login(self.owner)
        result = self.client.post(reverse("upload"), {
            "file": SimpleUploadedFile("fixture.txt", self.sample),
        })
        self.document = Document.objects.get(filename="fixture.txt")
        self.assertRedirects(result, reverse("detail", args=[self.document.pk]), fetch_redirect_response=False)

    def document_url(self, action):
        return reverse(action, args=[self.document.pk])

    def grant(self, role):
        self.client.force_login(self.owner)
        result = self.client.post(self.document_url("share"), {
            "username": self.recipient.username, "role": role,
        })
        self.assertEqual(result.status_code, 302)
        self.client.force_login(self.recipient)

    def test_01_ungranted_download_is_denied(self):
        url = self.document_url("download")
        self.client.logout()
        self.assertRedirects(self.client.get(url), f"/login/?next={url}", fetch_redirect_response=False)
        self.client.force_login(self.recipient)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(self.sample, response.content)
        self.assertTrue(any(event["action"] == "download" and event["outcome"] == "denied"
                            for event in verified_events()))

    def test_02_document_permissions_are_checked_per_identifier(self):
        self.grant("viewer")
        result = self.client.post(reverse("upload"), {
            "file": SimpleUploadedFile("recipient.txt", b"Recipient's independently owned fixture"),
        })
        self.assertEqual(result.status_code, 302)
        recipient_doc = Document.objects.get(filename="recipient.txt")
        self.client.force_login(self.administrator)
        self.assertEqual(self.client.get(self.document_url("detail")).status_code, 404)
        self.client.force_login(self.owner)
        self.assertEqual(self.client.get(self.document_url("detail")).status_code, 200)
        other_url = reverse("detail", args=[recipient_doc.pk])
        self.assertEqual(self.client.get(other_url).status_code, 404)

    def test_03_storage_contains_encrypted_document(self):
        stored = blob_path(self.document.storage_id).read_bytes()
        self.assertNotIn(self.sample, stored)
        self.assertEqual(len(stored), len(self.sample) + 12 + 16)
        self.assertEqual(self.client.get(self.document_url("download")).content, self.sample)

    def test_04_corrupt_document_fixture_is_rejected(self):
        path = blob_path(self.document.storage_id)
        stored = path.read_bytes()
        path.write_bytes(stored[:-1])
        response = self.client.get(self.document_url("download"))
        self.assertEqual(response.status_code, 409)
        self.assertNotIn(self.sample, response.content)
        self.assertEqual(verified_events()[-1]["action"], "integrity-check")
        self.assertEqual(verified_events()[-1]["outcome"], "failed")

    def test_05_viewer_cannot_replace_or_delete_editor_can_replace(self):
        self.grant("viewer")
        url = self.document_url("replace")
        response = self.client.post(url, {"file": SimpleUploadedFile("new.txt", b"Replacement")})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.client.post(self.document_url("delete")).status_code, 404)
        self.assertEqual(self.client.get(self.document_url("download")).content, self.sample)
        self.grant("editor")
        response = self.client.post(url, {"file": SimpleUploadedFile("new.txt", b"Replacement")})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get(self.document_url("download")).content, b"Replacement")

    def test_06_revocation_blocks_next_download_in_same_session(self):
        self.grant("viewer")
        url = self.document_url("download")
        previous = self.client.get(url)
        self.assertEqual(previous.content, self.sample)
        recipient_client = self.client
        owner_client = self.client_class()
        owner_client.force_login(self.owner)
        response = owner_client.post(reverse("revoke", args=[self.document.pk, self.recipient.pk]))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(recipient_client.get(url).status_code, 404)
        self.assertEqual(previous.content, self.sample)

    def test_07_audit_verifier_rejects_modified_and_missing_checkpoint_records(self):
        audit("fixture-event", self.owner.pk, self.document.pk)
        last = verified_events()[-1]
        checkpoint = (last["sequence"], last["tag"])
        self.assertEqual(verified_events(checkpoint)[-1]["action"], "fixture-event")
        with closing(audit_connection()) as connection, connection:
            connection.execute("UPDATE events SET payload = ? WHERE sequence = ?",
                               ('{"action":"invalid-fixture"}', last["sequence"]))
        with self.assertRaisesRegex(ValueError, "Audit verification failed"):
            verified_events(checkpoint)
        with closing(audit_connection()) as connection, connection:
            connection.execute("DELETE FROM events WHERE sequence = ?", (last["sequence"],))
        with self.assertRaisesRegex(ValueError, "checkpoint is missing"):
            verified_events(checkpoint)

    def test_current_storage_id_authenticates_current_revision(self):
        previous = blob_path(self.document.storage_id).read_bytes()
        upload = SimpleUploadedFile("revision.txt", b"Current revision")
        self.assertEqual(self.client.post(self.document_url("replace"), {"file": upload}).status_code, 302)
        self.document.refresh_from_db()
        self.assertEqual(self.client.get(self.document_url("download")).content, b"Current revision")
        blob_path(self.document.storage_id).write_bytes(previous)
        self.assertEqual(self.client.get(self.document_url("download")).status_code, 409)

    def test_login_audit_and_throttle(self):
        from django.core.cache import cache

        cache.clear()
        self.addCleanup(cache.clear)
        self.client.logout()
        username = "sample-login"
        for _ in range(10):
            response = self.client.post("/login/", {"username": username, "password": "invalid"})
            self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.post("/login/", {"username": username, "password": "invalid"}).status_code, 429)
        event = verified_events()[-1]
        self.assertEqual((event["outcome"], event["username"], event["source_ip"]),
                         ("failed", username, "127.0.0.1"))

    def test_admin_pages_require_staff_access(self):
        for url in ("/accounts/", "/audit/"):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 403)

    def test_upload_requires_csrf_token(self):
        client = self.client_class(enforce_csrf_checks=True)
        client.force_login(self.owner)
        upload = SimpleUploadedFile("csrf-fixture.txt", b"Sample contents")
        self.assertEqual(client.post(reverse("upload"), {"file": upload}).status_code, 403)

    def test_staff_can_reset_and_deactivate_ordinary_account(self):
        staff = self.client_class()
        staff.force_login(self.administrator)
        user_client = self.client_class()
        user_client.force_login(self.recipient)
        reset = reverse("account-reset", args=[self.recipient.pk])
        deactivate = reverse("account-deactivate", args=[self.recipient.pk])
        password = "Fixture-password-1938!"
        form = {"new_password1": password, "new_password2": password}
        self.assertEqual(user_client.post(reset, form).status_code, 403)
        self.assertEqual(staff.post(reset, form).status_code, 302)
        self.recipient.refresh_from_db()
        self.assertTrue(self.recipient.check_password(password))
        self.assertEqual(user_client.get(reverse("home")).status_code, 302)
        user_client.force_login(self.recipient)
        self.assertEqual(staff.post(deactivate).status_code, 302)
        self.recipient.refresh_from_db()
        self.assertFalse(self.recipient.is_active)
        self.assertFalse(self.recipient.has_usable_password())
        self.assertEqual(user_client.get(reverse("home")).status_code, 302)
        self.assertEqual(staff.get(reverse("account-reset", args=[self.administrator.pk])).status_code, 404)
        self.assertEqual([event["action"] for event in verified_events() if event["action"].startswith("account-")],
                         ["account-password-reset", "account-deactivate"])
