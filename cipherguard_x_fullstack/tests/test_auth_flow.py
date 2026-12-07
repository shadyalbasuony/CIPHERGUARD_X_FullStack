import hashlib
import os
import tempfile
import unittest
from pathlib import Path

_test_directory = tempfile.TemporaryDirectory(prefix="cipherguard-auth-tests-")
_test_database = Path(_test_directory.name) / "auth-tests.sqlite3"
_test_storage = Path(_test_directory.name) / "storage"
_test_storage.mkdir()
os.environ["DATABASE_URL"] = f"sqlite:///{_test_database.as_posix()}"
os.environ["JWT_SECRET"] = "test-only-jwt-secret-not-for-production"
os.environ["AUDIT_HMAC_KEY"] = "test-only-audit-key-not-for-production"

from fastapi.testclient import TestClient

from app.database import Base, engine, SessionLocal
from app import main
from app.main import app
from app.models import Approval, ApprovalVote


class AuthenticationAndAdminFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        main.STORAGE_DIR = _test_storage
        Base.metadata.create_all(bind=engine)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        engine.dispose()
        _test_directory.cleanup()
        super().tearDownClass()

    def register(self, email, password="Strong-Password-123", **extra):
        payload = {"email": email, "password": password, **extra}
        return self.client.post("/api/auth/register", json=payload)

    def test_complete_authentication_admin_approval_and_evidence_flow(self):
        first = self.register("first@example.com")
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["user"]["role"], "admin")
        first_token = first.json()["access_token"]
        first_headers = {"Authorization": f"Bearer {first_token}"}
        first_id = first.json()["user"]["id"]

        requester = self.register("requester@example.com", role="admin")
        self.assertEqual(requester.status_code, 200)
        self.assertEqual(requester.json()["user"]["role"], "investigator")
        requester_token = requester.json()["access_token"]
        requester_headers = {"Authorization": f"Bearer {requester_token}"}

        second_admin = self.register("second-admin@example.com")
        self.assertEqual(second_admin.status_code, 200)
        second_admin_id = second_admin.json()["user"]["id"]
        self.assertEqual(
            self.client.get(
                "/api/admin/users", headers=requester_headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/admin/users/promote",
                headers=requester_headers,
                json={"email": "second-admin@example.com"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/users/{first_id}/deactivate",
                headers=requester_headers,
            ).status_code,
            403,
        )

        listed = self.client.get("/api/admin/users", headers=first_headers)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(len(listed.json()), 3)
        self.assertEqual(
            set(listed.json()[0]),
            {"id", "email", "role", "active", "created_at"},
        )
        self.assertNotIn("password_hash", listed.text)
        self.assertNotIn("access_token", listed.text)

        promoted = self.client.post(
            "/api/admin/users/promote",
            headers=first_headers,
            json={"email": "second-admin@example.com"},
        )
        self.assertEqual(promoted.status_code, 200)
        self.assertEqual(promoted.json()["role"], "admin")
        self.assertEqual(
            self.client.get("/api/admin/users", headers={
                "Authorization": f"Bearer {second_admin.json()['access_token']}",
            }).status_code,
            200,
        )

        auditor = self.register("auditor@example.com")
        viewer = self.register("viewer@example.com")
        self.assertEqual(
            self.client.patch(
                f"/api/admin/users/{auditor.json()['user']['id']}/role",
                headers=first_headers,
                json={"role": "auditor"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/users/{viewer.json()['user']['id']}/role",
                headers=first_headers,
                json={"role": "viewer"},
            ).status_code,
            200,
        )

        evidence_bytes = b"CIPHERGUARD X authenticated evidence test"
        uploaded = self.client.post(
            "/api/evidence",
            headers=requester_headers,
            data={"label": "Auth flow evidence", "classification": "Confidential"},
            files={"file": ("flow.txt", evidence_bytes, "text/plain")},
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        self.assertTrue(uploaded.json()["signature_valid"])
        self.assertEqual(
            uploaded.json()["sha256"], hashlib.sha256(evidence_bytes).hexdigest(),
        )
        evidence_id = uploaded.json()["id"]
        approval = self.client.post(
            f"/api/evidence/{evidence_id}/approvals",
            headers=requester_headers,
            json={"reason": "Verify protected test evidence"},
        )
        self.assertEqual(approval.status_code, 200)
        approval_id = approval.json()["id"]

        unauthorized_tokens = {
            "investigator": requester_token,
            "auditor": auditor.json()["access_token"],
            "viewer": viewer.json()["access_token"],
        }
        for role, token in unauthorized_tokens.items():
            response = self.client.post(
                f"/api/approvals/{approval_id}/approve",
                headers={"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(response.status_code, 403, role)

        first_vote = self.client.post(
            f"/api/approvals/{approval_id}/approve", headers=first_headers,
        )
        self.assertEqual(first_vote.status_code, 200)
        self.assertEqual(first_vote.json(), {"status": "pending", "approval_count": 1})

        duplicate_vote = self.client.post(
            f"/api/approvals/{approval_id}/approve", headers=first_headers,
        )
        self.assertEqual(duplicate_vote.status_code, 409)
        current_approval = self.client.get(
            "/api/approvals", headers=first_headers,
        ).json()[0]
        self.assertEqual(current_approval["status"], "pending")
        self.assertEqual(current_approval["approval_count"], 1)
        self.assertEqual(len(current_approval["votes"]), 1)

        second_admin_headers = {
            "Authorization": f"Bearer {second_admin.json()['access_token']}",
        }
        second_vote = self.client.post(
            f"/api/approvals/{approval_id}/approve",
            headers=second_admin_headers,
        )
        self.assertEqual(second_vote.status_code, 200)
        self.assertEqual(second_vote.json(), {"status": "approved", "approval_count": 2})
        approved_request = self.client.get(
            "/api/approvals", headers=first_headers,
        ).json()[0]
        self.assertEqual(approved_request["approval_count"], 2)

        self_request = self.client.post(
            f"/api/evidence/{evidence_id}/approvals",
            headers=first_headers,
            json={"reason": "Administrator requests own evidence access"},
        )
        self.assertEqual(self_request.status_code, 200)
        self_approval_response = self.client.post(
            f"/api/approvals/{self_request.json()['id']}/approve",
            headers=first_headers,
        )
        self.assertEqual(self_approval_response.status_code, 403)

        download = self.client.get(
            f"/api/evidence/{evidence_id}/download", headers=first_headers,
        )
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.content, evidence_bytes)
        requester_download = self.client.get(
            f"/api/evidence/{evidence_id}/download", headers=requester_headers,
        )
        self.assertEqual(requester_download.status_code, 200)
        self.assertEqual(requester_download.content, evidence_bytes)

        legacy_evidence = self.client.post(
            "/api/evidence",
            headers=requester_headers,
            data={"label": "Legacy approval test", "classification": "Confidential"},
            files={"file": ("legacy.txt", b"legacy approval must not grant access", "text/plain")},
        )
        self.assertEqual(legacy_evidence.status_code, 200)
        session = SessionLocal()
        try:
            legacy_approval = Approval(
                evidence_id=legacy_evidence.json()["id"],
                requested_by=requester.json()["user"]["id"],
                reason="Historical investigator approval",
                status="approved",
            )
            session.add(legacy_approval)
            session.flush()
            session.add(
                ApprovalVote(
                    approval_id=legacy_approval.id,
                    reviewer_id=requester.json()["user"]["id"],
                    reviewer_role=None,
                    decision="approved",
                )
            )
            session.commit()
        finally:
            session.close()
        legacy_download = self.client.get(
            f"/api/evidence/{legacy_evidence.json()['id']}/download",
            headers=requester_headers,
        )
        self.assertEqual(legacy_download.status_code, 403)

        deactivated = self.client.post(
            f"/api/admin/users/{second_admin_id}/deactivate",
            headers=first_headers,
        )
        self.assertEqual(deactivated.status_code, 200)
        self.assertFalse(deactivated.json()["active"])
        self.assertEqual(
            self.client.get("/api/me", headers=second_admin_headers).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/auth/login",
                json={
                    "email": "second-admin@example.com",
                    "password": "Strong-Password-123",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/admin/users/promote",
                headers=first_headers,
                json={"email": "second-admin@example.com"},
            ).status_code,
            409,
        )
        deactivated_listing = self.client.get(
            "/api/admin/users", headers=first_headers,
        ).json()
        inactive_row = next(row for row in deactivated_listing if row["id"] == second_admin_id)
        self.assertFalse(inactive_row["active"])
        self.assertTrue(inactive_row["created_at"])

        reactivated = self.client.post(
            f"/api/admin/users/{second_admin_id}/activate",
            headers=first_headers,
        )
        self.assertEqual(reactivated.status_code, 200)
        self.assertTrue(reactivated.json()["active"])
        self.assertEqual(
            self.client.get("/api/me", headers=second_admin_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/users/{second_admin_id}/deactivate",
                headers=first_headers,
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/users/{first_id}/deactivate",
                headers=first_headers,
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/users/{first_id}/activate",
                headers=first_headers,
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/users/{first_id}/role",
                headers=first_headers,
                json={"role": "investigator"},
            ).status_code,
            400,
        )

        audit = self.client.get("/api/audit/verify", headers=first_headers)
        self.assertEqual(audit.status_code, 200)
        self.assertTrue(audit.json()["valid"])
        audit_rows = self.client.get("/api/audit", headers=first_headers).json()
        self.assertTrue(any(row["event_type"] == "user_role_promoted" for row in audit_rows))
        self.assertTrue(any(row["event_type"] == "user_deactivated" for row in audit_rows))
        self.assertTrue(any(row["event_type"] == "user_activated" for row in audit_rows))
        self.assertTrue(any(row["event_type"] == "approval_vote" for row in audit_rows))
        self.assertTrue(any(row["event_type"] == "approval_vote_rejected" for row in audit_rows))
        promotion_event = next(
            row for row in audit_rows if row["event_type"] == "user_role_promoted"
        )
        self.assertIn("previous_role=investigator", promotion_event["details"])
        self.assertIn("new_role=admin", promotion_event["details"])
        self.assertIn("second-admin@example.com", promotion_event["details"])

        invalid_email = self.register("not-an-email")
        self.assertEqual(invalid_email.status_code, 422)
        self.assertIsInstance(invalid_email.json()["detail"], list)
        short_password = self.register("short@example.com", "short")
        self.assertEqual(short_password.status_code, 422)
        duplicate_email = self.register("first@example.com")
        self.assertEqual(duplicate_email.status_code, 409)
        valid_login = self.client.post(
            "/api/auth/login",
            json={"email": "first@example.com", "password": "Strong-Password-123"},
        )
        self.assertEqual(valid_login.status_code, 200)
        self.assertEqual(
            self.client.get(
                "/api/me",
                headers={"Authorization": f"Bearer {valid_login.json()['access_token']}"},
            ).status_code,
            200,
        )
        invalid_login = self.client.post(
            "/api/auth/login",
            json={"email": "first@example.com", "password": "incorrect-password"},
        )
        self.assertEqual(invalid_login.status_code, 401)
        final_audit = self.client.get("/api/audit/verify", headers=first_headers)
        self.assertEqual(final_audit.status_code, 200)
        self.assertTrue(final_audit.json()["valid"])


if __name__ == "__main__":
    unittest.main()
