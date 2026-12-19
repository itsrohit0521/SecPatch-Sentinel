"""
Automated Integration Tests for SecPatch Sentinel REST API Gateway
"""
import os
import tempfile
import unittest
from unittest.mock import patch
from starlette.testclient import TestClient

import api.server as server_mod
from core.database import DatabaseManager
from core.security.auth import generate_totp


class TestAPIEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_dir = tempfile.TemporaryDirectory()
        cls._orig_db = server_mod.db_manager
        server_mod.db_manager = DatabaseManager(os.path.join(cls._tmp_dir.name, "test_api.db"))
        cls.client = TestClient(server_mod.app)

    @classmethod
    def tearDownClass(cls):
        server_mod.db_manager = cls._orig_db
        cls._tmp_dir.cleanup()

    def _login(self, email: str, password: str, totp_code: str = None):
        payload = {"email": email, "password": password}
        if totp_code is not None:
            payload["totp_code"] = totp_code
        return self.client.post("/api/v1/auth/login", json=payload)

    def test_healthz_endpoint(self):
        """Verify liveness probe returns 200 with service metadata."""
        resp = self.client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "secpatch-backend-api")
        self.assertIn("version", data)

    def test_auth_login_invalid_credentials(self):
        """Verify authentication rejects invalid password with 401."""
        resp = self._login("admin@enterprise.com", "WrongPassword123!")
        self.assertEqual(resp.status_code, 401)

    def test_auth_login_valid_admin(self):
        """Verify valid admin login yields JWT token and secure cookie."""
        resp = self._login("admin@enterprise.com", "EnterpriseSuperAdmin!2026")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("access_token", data)
        self.assertEqual(data["role"], "ADMIN")
        self.assertEqual(data["token_type"], "Bearer")
        self.assertIn("secpatch_refresh_token", resp.cookies)

    def test_refresh_token_preserves_role_and_rotates(self):
        """Verify /api/v1/auth/refresh validates, rotates, and preserves real user role (not static ADMIN)."""
        # Missing refresh token -> 401
        self.client.cookies.clear()
        resp_missing = self.client.post("/api/v1/auth/refresh")
        self.assertEqual(resp_missing.status_code, 401)

        # Invalid refresh token -> 401
        resp_bad = self.client.post("/api/v1/auth/refresh", json={"refresh_token": "rt_forged_invalid"})
        self.assertEqual(resp_bad.status_code, 401)

        # Log in as AUDITOR and refresh -> must stay AUDITOR, not ADMIN
        login_resp = self._login("auditor@compliance.org", "AuditorReadOnly!2026")
        self.assertEqual(login_resp.status_code, 200)
        old_cookie = login_resp.cookies.get("secpatch_refresh_token")
        self.assertTrue(old_cookie)

        refresh_resp = self.client.post("/api/v1/auth/refresh", cookies={"secpatch_refresh_token": old_cookie})
        self.assertEqual(refresh_resp.status_code, 200)
        refreshed_data = refresh_resp.json()
        self.assertEqual(refreshed_data["role"], "AUDITOR")
        self.assertEqual(refreshed_data["user_id"], "usr_auditor_01")
        self.assertNotEqual(refresh_resp.cookies.get("secpatch_refresh_token"), old_cookie)

        # Replay of rotated/revoked old refresh token must fail -> 401
        self.client.cookies.clear()
        replay_resp = self.client.post("/api/v1/auth/refresh", json={"refresh_token": old_cookie})
        self.assertEqual(replay_resp.status_code, 401)

    def test_compliance_requires_authentication(self):
        """Verify /api/v1/compliance rejects unauthenticated requests and succeeds with valid JWT."""
        resp_unauth = self.client.get("/api/v1/compliance")
        self.assertEqual(resp_unauth.status_code, 401)

        token = self._login("auditor@compliance.org", "AuditorReadOnly!2026").json()["access_token"]
        resp_auth = self.client.get("/api/v1/compliance", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(resp_auth.status_code, 200)
        data = resp_auth.json()
        self.assertIn("compliance_percentage", data)
        self.assertIn("total_assets", data)
        self.assertIn("critical_unpatched", data)

    def test_patch_approval_and_deployment_rbac(self):
        """Verify RBAC enforcement on patch approval (policies:write) and rollout (patches:deploy)."""
        auditor_tok = self._login("auditor@compliance.org", "AuditorReadOnly!2026").json()["access_token"]
        operator_tok = self._login("operator@enterprise.com", "OperatorDeploy!2026").json()["access_token"]
        admin_tok = self._login("admin@enterprise.com", "EnterpriseSuperAdmin!2026").json()["access_token"]

        # CVE-2026-27711 starts in PENDING_APPROVAL
        self.assertEqual(
            self.client.post(
                "/api/v1/patches/CVE-2026-27711/approve",
                headers={"Authorization": f"Bearer {auditor_tok}"}
            ).status_code,
            403
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/patches/CVE-2026-27711/approve",
                headers={"Authorization": f"Bearer {operator_tok}"}
            ).status_code,
            403
        )

        # Admin approves advisory
        approve_resp = self.client.post(
            "/api/v1/patches/CVE-2026-27711/approve",
            headers={"Authorization": f"Bearer {admin_tok}"}
        )
        self.assertEqual(approve_resp.status_code, 200)
        self.assertEqual(approve_resp.json()["status"], "APPROVED")

        # Auditor cannot launch deployment (403)
        self.assertEqual(
            self.client.post(
                "/api/v1/deployments",
                json={"cve_id": "CVE-2026-27711", "target_group": "All Endpoints"},
                headers={"Authorization": f"Bearer {auditor_tok}"}
            ).status_code,
            403
        )

        # Operator can launch deployment for approved advisory (200)
        deploy_resp = self.client.post(
            "/api/v1/deployments",
            json={"cve_id": "CVE-2026-27711", "target_group": "All Endpoints"},
            headers={"Authorization": f"Bearer {operator_tok}"}
        )
        self.assertEqual(deploy_resp.status_code, 200)
        self.assertEqual(deploy_resp.json()["approved_by"], "usr_operator_01")

    def test_mfa_enrollment_and_enforcement(self):
        """Verify minimal TOTP MFA enrollment, verification, and login enforcement."""
        token = self._login("operator@enterprise.com", "OperatorDeploy!2026").json()["access_token"]
        try:
            enroll_resp = self.client.post(
                "/api/v1/auth/mfa/enroll",
                headers={"Authorization": f"Bearer {token}"}
            )
            self.assertEqual(enroll_resp.status_code, 200)
            secret = enroll_resp.json()["secret"]
            self.assertIn("otpauth://totp/", enroll_resp.json()["otpauth_uri"])

            # Invalid TOTP rejected
            bad_verify = self.client.post(
                "/api/v1/auth/mfa/verify",
                json={"totp_code": "000000" if generate_totp(secret) != "000000" else "111111"},
                headers={"Authorization": f"Bearer {token}"}
            )
            self.assertEqual(bad_verify.status_code, 401)

            # Valid TOTP activates MFA
            good_code = generate_totp(secret)
            good_verify = self.client.post(
                "/api/v1/auth/mfa/verify",
                json={"totp_code": good_code},
                headers={"Authorization": f"Bearer {token}"}
            )
            self.assertEqual(good_verify.status_code, 200)
            self.assertTrue(good_verify.json()["mfa_enabled"])

            # Login without TOTP fails, login with TOTP succeeds
            self.assertEqual(self._login("operator@enterprise.com", "OperatorDeploy!2026").status_code, 401)
            self.assertEqual(
                self._login("operator@enterprise.com", "OperatorDeploy!2026", totp_code=generate_totp(secret)).status_code,
                200
            )
        finally:
            op = server_mod._demo_users.get("operator@enterprise.com")
            if op:
                op["mfa_enabled"] = False
                op["mfa_secret"] = None
                op["mfa_pending_secret"] = None

    def test_production_mode_disables_demo_accounts_and_test_agent(self):
        """Verify ENVIRONMENT=production loads zero demo users and zero pre-seeded test agents."""
        with patch.dict(os.environ, {"ENVIRONMENT": "production"}):
            self.assertEqual(server_mod._build_demo_users(), {})
            self.assertEqual(server_mod._build_initial_agent_cache(), {})

    def test_agent_enrollment_validation(self):
        """Verify agent enrollment requires valid ET- token format."""
        resp_bad = self.client.post("/api/v1/agent/enroll", json={
            "enrollment_token": "INVALID_TOKEN_PREFIX",
            "tenant_id": "ten_test",
            "hostname": "test-srv-01"
        })
        self.assertEqual(resp_bad.status_code, 400)

        resp_good = self.client.post("/api/v1/agent/enroll", json={
            "enrollment_token": "ET-live-secpatch-agent-alpha",
            "tenant_id": "ten_test",
            "hostname": "test-srv-01"
        })
        self.assertEqual(resp_good.status_code, 200)
        creds = resp_good.json()
        self.assertIn("agent_id", creds)
        self.assertIn("agent_secret", creds)
        self.assertEqual(len(creds["agent_secret"]), 64)

    def test_demo_request_consent_enforcement(self):
        """Verify demo request rejects submission without affirmative consent."""
        resp_no_consent = self.client.post("/api/v1/demo-request", json={
            "work_email": "ciso@acme.com",
            "company_name": "Acme Cybersecurity",
            "fleet_size": "500 - 2,000",
            "consent": False
        })
        self.assertEqual(resp_no_consent.status_code, 400)

        resp_consent = self.client.post("/api/v1/demo-request", json={
            "work_email": "ciso@acme.com",
            "company_name": "Acme Cybersecurity",
            "fleet_size": "500 - 2,000",
            "consent": True
        })
        self.assertEqual(resp_consent.status_code, 200)
        data = resp_consent.json()
        self.assertEqual(data["status"], "SUCCESS")
        self.assertIn("request_id", data)

    def test_consent_withdrawal_endpoint(self):
        """Verify statutory consent withdrawal endpoint returns valid receipt and status."""
        resp = self.client.post("/api/v1/consent/withdraw", json={
            "subject_identifier": "anonymous-browser-session-42",
            "categories_withdrawn": ["telemetry", "audit_attribution"],
            "reason": "Statutory exercise of GDPR Art. 7(3) right"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "WITHDRAWN")
        self.assertTrue(data["receipt_id"].startswith("REV-"))
        self.assertIn("statutory_reference", data)
        self.assertIn("timestamp", data)


if __name__ == "__main__":
    unittest.main()
