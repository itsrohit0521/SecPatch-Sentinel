"""
Automated Integration Tests for SecPatch Sentinel REST API Gateway
"""
import unittest
from starlette.testclient import TestClient
from api.server import app

class TestAPIEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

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
        resp = self.client.post("/api/v1/auth/login", json={
            "email": "admin@enterprise.com",
            "password": "WrongPassword123!"
        })
        self.assertEqual(resp.status_code, 401)

    def test_auth_login_valid_admin(self):
        """Verify valid admin login yields JWT token and secure cookie."""
        resp = self.client.post("/api/v1/auth/login", json={
            "email": "admin@enterprise.com",
            "password": "EnterpriseSuperAdmin!2026"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("access_token", data)
        self.assertEqual(data["role"], "ADMIN")
        self.assertEqual(data["token_type"], "Bearer")
        # Check refresh cookie is set
        self.assertIn("secpatch_refresh_token", resp.cookies)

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

    def test_compliance_metrics_endpoint(self):
        """Verify compliance metrics derivation returns valid structure."""
        resp = self.client.get("/api/v1/compliance")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("compliance_percentage", data)
        self.assertIn("total_assets", data)
        self.assertIn("critical_unpatched", data)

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

