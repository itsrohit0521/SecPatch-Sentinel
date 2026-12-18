"""
Unit & Integration Tests for SecPatch Sentinel — Patch Operations Simulator
Tests key workflow rules:
1. Approval requirement before deployment
2. Correct targeting & OS applicability
3. Derived compliance calculation & partial remediation
4. Policy exceptions & waiver expiration handling
5. Deployment completion & device target tracking
6. Simulated incident host isolation
"""
import os
import unittest
import tempfile
from datetime import datetime, timezone, timedelta

from core.database import DatabaseManager, is_os_applicable
from core.models import Asset

class TestPatchSimulator(unittest.TestCase):
    def setUp(self):
        # Create an isolated temporary database for each test
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        self.db = DatabaseManager(self.temp_db_path)
        self.db.reset_demo_data()

    def tearDown(self):
        try:
            os.close(self.temp_db_fd)
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except OSError:
            pass

    def test_approval_requirement(self):
        """Rule 1: An advisory MUST be APPROVED before deployment can be launched."""
        # CVE-2026-27711 is seeded in PENDING_APPROVAL status
        patch = next((p for p in self.db.get_patches() if p.cve_id == "CVE-2026-27711"), None)
        self.assertIsNotNone(patch)
        self.assertEqual(patch.status, "PENDING_APPROVAL")

        # Attempting deployment on unapproved advisory must raise ValueError
        with self.assertRaises(ValueError) as ctx:
            self.db.create_deployment_job("CVE-2026-27711", "Production Core")
        self.assertIn("APPROVED", str(ctx.exception))

        # Approve the patch
        self.db.update_patch_status("CVE-2026-27711", "APPROVED", actor="SecAdmin")
        updated_patch = next((p for p in self.db.get_patches() if p.cve_id == "CVE-2026-27711"), None)
        self.assertEqual(updated_patch.status, "APPROVED")

        # Now deployment job can be launched successfully
        job_id = self.db.create_deployment_job("CVE-2026-27711", "Production Core", approved_by="SecAdmin")
        self.assertTrue(job_id.startswith("JOB-"))

    def test_os_applicability_logic(self):
        """Rule 2a: OS applicability helper accurately matches affected platforms."""
        self.assertTrue(is_os_applicable("Windows Server, Windows 11", "Windows Server"))
        self.assertTrue(is_os_applicable("Windows Server, Windows 11", "Windows 11"))
        self.assertFalse(is_os_applicable("Windows Server, Windows 11", "Ubuntu"))
        self.assertFalse(is_os_applicable("Windows Server, Windows 11", "macOS"))

        self.assertTrue(is_os_applicable("Ubuntu, RHEL", "Ubuntu"))
        self.assertTrue(is_os_applicable("Ubuntu, RHEL", "RHEL"))
        self.assertFalse(is_os_applicable("Ubuntu, RHEL", "Windows Server"))

        self.assertTrue(is_os_applicable("All OS", "Ubuntu"))
        self.assertTrue(is_os_applicable("All OS", "Windows 11"))

    def test_correct_targeting_and_group_filtering(self):
        """Rule 2b: Deployment only targets vulnerable, OS-compatible assets in the selected group."""
        # CVE-2026-21345 is approved Windows kernel RCE
        # Seed has findings for: AST-1001 (Production Core), AST-1002 (Production Core), AST-1015 (Production Core), AST-1019 (R&D Labs)
        targets_prod_core = self.db.get_applicable_targets_for_patch("CVE-2026-21345", "Production Core")
        target_ids = [t.id for t in targets_prod_core]

        self.assertEqual(len(targets_prod_core), 3)
        self.assertIn("AST-1001", target_ids)
        self.assertIn("AST-1002", target_ids)
        self.assertIn("AST-1015", target_ids)
        # AST-1019 is in R&D Labs, so it must not be in Production Core targets
        self.assertNotIn("AST-1019", target_ids)

        # Linux servers in Production Core (none for this CVE) must not be included
        for t in targets_prod_core:
            self.assertIn("Windows", t.os_type)

        # Targeting a group with no applicable assets must raise ValueError
        with self.assertRaises(ValueError) as ctx:
            self.db.create_deployment_job("CVE-2026-21345", "Kubernetes Cluster")
        self.assertIn("No vulnerable and OS-applicable assets", str(ctx.exception))

    def test_derived_compliance_and_partial_remediation(self):
        """Rule 3: Completing one patch does NOT mark an asset compliant if other findings remain."""
        # AST-1001 has two missing findings: CVE-2026-21345 and CVE-2026-27711
        assets = {a.id: a for a in self.db.get_assets()}
        self.assertEqual(assets["AST-1001"].compliance_status, "NON-COMPLIANT")

        # Simulate resolving only ONE of the two findings
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE asset_patches
            SET status = 'INSTALLED', progress = 100, verification_status = 'VERIFIED'
            WHERE asset_id = 'AST-1001' AND cve_id = 'CVE-2026-21345'
            """)
            conn.commit()

        self.db.recalculate_compliance_and_risk()
        assets = {a.id: a for a in self.db.get_assets()}

        # AST-1001 must STILL be NON-COMPLIANT because CVE-2026-27711 remains unmitigated!
        self.assertEqual(assets["AST-1001"].compliance_status, "NON-COMPLIANT")
        self.assertGreaterEqual(assets["AST-1001"].risk_score, 7.0)

        # Now resolve the second finding as well
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE asset_patches
            SET status = 'INSTALLED', progress = 100, verification_status = 'VERIFIED'
            WHERE asset_id = 'AST-1001' AND cve_id = 'CVE-2026-27711'
            """)
            conn.commit()

        self.db.recalculate_compliance_and_risk()
        assets = {a.id: a for a in self.db.get_assets()}

        # With all findings resolved, AST-1001 is now COMPLIANT
        self.assertEqual(assets["AST-1001"].compliance_status, "COMPLIANT")
        self.assertEqual(assets["AST-1001"].risk_score, 1.0)

    def test_exception_waiver_and_expiration(self):
        """Rule 4: Policy exceptions suppress findings only while active and not expired."""
        # AST-1016 (backup-nas-01) has a seeded active exception for CVE-2026-33901
        exceptions = self.db.get_exceptions()
        active_exc = next((e for e in exceptions if e.cve_id == "CVE-2026-33901" and e.asset_id == "AST-1016"), None)
        self.assertIsNotNone(active_exc)
        self.assertEqual(active_exc.status, "ACTIVE")

        # Since AST-1016 only has this one finding, and it is exempted, it should be COMPLIANT
        assets = {a.id: a for a in self.db.get_assets()}
        self.assertEqual(assets["AST-1016"].compliance_status, "COMPLIANT")

        # Now revoke the exception
        self.db.revoke_exception(active_exc.id, actor="SecOpsAuditor")
        assets = {a.id: a for a in self.db.get_assets()}

        # Once revoked, AST-1016 must immediately fall into NON-COMPLIANT
        self.assertEqual(assets["AST-1016"].compliance_status, "NON-COMPLIANT")

    def test_deployment_device_target_tracking(self):
        """Rule 5: Deployment jobs track individual device targets and support verification."""
        # Launch deployment on approved CVE-2026-21345 targeting Production Core
        job_id = self.db.create_deployment_job("CVE-2026-21345", "Production Core", approved_by="SecAdmin")
        
        # Verify individual device target records
        targets = self.db.get_deployment_targets(job_id)
        self.assertEqual(len(targets), 3)
        for t in targets:
            self.assertEqual(t.stage, "RUNNING")
            self.assertEqual(t.progress, 10)

        # Simulate job completion by advancing targets
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE deployment_targets SET stage = 'COMPLETED', progress = 100 WHERE job_id = ?", (job_id,))
            cursor.execute("UPDATE deployment_jobs SET status = 'COMPLETED', progress_pct = 100.0, successful_hosts = 3, in_progress_hosts = 0 WHERE job_id = ?", (job_id,))
            conn.commit()

        # Run verification check
        self.db.verify_job_completion(job_id, actor="VerificationBot")

        # Check that asset_patches were updated to VERIFIED
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT verification_status FROM asset_patches WHERE cve_id = 'CVE-2026-21345' AND asset_id = 'AST-1001'")
            row = cursor.fetchone()
            self.assertEqual(row['verification_status'], "VERIFIED")

    def test_simulated_host_isolation_workflow(self):
        """Rule 6: Simulated host isolation updates state and logs structured audit event."""
        self.db.simulate_isolate_host(
            "AST-1005",
            reason="Simulated Incident Triage Drill",
            duration_hours=4,
            actor="IncidentLead"
        )
        assets = {a.id: a for a in self.db.get_assets()}
        self.assertTrue(assets["AST-1005"].is_isolated)
        self.assertEqual(assets["AST-1005"].isolated_reason, "Simulated Incident Triage Drill")
        self.assertIsNotNone(assets["AST-1005"].isolated_expires_at)

        # Verify audit log was created
        logs = self.db.get_audit_logs(limit=5)
        iso_log = next((l for l in logs if l.action == "SIMULATED_HOST_ISOLATION"), None)
        self.assertIsNotNone(iso_log)
        self.assertEqual(iso_log.affected_entity, "AST-1005")

        # Test simulated reintegration
        self.db.simulate_reintegrate_host("AST-1005", actor="IncidentLead")
        assets = {a.id: a for a in self.db.get_assets()}
        self.assertFalse(assets["AST-1005"].is_isolated)

if __name__ == "__main__":
    unittest.main()
