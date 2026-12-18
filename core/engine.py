"""
Multi-Threaded Security Engine, Background Scanner & Deployment Pipeline
SecPatch Sentinel — Patch Operations Simulator
"""
import time
import random
import threading
from datetime import datetime, timezone
from typing import Callable, List

import config
from config import get_utc_now_iso
from core.database import DatabaseManager

class PatchEngine:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.running = False
        self._scanner_thread = None
        self._deployment_thread = None
        self.on_log_callback: List[Callable[[str], None]] = []

    def register_log_listener(self, callback: Callable[[str], None]):
        self.on_log_callback.append(callback)

    def start(self):
        if not self.running:
            self.running = True
            self._scanner_thread = threading.Thread(target=self._run_telemetry_loop, daemon=True)
            self._deployment_thread = threading.Thread(target=self._run_deployment_loop, daemon=True)
            self._scanner_thread.start()
            self._deployment_thread.start()

    def stop(self):
        self.running = False

    def get_simulated_bandwidth_mbs(self) -> float:
        """Deterministic, explainable simulated bandwidth based on active deployment workers."""
        jobs = self.db.get_active_deployments()
        running_jobs = [j for j in jobs if j.status == "RUNNING"]
        if not running_jobs:
            return 0.0
        in_progress_total = sum(j.in_progress_hosts for j in running_jobs)
        # Each concurrent endpoint download utilizes ~14.2 MB/s in simulation
        return round(min(250.0, 4.0 + (in_progress_total * 14.2)), 1)

    def _run_telemetry_loop(self):
        """Simulated periodic agent heartbeat and configuration sweep (read-only telemetry)."""
        while self.running:
            try:
                time.sleep(8)
                assets = self.db.get_assets()
                if assets:
                    target_asset = random.choice(assets)
                    now_iso = get_utc_now_iso()
                    with self.db.get_connection() as conn:
                        cursor = conn.cursor()
                        cursor.execute("UPDATE assets SET last_scanned = ? WHERE id = ?", (now_iso, target_asset.id))
                        conn.commit()
            except Exception as e:
                print(f"[Simulator Telemetry Sweep Error] {e}")

    def _run_deployment_loop(self):
        """Deterministic multi-stage patch deployment worker pipeline tracking device targets."""
        while self.running:
            try:
                time.sleep(1.5)
                jobs = self.db.get_active_deployments()
                
                for job in jobs:
                    if job.status != "RUNNING":
                        continue

                    # Fetch patch details to check reboot requirement
                    with self.db.get_connection() as conn:
                        cursor = conn.cursor()
                        cursor.execute("SELECT reboot_required FROM patches WHERE cve_id = ?", (job.cve_id,))
                        p_row = cursor.fetchone()
                        reboot_req = bool(p_row['reboot_required']) if p_row else False

                        # Fetch all targets for this job
                        targets = self.db.get_deployment_targets(job.job_id)
                        if not targets:
                            continue

                        now_iso = get_utc_now_iso()
                        completed_count = 0
                        failed_count = 0
                        running_count = 0
                        total_progress = 0

                        for t in targets:
                            if t.stage == "COMPLETED":
                                completed_count += 1
                                total_progress += 100
                            elif t.stage == "FAILED":
                                failed_count += 1
                                total_progress += t.progress
                            elif t.stage == "CANCELLED":
                                pass
                            else:
                                # Advance in-progress target deterministically
                                new_prog = min(100, t.progress + 20)
                                total_progress += new_prog
                                
                                if new_prog < 60:
                                    stage = "RUNNING"
                                    running_count += 1
                                elif new_prog < 90:
                                    if reboot_req:
                                        stage = "REBOOT_PENDING"
                                        cursor.execute("UPDATE assets SET reboot_pending = 1 WHERE id = ?", (t.asset_id,))
                                    else:
                                        stage = "VERIFYING"
                                    running_count += 1
                                elif new_prog >= 100:
                                    stage = "COMPLETED"
                                    completed_count += 1
                                    cursor.execute("UPDATE assets SET reboot_pending = 0 WHERE id = ?", (t.asset_id,))
                                    cursor.execute("""
                                    UPDATE deployment_targets
                                    SET stage = 'COMPLETED', progress = 100, completed_at = ?
                                    WHERE id = ?
                                    """, (now_iso, t.id))
                                    # Update finding
                                    cursor.execute("""
                                    UPDATE asset_patches
                                    SET status = 'INSTALLED', progress = 100, installed_at = ?,
                                        verification_status = 'VERIFIED', verified_at = ?
                                    WHERE asset_id = ? AND cve_id = ?
                                    """, (now_iso, now_iso, t.asset_id, job.cve_id))
                                else:
                                    stage = "RUNNING"
                                    running_count += 1

                                if stage != "COMPLETED":
                                    cursor.execute("""
                                    UPDATE deployment_targets
                                    SET stage = ?, progress = ?
                                    WHERE id = ?
                                    """, (stage, new_prog, t.id))

                        # Job aggregate progress
                        job_pct = round(total_progress / (len(targets) * 100.0) * 100.0, 1)
                        job_done = (completed_count + failed_count) >= len(targets)
                        final_status = "COMPLETED" if (completed_count == len(targets)) else ("FAILED" if failed_count == len(targets) else ("COMPLETED" if job_done else "RUNNING"))

                        cursor.execute("""
                        UPDATE deployment_jobs
                        SET progress_pct = ?, status = ?, successful_hosts = ?,
                            failed_hosts = ?, in_progress_hosts = ?,
                            completed_at = ?
                        WHERE job_id = ?
                        """, (
                            job_pct, final_status, completed_count, failed_count, running_count,
                            now_iso if job_done else None, job.job_id
                        ))

                        conn.commit()

                        # If job reached completion, re-derive enterprise compliance
                        if job_done:
                            self.db.recalculate_compliance_and_risk()
                            self.db.add_audit_log(
                                "INFO", "DEPLOYMENT_FINISHED", "PipelineEngine", job.cve_id, job.job_id,
                                f"Deployment job {job.job_id} reached terminal state ({final_status}). "
                                f"{completed_count}/{len(targets)} targets installed and verified."
                            )

            except Exception as e:
                print(f"[Deployment Pipeline Error] {e}")

    # --- Controlled Simulator Scenarios ---
    def simulate_zero_day_outbreak(self) -> str:
        """Inject a simulated critical Zero-Day advisory requiring explicit operational triage."""
        cve_id = "CVE-2026-99001"
        kb_id = "KB990099"
        title = "Critical Zero-Day Remote Microarchitectural Speculative Execution Exploit"
        now_iso = get_utc_now_iso()

        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            # Upsert patch advisory in PENDING_APPROVAL state
            cursor.execute("""
            INSERT OR REPLACE INTO patches (
                cve_id, kb_id, title, severity, cvss_score, category, vendor,
                release_date, description, reboot_required, status, affected_os, exploit_status
            )
            VALUES (?, ?, ?, 'CRITICAL', 9.9, 'Zero-Day', 'Threat Intel Lab',
                    ?, 'Simulated active exploitation bypassing hardware boundary checks.', 1, 'PENDING_APPROVAL', 'All OS', 'ACTIVE_EXPLOIT')
            """, (cve_id, kb_id, title, now_iso[:10]))

            # Flag Tier 1 assets as having this critical finding
            cursor.execute("SELECT id FROM assets WHERE criticality = 'TIER_1_MISSION_CRITICAL'")
            tier1_assets = [r[0] for r in cursor.fetchall()]

            for aid in tier1_assets:
                cursor.execute("""
                INSERT OR REPLACE INTO asset_patches (
                    asset_id, cve_id, status, detected_at, sla_due_at, progress, verification_status
                )
                VALUES (?, ?, 'MISSING', ?, ?, 0, 'UNVERIFIED')
                """, (aid, cve_id, now_iso, now_iso))

            conn.commit()

        self.db.recalculate_compliance_and_risk()
        self.db.add_audit_log(
            "CRITICAL", "SIMULATED_ZERO_DAY_OUTBREAK", "ThreatIntelSimulator", cve_id, "OUTBREAK-001",
            f"SIMULATED DRILL: Injected advisory {cve_id} (CVSS 9.9) on {len(tier1_assets)} mission-critical nodes. Approval required."
        )
        return cve_id

    def simulate_controlled_remediation(self, cve_id: str, target_group: str = "All Endpoints") -> str:
        """Controlled workflow: Approves the advisory if pending, then launches targeted rollout."""
        # 1. Approve
        self.db.update_patch_status(cve_id, "APPROVED", actor="SimulatedSecOps")
        # 2. Launch targeted deployment
        job_id = self.db.create_deployment_job(cve_id, target_group, approved_by="SimulatedSecOps")
        return job_id
