"""
SQLite Database Layer, Safe Migration & Deterministic Seed Engine
SecPatch Sentinel — Patch Operations Simulator
"""
import sqlite3
import random
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Tuple

import config
from config import DB_PATH, get_utc_now_iso
from core.models import (
    Asset, PatchAdvisory, AssetPatchRelation, DeploymentJob,
    DeploymentTarget, PatchException, AuditLog, ComplianceMetrics, PrioritizedFinding
)

def is_os_applicable(affected_os: str, asset_os: str) -> bool:
    """Check if an advisory's affected_os pattern applies to a specific asset OS."""
    if not affected_os or affected_os.strip().lower() in ("all", "all os", "*"):
        return True
    
    affected_tokens = [t.strip().lower() for t in affected_os.replace("/", ",").split(",") if t.strip()]
    asset_os_lower = asset_os.lower()
    
    for token in affected_tokens:
        if token in asset_os_lower or asset_os_lower in token:
            return True
        if "windows" in token and "windows" in asset_os_lower:
            return True
        if "linux" in token and any(distro in asset_os_lower for distro in ["ubuntu", "rhel", "debian", "centos"]):
            return True
    return False

class DatabaseManager:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        # Enforce foreign key constraints
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
        finally:
            conn.close()

    def _insert_audit_log(self, cursor, timestamp: str, severity: str, action: str,
                          actor: str, affected_entity: str, correlation_id: str, details: str):
        cursor.execute("""
        INSERT INTO audit_logs (timestamp, severity, action, actor, user, affected_entity, correlation_id, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, severity, action, actor, actor, affected_entity, correlation_id, details))

    def _init_db(self):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Schema Versioning Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """)

            # 1. Assets Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                os_type TEXT NOT NULL,
                os_version TEXT NOT NULL,
                group_name TEXT NOT NULL,
                criticality TEXT NOT NULL DEFAULT 'TIER_2_BUSINESS_OPS',
                owner TEXT NOT NULL DEFAULT 'SecOps Operations',
                risk_score REAL NOT NULL DEFAULT 0.0,
                compliance_status TEXT NOT NULL DEFAULT 'COMPLIANT',
                is_isolated INTEGER DEFAULT 0,
                isolated_reason TEXT,
                isolated_at TEXT,
                isolated_expires_at TEXT,
                reboot_pending INTEGER DEFAULT 0,
                last_scanned TEXT,
                agent_version TEXT DEFAULT '4.2.1-sim',
                region TEXT NOT NULL DEFAULT 'US-East (Virginia)',
                country TEXT NOT NULL DEFAULT 'United States',
                lat REAL NOT NULL DEFAULT 38.88,
                lon REAL NOT NULL DEFAULT -77.17
            )
            """)

            # 2. Patch Advisories Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS patches (
                cve_id TEXT PRIMARY KEY,
                kb_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                cvss_score REAL NOT NULL,
                category TEXT NOT NULL,
                vendor TEXT NOT NULL,
                release_date TEXT NOT NULL,
                description TEXT NOT NULL,
                reboot_required INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                affected_os TEXT NOT NULL,
                exploit_status TEXT NOT NULL DEFAULT 'POC_AVAILABLE'
            )
            """)

            # 3. Asset-Patch Findings Relation Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS asset_patches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id TEXT NOT NULL,
                cve_id TEXT NOT NULL,
                status TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                sla_due_at TEXT,
                installed_at TEXT,
                verified_at TEXT,
                verification_status TEXT DEFAULT 'UNVERIFIED',
                progress INTEGER DEFAULT 0,
                log_output TEXT DEFAULT '',
                FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
                FOREIGN KEY (cve_id) REFERENCES patches(cve_id) ON DELETE CASCADE,
                UNIQUE(asset_id, cve_id)
            )
            """)

            # 4. Deployment Jobs Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS deployment_jobs (
                job_id TEXT PRIMARY KEY,
                cve_id TEXT NOT NULL,
                target_group TEXT NOT NULL,
                total_hosts INTEGER NOT NULL,
                successful_hosts INTEGER DEFAULT 0,
                failed_hosts INTEGER DEFAULT 0,
                in_progress_hosts INTEGER DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'SCHEDULED',
                started_at TEXT NOT NULL,
                completed_at TEXT,
                approved_by TEXT,
                progress_pct REAL DEFAULT 0.0,
                FOREIGN KEY (cve_id) REFERENCES patches(cve_id)
            )
            """)

            # 5. Individual Deployment Targets Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS deployment_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                stage TEXT NOT NULL DEFAULT 'SCHEDULED',
                progress INTEGER DEFAULT 0,
                error_message TEXT,
                completed_at TEXT,
                FOREIGN KEY (job_id) REFERENCES deployment_jobs(job_id) ON DELETE CASCADE,
                FOREIGN KEY (asset_id) REFERENCES assets(id),
                UNIQUE(job_id, asset_id)
            )
            """)

            # 6. Patch Exceptions / Waivers Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS patch_exceptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                asset_id TEXT,
                reason TEXT NOT NULL,
                approver TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                FOREIGN KEY (cve_id) REFERENCES patches(cve_id)
            )
            """)

            # 7. Audit Logs Table (Structured append-only log with legacy user column compatibility)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'System',
                user TEXT DEFAULT 'System',
                affected_entity TEXT NOT NULL DEFAULT 'SYSTEM',
                correlation_id TEXT NOT NULL DEFAULT 'CORR-INIT',
                details TEXT NOT NULL
            )
            """)

            # Performance and Integrity Indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ap_asset ON asset_patches(asset_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ap_cve ON asset_patches(cve_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ap_status ON asset_patches(status);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_dt_job ON deployment_targets(job_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_dt_asset ON deployment_targets(asset_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_exc_cve ON patch_exceptions(cve_id);")

            conn.commit()

            # Execute safe schema migrations for existing databases
            self._migrate_existing_schema(cursor)
            conn.commit()

            # Check if seed data exists
            cursor.execute("SELECT COUNT(*) FROM assets")
            if cursor.fetchone()[0] == 0:
                self.seed_deterministic_data(cursor)
                conn.commit()

    def _migrate_existing_schema(self, cursor):
        """Safely add new columns to legacy databases if missing."""
        def add_column_if_missing(table, col_def, col_name):
            cursor.execute(f"PRAGMA table_info({table})")
            cols = [r[1] for r in cursor.fetchall()]
            if col_name not in cols:
                cursor.execute(f"ALTER TABLE {table} ADD COLUMN {col_def}")

        # Assets table columns
        add_column_if_missing("assets", "criticality TEXT NOT NULL DEFAULT 'TIER_2_BUSINESS_OPS'", "criticality")
        add_column_if_missing("assets", "owner TEXT NOT NULL DEFAULT 'SecOps Operations'", "owner")
        add_column_if_missing("assets", "isolated_reason TEXT", "isolated_reason")
        add_column_if_missing("assets", "isolated_at TEXT", "isolated_at")
        add_column_if_missing("assets", "isolated_expires_at TEXT", "isolated_expires_at")
        add_column_if_missing("assets", "reboot_pending INTEGER DEFAULT 0", "reboot_pending")
        add_column_if_missing("assets", "region TEXT NOT NULL DEFAULT 'US-East (Virginia)'", "region")
        add_column_if_missing("assets", "country TEXT NOT NULL DEFAULT 'United States'", "country")
        add_column_if_missing("assets", "lat REAL NOT NULL DEFAULT 38.88", "lat")
        add_column_if_missing("assets", "lon REAL NOT NULL DEFAULT -77.17", "lon")

        # Patches table columns
        add_column_if_missing("patches", "exploit_status TEXT NOT NULL DEFAULT 'POC_AVAILABLE'", "exploit_status")

        # Asset_patches table columns
        add_column_if_missing("asset_patches", "detected_at TEXT NOT NULL DEFAULT '2026-09-01T00:00:00Z'", "detected_at")
        add_column_if_missing("asset_patches", "sla_due_at TEXT", "sla_due_at")
        add_column_if_missing("asset_patches", "verified_at TEXT", "verified_at")
        add_column_if_missing("asset_patches", "verification_status TEXT DEFAULT 'UNVERIFIED'", "verification_status")

        # Deployment_jobs table columns
        add_column_if_missing("deployment_jobs", "completed_at TEXT", "completed_at")
        add_column_if_missing("deployment_jobs", "approved_by TEXT", "approved_by")

        # Audit_logs table columns
        add_column_if_missing("audit_logs", "actor TEXT NOT NULL DEFAULT 'System'", "actor")
        add_column_if_missing("audit_logs", "user TEXT NOT NULL DEFAULT 'System'", "user")
        add_column_if_missing("audit_logs", "affected_entity TEXT NOT NULL DEFAULT 'SYSTEM'", "affected_entity")
        add_column_if_missing("audit_logs", "correlation_id TEXT NOT NULL DEFAULT 'CORR-INIT'", "correlation_id")

        # Backfill deterministic region assignment for existing assets
        self._backfill_asset_regions(cursor)

        # Record migration
        cursor.execute("INSERT OR REPLACE INTO schema_version (version, applied_at) VALUES (3, ?)", (get_utc_now_iso(),))

    def _backfill_asset_regions(self, cursor):
        """Deterministically map assets to geographical regions based on asset group and ID."""
        # 1. K8s cluster distributed across 3 regions
        cursor.execute("UPDATE assets SET region = 'US-West (Oregon)', country = 'United States', lat = 45.52, lon = -122.68 WHERE id = 'AST-1005'")
        cursor.execute("UPDATE assets SET region = 'EU-Central (Frankfurt)', country = 'Germany', lat = 50.11, lon = 8.68 WHERE id = 'AST-1006'")
        cursor.execute("UPDATE assets SET region = 'AP-East (Tokyo)', country = 'Japan', lat = 35.68, lon = 139.77 WHERE id = 'AST-1007'")

        # 2. Production Core, Production DMZ, Security Infra, Storage & Backup -> Primary DC (US-East)
        cursor.execute("UPDATE assets SET region = 'US-East (Virginia)', country = 'United States', lat = 38.88, lon = -77.17 WHERE group_name IN ('Production Core', 'Production DMZ', 'Security Infra', 'Storage & Backup')")

        # 3. Executive Desktops & Workstations -> US-Central (Chicago)
        cursor.execute("UPDATE assets SET region = 'US-Central (Chicago)', country = 'United States', lat = 41.88, lon = -87.63 WHERE group_name IN ('Executive Desktops', 'Workstations')")

        # 4. R&D Labs & Development -> UK-South (London)
        cursor.execute("UPDATE assets SET region = 'UK-South (London)', country = 'United Kingdom', lat = 51.51, lon = -0.13 WHERE group_name IN ('R&D Labs', 'Development')")

    def seed_deterministic_data(self, cursor):
        """Seed a deterministic, internally consistent baseline demo dataset."""
        now_utc = datetime.now(timezone.utc)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. 20 Endpoints across realistic enterprise infrastructure (6 distinct regions)
        assets_data = [
            ("AST-1001", "dc-srv-01.corp", "10.0.1.10", "Windows Server", "2025 Standard", "Production Core", "TIER_1_MISSION_CRITICAL", "Infrastructure Team", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1002", "sql-prod-db.corp", "10.0.1.15", "Windows Server", "2022 Enterprise", "Production Core", "TIER_1_MISSION_CRITICAL", "Database Ops", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1003", "web-app-node1", "10.0.2.20", "Ubuntu", "24.04 LTS", "Production DMZ", "TIER_1_MISSION_CRITICAL", "Web Operations", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1004", "web-app-node2", "10.0.2.21", "Ubuntu", "24.04 LTS", "Production DMZ", "TIER_1_MISSION_CRITICAL", "Web Operations", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1005", "k8s-master-01", "10.0.3.50", "RHEL", "9.4 Server", "Kubernetes Cluster", "TIER_1_MISSION_CRITICAL", "Platform Eng", "US-West (Oregon)", "United States", 45.52, -122.68),
            ("AST-1006", "k8s-worker-01", "10.0.3.51", "RHEL", "9.4 Server", "Kubernetes Cluster", "TIER_2_BUSINESS_OPS", "Platform Eng", "EU-Central (Frankfurt)", "Germany", 50.11, 8.68),
            ("AST-1007", "k8s-worker-02", "10.0.3.52", "RHEL", "9.4 Server", "Kubernetes Cluster", "TIER_2_BUSINESS_OPS", "Platform Eng", "AP-East (Tokyo)", "Japan", 35.68, 139.77),
            ("AST-1008", "sec-siem-coll", "10.0.4.5", "Ubuntu", "22.04 LTS", "Security Infra", "TIER_1_MISSION_CRITICAL", "SecOps", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1009", "dev-build-agent", "10.0.5.12", "Windows Server", "2022 Standard", "Development", "TIER_3_SUPPORT", "Build Ops", "UK-South (London)", "United Kingdom", 51.51, -0.13),
            ("AST-1010", "fin-exec-pc01", "192.168.10.45", "Windows 11", "23H2 Pro", "Executive Desktops", "TIER_2_BUSINESS_OPS", "IT Endpoints", "US-Central (Chicago)", "United States", 41.88, -87.63),
            ("AST-1011", "fin-exec-pc02", "192.168.10.46", "macOS", "14.5 Sonoma", "Executive Desktops", "TIER_2_BUSINESS_OPS", "IT Endpoints", "US-Central (Chicago)", "United States", 41.88, -87.63),
            ("AST-1012", "hr-workstation-01", "192.168.20.12", "Windows 11", "23H2 Pro", "Workstations", "TIER_3_SUPPORT", "IT Endpoints", "US-Central (Chicago)", "United States", 41.88, -87.63),
            ("AST-1013", "hr-workstation-02", "192.168.20.13", "Windows 11", "23H2 Enterprise", "Workstations", "TIER_3_SUPPORT", "IT Endpoints", "US-Central (Chicago)", "United States", 41.88, -87.63),
            ("AST-1014", "rd-lab-workstation", "192.168.30.8", "Ubuntu", "24.04 LTS", "R&D Labs", "TIER_3_SUPPORT", "R&D Team", "UK-South (London)", "United Kingdom", 51.51, -0.13),
            ("AST-1015", "jumpbox-admin.corp", "10.0.1.254", "Windows Server", "2025 Datacenter", "Production Core", "TIER_1_MISSION_CRITICAL", "SecOps", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1016", "backup-nas-01", "10.0.6.100", "RHEL", "9.3 Server", "Storage & Backup", "TIER_2_BUSINESS_OPS", "Storage Team", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1017", "mail-gateway-01", "10.0.2.5", "Ubuntu", "22.04 LTS", "Production DMZ", "TIER_1_MISSION_CRITICAL", "Mail Ops", "US-East (Virginia)", "United States", 38.88, -77.17),
            ("AST-1018", "eng-laptop-alpha", "192.168.40.101", "macOS", "14.4 Sonoma", "R&D Labs", "TIER_3_SUPPORT", "Eng Team", "UK-South (London)", "United Kingdom", 51.51, -0.13),
            ("AST-1019", "eng-laptop-beta", "192.168.40.102", "Windows 11", "23H2 Pro", "R&D Labs", "TIER_3_SUPPORT", "Eng Team", "UK-South (London)", "United Kingdom", 51.51, -0.13),
            ("AST-1020", "qa-test-bench", "10.0.5.99", "Windows Server", "2019 Standard", "Development", "TIER_3_SUPPORT", "QA Team", "UK-South (London)", "United Kingdom", 51.51, -0.13)
        ]

        for a in assets_data:
            scan_time = (now_utc - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
            cursor.execute("""
            INSERT INTO assets (
                id, hostname, ip_address, os_type, os_version, group_name,
                criticality, owner, risk_score, compliance_status, is_isolated, reboot_pending, last_scanned,
                region, country, lat, lon
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0.0, 'COMPLIANT', 0, 0, ?, ?, ?, ?, ?)
            """, (a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], scan_time, a[8], a[9], a[10], a[11]))

        # 2. 10 Realistic CVE Advisories with Exploit Status and Operating System Applicability
        patches_data = [
            ("CVE-2026-21345", "KB5039821", "Windows Kernel Remote Code Execution", "CRITICAL", 9.8, "OS Core", "Microsoft", "2026-07-14", "Unauthenticated RPC request memory corruption leading to system privilege execution.", 1, "APPROVED", "Windows Server, Windows 11", "ACTIVE_EXPLOIT"),
            ("CVE-2026-18902", "RHSA-2026:4812", "Linux Kernel eBPF Subsystem Privilege Escalation", "CRITICAL", 9.1, "OS Core", "RedHat / Ubuntu", "2026-07-20", "Local privilege escalation in kernel eBPF verifier component.", 1, "APPROVED", "Ubuntu, RHEL", "POC_AVAILABLE"),
            ("CVE-2026-30114", "KB5039900", "OpenSSL Handshake Parsing Buffer Overflow", "HIGH", 8.5, "Third-Party", "OpenSSL Project", "2026-07-02", "Flaw in TLS handshake packet parser causing process crash or arbitrary code execution.", 0, "APPROVED", "All OS", "POC_AVAILABLE"),
            ("CVE-2026-27711", "KB5040112", "Active Directory NTLM Relay Authentication Bypass", "CRITICAL", 9.6, "Zero-Day", "Microsoft", "2026-07-28", "NTLM authentication integrity validation bypass under active exploitation.", 1, "PENDING_APPROVAL", "Windows Server", "ACTIVE_EXPLOIT"),
            ("CVE-2026-15430", "SA-2026-09", "OpenSSH Remote Signal Handler Race Condition", "CRITICAL", 9.8, "Network", "OpenBSD", "2026-07-01", "Signal handler race condition in sshd server allowing unauthenticated root access.", 0, "APPROVED", "Ubuntu, RHEL, macOS", "ACTIVE_EXPLOIT"),
            ("CVE-2026-22441", "KB5039555", "Windows Hyper-V Virtualization Escaping Flaw", "HIGH", 8.8, "OS Core", "Microsoft", "2026-06-18", "Guest VM escape vulnerability allowing execution on physical Hyper-V host.", 1, "APPROVED", "Windows Server", "THEORETICAL"),
            ("CVE-2026-19222", "SA-2026-14", "V8 JavaScript Engine Memory Corruption", "MEDIUM", 6.8, "Third-Party", "Google", "2026-07-10", "Out-of-bounds memory access in client browsers visiting malicious sites.", 0, "APPROVED", "Windows 11, macOS", "POC_AVAILABLE"),
            ("CVE-2026-33901", "RHSA-2026:5102", "glibc Buffer Overflow in gethostbyname()", "HIGH", 8.1, "OS Core", "GNU / RedHat", "2026-06-25", "Heap buffer overflow in standard library network address resolver functions.", 0, "PENDING_APPROVAL", "RHEL, Ubuntu", "THEORETICAL"),
            ("CVE-2026-29004", "KB5041002", "Windows Print Spooler Privilege Escalation", "HIGH", 7.8, "OS Core", "Microsoft", "2026-07-11", "Local privilege escalation allowing unprivileged users to gain SYSTEM rights.", 1, "PENDING_APPROVAL", "Windows Server, Windows 11", "POC_AVAILABLE"),
            ("CVE-2026-11200", "APSB24-30", "Adobe Reader Out-of-Bounds Memory Corruption", "MEDIUM", 6.5, "Third-Party", "Adobe Systems", "2026-07-05", "Arbitrary code execution triggered by parsing crafted PDF documents.", 0, "APPROVED", "Windows 11, macOS", "NONE")
        ]

        for p in patches_data:
            cursor.execute("""
            INSERT INTO patches (
                cve_id, kb_id, title, severity, cvss_score, category, vendor,
                release_date, description, reboot_required, status, affected_os, exploit_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, p)

        # 3. Deterministic Findings: Only applicable OS gets assigned findings
        deterministic_findings = [
            ("AST-1001", "CVE-2026-21345", "MISSING", 72, 48, "UNVERIFIED"),  # Overdue critical
            ("AST-1002", "CVE-2026-21345", "MISSING", 36, 48, "UNVERIFIED"),
            ("AST-1015", "CVE-2026-21345", "MISSING", 24, 48, "UNVERIFIED"),
            ("AST-1001", "CVE-2026-27711", "MISSING", 12, 48, "UNVERIFIED"),
            ("AST-1015", "CVE-2026-27711", "MISSING", 18, 48, "UNVERIFIED"),
            ("AST-1002", "CVE-2026-22441", "MISSING", 48, 120, "UNVERIFIED"),
            ("AST-1009", "CVE-2026-29004", "MISSING", 60, 120, "UNVERIFIED"),
            ("AST-1003", "CVE-2026-18902", "MISSING", 20, 48, "UNVERIFIED"),
            ("AST-1004", "CVE-2026-18902", "MISSING", 20, 48, "UNVERIFIED"),
            ("AST-1005", "CVE-2026-18902", "INSTALLED", 96, 48, "VERIFIED"),
            ("AST-1007", "CVE-2026-18902", "MISSING", 80, 48, "UNVERIFIED"),  # Overdue critical
            ("AST-1003", "CVE-2026-15430", "MISSING", 10, 48, "UNVERIFIED"),
            ("AST-1005", "CVE-2026-15430", "MISSING", 15, 48, "UNVERIFIED"),
            ("AST-1008", "CVE-2026-15430", "INSTALLED", 100, 48, "VERIFIED"),
            ("AST-1017", "CVE-2026-15430", "MISSING", 25, 48, "UNVERIFIED"),
            ("AST-1006", "CVE-2026-33901", "MISSING", 50, 120, "UNVERIFIED"),
            ("AST-1016", "CVE-2026-33901", "MISSING", 40, 120, "UNVERIFIED"),
            ("AST-1003", "CVE-2026-30114", "MISSING", 60, 120, "UNVERIFIED"),
            ("AST-1011", "CVE-2026-30114", "MISSING", 80, 120, "UNVERIFIED"),
            ("AST-1018", "CVE-2026-30114", "MISSING", 90, 120, "UNVERIFIED"),
            ("AST-1010", "CVE-2026-19222", "MISSING", 40, 360, "UNVERIFIED"),
            ("AST-1012", "CVE-2026-19222", "INSTALLED", 120, 360, "VERIFIED"),
            ("AST-1013", "CVE-2026-11200", "MISSING", 30, 360, "UNVERIFIED"),
            ("AST-1019", "CVE-2026-21345", "MISSING", 24, 48, "UNVERIFIED"),
            ("AST-1020", "CVE-2026-22441", "MISSING", 90, 120, "UNVERIFIED")
        ]

        for (aid, cve, st, offset_h, sla_h, v_st) in deterministic_findings:
            det_time = (now_utc - timedelta(hours=offset_h)).strftime("%Y-%m-%dT%H:%M:%SZ")
            sla_time = (now_utc - timedelta(hours=offset_h) + timedelta(hours=sla_h)).strftime("%Y-%m-%dT%H:%M:%SZ")
            inst_time = (now_utc - timedelta(hours=offset_h // 2)).strftime("%Y-%m-%dT%H:%M:%SZ") if st == "INSTALLED" else None
            prog = 100 if st == "INSTALLED" else 0

            cursor.execute("""
            INSERT INTO asset_patches (
                asset_id, cve_id, status, detected_at, sla_due_at, installed_at,
                verified_at, verification_status, progress
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (aid, cve, st, det_time, sla_time, inst_time, inst_time, v_st, prog))

        # 4. Deterministic Patch Exception (Simulated risk waiver)
        exp_created = (now_utc - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        exp_expiry = (now_utc + timedelta(days=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cursor.execute("""
        INSERT INTO patch_exceptions (cve_id, asset_id, reason, approver, created_at, expires_at, status)
        VALUES (
            'CVE-2026-33901', 'AST-1016',
            'Storage appliance NAS-01 is isolated on dedicated management VLAN without WAN gateway access.',
            'CISO Risk Review Board', ?, ?, 'ACTIVE'
        )
        """, (exp_created, exp_expiry))

        # 5. Baseline Audit Logs
        baseline_logs = [
            ("INFO", "SIMULATOR_INIT", "System", "SYSTEM", "INIT-001", "SecPatch Sentinel Simulator initialized with deterministic baseline."),
            ("AUDIT", "COMPLIANCE_BASELINE", "AuditEngine", "ALL_ENDPOINTS", "AUDIT-001", "Baseline compliance SLA evaluated across 20 simulated endpoint hosts."),
            ("WARN", "SLA_BREACH_DETECTED", "SLAMonitor", "AST-1001", "SLA-001", "SLA breach warning: CVE-2026-21345 on dc-srv-01.corp is past 48h resolution window."),
            ("AUDIT", "EXCEPTION_GRANTED", "CISO_Office", "CVE-2026-33901", "EXC-1001", "Compensating control exception approved for AST-1016 (backup-nas-01)."),
            ("INFO", "PATCH_APPROVED", "PatchManager", "CVE-2026-21345", "APPR-001", "Advisory CVE-2026-21345 approved for controlled deployment.")
        ]
        for log in baseline_logs:
            self._insert_audit_log(cursor, now_iso, log[0], log[1], log[2], log[3], log[4], log[5])

        # Re-derive compliance and risk scores deterministically
        self._recalculate_compliance_and_risk_internal(cursor)

    def reset_demo_data(self):
        """Deliberately reset the entire simulation database to default deterministic demo state."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM deployment_targets;")
            cursor.execute("DELETE FROM deployment_jobs;")
            cursor.execute("DELETE FROM patch_exceptions;")
            cursor.execute("DELETE FROM asset_patches;")
            cursor.execute("DELETE FROM patches;")
            cursor.execute("DELETE FROM assets;")
            cursor.execute("DELETE FROM audit_logs;")
            
            self.seed_deterministic_data(cursor)
            
            ts = get_utc_now_iso()
            self._insert_audit_log(
                cursor, ts, "AUDIT", "RESET_DEMO_DATA", "SecAdmin", "SIMULATOR", "RESET-001",
                "User confirmed deliberate reset of demonstration dataset to baseline state."
            )
            conn.commit()

    def recalculate_compliance_and_risk(self):
        """Public method to recompute compliance and risk score for all assets."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            self._recalculate_compliance_and_risk_internal(cursor)
            conn.commit()

    def _recalculate_compliance_and_risk_internal(self, cursor):
        """Derived compliance logic: An asset is COMPLIANT if and only if all findings are INSTALLED or exempted."""
        now_iso = get_utc_now_iso()

        # Fetch active exceptions
        cursor.execute("SELECT cve_id, asset_id FROM patch_exceptions WHERE status = 'ACTIVE' AND expires_at > ?", (now_iso,))
        active_exceptions = cursor.fetchall()
        
        global_exemptions = {r['cve_id'] for r in active_exceptions if not r['asset_id'] or r['asset_id'] == 'ALL'}
        asset_exemptions = {(r['cve_id'], r['asset_id']) for r in active_exceptions if r['asset_id']}

        criticality_multipliers = {
            "TIER_1_MISSION_CRITICAL": 1.0,
            "TIER_2_BUSINESS_OPS": 0.8,
            "TIER_3_SUPPORT": 0.6
        }

        cursor.execute("SELECT id, criticality, reboot_pending FROM assets")
        assets = cursor.fetchall()

        for a in assets:
            aid = a['id']
            crit = a['criticality']
            reboot_pend = bool(a['reboot_pending'])

            cursor.execute("""
            SELECT ap.cve_id, ap.status, p.cvss_score
            FROM asset_patches ap
            JOIN patches p ON ap.cve_id = p.cve_id
            WHERE ap.asset_id = ? AND ap.status IN ('MISSING', 'FAILED', 'SCHEDULED', 'INSTALLING', 'REBOOT_PENDING', 'VERIFYING')
            """, (aid,))
            findings = cursor.fetchall()

            unmitigated_findings = []
            for f in findings:
                cve = f['cve_id']
                if cve in global_exemptions or (cve, aid) in asset_exemptions:
                    continue
                unmitigated_findings.append(f)

            if not unmitigated_findings and not reboot_pend:
                comp_status = "COMPLIANT"
                risk_score = 1.0
            else:
                comp_status = "NON-COMPLIANT"
                if unmitigated_findings:
                    max_cvss = max(f['cvss_score'] for f in unmitigated_findings)
                    multiplier = criticality_multipliers.get(crit, 0.8)
                    risk_score = min(10.0, round(max_cvss * multiplier, 1))
                else:
                    risk_score = 3.5 if reboot_pend else 1.0

            cursor.execute("""
            UPDATE assets
            SET compliance_status = ?, risk_score = ?
            WHERE id = ?
            """, (comp_status, risk_score, aid))

    # --- Assets Queries ---
    def get_assets(self, filter_text: str = "", group_filter: str = "All", region_filter: str = "All") -> List[Asset]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM assets WHERE 1=1"
            params = []
            if group_filter and group_filter != "All":
                query += " AND group_name = ?"
                params.append(group_filter)
            if region_filter and region_filter != "All":
                query += " AND region = ?"
                params.append(region_filter)
            if filter_text:
                query += " AND (hostname LIKE ? OR ip_address LIKE ? OR os_type LIKE ? OR owner LIKE ? OR region LIKE ? OR country LIKE ?)"
                like_p = f"%{filter_text}%"
                params.extend([like_p, like_p, like_p, like_p, like_p, like_p])
            query += " ORDER BY risk_score DESC, hostname ASC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [Asset(
                id=r['id'], hostname=r['hostname'], ip_address=r['ip_address'],
                os_type=r['os_type'], os_version=r['os_version'], group_name=r['group_name'],
                criticality=r['criticality'], owner=r['owner'], risk_score=r['risk_score'],
                compliance_status=r['compliance_status'], is_isolated=bool(r['is_isolated']),
                isolated_reason=r['isolated_reason'], isolated_at=r['isolated_at'],
                isolated_expires_at=r['isolated_expires_at'], reboot_pending=bool(r['reboot_pending']),
                last_scanned=r['last_scanned'], agent_version=r['agent_version'],
                region=r['region'] if 'region' in r.keys() else "US-East (Virginia)",
                country=r['country'] if 'country' in r.keys() else "United States",
                lat=float(r['lat']) if 'lat' in r.keys() and r['lat'] is not None else 38.88,
                lon=float(r['lon']) if 'lon' in r.keys() and r['lon'] is not None else -77.17
            ) for r in rows]

    def get_region_telemetry(self, filter_text: str = "", group_filter: str = "All") -> List[Dict]:
        """Aggregate telemetry for geographic regions matching active search/group filters."""
        assets = self.get_assets(filter_text=filter_text, group_filter=group_filter)
        if not assets:
            return []

        now_iso = get_utc_now_iso()
        asset_ids = [a.id for a in assets]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            placeholders = ",".join("?" for _ in asset_ids)
            cursor.execute(f"""
            SELECT ap.asset_id, p.severity, ap.sla_due_at, ap.status
            FROM asset_patches ap
            JOIN patches p ON ap.cve_id = p.cve_id
            WHERE ap.asset_id IN ({placeholders})
              AND ap.status IN ('MISSING', 'FAILED', 'SCHEDULED', 'INSTALLING')
            """, asset_ids)
            findings_rows = cursor.fetchall()

        asset_findings = {aid: [] for aid in asset_ids}
        for fr in findings_rows:
            asset_findings[fr['asset_id']].append(fr)

        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

        regions_dict = {}
        for a in assets:
            r_name = a.region or "US-East (Virginia)"
            if r_name not in regions_dict:
                regions_dict[r_name] = {
                    "name": r_name,
                    "country": a.country or "United States",
                    "lat": a.lat,
                    "lon": a.lon,
                    "count": 0,
                    "compliant_count": 0,
                    "non_compliant_count": 0,
                    "overdue_count": 0,
                    "worst_severity": "LOW",
                    "worst_rank": 1,
                    "asset_groups": set(),
                    "asset_ids": []
                }
            reg = regions_dict[r_name]
            reg["count"] += 1
            if a.compliance_status == "COMPLIANT":
                reg["compliant_count"] += 1
            else:
                reg["non_compliant_count"] += 1
            reg["asset_groups"].add(a.group_name)
            reg["asset_ids"].append(a.id)

            for f in asset_findings.get(a.id, []):
                sev = f['severity']
                rank = sev_rank.get(sev, 1)
                if rank > reg["worst_rank"]:
                    reg["worst_rank"] = rank
                    reg["worst_severity"] = sev
                sla = f['sla_due_at'] or ""
                if sla and sla < now_iso:
                    reg["overdue_count"] += 1

        result = []
        for r_name, data in regions_dict.items():
            result.append({
                "name": data["name"],
                "country": data["country"],
                "lat": data["lat"],
                "lon": data["lon"],
                "count": data["count"],
                "compliant_count": data["compliant_count"],
                "non_compliant_count": data["non_compliant_count"],
                "overdue_count": data["overdue_count"],
                "worst_severity": data["worst_severity"],
                "asset_groups": sorted(list(data["asset_groups"])),
                "asset_ids": data["asset_ids"]
            })
        result.sort(key=lambda x: x["count"], reverse=True)
        return result

    # --- Patches Queries ---
    def get_patches(self, severity_filter: str = "All", status_filter: str = "All") -> List[PatchAdvisory]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM patches WHERE 1=1"
            params = []
            if severity_filter != "All":
                query += " AND severity = ?"
                params.append(severity_filter)
            if status_filter != "All":
                query += " AND status = ?"
                params.append(status_filter)
            query += " ORDER BY cvss_score DESC, release_date DESC"
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [PatchAdvisory(
                cve_id=r['cve_id'], kb_id=r['kb_id'], title=r['title'],
                severity=r['severity'], cvss_score=r['cvss_score'], category=r['category'],
                vendor=r['vendor'], release_date=r['release_date'], description=r['description'],
                reboot_required=bool(r['reboot_required']), status=r['status'],
                affected_os=r['affected_os'], exploit_status=r['exploit_status']
            ) for r in rows]

    def get_patch(self, cve_id: str) -> Optional[PatchAdvisory]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM patches WHERE cve_id = ?", (cve_id,))
            r = cursor.fetchone()
            if not r:
                return None
            return PatchAdvisory(
                cve_id=r['cve_id'], kb_id=r['kb_id'], title=r['title'],
                severity=r['severity'], cvss_score=r['cvss_score'], category=r['category'],
                vendor=r['vendor'], release_date=r['release_date'], description=r['description'],
                reboot_required=bool(r['reboot_required']), status=r['status'],
                affected_os=r['affected_os'], exploit_status=r['exploit_status']
            )

    def update_patch_status(self, cve_id: str, new_status: str, actor: str = "SecAdmin"):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE patches SET status = ? WHERE cve_id = ?", (new_status, cve_id))
            corr_id = f"APPR-{cve_id.split('-')[-1]}"
            ts = get_utc_now_iso()
            self._insert_audit_log(cursor, ts, "AUDIT", "PATCH_STATUS_UPDATE", actor, cve_id, corr_id, f"Advisory status changed to {new_status}")
            conn.commit()

    # --- Applicable Targets Calculation ---
    def get_applicable_targets_for_patch(self, cve_id: str, target_group: str = "All Endpoints") -> List[Asset]:
        """Finds all endpoints in target_group whose OS matches affected_os AND currently has a missing finding."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT affected_os FROM patches WHERE cve_id = ?", (cve_id,))
            p_row = cursor.fetchone()
            if not p_row:
                return []
            affected_os = p_row['affected_os']

            query = """
            SELECT a.* FROM assets a
            JOIN asset_patches ap ON a.id = ap.asset_id
            WHERE ap.cve_id = ? AND ap.status IN ('MISSING', 'FAILED')
            """
            params = [cve_id]
            if target_group and target_group != "All Endpoints":
                query += " AND a.group_name = ?"
                params.append(target_group)

            cursor.execute(query, params)
            candidate_rows = cursor.fetchall()

            applicable = []
            for r in candidate_rows:
                if is_os_applicable(affected_os, r['os_type']):
                    applicable.append(Asset(
                        id=r['id'], hostname=r['hostname'], ip_address=r['ip_address'],
                        os_type=r['os_type'], os_version=r['os_version'], group_name=r['group_name'],
                        criticality=r['criticality'], owner=r['owner'], risk_score=r['risk_score'],
                        compliance_status=r['compliance_status'], is_isolated=bool(r['is_isolated']),
                        isolated_reason=r['isolated_reason'], isolated_at=r['isolated_at'],
                        isolated_expires_at=r['isolated_expires_at'], reboot_pending=bool(r['reboot_pending']),
                        last_scanned=r['last_scanned'], agent_version=r['agent_version'],
                        region=r['region'] if 'region' in r.keys() else "US-East (Virginia)",
                        country=r['country'] if 'country' in r.keys() else "United States",
                        lat=float(r['lat']) if 'lat' in r.keys() and r['lat'] is not None else 38.88,
                        lon=float(r['lon']) if 'lon' in r.keys() and r['lon'] is not None else -77.17
                    ))
            return applicable

    # --- Controlled Deployment Pipeline ---
    def create_deployment_job(self, cve_id: str, target_group: str, approved_by: str = "SecOps Lead") -> str:
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # 1. Verification: Advisory MUST be approved
            cursor.execute("SELECT status FROM patches WHERE cve_id = ?", (cve_id,))
            patch_row = cursor.fetchone()
            if not patch_row:
                raise ValueError(f"Advisory {cve_id} does not exist.")
            if patch_row['status'] != "APPROVED":
                raise ValueError(f"Advisory {cve_id} is in state '{patch_row['status']}'. It must be APPROVED prior to deployment.")

            # 2. Get applicable, vulnerable targets
            targets = self.get_applicable_targets_for_patch(cve_id, target_group)
            if not targets:
                raise ValueError(f"No vulnerable and OS-applicable assets found in '{target_group}' for {cve_id}.")

            job_id = f"JOB-{random.randint(10000, 99999)}"
            now_iso = get_utc_now_iso()
            total_hosts = len(targets)

            # Insert Job
            cursor.execute("""
            INSERT INTO deployment_jobs (
                job_id, cve_id, target_group, total_hosts, successful_hosts, failed_hosts,
                in_progress_hosts, status, started_at, approved_by, progress_pct
            )
            VALUES (?, ?, ?, ?, 0, 0, ?, 'RUNNING', ?, ?, 0.0)
            """, (job_id, cve_id, target_group, total_hosts, total_hosts, now_iso, approved_by))

            # Insert individual Device Targets
            for t in targets:
                cursor.execute("""
                INSERT OR REPLACE INTO deployment_targets (job_id, asset_id, stage, progress)
                VALUES (?, ?, 'RUNNING', 10)
                """, (job_id, t.id))

                cursor.execute("""
                UPDATE asset_patches
                SET status = 'INSTALLING', progress = 10
                WHERE asset_id = ? AND cve_id = ?
                """, (t.id, cve_id))

            # Audit
            self._insert_audit_log(
                cursor, now_iso, "INFO", "DEPLOYMENT_LAUNCHED", approved_by, cve_id, job_id,
                f"Launched simulated patch rollout {job_id} targeting {total_hosts} applicable nodes in '{target_group}'."
            )

            conn.commit()
            return job_id

    def get_active_deployments(self) -> List[DeploymentJob]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM deployment_jobs ORDER BY started_at DESC")
            rows = cursor.fetchall()
            return [DeploymentJob(
                job_id=r['job_id'], cve_id=r['cve_id'], target_group=r['target_group'],
                total_hosts=r['total_hosts'], successful_hosts=r['successful_hosts'],
                failed_hosts=r['failed_hosts'], in_progress_hosts=r['in_progress_hosts'],
                status=r['status'], started_at=r['started_at'], completed_at=r['completed_at'],
                approved_by=r['approved_by'], progress_pct=r['progress_pct']
            ) for r in rows]

    def get_deployment_targets(self, job_id: str) -> List[DeploymentTarget]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            SELECT dt.*, a.hostname
            FROM deployment_targets dt
            JOIN assets a ON dt.asset_id = a.id
            WHERE dt.job_id = ?
            ORDER BY a.hostname ASC
            """, (job_id,))
            rows = cursor.fetchall()
            return [DeploymentTarget(
                id=r['id'], job_id=r['job_id'], asset_id=r['asset_id'],
                hostname=r['hostname'], stage=r['stage'], progress=r['progress'],
                error_message=r['error_message'], completed_at=r['completed_at']
            ) for r in rows]

    def update_job_status(self, job_id: str, new_status: str, actor: str = "SecOps"):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE deployment_jobs SET status = ? WHERE job_id = ?", (new_status, job_id))
            if new_status == "CANCELLED":
                cursor.execute("UPDATE deployment_targets SET stage = 'CANCELLED' WHERE job_id = ? AND stage NOT IN ('COMPLETED', 'FAILED')", (job_id,))
            ts = get_utc_now_iso()
            self._insert_audit_log(cursor, ts, "WARN", "JOB_STATUS_CHANGED", actor, job_id, job_id, f"Deployment job status changed to {new_status}")
            conn.commit()

    def retry_failed_targets(self, job_id: str, actor: str = "SecOps"):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE deployment_targets
            SET stage = 'RUNNING', progress = 10, error_message = NULL
            WHERE job_id = ? AND stage = 'FAILED'
            """, (job_id,))
            cursor.execute("UPDATE deployment_jobs SET status = 'RUNNING' WHERE job_id = ?", (job_id,))
            ts = get_utc_now_iso()
            self._insert_audit_log(cursor, ts, "INFO", "RETRY_FAILED_TARGETS", actor, job_id, job_id, "Retrying failed endpoint installations in campaign.")
            conn.commit()

    def verify_job_completion(self, job_id: str, actor: str = "SecOps"):
        """Run verification check on completed targets, updating asset_patches to VERIFIED."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT cve_id FROM deployment_jobs WHERE job_id = ?", (job_id,))
            job_row = cursor.fetchone()
            if not job_row:
                return
            cve_id = job_row['cve_id']
            now_iso = get_utc_now_iso()

            cursor.execute("""
            SELECT dt.asset_id FROM deployment_targets dt
            WHERE dt.job_id = ? AND dt.stage = 'COMPLETED'
            """, (job_id,))
            completed_assets = [r[0] for r in cursor.fetchall()]

            for aid in completed_assets:
                cursor.execute("""
                UPDATE asset_patches
                SET verification_status = 'VERIFIED', verified_at = ?
                WHERE asset_id = ? AND cve_id = ?
                """, (now_iso, aid, cve_id))

            self._recalculate_compliance_and_risk_internal(cursor)
            self._insert_audit_log(
                cursor, now_iso, "AUDIT", "DEPLOYMENT_VERIFIED", actor, job_id, job_id,
                f"Cryptographic and service verification completed for {len(completed_assets)} nodes."
            )
            conn.commit()

    # --- Simulated Host Isolation Workflow ---
    def simulate_isolate_host(self, asset_id: str, reason: str, duration_hours: Optional[int], actor: str = "IncidentResponder"):
        now_utc = datetime.now(timezone.utc)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = (now_utc + timedelta(hours=duration_hours)).strftime("%Y-%m-%dT%H:%M:%SZ") if duration_hours else None

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE assets
            SET is_isolated = 1, isolated_reason = ?, isolated_at = ?, isolated_expires_at = ?
            WHERE id = ?
            """, (reason, now_iso, expires_iso, asset_id))

            cursor.execute("SELECT hostname FROM assets WHERE id = ?", (asset_id,))
            h_row = cursor.fetchone()
            hostname = h_row['hostname'] if h_row else asset_id

            dur_str = f"for {duration_hours} hours" if duration_hours else "indefinitely until review"
            self._insert_audit_log(
                cursor, now_iso, "WARN", "SIMULATED_HOST_ISOLATION", actor, asset_id, f"INC-{asset_id}",
                f"SIMULATED INCIDENT ACTION: Host {hostname} marked isolated ({dur_str}). Reason: {reason}"
            )
            conn.commit()

    def simulate_reintegrate_host(self, asset_id: str, actor: str = "IncidentResponder"):
        now_iso = get_utc_now_iso()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            UPDATE assets
            SET is_isolated = 0, isolated_reason = NULL, isolated_at = NULL, isolated_expires_at = NULL
            WHERE id = ?
            """, (asset_id,))

            cursor.execute("SELECT hostname FROM assets WHERE id = ?", (asset_id,))
            h_row = cursor.fetchone()
            hostname = h_row['hostname'] if h_row else asset_id

            self._insert_audit_log(
                cursor, now_iso, "INFO", "SIMULATED_HOST_REINTEGRATION", actor, asset_id, f"INC-{asset_id}",
                f"SIMULATED ACTION: Host {hostname} restored to simulated network segment."
            )
            conn.commit()

    # --- Exceptions & Waivers Workflow ---
    def create_exception(self, cve_id: str, asset_id: Optional[str], reason: str, approver: str, duration_days: int) -> int:
        now_utc = datetime.now(timezone.utc)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = (now_utc + timedelta(days=duration_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        aid_val = asset_id if asset_id and asset_id != "ALL" else None

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO patch_exceptions (cve_id, asset_id, reason, approver, created_at, expires_at, status)
            VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE')
            """, (cve_id, aid_val, reason, approver, now_iso, expires_iso))
            exc_id = cursor.lastrowid

            self._recalculate_compliance_and_risk_internal(cursor)

            scope_desc = f"asset {aid_val}" if aid_val else "all assets globally"
            self._insert_audit_log(
                cursor, now_iso, "AUDIT", "EXCEPTION_CREATED", approver, cve_id, f"EXC-{exc_id}",
                f"Created risk waiver for {cve_id} ({scope_desc}) valid until {expires_iso}. Reason: {reason}"
            )
            conn.commit()
            return exc_id

    def get_exceptions(self) -> List[PatchException]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM patch_exceptions ORDER BY id DESC")
            rows = cursor.fetchall()
            return [PatchException(
                id=r['id'], cve_id=r['cve_id'], asset_id=r['asset_id'],
                reason=r['reason'], approver=r['approver'], created_at=r['created_at'],
                expires_at=r['expires_at'], status=r['status']
            ) for r in rows]

    def revoke_exception(self, exception_id: int, actor: str = "SecOps"):
        now_iso = get_utc_now_iso()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE patch_exceptions SET status = 'REVOKED' WHERE id = ?", (exception_id,))
            self._recalculate_compliance_and_risk_internal(cursor)
            self._insert_audit_log(cursor, now_iso, "AUDIT", "EXCEPTION_REVOKED", actor, str(exception_id), f"EXC-{exception_id}", "Revoked risk exception.")
            conn.commit()

    # --- Prioritized Remediation Queue ---
    def get_prioritized_findings(self, limit: int = 50) -> List[PrioritizedFinding]:
        now_iso = get_utc_now_iso()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT cve_id, asset_id FROM patch_exceptions WHERE status = 'ACTIVE' AND expires_at > ?", (now_iso,))
            active_exceptions = cursor.fetchall()
            global_exemptions = {r['cve_id'] for r in active_exceptions if not r['asset_id'] or r['asset_id'] == 'ALL'}
            asset_exemptions = {(r['cve_id'], r['asset_id']) for r in active_exceptions if r['asset_id']}

            cursor.execute("""
            SELECT ap.cve_id, ap.asset_id, a.hostname, a.group_name, a.criticality,
                   p.severity, p.cvss_score, p.exploit_status, ap.sla_due_at, ap.status
            FROM asset_patches ap
            JOIN assets a ON ap.asset_id = a.id
            JOIN patches p ON ap.cve_id = p.cve_id
            WHERE ap.status IN ('MISSING', 'FAILED', 'SCHEDULED', 'INSTALLING')
            """)
            rows = cursor.fetchall()

            findings = []
            for r in rows:
                cve = r['cve_id']
                aid = r['asset_id']
                has_exc = (cve in global_exemptions) or ((cve, aid) in asset_exemptions)

                sla_due = r['sla_due_at'] or ""
                is_overdue = bool(sla_due and sla_due < now_iso)

                score = r['cvss_score'] * 10.0
                if r['exploit_status'] == "ACTIVE_EXPLOIT":
                    score += 25.0
                elif r['exploit_status'] == "POC_AVAILABLE":
                    score += 10.0

                crit = r['criticality']
                score += config.CRITICALITY_SCORES.get(crit, 10.0)

                if is_overdue:
                    score += 30.0
                if has_exc:
                    score -= 50.0

                findings.append(PrioritizedFinding(
                    cve_id=cve, asset_id=aid, hostname=r['hostname'], group_name=r['group_name'],
                    severity=r['severity'], cvss_score=r['cvss_score'], criticality=crit,
                    exploit_status=r['exploit_status'], sla_due_at=sla_due, is_overdue=is_overdue,
                    priority_score=round(score, 1), status=r['status'], has_exception=has_exc
                ))

            findings.sort(key=lambda x: x.priority_score, reverse=True)
            return findings[:limit]

    # --- Compliance Metrics ---
    def get_compliance_metrics(self) -> ComplianceMetrics:
        now_iso = get_utc_now_iso()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM assets")
            total_assets = cursor.fetchone()[0] or 1

            cursor.execute("SELECT COUNT(*) FROM assets WHERE compliance_status = 'COMPLIANT'")
            compliant_assets = cursor.fetchone()[0]
            non_compliant_assets = total_assets - compliant_assets

            cursor.execute("""
            SELECT p.severity, COUNT(ap.id)
            FROM asset_patches ap
            JOIN patches p ON ap.cve_id = p.cve_id
            WHERE ap.status IN ('MISSING', 'FAILED')
              AND ap.cve_id NOT IN (
                  SELECT cve_id FROM patch_exceptions WHERE status = 'ACTIVE' AND expires_at > ? AND (asset_id IS NULL OR asset_id = 'ALL')
              )
            GROUP BY p.severity
            """, (now_iso,))
            counts = {row[0]: row[1] for row in cursor.fetchall()}

            cursor.execute("SELECT COUNT(*) FROM deployment_jobs WHERE status = 'RUNNING'")
            active_deployments = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM deployment_jobs WHERE status = 'COMPLETED'")
            completed_24h = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM assets WHERE reboot_pending = 1")
            reboot_pending = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM patch_exceptions WHERE status = 'ACTIVE' AND expires_at > ?", (now_iso,))
            active_exceptions = cursor.fetchone()[0]

            cursor.execute("""
            SELECT COUNT(*) FROM asset_patches ap
            JOIN patches p ON ap.cve_id = p.cve_id
            WHERE p.severity = 'CRITICAL' AND ap.status IN ('MISSING', 'FAILED') AND ap.sla_due_at < ?
            """, (now_iso,))
            overdue_crit = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM patches WHERE severity = 'CRITICAL' AND status = 'PENDING_APPROVAL'")
            unapproved_crit = cursor.fetchone()[0]

            return ComplianceMetrics(
                total_assets=total_assets,
                compliant_assets=compliant_assets,
                non_compliant_assets=non_compliant_assets,
                compliance_percentage=round((compliant_assets / total_assets) * 100, 1),
                critical_unpatched=counts.get("CRITICAL", 0),
                high_unpatched=counts.get("HIGH", 0),
                medium_unpatched=counts.get("MEDIUM", 0),
                low_unpatched=counts.get("LOW", 0),
                active_deployments=active_deployments,
                completed_deployments_24h=completed_24h,
                reboot_pending_count=reboot_pending,
                active_exceptions_count=active_exceptions,
                overdue_critical_count=overdue_crit,
                unapproved_critical_count=unapproved_crit
            )

    # --- Audit Logs ---
    def add_audit_log(self, severity: str, action: str, actor: str, affected_entity: str, correlation_id: str, details: str):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            ts = get_utc_now_iso()
            self._insert_audit_log(cursor, ts, severity, action, actor, affected_entity, correlation_id, details)
            conn.commit()

    def get_audit_logs(self, limit: int = 100) -> List[AuditLog]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            return [AuditLog(
                id=r['id'], timestamp=r['timestamp'], severity=r['severity'],
                action=r['action'], actor=r['actor'] if 'actor' in r.keys() and r['actor'] else (r['user'] if 'user' in r.keys() else 'System'),
                affected_entity=r['affected_entity'] if 'affected_entity' in r.keys() else 'SYSTEM',
                correlation_id=r['correlation_id'] if 'correlation_id' in r.keys() else 'CORR-0',
                details=r['details']
            ) for r in rows]
