"""
Data Models for SecPatch Sentinel — Patch Operations Simulator
"""
from dataclasses import dataclass, field
from typing import Optional

@dataclass
class Asset:
    id: str
    hostname: str
    ip_address: str
    os_type: str  # Windows Server, Ubuntu, RHEL, macOS, Windows 11
    os_version: str
    group_name: str  # Production Core, Production DMZ, Kubernetes Cluster, etc.
    criticality: str = "TIER_2_BUSINESS_OPS"  # TIER_1_MISSION_CRITICAL, TIER_2_BUSINESS_OPS, TIER_3_SUPPORT
    owner: str = "SecOps Operations"
    risk_score: float = 0.0  # Derived dynamically (0.0 - 10.0)
    compliance_status: str = "COMPLIANT"  # COMPLIANT, NON-COMPLIANT
    is_isolated: bool = False  # Simulated incident containment
    isolated_reason: Optional[str] = None
    isolated_at: Optional[str] = None
    isolated_expires_at: Optional[str] = None
    reboot_pending: bool = False
    last_scanned: Optional[str] = None
    agent_version: str = "4.2.1-sim"
    region: str = "US-East (Virginia)"
    country: str = "United States"
    lat: float = 38.88
    lon: float = -77.17

@dataclass
class PatchAdvisory:
    cve_id: str
    kb_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    cvss_score: float
    category: str  # OS Core, Zero-Day, Third-Party, Network
    vendor: str
    release_date: str
    description: str
    reboot_required: bool
    status: str  # PENDING_APPROVAL, APPROVED, REJECTED
    affected_os: str
    exploit_status: str = "POC_AVAILABLE"  # ACTIVE_EXPLOIT, POC_AVAILABLE, THEORETICAL, NONE

@dataclass
class AssetPatchRelation:
    id: int
    asset_id: str
    cve_id: str
    status: str  # MISSING, SCHEDULED, INSTALLING, REBOOT_PENDING, VERIFYING, INSTALLED, FAILED
    detected_at: Optional[str] = None
    sla_due_at: Optional[str] = None
    installed_at: Optional[str] = None
    verified_at: Optional[str] = None
    verification_status: str = "UNVERIFIED"  # UNVERIFIED, VERIFIED, FAILED
    progress: int = 0
    log_output: str = ""

@dataclass
class DeploymentJob:
    job_id: str
    cve_id: str
    target_group: str
    total_hosts: int
    successful_hosts: int
    failed_hosts: int
    in_progress_hosts: int
    status: str  # PLANNED, SCHEDULED, RUNNING, PAUSED, COMPLETED, FAILED, CANCELLED
    started_at: str
    completed_at: Optional[str] = None
    approved_by: Optional[str] = None
    progress_pct: float = 0.0

@dataclass
class DeploymentTarget:
    id: int
    job_id: str
    asset_id: str
    hostname: str = ""
    stage: str = "SCHEDULED"  # PLANNED, SCHEDULED, RUNNING, REBOOT_PENDING, VERIFYING, COMPLETED, FAILED, CANCELLED
    progress: int = 0
    error_message: Optional[str] = None
    completed_at: Optional[str] = None

@dataclass
class PatchException:
    id: int
    cve_id: str
    asset_id: Optional[str]  # None or 'ALL' for global advisory waiver
    reason: str
    approver: str
    created_at: str
    expires_at: str
    status: str = "ACTIVE"  # ACTIVE, EXPIRED, REVOKED

@dataclass
class AuditLog:
    id: int
    timestamp: str
    severity: str  # INFO, WARN, CRITICAL, AUDIT
    action: str
    actor: str
    affected_entity: str
    correlation_id: str
    details: str

@dataclass
class ComplianceMetrics:
    total_assets: int
    compliant_assets: int
    non_compliant_assets: int
    compliance_percentage: float
    critical_unpatched: int
    high_unpatched: int
    medium_unpatched: int
    low_unpatched: int
    active_deployments: int
    completed_deployments_24h: int
    reboot_pending_count: int
    active_exceptions_count: int
    overdue_critical_count: int
    unapproved_critical_count: int

@dataclass
class PrioritizedFinding:
    cve_id: str
    asset_id: str
    hostname: str
    group_name: str
    severity: str
    cvss_score: float
    criticality: str
    exploit_status: str
    sla_due_at: str
    is_overdue: bool
    priority_score: float
    status: str
    has_exception: bool = False
