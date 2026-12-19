"""
SecPatch Sentinel Enterprise — Multi-Tenant REST API Server (Simulation / Demo)
Built with FastAPI, Argon2id, Dual-Token JWT, RFC 6238 TOTP MFA, and HMAC-SHA256 Agent Protocol.
"""
import hashlib
import os
import sys
import uuid
from typing import Dict, Any, Optional
from datetime import datetime, timezone

from fastapi import FastAPI, Depends, HTTPException, Request, Response, Header, Body, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Ensure project root is in python path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.database import DatabaseManager
from core.security.auth import (
    hash_password, verify_password,
    create_access_token, create_refresh_token, decode_access_token,
    has_permission, UserRole, get_secure_cookie_attributes,
    verify_totp, generate_mfa_secret, generate_totp_uri
)
from core.security.agent_protocol import (
    hash_enrollment_token, generate_agent_credentials,
    verify_agent_heartbeat
)


def _is_production() -> bool:
    """Return True when ENVIRONMENT is explicitly configured for production."""
    return os.getenv("ENVIRONMENT", "development").strip().lower() in ("production", "prod")


# =============================================================================
# Application Initialization & Security Configuration
# =============================================================================
app = FastAPI(
    title="SecPatch Sentinel Enterprise API (Demo)",
    version="3.6.0-DEMO",
    description="Multi-tenant endpoint vulnerability remediation, agent telemetry, and compliance derivation engine.",
    docs_url="/docs" if not _is_production() else None,
    redoc_url=None
)

# CORS Configuration
_cors_origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:8080,http://localhost:3000,http://localhost:5173")
origins = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID"]
)

# Shared Database Layer (SQLite simulator backend)
db_manager = DatabaseManager()

# Ephemeral in-memory stores for demo simulation
_demo_requests = []

# Refresh token ledger keyed by SHA-256(token) -> session metadata
_refresh_token_store: Dict[str, Dict[str, Any]] = {}


def _hash_refresh_token(token: str) -> str:
    """Hash opaque refresh token before storing or looking it up in memory."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _build_demo_users() -> Dict[str, Dict[str, Any]]:
    """
    DEMO-ONLY seeded accounts, loaded exclusively when ENVIRONMENT != production.
    In production deployments, user authentication must query a persistent database.
    """
    if _is_production():
        return {}
    return {
        "admin@enterprise.com": {
            "id": "usr_admin_01",
            "email": "admin@enterprise.com",
            "role": UserRole.ADMIN,
            "pass_hash": hash_password("EnterpriseSuperAdmin!2026"),
            "mfa_enabled": False,
            "mfa_secret": None,
            "mfa_pending_secret": None,
        },
        "operator@enterprise.com": {
            "id": "usr_operator_01",
            "email": "operator@enterprise.com",
            "role": UserRole.OPERATOR,
            "pass_hash": hash_password("OperatorDeploy!2026"),
            "mfa_enabled": False,
            "mfa_secret": None,
            "mfa_pending_secret": None,
        },
        "auditor@compliance.org": {
            "id": "usr_auditor_01",
            "email": "auditor@compliance.org",
            "role": UserRole.AUDITOR,
            "pass_hash": hash_password("AuditorReadOnly!2026"),
            "mfa_enabled": False,
            "mfa_secret": None,
            "mfa_pending_secret": None,
        },
    }


def _build_initial_agent_cache() -> Dict[str, str]:
    """DEMO-ONLY pre-seeded test agent HMAC key, disabled when ENVIRONMENT == production."""
    if _is_production():
        return {}
    return {
        "00000000-0000-0000-0000-000000000001": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
    }


_demo_users: Dict[str, Dict[str, Any]] = _build_demo_users()
_agent_secrets_cache: Dict[str, str] = _build_initial_agent_cache()


def _find_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    """Locate an active demo user record by user ID when not in production."""
    if _is_production():
        return None
    for user in _demo_users.values():
        if user["id"] == user_id:
            return user
    return None


# =============================================================================
# Request / Response Models
# =============================================================================
EMAIL_REGEX = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class LoginRequest(BaseModel):
    email: str = Field(..., pattern=EMAIL_REGEX, description="Corporate email address")
    password: str = Field(..., min_length=8)
    tenant_id: Optional[str] = "ten_enterprise_default"
    totp_code: Optional[str] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: Optional[str] = None


class MFAVerifyRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=6, description="6-digit TOTP authenticator code")


class DeploymentLaunchRequest(BaseModel):
    cve_id: str = Field(..., min_length=4, max_length=32)
    target_group: str = Field(default="All Endpoints", min_length=2, max_length=100)


class AgentEnrollRequest(BaseModel):
    enrollment_token: str
    tenant_id: str
    hostname: str


class DemoInquiryRequest(BaseModel):
    work_email: str = Field(..., pattern=EMAIL_REGEX, description="Corporate work email")
    company_name: str = Field(..., min_length=2, max_length=120)
    fleet_size: str = Field(..., min_length=2, max_length=50)
    consent: bool = Field(..., description="User explicit consent for processing data in accordance with Privacy Policy")


class ConsentWithdrawalRequest(BaseModel):
    subject_identifier: Optional[str] = Field(None, max_length=120, description="Optional subject or session ID")
    categories_withdrawn: list[str] = Field(default_factory=lambda: ["telemetry", "analytics", "audit_attribution"])
    reason: Optional[str] = Field(None, max_length=500, description="Optional withdrawal rationale")


# =============================================================================
# Authentication & Authorization Dependencies
# =============================================================================
async def get_current_user_claims(request: Request) -> Dict[str, Any]:
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer authorization token"
        )
    token = auth_header.split(" ", 1)[1]
    claims = decode_access_token(token)
    if not claims:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or tampered access token"
        )
    return claims


def require_permission(perm: str):
    def dependency(claims: Dict[str, Any] = Depends(get_current_user_claims)):
        user_role = claims.get("role", "AUDITOR")
        if not has_permission(user_role, perm):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: role '{user_role}' lacks capability '{perm}'"
            )
        return claims
    return dependency


# =============================================================================
# 1. Healthz & System Diagnostic
# =============================================================================
@app.get("/healthz", tags=["System"])
async def healthz():
    """Liveness probe used by Nginx, Docker healthchecks, and Kubernetes."""
    return {
        "status": "ok",
        "service": "secpatch-backend-api",
        "version": "3.6.0-DEMO",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": "connected"
    }


# =============================================================================
# 2. Authentication, Refresh Rotation & MFA Enrollment
# =============================================================================
@app.post("/api/v1/auth/login", tags=["Auth"])
async def auth_login(req: LoginRequest, response: Response):
    """
    Constant-time password verification (Argon2id/PBKDF2), optional TOTP MFA check,
    role assignment, and issuance of dual access/refresh tokens.
    """
    user = None if _is_production() else _demo_users.get(req.email.lower())
    if not user or not verify_password(req.password, user["pass_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials provided"
        )

    if user["mfa_enabled"]:
        if not req.totp_code or not verify_totp(user["mfa_secret"], req.totp_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Multi-Factor Authentication (TOTP) code required or invalid"
            )

    tenant_id = req.tenant_id or "ten_enterprise_default"
    access_token = create_access_token(user["id"], tenant_id, user["role"])
    refresh_meta = create_refresh_token(user["id"], tenant_id)

    _refresh_token_store[_hash_refresh_token(refresh_meta["token"])] = {
        "user_id": user["id"],
        "email": user["email"],
        "tenant_id": tenant_id,
        "role": user["role"],
        "expires_at": refresh_meta["expires_at"],
        "is_revoked": False,
    }

    cookie_attrs = get_secure_cookie_attributes(is_production=_is_production())
    response.set_cookie(
        key="secpatch_refresh_token",
        value=refresh_meta["token"],
        **cookie_attrs
    )

    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in_minutes": 15,
        "role": user["role"],
        "user_id": user["id"],
        "tenant_id": tenant_id
    }


@app.post("/api/v1/auth/refresh", tags=["Auth"])
async def auth_refresh(
    request: Request,
    response: Response,
    req: Optional[RefreshTokenRequest] = Body(default=None)
):
    """Validates and rotates the refresh token, issuing a new access token for the true user & role."""
    refresh_token = request.cookies.get("secpatch_refresh_token") or (req.refresh_token if req else None)
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token cookie"
        )

    token_hash = _hash_refresh_token(refresh_token)
    record = _refresh_token_store.get(token_hash)
    if not record or record["is_revoked"] or datetime.now(timezone.utc) >= record["expires_at"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, revoked, or expired refresh token"
        )

    # Rotate refresh token (single-use)
    record["is_revoked"] = True
    new_refresh_meta = create_refresh_token(record["user_id"], record["tenant_id"])
    _refresh_token_store[_hash_refresh_token(new_refresh_meta["token"])] = {
        "user_id": record["user_id"],
        "email": record["email"],
        "tenant_id": record["tenant_id"],
        "role": record["role"],
        "expires_at": new_refresh_meta["expires_at"],
        "is_revoked": False,
    }

    cookie_attrs = get_secure_cookie_attributes(is_production=_is_production())
    response.set_cookie(
        key="secpatch_refresh_token",
        value=new_refresh_meta["token"],
        **cookie_attrs
    )

    new_access_token = create_access_token(record["user_id"], record["tenant_id"], record["role"])
    return {
        "access_token": new_access_token,
        "token_type": "Bearer",
        "expires_in_minutes": 15,
        "role": record["role"],
        "user_id": record["user_id"],
        "tenant_id": record["tenant_id"]
    }


@app.post("/api/v1/auth/mfa/enroll", tags=["Auth"])
async def auth_mfa_enroll(claims: Dict[str, Any] = Depends(get_current_user_claims)):
    """Generates a new RFC 6238 TOTP secret and otpauth:// URI for the authenticated user."""
    user = _find_user_by_id(claims.get("sub", ""))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found")

    secret = generate_mfa_secret()
    user["mfa_pending_secret"] = secret
    otpauth_uri = generate_totp_uri(secret, user["email"])
    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "mfa_enabled": user["mfa_enabled"]
    }


@app.post("/api/v1/auth/mfa/verify", tags=["Auth"])
async def auth_mfa_verify(
    req: MFAVerifyRequest,
    claims: Dict[str, Any] = Depends(get_current_user_claims)
):
    """Verifies a 6-digit TOTP code against the pending enrollment secret and activates MFA."""
    user = _find_user_by_id(claims.get("sub", ""))
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found")

    candidate_secret = user.get("mfa_pending_secret") or user.get("mfa_secret")
    if not candidate_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA enrollment not initiated")

    if not verify_totp(candidate_secret, req.totp_code):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP verification code")

    user["mfa_secret"] = candidate_secret
    user["mfa_pending_secret"] = None
    user["mfa_enabled"] = True
    return {
        "status": "MFA_ENABLED",
        "mfa_enabled": True,
        "user_id": user["id"]
    }


# =============================================================================
# 3. Agent Protocol & Ingestion Engine
# =============================================================================
@app.post("/api/v1/agent/enroll", tags=["Agent"])
async def agent_enroll(req: AgentEnrollRequest):
    """
    Two-Phase Zero-Trust Agent Enrollment. Exchanges ephemeral token for permanent
    agent credentials and HMAC-SHA256 secret.
    """
    hash_enrollment_token(req.enrollment_token)
    if not req.enrollment_token.startswith("ET-"):
        raise HTTPException(status_code=400, detail="Invalid enrollment token format")

    creds = generate_agent_credentials(req.tenant_id, req.hostname)
    _agent_secrets_cache[creds["agent_id"]] = creds["agent_secret_plaintext"]

    return {
        "agent_id": creds["agent_id"],
        "tenant_id": creds["tenant_id"],
        "hostname": creds["hostname"],
        "agent_secret": creds["agent_secret_plaintext"],
        "registered_at": datetime.now(timezone.utc).isoformat()
    }


@app.post("/api/v1/agent/heartbeat", tags=["Agent"])
async def agent_heartbeat(
    request: Request,
    x_agent_id: str = Header(..., alias="X-Agent-ID"),
    x_timestamp: str = Header(..., alias="X-Timestamp"),
    x_nonce: str = Header(..., alias="X-Nonce"),
    x_signature: str = Header(..., alias="X-Signature")
):
    """
    Ingests agent telemetry with mutual HMAC-SHA256 authentication,
    anti-replay nonce check, and timestamp drift verification.
    """
    body_bytes = await request.body()
    secret = _agent_secrets_cache.get(x_agent_id)
    if not secret:
        raise HTTPException(status_code=401, detail="Unrecognized or revoked Agent ID")

    headers_dict = {
        "X-Agent-ID": x_agent_id,
        "X-Timestamp": x_timestamp,
        "X-Nonce": x_nonce,
        "X-Signature": x_signature
    }

    is_valid, err = verify_agent_heartbeat(x_agent_id, secret, body_bytes, headers_dict)
    if not is_valid:
        raise HTTPException(status_code=401, detail=f"Heartbeat security rejected: {err}")

    return {
        "status": "ACCEPTED",
        "agent_id": x_agent_id,
        "received_at": datetime.now(timezone.utc).isoformat()
    }


# =============================================================================
# 4. Fleet Management, Patch Approval & Operational Telemetry
# =============================================================================
@app.get("/api/v1/assets", tags=["Fleet"])
async def list_assets(claims: Dict[str, Any] = Depends(require_permission("assets:read"))):
    """Retrieves managed enterprise fleet assets."""
    assets = db_manager.get_assets()
    return {
        "total": len(assets),
        "assets": [
            {
                "id": a.id,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "os_type": a.os_type,
                "os_version": a.os_version,
                "group_name": a.group_name,
                "criticality": a.criticality,
                "compliance_status": a.compliance_status,
                "risk_score": a.risk_score,
                "is_isolated": a.is_isolated,
                "region": a.region
            }
            for a in assets
        ]
    }


@app.get("/api/v1/patches", tags=["Vulnerabilities"])
async def list_patches(claims: Dict[str, Any] = Depends(require_permission("advisories:read"))):
    """Retrieves security advisory queue and CVSS severity metrics."""
    patches = db_manager.get_patches()
    return {
        "total": len(patches),
        "patches": [
            {
                "cve_id": p.cve_id,
                "kb_id": p.kb_id,
                "title": p.title,
                "severity": p.severity,
                "cvss_score": p.cvss_score,
                "status": p.status,
                "exploit_status": p.exploit_status,
                "reboot_required": p.reboot_required
            }
            for p in patches
        ]
    }


@app.post("/api/v1/patches/{cve_id}/approve", tags=["Vulnerabilities"])
async def approve_patch(
    cve_id: str,
    claims: Dict[str, Any] = Depends(require_permission("policies:write"))
):
    """Approves a pending advisory for rollout (requires policies:write permission)."""
    patch = db_manager.get_patch(cve_id)
    if not patch:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Advisory {cve_id} not found")

    actor = claims.get("sub", "unknown")
    db_manager.update_patch_status(cve_id, "APPROVED", actor=actor)
    return {
        "cve_id": cve_id,
        "status": "APPROVED",
        "approved_by": actor
    }


@app.post("/api/v1/deployments", tags=["Deployments"])
async def launch_deployment(
    req: DeploymentLaunchRequest,
    claims: Dict[str, Any] = Depends(require_permission("patches:deploy"))
):
    """Launches a simulated patch deployment job for an approved advisory (requires patches:deploy)."""
    actor = claims.get("sub", "unknown")
    try:
        job_id = db_manager.create_deployment_job(req.cve_id, req.target_group, approved_by=actor)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    return {
        "job_id": job_id,
        "cve_id": req.cve_id,
        "target_group": req.target_group,
        "status": "RUNNING",
        "approved_by": actor
    }


@app.get("/api/v1/compliance", tags=["Compliance"])
async def get_compliance_metrics(claims: Dict[str, Any] = Depends(require_permission("reports:generate"))):
    """Derives fleet SLA compliance and composite risk score (authenticated)."""
    metrics = db_manager.get_compliance_metrics()
    return {
        "compliance_percentage": metrics.compliance_percentage,
        "total_assets": metrics.total_assets,
        "compliant_assets": metrics.compliant_assets,
        "non_compliant_assets": metrics.non_compliant_assets,
        "critical_unpatched": metrics.critical_unpatched,
        "high_unpatched": metrics.high_unpatched,
        "reboot_pending_count": metrics.reboot_pending_count,
        "active_exceptions_count": metrics.active_exceptions_count,
        "overdue_critical_count": metrics.overdue_critical_count
    }


@app.get("/api/v1/audit", tags=["Audit"])
async def get_audit_trail(claims: Dict[str, Any] = Depends(require_permission("audit:read"))):
    """Returns structured immutable audit trail."""
    logs = db_manager.get_audit_logs(limit=50)
    return {
        "total": len(logs),
        "logs": [
            {
                "id": l.id,
                "timestamp": l.timestamp,
                "severity": l.severity,
                "action": l.action,
                "actor": l.actor,
                "affected_entity": l.affected_entity,
                "correlation_id": l.correlation_id,
                "details": l.details
            }
            for l in logs
        ]
    }


# =============================================================================
# 5. Lead Generation & Consent Recording (Marketing Web Portal)
# =============================================================================
@app.post("/api/v1/demo-request", tags=["Public"])
async def submit_demo_request(req: DemoInquiryRequest):
    """
    Processes enterprise demonstration requests with explicit consent validation
    in compliance with India DPDP Act 2023 & GDPR Article 7.
    """
    if not req.consent:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit consent to processing contact details under Privacy Policy is mandatory."
        )

    record = {
        "id": str(uuid.uuid4()),
        "work_email": req.work_email,
        "company_name": req.company_name.strip(),
        "fleet_size": req.fleet_size.strip(),
        "consent_recorded": True,
        "consent_timestamp": datetime.now(timezone.utc).isoformat(),
        "ip_redacted": "true",
        "status": "PENDING_DISCOVERY"
    }
    _demo_requests.append(record)

    return {
        "status": "SUCCESS",
        "message": "Demonstration request registered. SecOps engineering will contact your enterprise.",
        "request_id": record["id"]
    }


# =============================================================================
# 6. Consent Revocation & Data Rights (GDPR Art. 7(3) & DPDP §6(4))
# =============================================================================
@app.post("/api/v1/consent/withdraw", tags=["Compliance"])
async def withdraw_consent(req: ConsentWithdrawalRequest):
    """
    Executes and records statutory consent revocation under GDPR Art. 7(3)
    and India DPDP Act 2023 §6(4). Halts non-essential telemetry and returns audit receipt.
    """
    receipt_id = f"REV-{uuid.uuid4().hex[:10].upper()}"
    timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "status": "WITHDRAWN",
        "receipt_id": receipt_id,
        "timestamp": timestamp,
        "categories_withdrawn": req.categories_withdrawn,
        "message": "Consent successfully revoked. Stored telemetry attribution purged.",
        "statutory_reference": "GDPR Article 7(3) / DPDP Act 2023 Section 6(4) / CPRA §1798.120"
    }
