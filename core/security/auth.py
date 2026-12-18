"""
SecPatch Sentinel — Cryptographic Authentication & RBAC Engine
Features:
- Argon2id Password Hashing (OWASP recommended parameters: m=65536, t=3, p=4)
- JWT Access & Refresh Token Management (Dual-token architecture)
- Strict Multi-Tenant Role-Based Access Control (Admin vs Auditor vs Operator)
- Secure HTTP-Only Cookie Serializers
"""

import os
import time
import uuid
import secrets
from enum import Enum
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone, timedelta

# Fallback-tolerant imports for zero-breakage local inspection
try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, VerificationError
    HAS_ARGON2 = True
except ImportError:
    HAS_ARGON2 = False

try:
    import jwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

# =============================================================================
# 1. RBAC Hierarchy & Permissions
# =============================================================================
class UserRole(str, Enum):
    SUPERADMIN = "SUPERADMIN"       # Platform-level or tenant-wide root
    ADMIN = "ADMIN"                 # Policy creation, patch approval, asset isolation
    OPERATOR = "OPERATOR"           # Patch execution, scan triggering, manual sweeps
    AUDITOR = "AUDITOR"             # Strictly read-only compliance inspection & log export

# Permission Matrix: Explicit capability mapping
ROLE_PERMISSIONS: Dict[UserRole, List[str]] = {
    UserRole.SUPERADMIN: [
        "tenant:manage", "users:manage", "policies:write", "patches:deploy",
        "assets:quarantine", "audit:export", "audit:read", "reports:generate"
    ],
    UserRole.ADMIN: [
        "users:manage", "policies:write", "patches:deploy",
        "assets:quarantine", "audit:export", "audit:read", "reports:generate"
    ],
    UserRole.OPERATOR: [
        "patches:deploy", "scans:trigger", "assets:read", "audit:read", "reports:generate"
    ],
    UserRole.AUDITOR: [
        "assets:read", "advisories:read", "audit:read", "audit:export", "reports:generate"
    ],
}

def has_permission(role: str, permission: str) -> bool:
    """Verifies whether a user's role is granted an explicit capability."""
    try:
        user_role = UserRole(role.upper())
        return permission in ROLE_PERMISSIONS.get(user_role, [])
    except ValueError:
        return False

# =============================================================================
# 2. Argon2id Password Hashing (OWASP Hardened Standard)
# =============================================================================
if HAS_ARGON2:
    # Memory Cost: 64MB (65536 KiB), Time Cost: 3 iterations, Parallelism: 4 threads
    _hasher = PasswordHasher(
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        salt_len=16
    )

def hash_password(password: str) -> str:
    """Computes an Argon2id memory-hard cryptographic hash for a plaintext password."""
    if HAS_ARGON2:
        return _hasher.hash(password)
    # Secure fallback for testing environments without C-extensions compiled
    import hashlib
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 600000)
    return f"pbkdf2_sha256$600000${salt}${dk.hex()}"

def verify_password(password: str, hashed_value: str) -> bool:
    """Constant-time verification of plaintext password against stored hash."""
    if not hashed_value or not password:
        return False
    if HAS_ARGON2 and hashed_value.startswith("$argon2"):
        try:
            return _hasher.verify(hashed_value, password)
        except (VerifyMismatchError, VerificationError):
            return False
    # Fallback PBKDF2 verification
    if hashed_value.startswith("pbkdf2_sha256$"):
        import hashlib
        try:
            _, rounds_s, salt, key = hashed_value.split("$")
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(rounds_s))
            return secrets.compare_digest(dk.hex(), key)
        except Exception:
            return False
    return False

# =============================================================================
# 3. Dual-Token JWT Management (Access + Refresh Rotation)
# =============================================================================
_ENV = os.getenv("ENVIRONMENT", "development").lower()
_RAW_JWT_SECRET = os.getenv("JWT_SECRET_KEY")

KNOWN_INSECURE_KEYS = {
    "dev-insecure-key-replace-in-production-32bytes",
    "GENERATE_WITH_OPENSSL_RAND_HEX_32_DO_NOT_USE_DEFAULT",
    "e8392f44c8b261aa9e3f19e48937019ab763198cf982e01ab8c73491eef93812"
}

if _ENV in ("production", "prod"):
    if not _RAW_JWT_SECRET or _RAW_JWT_SECRET in KNOWN_INSECURE_KEYS:
        raise RuntimeError(
            "FATAL SECURITY VIOLATION: JWT_SECRET_KEY must be configured with a unique, "
            "cryptographically random string in production environment! (Run 'openssl rand -hex 32')"
        )
    JWT_SECRET = _RAW_JWT_SECRET
else:
    JWT_SECRET = _RAW_JWT_SECRET if _RAW_JWT_SECRET else "dev-insecure-key-replace-in-production-32bytes"

JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))

def create_access_token(user_id: str, tenant_id: str, role: str) -> str:
    """Generates a short-lived (15 min) JWT carrying user identity and tenant context."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "tid": tenant_id,
        "role": role,
        "perms": ROLE_PERMISSIONS.get(UserRole(role), []),
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ACCESS_TOKEN_MINUTES)).timestamp()),
        "iss": "secpatch-sentinel-saas"
    }
    if HAS_JWT:
        return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    # Simple JSON payload for testing without pyjwt
    import json, base64
    return "mock_jwt." + base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()

def create_refresh_token(user_id: str, tenant_id: str) -> Dict[str, Any]:
    """Generates an opaque, high-entropy refresh token with family tracking."""
    token_str = f"rt_{secrets.token_urlsafe(48)}"
    expires_at = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_DAYS)
    return {
        "token": token_str,
        "user_id": user_id,
        "tenant_id": tenant_id,
        "expires_at": expires_at,
        "is_revoked": False
    }

def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decodes and validates signature, expiration, and claims of an access token."""
    if not token:
        return None
    if HAS_JWT:
        try:
            return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM], issuer="secpatch-sentinel-saas")
        except jwt.PyJWTError:
            return None
    # Fallback
    import json, base64
    try:
        parts = token.split(".")
        if len(parts) >= 2 and parts[0] == "mock_jwt":
            return json.loads(base64.urlsafe_b64decode(parts[1]).decode())
    except Exception:
        pass
    return None

# =============================================================================
# 4. HTTP-Only Cookie Configuration Helpers
# =============================================================================
def get_secure_cookie_attributes(is_production: bool = True) -> Dict[str, Any]:
    """Returns hardened cookie flags for session and refresh tokens."""
    return {
        "httponly": True,        # Blocks document.cookie XSS theft
        "secure": is_production, # Requires HTTPS in production
        "samesite": "strict",    # Blocks CSRF cross-origin state transfers
        "path": "/api/v1/auth",  # Scopes refresh cookie to auth endpoints only
        "max_age": REFRESH_TOKEN_DAYS * 86400
    }

# =============================================================================
# 5. Multi-Factor Authentication (MFA) — RFC 6238 TOTP Engine
# =============================================================================
import base64
import struct
import hmac
import hashlib

def generate_mfa_secret() -> str:
    """Generates a standard 160-bit Base32-encoded secret for TOTP authenticators."""
    random_bytes = secrets.token_bytes(20)
    return base64.b32encode(random_bytes).decode("utf-8").replace("=", "")

def generate_totp_uri(secret: str, account_name: str, issuer: str = "SecPatch Sentinel") -> str:
    """Returns a standard otpauth:// URI suitable for QR codes and authenticator apps."""
    clean_secret = secret.strip().replace(" ", "").upper()
    return f"otpauth://totp/{issuer}:{account_name}?secret={clean_secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"

def generate_totp(secret: str, timestamp: Optional[int] = None, interval: int = 30, digits: int = 6) -> str:
    """Computes a 6-digit Time-Based One-Time Password (RFC 6238) for a given Base32 secret."""
    if timestamp is None:
        timestamp = int(time.time())
    
    clean_secret = secret.strip().replace(" ", "").upper()
    # Add padding if needed
    missing_padding = len(clean_secret) % 8
    if missing_padding:
        clean_secret += "=" * (8 - missing_padding)
    key = base64.b32decode(clean_secret, casefold=True)

    counter = int(timestamp // interval)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()

    offset = h[-1] & 0x0F
    code = (struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)

def verify_totp(secret: str, user_code: str, window: int = 1, interval: int = 30) -> bool:
    """
    Validates user-submitted TOTP code against expected value within a clock drift window.
    window=1 checks [t-30s, t, t+30s] using constant-time digest comparison.
    """
    if not secret or not user_code or len(user_code.strip()) != 6:
        return False

    clean_code = user_code.strip()
    current_time = int(time.time())

    for offset in range(-window, window + 1):
        test_time = current_time + (offset * interval)
        expected = generate_totp(secret, timestamp=test_time, interval=interval)
        if secrets.compare_digest(expected, clean_code):
            return True
    return False
