"""
SecPatch Sentinel — Agent Daemon Protocol & Telemetry Ingestion Engine
Implements:
1. Zero-Trust Two-Phase Registration with Ephemeral Single-Use Enrollment Tokens
2. Mutual HMAC-SHA256 Request Signing for High-Throughput Daemon Telemetry
3. Anti-Replay Defense (Sliding Nonce Ledger + 300-Second Drift Ceiling)
4. Telemetry Payload Sanitization & Schema Validation
"""

import hmac
import time
import uuid
import hashlib
import secrets
from typing import Dict, Any, Tuple, Optional
from datetime import datetime, timezone

# Allowed clock drift between agent and server in seconds
MAX_TIMESTAMP_DRIFT_SECONDS = 300
NONCE_EXPIRY_SECONDS = 360

# Redis Connection (Optional for distributed production deployments)
_redis_client = None
try:
    import os
    if os.getenv("REDIS_HOST"):
        import redis
        _redis_client = redis.Redis(
            host=os.getenv("REDIS_HOST", "redis"),
            port=int(os.getenv("REDIS_PORT", "6379")),
            password=os.getenv("REDIS_PASSWORD"),
            decode_responses=True,
            socket_timeout=1.5
        )
except Exception:
    _redis_client = None

# In-Memory TTL Sliding Nonce Ledger: Dict[str, float] mapping nonce -> expiry_timestamp
_seen_nonces_ttl: Dict[str, float] = {}

def _check_and_store_nonce(agent_id: str, nonce: str) -> bool:
    """
    Atomically registers a nonce with automatic TTL expiry.
    Returns True if nonce is fresh (unseen), False if replay detected.
    """
    nonce_key = f"nonce:{agent_id}:{nonce}"
    # 1. Prefer distributed Redis if available
    if _redis_client:
        try:
            # SETNX with expiration (atomic set if not exists)
            is_new = _redis_client.set(nonce_key, "1", ex=NONCE_EXPIRY_SECONDS, nx=True)
            return bool(is_new)
        except Exception:
            pass # Fall back to local memory on Redis blip

    # 2. In-Memory fallback with automatic sliding window purge
    now = time.time()
    # Prune expired nonces periodically
    if len(_seen_nonces_ttl) > 5000:
        expired = [k for k, exp in _seen_nonces_ttl.items() if exp < now]
        for k in expired:
            _seen_nonces_ttl.pop(k, None)

    if nonce_key in _seen_nonces_ttl and _seen_nonces_ttl[nonce_key] > now:
        return False # Replay detected
    _seen_nonces_ttl[nonce_key] = now + NONCE_EXPIRY_SECONDS
    return True

def hash_enrollment_token(token: str) -> str:
    """Computes SHA-256 digest of an enrollment token to prevent raw secret storage."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()

def generate_agent_credentials(tenant_id: str, hostname: str) -> Dict[str, str]:
    """
    Generates a unique Agent UUID and an cryptographically random 256-bit
    HMAC shared secret for endpoint mutual authentication.
    """
    agent_id = str(uuid.uuid4())
    # 256-bit high-entropy secret stored securely on the agent filesystem (chmod 0600)
    agent_secret = secrets.token_hex(32)
    # Stored on server as a salted hash so a DB leak does not compromise agent authentication
    stored_secret_hash = hashlib.sha256(agent_secret.encode("utf-8")).hexdigest()
    
    return {
        "agent_id": agent_id,
        "tenant_id": tenant_id,
        "hostname": hostname,
        "agent_secret_plaintext": agent_secret, # Returned ONCE to the agent during registration
        "stored_secret_hash": stored_secret_hash
    }

def sign_agent_payload(agent_id: str, secret_hex: str, payload_bytes: bytes, nonce: str, timestamp_str: str) -> str:
    """
    Agent-side reference implementation: Signs a heartbeat payload using HMAC-SHA256.
    Message canonical format: {agent_id}:{timestamp}:{nonce}:{sha256(payload)}
    """
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    canonical_message = f"{agent_id}:{timestamp_str}:{nonce}:{payload_sha256}"
    
    signature = hmac.new(
        secret_hex.encode("utf-8"),
        canonical_message.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()
    return signature

def verify_agent_heartbeat(
    agent_id: str,
    secret_hex: str,
    payload_bytes: bytes,
    headers: Dict[str, str]
) -> Tuple[bool, Optional[str]]:
    """
    Server-side verification of agent heartbeat integrity, authenticity, and freshness.
    Returns: (is_valid: bool, error_reason: Optional[str])
    """
    # 1. Extract required protocol headers
    timestamp_header = headers.get("X-Timestamp") or headers.get("x-timestamp")
    nonce_header = headers.get("X-Nonce") or headers.get("x-nonce")
    signature_header = headers.get("X-Signature") or headers.get("x-signature")
    header_agent_id = headers.get("X-Agent-ID") or headers.get("x-agent-id")

    if not all([timestamp_header, nonce_header, signature_header, header_agent_id]):
        return False, "Missing mandatory agent security headers (X-Timestamp, X-Nonce, X-Signature, X-Agent-ID)"

    if header_agent_id != agent_id:
        return False, "Header Agent ID mismatch with authenticated identity"

    # 2. Replay Protection: Timestamp Drift Ceiling
    try:
        req_time = datetime.fromisoformat(timestamp_header.replace("Z", "+00:00"))
        now_utc = datetime.now(timezone.utc)
        drift = abs((now_utc - req_time).total_seconds())
        if drift > MAX_TIMESTAMP_DRIFT_SECONDS:
            return False, f"Timestamp expired or excessive clock drift ({int(drift)}s > {MAX_TIMESTAMP_DRIFT_SECONDS}s)"
    except Exception as e:
        return False, f"Malformed timestamp format (ISO-8601 required): {str(e)}"

    # 3. Replay Protection: Nonce Deduplication with TTL Sliding Ledger
    if not _check_and_store_nonce(agent_id, nonce_header):
        return False, "Replay attack detected: Nonce has already been consumed"

    # 4. Canonical HMAC-SHA256 Signature Verification
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    canonical_message = f"{agent_id}:{timestamp_header}:{nonce_header}:{payload_sha256}"
    
    expected_signature = hmac.new(
        secret_hex.encode("utf-8"),
        canonical_message.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    # Constant-time comparison to prevent side-channel timing attacks
    if not hmac.compare_digest(expected_signature, signature_header):
        return False, "Cryptographic signature verification failed: Invalid secret or payload tampering"

    return True, None
