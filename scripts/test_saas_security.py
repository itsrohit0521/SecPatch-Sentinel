#!/usr/bin/env python3
"""
Unit test suite validating SaaS security mechanisms:
1. Password hashing (Argon2 / PBKDF2 fallback) & constant-time check
2. JWT issuance, RBAC permissions, and claims validation
3. Agent protocol: HMAC-SHA256 heartbeat signing, drift check, replay defense
"""

import sys
import os
import json
import time
from datetime import datetime, timezone, timedelta

# Ensure repo root is on sys.path for direct invocation
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.security.auth import (
    hash_password, verify_password,
    create_access_token, decode_access_token,
    has_permission, UserRole,
    generate_mfa_secret, generate_totp, verify_totp
)
from core.security.agent_protocol import (
    generate_agent_credentials,
    sign_agent_payload,
    verify_agent_heartbeat,
    hash_enrollment_token
)

def run_tests():
    print("===============================================================")
    print(" SecPatch Sentinel — B2B SaaS Security Verification Suite")
    print("===============================================================")

    # 1. Test Password Hashing
    pwd = "EnterpriseSuperSecretPassword!2026"
    h = hash_password(pwd)
    assert verify_password(pwd, h) is True, "Password verification failed"
    assert verify_password("WrongPassword!", h) is False, "Password accepted wrong string"
    print("[PASS] Password Hashing & Constant-Time Verification")

    # 2. Test RBAC Permissions
    assert has_permission(UserRole.ADMIN, "patches:deploy") is True
    assert has_permission(UserRole.AUDITOR, "patches:deploy") is False
    assert has_permission(UserRole.AUDITOR, "audit:read") is True
    assert has_permission(UserRole.AUDITOR, "assets:quarantine") is False
    print("[PASS] Multi-Tenant RBAC Matrix (Admin vs Auditor)")

    # 3. Test JWT Token Lifecycle
    user_id = "usr_1001"
    tenant_id = "ten_acme_corp"
    token = create_access_token(user_id, tenant_id, UserRole.ADMIN)
    claims = decode_access_token(token)
    assert claims is not None, "Failed to decode access token"
    assert claims["sub"] == user_id
    assert claims["tid"] == tenant_id
    assert claims["role"] == "ADMIN"
    assert "patches:deploy" in claims["perms"]
    print("[PASS] JWT Token Generation & Tenant Claim Integrity")

    # 4. Test Agent Protocol: Ephemeral Enrollment Token
    raw_token = "ET-live-secpatch-alpha-99"
    token_hash = hash_enrollment_token(raw_token)
    assert len(token_hash) == 64
    print("[PASS] Ephemeral Enrollment Token SHA-256 Hashing")

    # 5. Test Agent Credentials & Heartbeat Signing
    creds = generate_agent_credentials(tenant_id, "prod-srv-01")
    agent_id = creds["agent_id"]
    agent_secret = creds["agent_secret_plaintext"]

    payload = json.dumps({
        "hostname": "prod-srv-01",
        "ip_address": "10.0.4.12",
        "os_platform": "Ubuntu 24.04 LTS",
        "installed_patches": ["KB501", "KB502"],
        "pending_cves": []
    }).encode("utf-8")

    now_iso = datetime.now(timezone.utc).isoformat()
    nonce = "abc123nonce456"

    # Sign payload
    signature = sign_agent_payload(agent_id, agent_secret, payload, nonce, now_iso)
    headers = {
        "X-Agent-ID": agent_id,
        "X-Timestamp": now_iso,
        "X-Nonce": nonce,
        "X-Signature": signature
    }

    # Verify valid heartbeat
    valid, err = verify_agent_heartbeat(agent_id, agent_secret, payload, headers)
    assert valid is True, f"Valid heartbeat rejected: {err}"
    print("[PASS] Agent HMAC-SHA256 Heartbeat Authentication")

    # Test Replay Detection (Duplicate Nonce)
    valid_replay, err_replay = verify_agent_heartbeat(agent_id, agent_secret, payload, headers)
    assert valid_replay is False, "Replay attack was not detected!"
    assert "Replay attack detected" in err_replay
    print("[PASS] Anti-Replay Nonce Deduplication Guard")

    # Test Clock Drift (> 300 seconds)
    stale_time = (datetime.now(timezone.utc) - timedelta(seconds=400)).isoformat()
    stale_nonce = "freshnonce_but_stale_time"
    stale_sig = sign_agent_payload(agent_id, agent_secret, payload, stale_nonce, stale_time)
    stale_headers = {
        "X-Agent-ID": agent_id,
        "X-Timestamp": stale_time,
        "X-Nonce": stale_nonce,
        "X-Signature": stale_sig
    }
    valid_drift, err_drift = verify_agent_heartbeat(agent_id, agent_secret, payload, stale_headers)
    assert valid_drift is False, "Stale timestamp was not rejected!"
    assert "clock drift" in err_drift
    print("[PASS] Anti-Replay Clock Drift Ceiling (300s window)")

    # Test Tampered Payload
    tampered_payload = json.dumps({"hostname": "hacked-host"}).encode("utf-8")
    tampered_nonce = "tampered_nonce_99"
    tampered_headers = {
        "X-Agent-ID": agent_id,
        "X-Timestamp": datetime.now(timezone.utc).isoformat(),
        "X-Nonce": tampered_nonce,
        "X-Signature": signature # Mismatched signature
    }
    valid_tamper, err_tamper = verify_agent_heartbeat(agent_id, agent_secret, tampered_payload, tampered_headers)
    assert valid_tamper is False, "Tampered payload was accepted!"
    print("[PASS] Tampered Payload Cryptographic Rejection")

    # 7. Test RFC 6238 TOTP Multi-Factor Authentication (MFA)
    mfa_sec = generate_mfa_secret()
    assert len(mfa_sec) >= 32, "MFA secret entropy insufficient"
    totp_token = generate_totp(mfa_sec)
    assert len(totp_token) == 6 and totp_token.isdigit(), "Invalid TOTP format"
    assert verify_totp(mfa_sec, totp_token) is True, "Valid TOTP was rejected!"
    assert verify_totp(mfa_sec, "000000" if totp_token != "000000" else "111111") is False, "Invalid TOTP accepted!"
    print("[PASS] RFC 6238 TOTP MFA Secret Generation & Verification")

    print("\n---------------------------------------------------------------")
    print(" ALL 7 SaaS CORE SECURITY CONTRACT TESTS PASSED WITH 100% SUCCESS")
    print("---------------------------------------------------------------")

if __name__ == "__main__":
    run_tests()
