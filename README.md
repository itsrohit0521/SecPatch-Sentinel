# SecPatch Sentinel — Enterprise Patch Operations & GRC Simulator

> [!IMPORTANT]
> **SIMULATED ENVIRONMENT — FOR LEARNING & DEMONSTRATION ONLY**
> **SecPatch Sentinel** is a cybersecurity and Governance, Risk, and Compliance (GRC) portfolio project modeling enterprise vulnerability prioritization, patch approval gates, compliance SLA derivation, and multi-tenant security controls.
> **It does not scan live networks, deploy real software updates, or isolate real host network interfaces.** All endpoints, advisories, and telemetry are deterministic local simulations.

---

## Overview

SecPatch Sentinel provides two local interfaces and a FastAPI security backend:

1. **Native Desktop Simulator (`main.py`)**: A zero-dependency Python/Tkinter SOC operations console backed by SQLite (`patch_management.db`) with a live background deployment worker, interactive 3D-projected fleet globe, risk waivers, and CSV/JSON operational report exports.
2. **Web Operations Console (`index.html`, `ui-v2/`, `site/`)**: An air-gapped HTML/CSS/JS presentation console featuring Dark/Light themes, an interactive 3D canvas globe, staged rollout rings, a command palette (`Cmd+K` / `Ctrl+K`), and a GDPR/DPDP-aware consent modal.
3. **FastAPI Security API (`api/server.py`)**: A REST API implementing Argon2id password hashing, dual-token JWT authentication with refresh rotation, RFC 6238 TOTP MFA enrollment/verification, RBAC permission enforcement, and HMAC-SHA256 agent heartbeat verification.

---

## Architecture

```mermaid
flowchart TD
    User["Operator / Auditor"] --> Web["Web Console (index.html + ui-v2)"]
    User --> Desktop["Desktop GUI (main.py + Tkinter)"]
    User --> API["FastAPI REST API (api/server.py)"]

    Desktop --> Engine["Threaded PatchEngine (core/engine.py)"]
    Desktop --> SQLite[("SQLite 3 (core/database.py)")]
    Engine --> SQLite

    API --> Auth["Auth, JWT, RBAC & TOTP MFA (core/security/auth.py)"]
    API --> AgentProto["HMAC-SHA256 Agent Protocol (core/security/agent_protocol.py)"]
    API --> SQLite

    Docker["Docker Compose Stack (Optional)"] --> Nginx["Nginx Edge Proxy (TLS + Rate Limits)"]
    Nginx --> API
    Docker --> Postgres[("PostgreSQL 16 + RLS Schema (deploy/postgres/init-rls.sql)")]
    Docker --> Redis[("Redis 7 Nonce / Cache")]
```

---

## Key Features

- **Derived Fleet Compliance**: An endpoint is marked `COMPLIANT` only when **all** applicable findings are installed or covered by an active, non-expired risk waiver (and no reboot is pending in SQLite). Fixing one CVE never falsely marks a host compliant while other critical CVEs remain.
- **Deterministic Risk Prioritization**: Ranks remediation items using CVSS 3.1, exploit availability, asset criticality tier, SLA breach penalties, and active compensating-control waivers.
- **Approval Gate & OS-Aware Rollout**: Enforces `APPROVED` advisory status before creating deployment jobs, filters targets by OS applicability (`Windows Server`, `Windows 11`, `Ubuntu`, `RHEL`, `macOS`), and tracks per-device stages (`RUNNING` → `REBOOT_PENDING` / `VERIFYING` → `COMPLETED`).
- **Compensating Control Waivers**: Time-bounded risk exceptions with approver attribution and expiry checks (`patch_exceptions`).
- **RBAC, JWT Rotation & TOTP MFA**: Four-tier RBAC (`SUPERADMIN`, `ADMIN`, `OPERATOR`, `AUDITOR`), rotating single-use refresh tokens, and RFC 6238 TOTP MFA enrollment/verification.
- **Append-Only Audit Trail & Reporting**: UTC ISO-8601 audit logging with correlation IDs and CSV/JSON exports explicitly watermarked as simulated data.

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Desktop GUI** | Python 3.8+, `tkinter`, `ttk`, `sqlite3`, `threading`, `csv`, `json` (zero external `pip` dependencies) |
| **Web Frontend** | Vanilla HTML5, CSS3 custom tokens, ES6 JavaScript (`ui-v2/`, `site/`), `vite` (dev server) |
| **Backend API** | FastAPI, Uvicorn, Pydantic v2, `httpx` |
| **Auth & Security** | `argon2-cffi` (with PBKDF2-SHA256 fallback), `pyjwt[crypto]`, `hmac`/`hashlib`/`secrets` (RFC 6238 TOTP & HMAC-SHA256) |
| **Data & Infra** | SQLite 3 (active simulator/API store), PostgreSQL 16 RLS schema (`asyncpg`), Redis 7, Nginx 1.25, Docker Compose |
| **Testing** | Python `unittest`, Starlette `TestClient`, Node.js verification scripts |

---

## How Risk & Compliance Scoring Work

### 1. Remediation Priority Score (`core/database.py` & `config.py`)

Each open finding (`MISSING`, `FAILED`, `SCHEDULED`, `INSTALLING`) is ranked deterministically:

$$\text{Priority Score} = (\text{CVSS} \times 10) + \text{Exploit Bonus} + \text{Asset Criticality} + \text{Overdue Penalty} - \text{Waiver Adjustment}$$

| Factor | Values |
|---|---|
| **Base CVSS** | `cvss_score * 10.0` (0–100) |
| **Exploit Status** | `+25.0` (`ACTIVE_EXPLOIT`), `+10.0` (`POC_AVAILABLE`), `+0.0` (`THEORETICAL` / `NONE`) |
| **Asset Criticality** | `+25` (`TIER_1_MISSION_CRITICAL`), `+15` (`TIER_2_BUSINESS_OPS`), `+5` (`TIER_3_SUPPORT`) |
| **SLA Overdue Penalty** | `+30.0` when `sla_due_at < now` (SLA windows: Critical `48h`, High `120h`, Medium `360h`, Low `720h`) |
| **Active Waiver** | `-50.0` if exempted by an active, non-expired exception |

### 2. Per-Asset Risk Score (`0.0` – `10.0`)

- **Non-compliant asset with unmitigated findings**: `min(10.0, round(max_unmitigated_cvss * multiplier, 1))`, where `multiplier` is `1.0` (Tier 1), `0.8` (Tier 2), or `0.6` (Tier 3).
- **Compliant asset (zero unmitigated findings)**: `1.0` in SQLite (`3.5` if `reboot_pending` is true), or `0.2` in the web console.

### 3. Fleet Compliance Score

$$\text{Compliance \%} = \text{round}\left(\frac{\text{Compliant Assets}}{\text{Total Assets}} \times 100,\ 1\right)$$

The baseline dataset seeds **20 endpoints** across 6 regions (`Windows Server`, `Windows 11`, `Ubuntu`, `RHEL`, `macOS`) and **10 CVE advisories**, starting at **20.0%** compliance (`4/20` compliant hosts).

---

## RBAC & Demo-Only Credentials

The FastAPI backend enforces capabilities via `require_permission()` in [core/security/auth.py](./core/security/auth.py):

| Role | Key Capabilities |
|---|---|
| `SUPERADMIN` | `tenant:manage`, `users:manage`, `policies:write`, `patches:deploy`, `assets:quarantine`, `audit:read`, `audit:export`, `reports:generate` |
| `ADMIN` | `users:manage`, `policies:write`, `patches:deploy`, `assets:quarantine`, `audit:read`, `audit:export`, `reports:generate` |
| `OPERATOR` | `patches:deploy`, `scans:trigger`, `assets:read`, `audit:read`, `reports:generate` |
| `AUDITOR` | `assets:read`, `advisories:read`, `audit:read`, `audit:export`, `reports:generate` |

### Demo Accounts (Non-Production Only)

Demo accounts in [api/server.py](./api/server.py) are **only loaded when `ENVIRONMENT` is not `production`/`prod`**:

| Email | Password | Role | Endpoint Scope |
|---|---|---|---|
| `admin@enterprise.com` | `EnterpriseSuperAdmin!2026` | `ADMIN` | Full patch approval (`policies:write`) & deployment (`patches:deploy`) |
| `operator@enterprise.com` | `OperatorDeploy!2026` | `OPERATOR` | Patch deployment (`patches:deploy`), no advisory approval |
| `auditor@compliance.org` | `AuditorReadOnly!2026` | `AUDITOR` | Read-only assets, advisories, compliance, and audit export |

*Client-side web login form ([index.html](./index.html)) pre-fills `admin@enterprise.com` / `SecOps2026!` strictly for offline UI navigation.*

---

## Localhost Setup & Run Instructions

### 1. Desktop GUI Simulator (Zero Dependencies)

Requires Python 3.8+ with Tkinter:

```bash
# macOS / Linux
./run.sh
# or
python3 main.py
```

On Windows: `run.bat` or `.\run.ps1`.

### 2. Web Operations Console

```bash
npm install
npm run dev
```

Open `http://localhost:5173` (landing page, `#login`, and `#console`).
Or serve statically without Node:

```bash
python3 -m http.server 8080
```

### 3. FastAPI Backend API

```bash
cp .env.example .env
pip install -r requirements-prod.txt
uvicorn api.server:app --reload --port 8000
```

Swagger UI (non-production only): `http://localhost:8000/docs`.

### 4. Automated Tests & Verification

```bash
# Python unit & FastAPI integration tests
python3 -m unittest discover -s tests -v

# Cryptographic & SaaS contract suite
python3 scripts/test_saas_security.py

# Web DOM contract & SLA progression checks
node scripts/verify_dom_contract.js index.html
node scripts/verify_compliance_ui.cjs
node scripts/test_deployment_flow.cjs
```

---

## Screenshots

*Place rendered screenshots in `docs/screenshots/` and update paths below:*

| View | Preview |
|---|---|
| **Overview & Compliance Posture (Dark Mode)** | `![Overview Dark](docs/screenshots/overview-dark.png)` *(placeholder)* |
| **Overview & Compliance Posture (Light Mode)** | `![Overview Light](docs/screenshots/overview-light.png)` *(placeholder)* |
| **Endpoints Inventory & 3D Fleet Globe** | `![Endpoints Globe](docs/screenshots/endpoints-globe.png)` *(placeholder)* |
| **Desktop Tkinter Simulator** | `![Desktop GUI](docs/screenshots/desktop-gui.png)` *(placeholder)* |

---

## Known Limitations

- **All endpoint actions are simulated**: Scanning, patch installation, host reboots, and network quarantine only update local SQLite tables or in-memory browser state. No real OS package managers, SSH/WinRM sessions, or firewall rules are invoked.
- **Hardcoded CVE catalog**: The 10 baseline CVEs (plus the simulated zero-day drill `CVE-2026-99001`) are static sample data; live NVD/vendor feed ingestion is not implemented.
- **Web UI state is client-side only**: `index.html` / `ui-v2/` runs on in-memory JavaScript data (`ui-v2/data.js`). The web login screen validates form inputs client-side and navigates to `#console` rather than authenticating against FastAPI.
- **FastAPI persistence uses SQLite & in-memory stores**: `api/server.py` currently uses `core/database.py` (SQLite) for fleet/audit queries and process-memory dictionaries for demo users, rotated refresh tokens, and agent HMAC secrets. The PostgreSQL Row-Level Security schema (`deploy/postgres/init-rls.sql`) and `core/security/tenant_context.py` are prepared for multi-tenant deployment but are not yet wired into FastAPI route handlers.
- **GUI actor labels are hardcoded**: In the Tkinter desktop app (`gui/app.py`, `gui/tabs/*.py`) and web UI (`ui-v2/app.js`), audit actor strings (`"SecOpsLead"`, `"SecOpsOperator"`, `"SecOpsAuditor"`, `"SecAdmin"`, `"SecOps Automated Kernel"`) are static labels rather than authenticated user identities.
- **MFA scope**: RFC 6238 TOTP enrollment/verification is implemented in the FastAPI backend (`/api/v1/auth/mfa/enroll`, `/api/v1/auth/mfa/verify`), while email/SMS OTP and frontend QR enrollment screens are not implemented.

---

## Future Work

- Wire `api/server.py` to PostgreSQL (`asyncpg`) with transactional `tenant_database_scope` RLS enforcement and Redis-backed refresh token / nonce storage.
- Connect the `ui-v2` web console to live FastAPI endpoints with authenticated sessions and role-aware UI controls.
- Add scheduled NVD / CISA KEV advisory ingestion and signed SBOM/artifact verification.
- Build a lightweight read-only host agent binary implementing the HMAC-SHA256 enrollment and heartbeat protocol.

---

## License

Distributed under the **MIT License**. See [LICENSE](./LICENSE) for details.
