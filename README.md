# SecPatch Sentinel — Patch Operations Simulator

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/GUI-Tkinter%20%2F%20TTK-cyan.svg)]()
[![Database](https://img.shields.io/badge/Database-SQLite3-emerald.svg)]()
[![License](https://img.shields.io/badge/License-MIT-purple.svg)](./LICENSE)
[![Tests](https://img.shields.io/badge/Tests-7%20Passed-brightgreen.svg)]()

> [!IMPORTANT]
> **DEMO MODE — SIMULATED DATA / NO LIVE ENDPOINT ACTIONS**  
> **SecPatch Sentinel** is an educational and portfolio **Patch Operations Simulator** engineered to model enterprise security patching workflows, multi-stage approval gates, vulnerability remediation queues, and compliance derivation.  
> **It does not perform real network scanning, execute remote agent commands, physically isolate host network interfaces, or install live software patches.** All hosts, vulnerabilities, telemetry, and network traffic values are generated within a safe, isolated local SQLite simulation sandbox.

---

## 📸 Key Features & System Capabilities

- **Zero-Dependency Native Execution**: Built exclusively with Python standard libraries (`tkinter`, `ttk`, `sqlite3`, `threading`, `json`, `csv`)—runs out-of-the-box on Windows, macOS, and Linux without requiring `pip install`.
- **Derived Compliance & Risk Scoring**:
  - Compliance SLA percentage is dynamically derived from outstanding unmitigated findings and active compensating control exceptions. Resolving a single CVE does not falsely mark an asset compliant if other critical vulnerabilities remain.
  - Asset risk scores (0.0–10.0) are calculated dynamically using CVSS 3.1 scores weighted by asset criticality tiers (Tier 1 Mission-Critical, Tier 2 Business Ops, Tier 3 Support).
- **Prioritized Remediation Queue**:
  - Deterministically ranks vulnerabilities based on a composite risk formula: `(CVSS × 10) + Asset Criticality + Exploit Status + SLA Overdue Penalty`.
  - Factors in real-world exploit availability (`ACTIVE_EXPLOIT`, `POC_AVAILABLE`, `THEORETICAL`).
- **Controlled Deployment Workflow**:
  - **Approval Gate**: Enforces that security advisories must be in `APPROVED` status before deployment pipelines can be initialized.
  - **Target Group & Platform Applicability**: Evaluates target groups and strictly matches operating system compatibility (e.g. Windows kernel advisories only target Windows systems; Linux kernel updates only target Ubuntu/RHEL nodes).
  - **Per-Device Progress Tracking**: Tracks individual endpoint states through realistic stages: `PLANNED` ➔ `SCHEDULED` ➔ `RUNNING` ➔ `REBOOT_PENDING` ➔ `VERIFYING` ➔ `COMPLETED` / `FAILED`.
  - **Operational Controls**: Safe simulated controls to Pause, Resume, Cancel, Retry Failed nodes, and execute post-patch Verification.
- **Simulated Incident Response Containment**:
  - Models host isolation drills with confirmation dialogs, explicit simulation disclaimers, business justification reasons, and duration windows.
- **Policy Exceptions & Compensating Control Waivers**:
  - Formal workflow to log time-bounded risk exceptions with business justifications, approvers, and expiry dates to temporarily exempt air-gapped or legacy systems from breaking SLA compliance.
- **Truthful Operational Reporting**:
  - Exports structured CSV and JSON operational summary and audit trail reports clearly labeled as simulated demonstration data (no false claims of formal SOC 2, ISO 27001, or HIPAA certification).
- **Safe Reset Demo Data Action**:
  - User-confirmed action to restore the local SQLite database back to the clean, deterministic baseline dataset at any time.

---

## 🏛️ System Architecture

```
Security Patch Management Dashboard/
├── README.md                 # Complete project documentation & operational boundaries
├── LICENSE                   # MIT License
├── requirements.txt          # Standard-library notes & optional dev dependencies
├── .gitignore                # Release packaging exclusions
├── config.py                 # Simulator configuration, theme constants, SLA policies
├── main.py                   # Primary application entry point (Modular architecture)
├── run.sh                    # Unix/macOS launcher script (executable)
├── run.bat                   # Windows batch script launcher
├── run.ps1                   # Windows PowerShell launcher
├── patch_management.db       # Embedded SQLite database (auto-migrating)
├── core/
│   ├── models.py             # Dataclasses (Asset, PatchAdvisory, DeploymentJob, DeploymentTarget, etc.)
│   ├── database.py           # SQLite layer, schema migration v2, foreign keys, deterministic seed
│   └── engine.py             # Background mock telemetry & device-level deployment workers
├── gui/
│   ├── theme.py              # Dark SOC cyber TTK theme ("clam" engine)
│   ├── widgets.py            # Canvas controls (Donut Gauge, CVSS Bar Chart, Line Graph, KPI Cards)
│   ├── app.py                # Main window layout, persistent DEMO banner, UTC clock, status bar
│   └── tabs/
│       ├── dashboard_tab.py  # Prioritized remediation queue, KPIs, explainable traffic chart
│       ├── assets_tab.py     # Endpoints inventory, criticality tiers, simulated incident isolation
│       ├── patches_tab.py    # Advisory catalog, exploit status, approval gate, targeted rollout
│       ├── deployments_tab.py# Two-tier pipeline: active jobs & individual device targets
│       ├── audit_tab.py      # Structured audit trail & truthful operational report export
│       └── simulator_tab.py  # Threat outbreak drill, controlled campaign, risk waivers
└── tests/
    └── test_simulator.py     # Automated unit & integration test suite (7 tests)
```

---

## 🚀 Quick Start Guide

### Prerequisites
- **Python 3.8 or higher** with Tkinter support (standard in standard python.org distributions and Linux package managers).

### Running on macOS / Linux

In your terminal:
```bash
./run.sh
```
Or directly with Python 3:
```bash
python3 main.py
```

### Running on Windows

- **Option A (Recommended)**: Double-click **`run.bat`** in the project directory.
- **Option B (PowerShell)**: Run `.\run.ps1` in PowerShell.
- **Option C (Command Line)**: Run `python main.py` or `py main.py`.

---

## 🧪 Running Automated Tests

A dedicated test suite validates the core security operations business rules:
- Advisory approval gate enforcement before rollout
- Correct device targeting and OS platform filtering
- Derived compliance calculation (partial remediation does not mask remaining findings)
- Policy exceptions and waiver expiration
- Individual device target stage tracking and verification
- Simulated host isolation containment and audit trail

To run the automated test suite:
```bash
python3 -m unittest discover -s tests -v
```

---

## 🛡️ User Interface Walkthrough

### 1. Operations Dashboard
- **Telemetry KPIs**: Live derived compliance percentage, total endpoints, overdue critical findings, active deployments, and completed jobs.
- **Derived Compliance Gauge & CVSS Breakdown**: Vector donut ring and horizontal severity distribution.
- **Simulated Deployment Traffic**: Deterministic network transfer graph calculated directly from active worker threads.
- **Prioritized Remediation Queue**: Table sorted by composite risk score to direct operators to the highest-risk unmitigated findings first.

### 2. Endpoints Inventory
- Comprehensive asset metadata: Hostname, IP address, OS/version, Group, Criticality (`TIER_1_MISSION_CRITICAL`, `TIER_2_BUSINESS_OPS`, `TIER_3_SUPPORT`), and Owner.
- **Simulated Incident Isolation**: Select any node and trigger a containment drill with reason and duration.

### 3. Advisory Catalog & Approvals
- Review vendor CVE advisories with CVSS 3.1 scores, exploit availability (`ACTIVE_EXPLOIT`, `POC_AVAILABLE`, `THEORETICAL`), and reboot requirements.
- Approve pending advisories to unlock the **Launch Rollout Pipeline** dialog.

### 4. Simulated Deployments
- **Two-tier tracking**: Select any campaign in the top table to view real-time progression across individual device targets in the bottom table.
- Use **Pause**, **Cancel**, **Retry Failed**, and **Verify Completion** controls to manage rollouts.

### 5. Audit & Reports
- Structured, append-only log capturing timestamp (UTC ISO-8601), actor, action, affected entity, and campaign correlation ID.
- One-click **Export Operational CSV** and **Export Operational JSON** with built-in disclaimers.

### 6. Scenario Simulator & Waivers
- **Zero-Day Outbreak Drill**: Injects an unapproved critical CVSS 9.9 advisory (`CVE-2026-99001`) onto Tier 1 assets to test incident triage.
- **Controlled Remediation Campaign**: Demonstrates the full approval-to-deployment workflow automatically.
- **Compensating Control Waivers**: Create and revoke formal policy risk exceptions.

---

## ⚠️ Demonstration Boundaries & Limitations

1. **Simulated State Only**: All assets, vulnerabilities, and installation logs exist solely inside the local SQLite database (`patch_management.db`). No network probes or live agent daemons are launched.
2. **Deterministic Baseline**: The default dataset is seeded deterministically (`seed_deterministic_data`) to ensure consistent behavior during presentations.
3. **Reset Action**: Clicking **`↺ Reset Demo Data`** in the top banner re-seeds the baseline dataset without needing manual database deletion.

---

## 📜 License

Distributed under the **MIT License**. See [LICENSE](./LICENSE) for details.
