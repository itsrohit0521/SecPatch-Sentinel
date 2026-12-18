# SecPatch Sentinel — Incident Response Protocol & Runbook

**Standard:** ISO/IEC 27035 / NIST SP 800-61 Rev. 2 / CERT-In Cyber Security Directions 2022  
**Document Owner:** SecOps Incident Management & Platform Security  
**Classification:** Confidential — Internal Operational Policy  
**Effective Date:** September 2026  

---

## 1. Purpose & Scope

This protocol establishes the standardized procedure for detecting, triaging, containing, eradicating, and reporting information security incidents across SecPatch Sentinel infrastructure, endpoint fleets, and client tenant environments.

---

## 2. Severity Classification Matrix

| Level | Severity | Description | Target Containment SLA | Executive Escalation |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | **CRITICAL** | Active exploitation of zero-day vulnerabilities, unauthorized remote administrative access, customer tenant data exfiltration, or total platform outage. | **< 30 minutes** | Immediate (CISO, CEO, Legal Counsel) |
| **P2** | **HIGH** | Replay attacks detected on agent ingestion routes, unauthorized privilege escalation attempt, persistent malware on mission-critical (Tier 1) endpoints. | **< 2 hours** | Within 1 hour (SecOps Director, Lead Architect) |
| **P3** | **MEDIUM** | Repeated brute-force attempts on authentication endpoints, overdue critical patch SLAs with no active exploit, minor configuration drift. | **< 8 hours** | Daily Operations Briefing |
| **P4** | **LOW** | Isolated failed logins, routine vulnerability disclosures with theoretical exploit status only, cosmetic telemetry errors. | **< 48 hours** | Weekly Ticket Review |

---

## 3. Incident Response Team Roles & Responsibilities

- **Incident Commander (IC):** Directs response operations, authorizes containment measures (such as host network isolation), and coordinates technical squads.
- **Technical Lead / Investigator:** Analyzes logs, analyzes SQLite/PostgreSQL audit trails, extracts memory dumps, verifies cryptographic signatures, and establishes root causes.
- **Communications & Compliance Officer:** Manages internal updates, client notifications, and statutory regulatory filings within mandatory reporting windows.
- **Legal Counsel:** Advises on liability, law enforcement disclosure, and contractual notification mandates.

---

## 4. Five-Stage Incident Handling Lifecycle

```mermaid
graph LR
    A["1. Detection & Triage"] --> B["2. Immediate Containment"]
    B --> C["3. Evidence Preservation"]
    C --> D["4. Eradication & Patching"]
    D --> E["5. Post-Incident Review"]
```

### Stage 1: Detection & Triage
1. Review automated alerts from Nginx reverse proxy rate limiters, PostgreSQL RLS audit logs, and agent heartbeat HMAC verification rejections.
2. Confirm correlation IDs across audit trail entries:
   ```bash
   # Filter audit trail by correlation ID and severity
   python3 -c "from core.database import DatabaseManager; db = DatabaseManager(); print(db.get_audit_logs(limit=20))"
   ```
3. Classify incident severity (P1–P4) and assign the designated Incident Commander.

### Stage 2: Immediate Containment (Host Isolation Runbook)
If an endpoint is suspected of active compromise or lateral threat movement:
1. **Initiate Simulated/Production Network Quarantine:**
   - In the Operations Console, navigate to **Assets** tab.
   - Select target compromised host -> Click **Quarantine Endpoint**.
   - Input business justification (e.g., `SUSPECTED_C2_BEACONING`) and isolation duration window.
2. **Revoke Agent Credentials & Tokens:**
   - Immediately revoke active enrollment tokens and invalidate JWT refresh families in PostgreSQL.

### Stage 3: Evidence Preservation & Forensics
1. Preserve cryptographic hashes of database snapshots, container logs, and Nginx `main_secure` access logs.
2. Maintain strict chain-of-custody documentation: recorded timestamp, operator identity, source storage medium.
3. Prohibit restarting or terminating affected container instances until volatile state and connection nonces have been dumped.

### Stage 4: Eradication & Vulnerability Remediation
1. Identify vulnerable packages or CVE IDs associated with the breach.
2. Stage and approve emergency patch deployment via SecPatch Sentinel deployment pipelines.
3. Validate post-patch checksums and verify endpoint clean status before lifting network quarantine.

### Stage 5: Mandatory Statutory Notifications & Regulatory Windows
- **CERT-In (India):** Mandatory notification within **6 hours** of noticing cybersecurity incidents under the Cyber Security Directions 2022.
- **GDPR / UK GDPR:** Notification to competent supervisory authority within **72 hours** of becoming aware of personal data breaches (Article 33).
- **Client & Stakeholder Communications:** Notify affected enterprise tenant admins in accordance with contractual SLAs (typically 24–48 hours for verified data breaches).

---

## 6. Post-Mortem & Corrective Actions
Within 5 business days of incident closure:
1. Conduct a blameless post-mortem retrospective.
2. Document root causes, containment timeline, and remediation effectiveness.
3. Update automated test suites (e.g. `scripts/test_saas_security.py`) to prevent regression.
