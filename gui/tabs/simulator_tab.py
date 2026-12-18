"""
Threat Outbreak Simulator & Risk Exceptions Management View
SecPatch Sentinel — Modern Glassmorphism Edition
"""
import random
import tkinter as tk
from tkinter import ttk, messagebox
import config
from config import get_utc_now_iso
from gui.theme import ThemeManager
from gui.canvas_components import ModernGlassTable

class SimulatorTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_simulator_panel()
        self._build_exceptions_panel()

    def _build_simulator_panel(self):
        panel = ThemeManager.create_card_frame(self, "Controlled Scenario & Threat Outbreak Simulator", accent_color=config.COLOR_BORDER_HAIRLINE)
        panel.grid(row=0, column=0, sticky="nsew", padx=0, pady=(0, 10))

        inner = tk.Frame(panel, bg=config.COLOR_CARD_BG, padx=16, pady=12)
        inner.pack(fill="both", expand=True)

        desc = tk.Label(
            inner,
            text="Interactive laboratory to simulate threat outbreaks, test SLA alerting, and evaluate remediation pipeline workflows under controlled sandbox conditions.",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_MUTED,
            font=("Inter", 9),
            wraplength=800,
            justify="left"
        )
        desc.pack(anchor="w", pady=(0, 10))

        # Scenario 1: Zero-Day Outbreak
        f1 = tk.Frame(inner, bg=config.COLOR_SURFACE_ELEVATED, highlightbackground=config.COLOR_BORDER_HAIRLINE, highlightthickness=1, padx=14, pady=10)
        f1.pack(fill="x", pady=4)
        tk.Label(f1, text="Simulate Zero-Day Threat Outbreak (CVSS 9.9)", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_SEV_CRITICAL, font=("Inter", 10, "bold")).pack(side="left")
        btn1 = ttk.Button(f1, text="Trigger Outbreak", style="Danger.TButton", cursor=config.CURSOR_POINTER, command=self.on_trigger_outbreak)
        btn1.pack(side="right")
        tk.Label(f1, text="Injects zero-day advisory CVE-2026-99001 (Unapproved) targeting Tier 1 Mission-Critical assets.", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8)).pack(side="left", padx=16)

        # Scenario 2: Controlled End-to-End Campaign
        f2 = tk.Frame(inner, bg=config.COLOR_SURFACE_ELEVATED, highlightbackground=config.COLOR_BORDER_HAIRLINE, highlightthickness=1, padx=14, pady=10)
        f2.pack(fill="x", pady=4)
        tk.Label(f2, text="Controlled Remediation Drill Campaign", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 10, "bold")).pack(side="left")
        btn2 = ttk.Button(f2, text="Run Drill Campaign →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_run_controlled_campaign)
        btn2.pack(side="right")
        tk.Label(f2, text="Demonstrates the full approval-to-verification workflow on top critical pending advisory.", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8)).pack(side="left", padx=16)

        # Scenario 3: Provision Rogue Node
        f3 = tk.Frame(inner, bg=config.COLOR_SURFACE_ELEVATED, highlightbackground=config.COLOR_BORDER_HAIRLINE, highlightthickness=1, padx=14, pady=10)
        f3.pack(fill="x", pady=4)
        tk.Label(f3, text="Provision Demo Unpatched Endpoint", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 10, "bold")).pack(side="left")
        btn3 = ttk.Button(f3, text="Provision Node", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_provision_host)
        btn3.pack(side="right")
        tk.Label(f3, text="Adds an endpoint with an overdue unpatched CVE to test SLA compliance recalculation.", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8)).pack(side="left", padx=16)

    def _build_exceptions_panel(self):
        panel = ThemeManager.create_card_frame(self, "Policy Exceptions & Compensating Control Waivers", accent_color=config.COLOR_BORDER_HAIRLINE)
        panel.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 0))

        # Top action bar
        bar = tk.Frame(panel, bg=config.COLOR_CARD_BG, padx=14, pady=8)
        bar.pack(fill="x")

        tk.Label(
            bar,
            text="Approved waivers temporarily exempt high-risk findings from breaking SLA compliance when compensating controls are verified.",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_MUTED,
            font=("Inter", 8)
        ).pack(side="left")

        btn_revoke = ttk.Button(bar, text="Revoke Waiver", style="Danger.TButton", cursor=config.CURSOR_POINTER, command=self.on_revoke_waiver)
        btn_revoke.pack(side="right")

        btn_add = ttk.Button(bar, text="+ Grant Risk Waiver", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_add_waiver_dialog)
        btn_add.pack(side="right", padx=8)

        # ModernGlassTable
        columns = [
            ("id", "ID", 60, "center"),
            ("cve_id", "CVE Identifier", 130, "w"),
            ("asset_id", "Scope / Target Asset", 160, "w"),
            ("approver", "Approving Authority", 160, "w"),
            ("reason", "Business Justification & Compensating Control", 380, "w"),
            ("created", "Created (UTC)", 120, "center"),
            ("expires", "Expires (UTC)", 120, "center"),
            ("status", "Waiver Status", 110, "center")
        ]

        self.table_exc = ModernGlassTable(
            panel,
            columns=columns,
            height=200
        )
        self.table_exc.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree_exc = self.table_exc

    def refresh_data(self, force: bool = False):
        exceptions = self.db.get_exceptions()
        fingerprint = tuple((e.id, e.status, e.expires_at) for e in exceptions)
        if not force and hasattr(self, "_last_fingerprint") and self._last_fingerprint == fingerprint:
            return

        self._last_fingerprint = fingerprint

        selected_item = self.table_exc.get_selected_item()
        selected_id = selected_item.get("id") if selected_item else None

        rows = []
        for e in exceptions:
            scope_str = e.asset_id if e.asset_id else "Global (All Assets)"
            rows.append({
                "id": str(e.id),
                "cve_id": e.cve_id,
                "asset_id": scope_str,
                "approver": e.approver,
                "reason": e.reason,
                "created": e.created_at[:10],
                "expires": e.expires_at[:10],
                "status": e.status
            })

        self.table_exc.set_data(rows, preserve_key=("id", str(selected_id) if selected_id else None))

    def on_trigger_outbreak(self):
        cve_id = self.engine.simulate_zero_day_outbreak()
        messagebox.showwarning(
            "Zero-Day Drill Triggered",
            f"SIMULATED THREAT INJECTED: {cve_id} (CVSS 9.9) injected into database.\n\n"
            "Mission-critical tier 1 nodes flagged as vulnerable. Advisory is PENDING APPROVAL in the catalog."
        )
        self.refresh_data()

    def on_run_controlled_campaign(self):
        """Finds the top critical pending or approved advisory and executes a controlled drill."""
        patches = self.db.get_patches()
        target_patch = next((p for p in patches if p.severity == "CRITICAL"), None)
        if not target_patch:
            messagebox.showinfo("No Advisories", "No critical advisories available for drill.")
            return

        try:
            job_id = self.engine.simulate_controlled_remediation(target_patch.cve_id, "Production Core")
            messagebox.showinfo(
                "Remediation Campaign Launched",
                f"Controlled drill initiated for {target_patch.cve_id}.\n"
                f"Approved advisory and scheduled deployment pipeline as {job_id}.\n\n"
                "Switch to the '⚡ Simulated Deployments' tab to monitor node progression."
            )
            self.refresh_data()
        except ValueError as e:
            messagebox.showerror("Campaign Error", str(e))

    def on_provision_host(self):
        host_id = f"AST-{random.randint(2100, 2999)}"
        hostname = f"legacy-app-{random.randint(10, 99)}.corp"
        ip = f"10.0.99.{random.randint(10, 240)}"
        now_iso = get_utc_now_iso()

        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO assets (
                id, hostname, ip_address, os_type, os_version, group_name,
                criticality, owner, risk_score, compliance_status, is_isolated, reboot_pending, last_scanned
            )
            VALUES (?, ?, ?, 'Ubuntu', '22.04 LTS', 'Production DMZ', 'TIER_1_MISSION_CRITICAL', 'Billing Ops', 9.8, 'NON-COMPLIANT', 0, 0, ?)
            """, (host_id, hostname, ip, now_iso))

            # Assign an overdue OpenSSH finding
            cursor.execute("""
            INSERT INTO asset_patches (
                asset_id, cve_id, status, detected_at, sla_due_at, progress, verification_status
            )
            VALUES (?, 'CVE-2026-15430', 'MISSING', '2026-09-01T00:00:00Z', '2026-09-03T00:00:00Z', 0, 'UNVERIFIED')
            """, (host_id,))
            conn.commit()

        self.db.recalculate_compliance_and_risk()
        self.db.add_audit_log(
            "WARN", "PROVISION_DEMO_NODE", "DemoProvisioner", host_id, "PROV-001",
            f"Added simulated endpoint {hostname} ({ip}) with overdue CVE-2026-15430 finding."
        )
        messagebox.showinfo("Demo Node Added", f"Added simulated host {hostname} ({ip}). Compliance dropped.")
        self.refresh_data()

    def on_add_waiver_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Grant Compensating Control Waiver")
        dialog.geometry("520x400")
        dialog.configure(bg=config.COLOR_CARD_BG)
        dialog.transient(self)
        dialog.grab_set()

        pad = tk.Frame(dialog, bg=config.COLOR_CARD_BG, padx=20, pady=20)
        pad.pack(fill="both", expand=True)

        tk.Label(pad, text="Create Policy Risk Exception / Waiver", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 11, "bold")).pack(anchor="w")

        tk.Label(pad, text="Target CVE Advisory:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w", pady=(10, 2))
        patches = self.db.get_patches()
        cve_list = [p.cve_id for p in patches]
        combo_cve = ttk.Combobox(pad, values=cve_list, state="readonly", width=25, cursor=config.CURSOR_POINTER)
        if cve_list:
            combo_cve.current(0)
        combo_cve.pack(anchor="w")

        tk.Label(pad, text="Target Asset Scope (or ALL for Global):", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w", pady=(10, 2))
        assets = self.db.get_assets()
        asset_options = ["ALL"] + [f"{a.id} ({a.hostname})" for a in assets]
        combo_asset = ttk.Combobox(pad, values=asset_options, state="readonly", width=35, cursor=config.CURSOR_POINTER)
        combo_asset.current(0)
        combo_asset.pack(anchor="w")

        tk.Label(pad, text="Business Justification & Compensating Controls:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w", pady=(10, 2))
        entry_reason = ttk.Entry(pad, width=50, cursor=config.CURSOR_TEXT)
        entry_reason.insert(0, "Air-gapped network segment with dedicated intrusion detection monitor")
        entry_reason.pack(anchor="w")

        tk.Label(pad, text="Approving Authority:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w", pady=(10, 2))
        entry_approver = ttk.Entry(pad, width=35, cursor=config.CURSOR_TEXT)
        entry_approver.insert(0, "CISO Security Risk Board")
        entry_approver.pack(anchor="w")

        tk.Label(pad, text="Waiver Duration (Days):", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w", pady=(10, 2))
        spin_days = ttk.Spinbox(pad, from_=1, to=90, width=10, cursor=config.CURSOR_POINTER)
        spin_days.set(30)
        spin_days.pack(anchor="w", pady=(0, 16))

        def submit_waiver():
            cve = combo_cve.get()
            raw_asset = combo_asset.get()
            aid = None if raw_asset == "ALL" else raw_asset.split()[0]
            reason = entry_reason.get().strip() or "Standard compensating control"
            approver = entry_approver.get().strip() or "CISO Office"
            try:
                days = int(spin_days.get())
            except ValueError:
                days = 30

            self.db.create_exception(cve, aid, reason, approver, days)
            dialog.destroy()
            messagebox.showinfo("Waiver Granted", f"Simulated risk waiver granted for {cve}.")
            self.refresh_data()

        btn_box = tk.Frame(pad, bg=config.COLOR_CARD_BG)
        btn_box.pack(fill="x", side="bottom")
        ttk.Button(btn_box, text="Cancel", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_box, text="Grant Waiver", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=submit_waiver).pack(side="right")

    def on_revoke_waiver(self):
        selected_item = self.table_exc.get_selected_item()
        if not selected_item:
            messagebox.showwarning("Select Waiver", "Please select a waiver from the table to revoke.")
            return

        exc_id = selected_item.get("id")
        cve_id = selected_item.get("cve_id")

        if messagebox.askyesno("Revoke Waiver", f"Are you sure you want to revoke waiver #{exc_id} for {cve_id}?"):
            self.db.revoke_exception(int(exc_id), actor="SecOpsAuditor")
            messagebox.showinfo("Waiver Revoked", f"Waiver #{exc_id} revoked. Compliance re-evaluated.")
            self.refresh_data()
