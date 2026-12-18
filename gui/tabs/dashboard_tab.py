"""
Operations Dashboard View (Overview, KPI Cards, Prioritized Action Queue, ModernGlassTable & Interactive Detail Drawer)
SecPatch Sentinel — Modern Glassmorphism Edition
"""
import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Dict, Any
import config
from gui.theme import ThemeManager
from gui.widgets import DonutGauge, CVSSBarChart, SeamlessKPIStrip, KPICard, EnterpriseGradeCard, FrameworksRibbon
from gui.canvas_components import ModernGlassTable, InteractiveDetailDrawer

class DashboardTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine
        self.selected_framework = "ALL"
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_kpi_row()
        self._build_charts_row()
        self._build_bottom_table_row()

    def _build_kpi_row(self):
        # Seamless bordered KPI strip with 1px hairline dividers
        self.kpi_strip = SeamlessKPIStrip(self)
        self.kpi_strip.grid(row=0, column=0, sticky="ew", padx=0, pady=(0, 10))

        # Compatibility shims
        class _KPIProxy:
            def __init__(self, key, strip):
                self.key = key
                self.strip = strip
            def update_value(self, val, sub=None):
                if self.key in self.strip.cells:
                    self.strip.cells[self.key]["val"].config(text=str(val))
                    if sub:
                        self.strip.cells[self.key]["sub"].config(text=str(sub))

        self.kpi_total = _KPIProxy("endpoints", self.kpi_strip)
        self.kpi_sla = _KPIProxy("compliance", self.kpi_strip)
        self.kpi_critical = _KPIProxy("overdue", self.kpi_strip)
        self.kpi_deploy = _KPIProxy("pipeline", self.kpi_strip)
        self.kpi_completed = _KPIProxy("verified", self.kpi_strip)

    def _build_charts_row(self):
        charts_frame = tk.Frame(self, bg=config.COLOR_BG_DARK)
        charts_frame.grid(row=1, column=0, sticky="ew", padx=0, pady=(0, 10))
        charts_frame.columnconfigure(0, weight=1)
        charts_frame.columnconfigure(1, weight=1)
        charts_frame.columnconfigure(2, weight=2)

        # Card 1: Compliance Gauge (Flat hairline arc)
        card1 = ThemeManager.create_card_frame(charts_frame, "SLA Compliance Readiness")
        card1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.gauge = DonutGauge(card1, size=160)
        self.gauge.pack(padx=14, pady=8)

        # Card 2: Enterprise Grading (Flat readiness matrix)
        card2 = ThemeManager.create_card_frame(charts_frame, "Enterprise Audit Grading")
        card2.grid(row=0, column=1, sticky="nsew", padx=6)
        self.enterprise_grade = EnterpriseGradeCard(card2)
        self.enterprise_grade.pack(fill="both", expand=True, padx=6, pady=8)

        # Card 3: CVSS Vulnerability Distribution (Flat semantic bars)
        card3 = ThemeManager.create_card_frame(charts_frame, "Vulnerability Breakdown by Severity")
        card3.grid(row=0, column=2, sticky="nsew", padx=(6, 0))
        self.cvss_chart = CVSSBarChart(card3, width=340, height=160)
        self.cvss_chart.pack(fill="both", expand=True, padx=8, pady=8)

        # Dummy compatibility reference for line_graph if queried
        class _DummyLineGraph:
            def trigger_scan_pulse(self): pass
            def set_target_value(self, val): pass
        self.line_graph = _DummyLineGraph()

    def _build_bottom_table_row(self):
        self.bottom_container = tk.Frame(self, bg=config.COLOR_BG_DARK)
        self.bottom_container.grid(row=2, column=0, sticky="nsew", padx=0, pady=(0, 4))
        self.bottom_container.columnconfigure(0, weight=1)
        self.bottom_container.columnconfigure(1, weight=0)
        self.bottom_container.columnconfigure(2, weight=0, minsize=0)
        self.bottom_container.rowconfigure(0, weight=1)

        # Main Table Card (Flat panel surface)
        self.table_card = ThemeManager.create_card_frame(
            self.bottom_container,
            "Top-Priority Remediation Queue (Click any row to inspect)"
        )
        self.table_card.grid(row=0, column=0, sticky="nsew")

        # Top Action Bar above table
        action_bar = tk.Frame(self.table_card, bg=config.COLOR_CARD_BG)
        action_bar.pack(fill="x", padx=14, pady=(0, 8))

        lbl_hint = tk.Label(
            action_bar,
            text="Deterministic rank: (CVSS × 10) + Asset Criticality + Active Exploit Penalty + SLA Overdue - Waiver",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_DARK,
            font=("Inter", 8)
        )
        lbl_hint.pack(side="left")

        # Primary button: #7C8CFF (single accent)
        btn_rollout = ttk.Button(action_bar, text="Launch Remediation →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_launch_remediation_dialog)
        btn_rollout.pack(side="right")

        # Secondary button: Flat neutral
        btn_sweep = ttk.Button(action_bar, text="Simulate Sweep", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_trigger_sweep)
        btn_sweep.pack(side="right", padx=8)

        # Columns definition for ModernGlassTable
        columns = [
            ("score", "Priority", 75, "center"),
            ("cve_id", "CVE Identifier", 130, "w"),
            ("hostname", "Target Hostname", 150, "w"),
            ("criticality", "Criticality", 160, "w"),
            ("severity", "Severity", 120, "w"),
            ("exploit", "Exploit Status", 130, "w"),
            ("sla_due", "SLA Deadline", 160, "w"),
            ("overdue", "Status", 110, "center"),
            ("waiver", "Waiver", 90, "center")
        ]

        # ModernGlassTable (Flat High-Density Data Grid)
        self.modern_table = ModernGlassTable(
            self.table_card,
            columns=columns,
            on_select=self.on_finding_selected,
            height=260
        )
        self.modern_table.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # Compatibility alias
        self.tree = self.modern_table

        # Draggable Sash / Splitter Divider Handle between table and drawer
        self.sash = tk.Frame(self.bottom_container, width=8, bg="#1E1E26", cursor="sb_h_double_arrow")
        self.sash_grip = tk.Frame(self.sash, width=2, bg="#3F3F4E", cursor="sb_h_double_arrow")
        self.sash_grip.pack(expand=True, fill="y", pady=30)

        self.sash.bind("<Enter>", self._on_sash_enter)
        self.sash.bind("<Leave>", self._on_sash_leave)
        self.sash.bind("<Button-1>", self._on_sash_press)
        self.sash.bind("<B1-Motion>", self._on_sash_drag)
        self.sash.bind("<ButtonRelease-1>", self._on_sash_release)
        self.sash_grip.bind("<Button-1>", self._on_sash_press)
        self.sash_grip.bind("<B1-Motion>", self._on_sash_drag)
        self.sash_grip.bind("<ButtonRelease-1>", self._on_sash_release)

        # Right: Interactive Detail Drawer (slide-out inspection panel)
        self.drawer = InteractiveDetailDrawer(
            self.bottom_container,
            on_remediate=self.on_drawer_remediate,
            on_isolate=self.on_drawer_isolate,
            on_close=self.on_drawer_close
        )
        self.drawer_visible = False
        self.drawer_width = 380
        self._sash_dragging = False

        # Place the sash handle at the right edge so it can be dragged left anytime
        self.sash.grid(row=0, column=1, sticky="ns", padx=(2, 0))

    def _on_sash_enter(self, event):
        self.sash.config(bg="#2D2D3E")
        self.sash_grip.config(bg=config.COLOR_ACCENT)

    def _on_sash_leave(self, event):
        if not getattr(self, "_sash_dragging", False):
            self.sash.config(bg="#1E1E26")
            self.sash_grip.config(bg="#3F3F4E")

    def _on_sash_press(self, event):
        self._sash_dragging = True
        self._sash_start_x = event.x_root
        self._sash_start_width = self.drawer_width if self.drawer_visible else 0
        self.sash.config(bg=config.COLOR_ACCENT)
        self.sash_grip.config(bg="#FFFFFF")

        # If drawer was closed, open it now with currently selected item or first item
        if not self.drawer_visible:
            selected = self.modern_table.get_selected_item()
            if not selected and self.modern_table.rows:
                selected = self.modern_table.rows[0]
                self.modern_table.selected_index = 0
                self.modern_table.redraw()
            if selected:
                self.drawer.display_finding(selected)
            self._open_drawer(initial_width=320)
            self._sash_start_width = 320

    def _on_sash_drag(self, event):
        if not getattr(self, "_sash_dragging", False):
            return
        dx = event.x_root - self._sash_start_x
        container_w = max(400, self.bottom_container.winfo_width())
        max_allowed = max(380, int(container_w * 0.75))
        new_width = max(260, min(max_allowed, int(self._sash_start_width - dx)))
        self.drawer_width = new_width
        self._apply_drawer_width(new_width)

    def _on_sash_release(self, event):
        self._sash_dragging = False
        self.sash.config(bg="#1E1E26")
        self.sash_grip.config(bg="#3F3F4E")

    def _open_drawer(self, initial_width: Optional[int] = None):
        target_w = initial_width or self.drawer_width
        self.drawer_visible = True
        self.sash.grid(row=0, column=1, sticky="ns", padx=(2, 2))
        self.drawer.grid(row=0, column=2, sticky="nsew")
        self._apply_drawer_width(target_w)
        self.drawer.animate_open(target_w)

    def _apply_drawer_width(self, width: int):
        self.drawer_width = width
        self.drawer.config(width=width)
        self.bottom_container.columnconfigure(2, weight=0, minsize=width)

    def on_framework_filtered(self, framework_code: str):
        self.selected_framework = framework_code
        self.refresh_data(force=True)

    def on_finding_selected(self, finding_data):
        """Called when user clicks any finding row in the ModernGlassTable."""
        self.drawer.display_finding(finding_data)
        if not self.drawer_visible:
            self._open_drawer(self.drawer_width)

    def on_drawer_close(self):
        """Hides the slide-out detail drawer."""
        if self.drawer_visible:
            self.drawer.grid_forget()
            self.bottom_container.columnconfigure(2, weight=0, minsize=0)
            self.drawer_visible = False
            self.sash.grid(row=0, column=1, sticky="ns", padx=(2, 0))

    def on_drawer_remediate(self, finding_data):
        """Direct 1-click remediation action from the drawer."""
        cve_id = finding_data.get("cve_id")
        self.on_launch_remediation_dialog(preselected_cve=cve_id)

    def on_drawer_isolate(self, finding_data):
        """Direct containment action from the drawer."""
        hostname = finding_data.get("hostname")
        asset_id = finding_data.get("asset_id")
        if messagebox.askyesno(
            "Simulate Endpoint Isolation",
            f"Simulate emergency network isolation for host '{hostname}'?\n\nThis will isolate the node in the sandbox and record an audit trail event."
        ):
            self.db.set_asset_isolation(asset_id, True, reason="Emergency isolation from Prioritized Finding inspection")
            messagebox.showinfo("Host Isolated", f"Host '{hostname}' has been marked ISOLATED in the simulator.")
            self.refresh_data()

    def refresh_data(self, force: bool = False):
        """Called periodically by GUI main loop"""
        metrics = self.db.get_compliance_metrics()
        
        # Update Seamless KPI Strip
        self.kpi_strip.update_metrics(
            metrics.total_assets,
            metrics.compliance_percentage,
            metrics.overdue_critical_count,
            metrics.active_deployments,
            metrics.completed_deployments_24h
        )

        # Update Visual Canvas Charts
        self.gauge.draw_gauge(metrics.compliance_percentage)
        self.enterprise_grade.update_grade(metrics.compliance_percentage, metrics.overdue_critical_count)
        self.cvss_chart.update_data(
            metrics.critical_unpatched,
            metrics.high_unpatched,
            metrics.medium_unpatched,
            metrics.low_unpatched
        )
        
        # Feed deterministic simulated deployment bandwidth to 60 FPS graph
        sim_bandwidth = self.engine.get_simulated_bandwidth_mbs()
        self.line_graph.set_target_value(sim_bandwidth)

        # Refresh Table with Prioritized Findings
        findings = self.db.get_prioritized_findings(limit=25)
        findings_fingerprint = tuple((f.cve_id, f.asset_id, f.priority_score, f.is_overdue, f.has_exception, self.selected_framework) for f in findings)

        if not hasattr(self, "_last_findings_fp") or self._last_findings_fp != findings_fingerprint or force:
            self._last_findings_fp = findings_fingerprint
            
            selected_item = self.modern_table.get_selected_item()
            selected_cve = selected_item.get("cve_id") if selected_item else None

            table_rows = []
            for f in findings:
                # Regulatory Standards Filter
                if self.selected_framework != "ALL":
                    if self.selected_framework == "ISO27001" and f.severity not in ("CRITICAL", "HIGH"):
                        continue
                    elif self.selected_framework == "SOC2" and "TIER_1" not in f.criticality:
                        continue
                    elif self.selected_framework == "HIPAA" and "DMZ" not in f.hostname and "srv" not in f.hostname:
                        continue
                    elif self.selected_framework == "NIST" and f.exploit_status == "NONE":
                        continue
                    elif self.selected_framework == "GDPR" and "dev" in f.hostname:
                        continue
                    elif self.selected_framework == "PCIDSS" and "prod" not in f.hostname and "srv" not in f.hostname:
                        continue

                overdue_str = "⚠️ OVERDUE" if f.is_overdue else "● ON TRACK"
                waiver_str = "🛡️ WAIVER" if f.has_exception else "NONE"
                table_rows.append({
                    "score": f"{f.priority_score:.1f}",
                    "cve_id": f.cve_id,
                    "hostname": f.hostname,
                    "criticality": f.criticality,
                    "severity": f"{f.severity} ({f.cvss_score:.1f})",
                    "exploit": f.exploit_status,
                    "sla_due": f.sla_due_at or "N/A",
                    "overdue": overdue_str,
                    "waiver": waiver_str,
                    "asset_id": f.asset_id
                })

            self.modern_table.set_data(table_rows, preserve_key=("cve_id", selected_cve))

    def on_launch_remediation_dialog(self, preselected_cve: str = None):
        """Dialog to select an approved advisory and target group."""
        patches = [p for p in self.db.get_patches() if p.status == "APPROVED"]
        if not patches:
            messagebox.showwarning(
                "No Approved Advisories",
                "There are currently no advisories in 'APPROVED' status.\n\nPlease approve an advisory in the 'Advisories & Approvals' tab first."
            )
            return

        dialog = tk.Toplevel(self)
        dialog.title("Launch Controlled Patch Remediation")
        dialog.geometry("520x360")
        dialog.configure(bg=config.COLOR_BG_DARK)
        dialog.transient(self)
        dialog.grab_set()

        pad = tk.Frame(dialog, bg=config.COLOR_BG_DARK, padx=20, pady=20)
        pad.pack(fill="both", expand=True)

        tk.Label(pad, text="Controlled Patch Deployment Setup", bg=config.COLOR_BG_DARK, fg=config.COLOR_BEIGE, font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(0, 12))

        tk.Label(pad, text="Select Approved Advisory:", bg=config.COLOR_BG_DARK, fg=config.COLOR_TEXT_PRIMARY, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        patch_options = [f"{p.cve_id} — {p.title[:40]}... (CVSS {p.cvss_score})" for p in patches]
        combo_patch = ttk.Combobox(pad, values=patch_options, state="readonly", width=55, cursor=config.CURSOR_POINTER)
        
        # Preselect matching CVE if provided
        initial_idx = 0
        if preselected_cve:
            for i, p in enumerate(patches):
                if p.cve_id == preselected_cve:
                    initial_idx = i
                    break
        combo_patch.current(initial_idx)
        combo_patch.pack(anchor="w", pady=(4, 14))

        tk.Label(pad, text="Target Asset Group:", bg=config.COLOR_BG_DARK, fg=config.COLOR_TEXT_PRIMARY, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        group_options = ["All Endpoints", "Production Core", "Production DMZ", "Kubernetes Cluster", "Executive Desktops", "Workstations", "Development", "R&D Labs"]
        combo_group = ttk.Combobox(pad, values=group_options, state="readonly", width=30, cursor=config.CURSOR_POINTER)
        combo_group.current(0)
        combo_group.pack(anchor="w", pady=(4, 20))

        lbl_preview = tk.Label(pad, text="", bg=config.COLOR_BG_DARK, fg=config.COLOR_TEXT_MUTED, font=("Segoe UI", 9))
        lbl_preview.pack(anchor="w", pady=(0, 20))

        def update_target_preview(*args):
            idx = combo_patch.current()
            if idx >= 0:
                sel_patch = patches[idx]
                grp = combo_group.get()
                app_targets = self.db.get_applicable_targets_for_patch(sel_patch.cve_id, grp)
                lbl_preview.config(text=f"Target Preview: {len(app_targets)} vulnerable & OS-applicable endpoints in '{grp}'.")

        combo_patch.bind("<<ComboboxSelected>>", update_target_preview)
        combo_group.bind("<<ComboboxSelected>>", update_target_preview)
        update_target_preview()

        def submit():
            idx = combo_patch.current()
            sel_patch = patches[idx]
            grp = combo_group.get()
            try:
                job_id = self.db.create_deployment_job(sel_patch.cve_id, grp, approved_by="SecOps Director")
                dialog.destroy()
                messagebox.showinfo("Campaign Launched", f"Simulated deployment pipeline launched as {job_id} for {sel_patch.cve_id}.")
                self.refresh_data()
            except ValueError as ve:
                messagebox.showerror("Targeting Error", str(ve))

        btn_box = tk.Frame(pad, bg=config.COLOR_BG_DARK)
        btn_box.pack(fill="x")
        ttk.Button(btn_box, text="Cancel", cursor=config.CURSOR_POINTER, command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_box, text="Launch Pipeline →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=submit).pack(side="right")

    def on_trigger_sweep(self):
        """Simulated periodic agent configuration & finding audit sweep."""
        if hasattr(self, 'line_graph') and self.line_graph:
            self.line_graph.trigger_scan_pulse()
        self.db.add_audit_log(
            "AUDIT", "SIMULATED_SWEEP", "SecAdmin", "ALL_ENDPOINTS", "SWEEP-001",
            "Simulated sweep across enterprise asset inventory completed. Telemetry timestamps refreshed."
        )
        messagebox.showinfo(
            "Simulated Sweep Initiated",
            "Simulated configuration audit completed across 20 demonstration endpoints. No real network packets were transmitted."
        )
        self.refresh_data()
