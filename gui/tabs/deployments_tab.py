"""
Live Deployment Pipeline & Per-Device Target Tracking View
SecPatch Sentinel — Modern Glassmorphism Edition
"""
import tkinter as tk
from tkinter import ttk, messagebox
import config
from gui.theme import ThemeManager
from gui.canvas_components import ModernGlassTable

class DeploymentsTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine
        self.selected_job_id = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_top_bar()
        self._build_jobs_table()
        self._build_targets_table()

    def _build_top_bar(self):
        card = ThemeManager.create_card_frame(self, accent_color=config.COLOR_BORDER_HAIRLINE)
        card.grid(row=0, column=0, sticky="ew", padx=0, pady=(0, 10))

        inner = tk.Frame(card, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        inner.pack(fill="x")

        tk.Label(inner, text="Simulated Deployment Orchestrator", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 11, "bold")).pack(side="left")

        # Action Buttons for selected job
        btn_verify = ttk.Button(inner, text="Verify Completion", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_verify_completion)
        btn_verify.pack(side="right", padx=(6, 0))

        btn_retry = ttk.Button(inner, text="Retry Failed", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_retry_failed)
        btn_retry.pack(side="right", padx=(6, 0))

        btn_cancel = ttk.Button(inner, text="Cancel Job", style="Danger.TButton", cursor=config.CURSOR_POINTER, command=self.on_cancel_job)
        btn_cancel.pack(side="right", padx=(6, 0))

        self.btn_toggle_pause = ttk.Button(inner, text="Pause / Resume", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_toggle_pause)
        self.btn_toggle_pause.pack(side="right", padx=(6, 0))

    def _build_jobs_table(self):
        table_card = ThemeManager.create_card_frame(self, "Simulated Deployment Pipeline Campaigns (Click to Inspect)", accent_color=config.COLOR_BORDER_HAIRLINE)
        table_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 10))

        columns = [
            ("job_id", "Job Identifier", 120, "w"),
            ("cve_id", "Advisory CVE", 130, "w"),
            ("target_group", "Target Endpoints", 140, "w"),
            ("total_hosts", "Nodes", 70, "center"),
            ("successful", "Success", 70, "center"),
            ("failed", "Failed", 70, "center"),
            ("in_prog", "Active", 70, "center"),
            ("status", "Pipeline Status", 130, "center"),
            ("started", "Launched At (UTC)", 160, "w"),
            ("progress", "Campaign Progress", 120, "w")
        ]

        self.table_jobs = ModernGlassTable(
            table_card,
            columns=columns,
            on_select=self.on_job_selected,
            height=200
        )
        self.table_jobs.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree_jobs = self.table_jobs

    def _build_targets_table(self):
        table_card = ThemeManager.create_card_frame(self, "Individual Device Target Progress & Verification Status", accent_color=config.COLOR_BORDER_HAIRLINE)
        table_card.grid(row=2, column=0, sticky="nsew", padx=0, pady=(0, 0))

        columns = [
            ("asset_id", "Endpoint ID", 110, "w"),
            ("hostname", "Host Name", 180, "w"),
            ("stage", "Device Execution Stage", 140, "center"),
            ("progress", "Stage Progress", 110, "center"),
            ("completed_at", "Completed (UTC)", 160, "w"),
            ("error", "Simulated Result / Diagnostics", 360, "w")
        ]

        self.table_targets = ModernGlassTable(
            table_card,
            columns=columns,
            height=220
        )
        self.table_targets.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree_targets = self.table_targets

    def on_job_selected(self, row_data=None):
        if row_data:
            self.selected_job_id = row_data.get("job_id")
        self.refresh_targets()

    def refresh_data(self):
        jobs = self.db.get_active_deployments()
        rows = []

        for j in jobs:
            progress_bar = f"{j.progress_pct:.1f}%"
            rows.append({
                "job_id": j.job_id,
                "cve_id": j.cve_id,
                "target_group": j.target_group,
                "total_hosts": str(j.total_hosts),
                "successful": str(j.successful_hosts),
                "failed": str(j.failed_hosts),
                "in_prog": str(j.in_progress_hosts),
                "status": j.status,
                "started": j.started_at,
                "progress": progress_bar
            })

        self.table_jobs.set_data(rows, preserve_key=("job_id", self.selected_job_id))

        if not self.selected_job_id and jobs:
            self.selected_job_id = jobs[0].job_id
            self.table_jobs.selected_index = 0
            self.table_jobs.redraw()

        self.refresh_targets()

    def refresh_targets(self):
        if not self.selected_job_id:
            self.table_targets.set_data([])
            return

        targets = self.db.get_deployment_targets(self.selected_job_id)
        rows = []
        for t in targets:
            diag = t.error_message or ("Package verified & applied" if t.stage == "COMPLETED" else ("Simulated download / staging" if t.stage == "RUNNING" else ("Pending endpoint reboot" if t.stage == "REBOOT_PENDING" else "Scheduled for maintenance window")))
            rows.append({
                "asset_id": t.asset_id,
                "hostname": t.hostname,
                "stage": t.stage,
                "progress": f"{t.progress}%",
                "completed_at": t.completed_at or "In Progress",
                "error": diag
            })
        self.table_targets.set_data(rows)

    def on_toggle_pause(self):
        if not self.selected_job_id:
            messagebox.showwarning("Select Job", "Please select a deployment job first.")
            return
        jobs = self.db.get_active_deployments()
        target_job = next((j for j in jobs if j.job_id == self.selected_job_id), None)
        if not target_job:
            return

        new_status = "PAUSED" if target_job.status == "RUNNING" else "RUNNING"
        self.db.update_job_status(self.selected_job_id, new_status, actor="SecOpsOperator")
        self.refresh_data()

    def on_cancel_job(self):
        if not self.selected_job_id:
            messagebox.showwarning("Select Job", "Please select a deployment job first.")
            return
        if messagebox.askyesno("Cancel Job", f"Are you sure you want to cancel deployment job {self.selected_job_id}?"):
            self.db.update_job_status(self.selected_job_id, "CANCELLED", actor="SecOpsOperator")
            self.refresh_data()

    def on_retry_failed(self):
        if not self.selected_job_id:
            messagebox.showwarning("Select Job", "Please select a deployment job first.")
            return
        self.db.retry_failed_targets(self.selected_job_id, actor="SecOpsOperator")
        messagebox.showinfo("Retry Launched", f"Retrying failed node installations for {self.selected_job_id}.")
        self.refresh_data()

    def on_verify_completion(self):
        if not self.selected_job_id:
            messagebox.showwarning("Select Job", "Please select a deployment job first.")
            return
        self.db.verify_job_completion(self.selected_job_id, actor="SecOpsAuditor")
        messagebox.showinfo("Verification Complete", f"Completed cryptographic checksum and service verification for job {self.selected_job_id}.")
        self.refresh_data()
