"""
CVE Advisory Catalog & Patch Approval Workflow View (ModernGlassTable & Controlled Rollouts)
SecPatch Sentinel — Modern Glassmorphism Edition
"""
import tkinter as tk
from tkinter import ttk, messagebox
import config
from gui.theme import ThemeManager
from gui.canvas_components import ModernGlassTable

class PatchesTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_top_filter_bar()
        self._build_treeview()

    def _build_top_filter_bar(self):
        filter_card = ThemeManager.create_card_frame(self, accent_color=config.COLOR_BORDER_HAIRLINE)
        filter_card.grid(row=0, column=0, sticky="ew", padx=0, pady=(0, 10))

        inner = tk.Frame(filter_card, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        inner.pack(fill="x")

        # Severity Filter
        tk.Label(inner, text="Filter Severity:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(side="left", padx=(0, 6))
        self.combo_sev = ttk.Combobox(inner, values=["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"], state="readonly", width=12, cursor=config.CURSOR_POINTER)
        self.combo_sev.set("All")
        self.combo_sev.pack(side="left", padx=(0, 16))
        self.combo_sev.bind("<<ComboboxSelected>>", lambda e: self.refresh_data())

        # Status Filter
        tk.Label(inner, text="Approval Status:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(side="left", padx=(0, 6))
        self.combo_status = ttk.Combobox(inner, values=["All", "APPROVED", "PENDING_APPROVAL", "REJECTED"], state="readonly", width=16, cursor=config.CURSOR_POINTER)
        self.combo_status.set("All")
        self.combo_status.pack(side="left", padx=(0, 16))
        self.combo_status.bind("<<ComboboxSelected>>", lambda e: self.refresh_data())

        # Action Buttons
        btn_deploy = ttk.Button(inner, text="Launch Rollout →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_launch_rollout)
        btn_deploy.pack(side="right")

        btn_approve = ttk.Button(inner, text="Approve Advisory", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_approve_patch)
        btn_approve.pack(side="right", padx=8)

    def _build_treeview(self):
        table_card = ThemeManager.create_card_frame(self, "Security Advisories & Vendor Patch Catalog", accent_color=config.COLOR_BORDER_HAIRLINE)
        table_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 0))

        columns = [
            ("cve", "CVE Identifier", 120, "w"),
            ("kb", "KB Hotfix", 95, "w"),
            ("title", "Advisory Title", 290, "w"),
            ("severity", "Severity", 100, "center"),
            ("cvss", "CVSS 3.1", 80, "center"),
            ("exploit", "Exploit Status", 130, "w"),
            ("vendor", "Vendor", 110, "w"),
            ("platforms", "Applicable OS", 160, "w"),
            ("reboot", "Reboot Req.", 90, "center"),
            ("status", "Approval State", 125, "center")
        ]

        self.modern_table = ModernGlassTable(table_card, columns=columns, height=480)
        self.modern_table.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree = self.modern_table

    def refresh_data(self, force: bool = False):
        sev_flt = self.combo_sev.get()
        status_flt = self.combo_status.get()
        patches = self.db.get_patches(severity_filter=sev_flt, status_filter=status_flt)

        data_fingerprint = tuple((p.cve_id, p.status, p.severity, p.exploit_status) for p in patches)
        if not force and hasattr(self, "_last_fingerprint") and self._last_fingerprint == data_fingerprint:
            return

        self._last_fingerprint = data_fingerprint

        selected_item = self.modern_table.get_selected_item()
        selected_cve = selected_item.get("cve") if selected_item else None

        table_rows = []
        for p in patches:
            reboot_str = "YES (Req)" if p.reboot_required else "NO"
            table_rows.append({
                "cve": p.cve_id,
                "kb": p.kb_id,
                "title": p.title,
                "severity": p.severity,
                "cvss": f"{p.cvss_score:.1f}",
                "exploit": p.exploit_status,
                "vendor": p.vendor,
                "platforms": p.affected_os,
                "reboot": reboot_str,
                "status": p.status
            })

        self.modern_table.set_data(table_rows, preserve_key=("cve", selected_cve))
        if self.modern_table.selected_index is None and table_rows:
            self.modern_table.selected_index = 0
            self.modern_table.redraw()

    def on_approve_patch(self):
        selected_item = self.modern_table.get_selected_item()
        if not selected_item and self.modern_table.rows:
            self.modern_table.selected_index = 0
            self.modern_table.redraw()
            selected_item = self.modern_table.get_selected_item()

        if not selected_item:
            messagebox.showwarning("Select Advisory", "Please select a patch advisory to approve.")
            return

        cve_id = selected_item["cve"]
        self.db.update_patch_status(cve_id, "APPROVED", actor="SecOpsLead")
        messagebox.showinfo("Advisory Approved", f"Patch advisory {cve_id} has been APPROVED for rollout.")
        self.refresh_data(force=True)

    def on_launch_rollout(self):
        selected_item = self.modern_table.get_selected_item()
        if not selected_item and self.modern_table.rows:
            self.modern_table.selected_index = 0
            self.modern_table.redraw()
            selected_item = self.modern_table.get_selected_item()

        if not selected_item:
            messagebox.showwarning("Select Advisory", "Please select a patch advisory to launch rollout.")
            return

        cve_id = selected_item["cve"]
        patch = self.db.get_patch(cve_id)
        if not patch:
            return

        # Verification Gate
        if patch.status != "APPROVED":
            if messagebox.askyesno(
                "Approval Required for Rollout",
                f"Advisory {cve_id} is currently '{patch.status}'.\n\n"
                "SecOps compliance policy requires an advisory to be APPROVED before initiating a deployment campaign.\n\n"
                f"Would you like to approve {cve_id} now to proceed with rollout?"
            ):
                self.db.update_patch_status(cve_id, "APPROVED", actor="SecOpsLead")
                self.refresh_data(force=True)
                patch = self.db.get_patch(cve_id)
            else:
                return

        # Rollout Dialog
        dialog = tk.Toplevel(self)
        dialog.title(f"Launch Rollout: {cve_id}")
        dialog.geometry("520x360")
        dialog.configure(bg=config.COLOR_CARD_BG)
        dialog.transient(self)
        dialog.grab_set()

        pad = tk.Frame(dialog, bg=config.COLOR_CARD_BG, padx=20, pady=20)
        pad.pack(fill="both", expand=True)

        tk.Label(pad, text=f"Target Deployment: {cve_id}", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 12, "bold")).pack(anchor="w", pady=(0, 4))
        tk.Label(pad, text=f"{patch.title} (CVSS {patch.cvss_score:.1f})", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_MUTED, font=("Inter", 9)).pack(anchor="w", pady=(0, 14))

        tk.Label(pad, text="Select Target Asset Group:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(anchor="w")
        groups = ["All Endpoints", "Production Core", "Production DMZ", "Kubernetes Cluster", "Executive Desktops", "Workstations", "Development", "R&D Labs"]
        combo_group = ttk.Combobox(pad, values=groups, state="readonly", width=30, cursor=config.CURSOR_POINTER)
        combo_group.current(0)
        combo_group.pack(anchor="w", pady=(4, 16))

        lbl_summary = tk.Label(pad, text="", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9))
        lbl_summary.pack(anchor="w", pady=(0, 20))

        def update_preview(*args):
            grp = combo_group.get()
            targets = self.db.get_applicable_targets_for_patch(cve_id, grp)
            lbl_summary.config(text=f"Targeting: {len(targets)} endpoints match OS ({patch.affected_os}) and group '{grp}'.")

        combo_group.bind("<<ComboboxSelected>>", update_preview)
        update_preview()

        def confirm():
            grp = combo_group.get()
            try:
                job_id = self.db.create_deployment_job(cve_id, grp, approved_by="SecOps Lead")
                dialog.destroy()
                messagebox.showinfo("Campaign Launched", f"Simulated deployment pipeline launched as {job_id}.")
                self.refresh_data(force=True)
            except ValueError as ve:
                messagebox.showerror("Targeting Error", str(ve))

        btn_box = tk.Frame(pad, bg=config.COLOR_CARD_BG)
        btn_box.pack(fill="x")
        ttk.Button(btn_box, text="Cancel", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_box, text="Launch Pipeline →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=confirm).pack(side="right")
