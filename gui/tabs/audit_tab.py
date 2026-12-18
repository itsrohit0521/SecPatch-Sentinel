"""
Security Audit Log Stream & Truthful Operational Report Exporter View
SecPatch Sentinel — Modern Glassmorphism Edition
"""
import json
import csv
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import config
from config import get_utc_now_iso
from gui.theme import ThemeManager
from gui.canvas_components import ModernGlassTable

class AuditTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_top_bar()
        self._build_table()

    def _build_top_bar(self):
        card = ThemeManager.create_card_frame(self, accent_color=config.COLOR_BORDER_HAIRLINE)
        card.grid(row=0, column=0, sticky="ew", padx=0, pady=(0, 10))

        inner = tk.Frame(card, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        inner.pack(fill="x")

        tk.Label(inner, text="Security Audit & Operational Event Trail", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 11, "bold")).pack(side="left")

        btn_export_csv = ttk.Button(inner, text="Export CSV →", style="Accent.TButton", cursor=config.CURSOR_POINTER, command=self.on_export_csv)
        btn_export_csv.pack(side="right")

        btn_export_json = ttk.Button(inner, text="Export JSON", style="Secondary.TButton", cursor=config.CURSOR_POINTER, command=self.on_export_json)
        btn_export_json.pack(side="right", padx=8)

    def _build_table(self):
        table_card = ThemeManager.create_card_frame(self, "Append-Only Audit Stream (Actor, Affected Entity, Correlation)", accent_color=config.COLOR_BORDER_HAIRLINE)
        table_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 0))

        columns = [
            ("id", "ID", 60, "center"),
            ("timestamp", "Timestamp (UTC)", 160, "w"),
            ("severity", "Severity", 110, "center"),
            ("action", "Action Taken", 170, "w"),
            ("actor", "Operator / Service", 150, "w"),
            ("entity", "Affected Target", 150, "w"),
            ("correlation", "Correlation ID", 120, "w"),
            ("details", "Operational Event Details & Simulation Trace", 420, "w")
        ]

        self.table_audit = ModernGlassTable(
            table_card,
            columns=columns,
            height=480
        )
        self.table_audit.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.tree = self.table_audit

    def refresh_data(self):
        logs = self.db.get_audit_logs(limit=100)
        rows = []
        for log in logs:
            rows.append({
                "id": str(log.id),
                "timestamp": log.timestamp,
                "severity": log.severity,
                "action": log.action,
                "actor": log.actor,
                "entity": log.affected_entity,
                "correlation": log.correlation_id,
                "details": log.details
            })
        self.table_audit.set_data(rows)

    def on_export_csv(self):
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
            initialfile="SecPatch_Operational_Report_Simulated.csv"
        )
        if file_path:
            metrics = self.db.get_compliance_metrics()
            logs = self.db.get_audit_logs(limit=500)
            
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                # Header Metadata
                writer.writerow(["# SecPatch Sentinel — Operational Patch Status & Audit Report"])
                writer.writerow(["# CLASSIFICATION: SIMULATION / DEMONSTRATION ONLY (NOT A COMPLIANCE CERTIFICATE)"])
                writer.writerow(["# Generated At (UTC)", get_utc_now_iso()])
                writer.writerow(["# Total Endpoints", metrics.total_assets])
                writer.writerow(["# Compliant Endpoints", metrics.compliant_assets])
                writer.writerow(["# Derived Compliance %", f"{metrics.compliance_percentage}%"])
                writer.writerow(["# Overdue Critical Findings", metrics.overdue_critical_count])
                writer.writerow(["# Active Risk Waivers", metrics.active_exceptions_count])
                writer.writerow([])
                writer.writerow(["Event ID", "Timestamp (UTC)", "Severity", "Action", "Actor", "Affected Entity", "Correlation ID", "Details"])
                for l in logs:
                    writer.writerow([l.id, l.timestamp, l.severity, l.action, l.actor, l.affected_entity, l.correlation_id, l.details])

            messagebox.showinfo("Operational Export Complete", f"Truthful operational report exported successfully to:\n{file_path}")

    def on_export_json(self):
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json")],
            initialfile="SecPatch_Operational_Report_Simulated.json"
        )
        if file_path:
            metrics = self.db.get_compliance_metrics()
            logs = self.db.get_audit_logs(limit=500)
            
            report = {
                "report_title": "SecPatch Sentinel Operational Patch Status & Audit Trail",
                "disclaimer": "DEMO MODE — SIMULATED DATA / NO LIVE ENDPOINT ACTIONS",
                "compliance_notice": "This document reflects simulator execution and does NOT constitute a formal SOC 2, ISO 27001, or HIPAA audit report.",
                "generated_at_utc": get_utc_now_iso(),
                "summary_metrics": {
                    "total_endpoints": metrics.total_assets,
                    "compliant_endpoints": metrics.compliant_assets,
                    "compliance_percentage": metrics.compliance_percentage,
                    "overdue_critical_findings": metrics.overdue_critical_count,
                    "active_exceptions": metrics.active_exceptions_count,
                    "active_deployments": metrics.active_deployments,
                    "completed_deployments_24h": metrics.completed_deployments_24h
                },
                "audit_events": [
                    {
                        "id": l.id,
                        "timestamp": l.timestamp,
                        "severity": l.severity,
                        "action": l.action,
                        "actor": l.actor,
                        "affected_entity": l.affected_entity,
                        "correlation_id": l.correlation_id,
                        "details": l.details
                    } for l in logs
                ]
            }
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)

            messagebox.showinfo("Operational Export Complete", f"Truthful operational report exported successfully to:\n{file_path}")
