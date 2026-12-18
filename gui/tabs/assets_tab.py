"""
Endpoint Host Asset Inventory View (Criticality, Group, Risk, ModernGlassTable & Incident Isolation)
SecPatch Sentinel — Modern Minimalist SaaS Edition
"""
import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Dict, Any
import config
from gui.theme import ThemeManager
from gui.canvas_components import ModernGlassTable, InteractiveDetailDrawer
from gui.globe_view import GlobeViewCanvas, AccessibleRegionList

class AssetsTab(ttk.Frame):
    def __init__(self, parent, db_manager, engine):
        super().__init__(parent)
        self.db = db_manager
        self.engine = engine

        self.view_mode = "list"
        self.active_region_filter = None
        self.drawer_visible = False
        self.drawer_width = 380
        self._sash_dragging = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)

        self._build_top_filter_bar()
        self._build_globe_view()
        self._build_treeview()
        self.set_view_mode("list")

    def destroy(self):
        if hasattr(self, "globe_canvas"):
            self.globe_canvas.destroy()
        super().destroy()

    def _build_top_filter_bar(self):
        filter_card = ThemeManager.create_card_frame(self)
        filter_card.grid(row=0, column=0, sticky="ew", padx=0, pady=(0, 10))

        inner = tk.Frame(filter_card, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        inner.pack(fill="x")

        # Search Entry
        tk.Label(inner, text="Search Endpoints:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(side="left", padx=(0, 6))
        self.entry_search = ttk.Entry(inner, width=22, cursor=config.CURSOR_TEXT)
        self.entry_search.pack(side="left", padx=(0, 14))
        self.entry_search.bind("<KeyRelease>", lambda e: self.refresh_data())

        # Group Combobox Filter
        tk.Label(inner, text="Group Filter:", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 9, "bold")).pack(side="left", padx=(0, 6))
        self.combo_group = ttk.Combobox(
            inner,
            values=["All", "Production Core", "Production DMZ", "Kubernetes Cluster", "Executive Desktops", "Workstations", "Development", "R&D Labs"],
            state="readonly",
            width=16,
            cursor=config.CURSOR_POINTER
        )
        self.combo_group.set("All")
        self.combo_group.pack(side="left", padx=(0, 16))
        self.combo_group.bind("<<ComboboxSelected>>", lambda e: self.refresh_data())

        # View Segmented Control: [ ☰ List | 🌐 Globe ]
        seg_container = tk.Frame(inner, bg=config.COLOR_CARD_SURFACE, highlightthickness=1, highlightbackground=config.COLOR_CARD_BORDER, padx=2, pady=2)
        seg_container.pack(side="left", padx=(0, 14))

        self.btn_view_list = tk.Label(
            seg_container,
            text="☰ List",
            font=("Inter", 9, "bold"),
            bg=config.COLOR_SURFACE_ELEVATED,
            fg=config.COLOR_ACCENT,
            padx=10,
            pady=3,
            cursor=config.CURSOR_POINTER
        )
        self.btn_view_list.pack(side="left")
        self.btn_view_list.bind("<Button-1>", lambda e: self.set_view_mode("list"))

        self.btn_view_globe = tk.Label(
            seg_container,
            text="🌐 Globe",
            font=("Inter", 9),
            bg=config.COLOR_CARD_SURFACE,
            fg=config.COLOR_TEXT_MUTED,
            padx=10,
            pady=3,
            cursor=config.CURSOR_POINTER
        )
        self.btn_view_globe.pack(side="left")
        self.btn_view_globe.bind("<Button-1>", lambda e: self.set_view_mode("globe"))

        # Active Region Filter Chip (hidden by default)
        self.region_chip = tk.Frame(inner, bg="#1E1E28", highlightthickness=1, highlightbackground=config.COLOR_ACCENT, padx=8, pady=3)
        self.lbl_region_chip = tk.Label(self.region_chip, text="", font=("Inter", 8, "bold"), fg=config.COLOR_ACCENT, bg="#1E1E28")
        self.lbl_region_chip.pack(side="left", padx=(0, 6))
        btn_clear = tk.Label(self.region_chip, text="✕", font=("Inter", 8, "bold"), fg=config.COLOR_TEXT_MUTED, bg="#1E1E28", cursor=config.CURSOR_POINTER)
        btn_clear.pack(side="left")
        btn_clear.bind("<Button-1>", lambda e: self.clear_region_filter())

        # Actions
        btn_isolate = ttk.Button(inner, text="Simulate Isolation", style="Danger.TButton", cursor=config.CURSOR_POINTER, command=self.on_open_isolation_dialog)
        btn_isolate.pack(side="right")

    def _build_globe_view(self):
        """Build interactive 3D/2D Globe container with accessible keyboard region list."""
        self.globe_card = ThemeManager.create_card_frame(self, "Global Endpoints Telemetry & Cross-Region Cluster Fabric")
        
        split_frame = tk.Frame(self.globe_card, bg=config.COLOR_CARD_BG)
        split_frame.pack(fill="both", expand=True, padx=8, pady=8)
        split_frame.columnconfigure(0, weight=6)
        split_frame.columnconfigure(1, weight=4)
        split_frame.rowconfigure(0, weight=1)

        # 3D/2D Spherical Canvas
        self.globe_canvas = GlobeViewCanvas(
            split_frame,
            on_select_region=self.on_filter_by_region,
            height=340
        )
        self.globe_canvas.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        # Keyboard-accessible Region List
        self.accessible_region_list = AccessibleRegionList(
            split_frame,
            on_activate_region=self.on_inspect_region,
            on_filter_region=self.on_filter_by_region
        )
        self.accessible_region_list.grid(row=0, column=1, sticky="nsew")

    def _build_treeview(self):
        self.table_card = ThemeManager.create_card_frame(self, "Enterprise Endpoints Asset Inventory & Compliance Status")
        self.table_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 4))

        # Split frame containing Table (left), Sash Divider (center), and Detail Drawer (right)
        self.table_split = tk.Frame(self.table_card, bg=config.COLOR_CARD_BG)
        self.table_split.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.table_split.columnconfigure(0, weight=1)
        self.table_split.columnconfigure(1, weight=0)
        self.table_split.columnconfigure(2, weight=0, minsize=0)
        self.table_split.rowconfigure(0, weight=1)

        columns = [
            ("id", "Asset ID", 80, "center"),
            ("hostname", "Hostname", 140, "w"),
            ("ip", "IP Address", 105, "w"),
            ("os", "OS & Version", 150, "w"),
            ("region", "Region", 135, "w"),
            ("group", "Asset Group", 130, "w"),
            ("criticality", "Criticality", 150, "w"),
            ("owner", "Owner", 120, "w"),
            ("risk", "Risk Score", 80, "center"),
            ("compliance", "Compliance", 120, "center"),
            ("isolated", "Containment", 100, "center"),
            ("reboot", "Reboot?", 75, "center"),
            ("scanned", "Last Telemetry", 140, "w")
        ]

        # Flat glass table with row selection linked to the detail drawer
        self.modern_table = ModernGlassTable(
            self.table_split,
            columns=columns,
            height=380,
            on_select=self.on_asset_selected
        )
        self.modern_table.grid(row=0, column=0, sticky="nsew")
        self.tree = self.modern_table

        # Draggable Sash / Splitter Divider Handle between table and drawer
        self.sash = tk.Frame(self.table_split, width=8, bg="#1E1E26", cursor="sb_h_double_arrow")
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
            self.table_split,
            on_remediate=self.on_drawer_remediate,
            on_isolate=self.on_drawer_isolate,
            on_close=self.on_drawer_close
        )
        self.drawer_visible = False
        self.drawer_width = 380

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
                self.drawer.display_asset(selected)
            self._open_drawer(initial_width=320)
            self._sash_start_width = 320

    def _on_sash_drag(self, event):
        if not getattr(self, "_sash_dragging", False):
            return
        # Dragging left means event.x_root is smaller than start_x -> dx < 0
        dx = event.x_root - self._sash_start_x
        split_w = max(400, self.table_split.winfo_width())
        max_allowed = max(380, int(split_w * 0.75))
        # Dragging left expands right drawer (subtracting negative dx increases width)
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
        self.table_split.columnconfigure(2, weight=0, minsize=width)

    def on_asset_selected(self, asset_data: Dict[str, Any]):
        """Called when user clicks any endpoint row in the table."""
        self.drawer.display_asset(asset_data)
        if not self.drawer_visible:
            self._open_drawer(self.drawer_width)

    def on_drawer_close(self):
        """Hides the slide-out detail drawer."""
        if self.drawer_visible:
            self.drawer.grid_forget()
            self.table_split.columnconfigure(2, weight=0, minsize=0)
            self.drawer_visible = False
            self.sash.grid(row=0, column=1, sticky="ns", padx=(2, 0))

    def on_drawer_remediate(self, asset_data: Dict[str, Any]):
        """1-click remediation launch from the drawer."""
        hostname = asset_data.get("hostname", "Endpoint")
        aid = asset_data.get("id", "N/A")
        messagebox.showinfo(
            "Remediation Dispatch",
            f"Automated patching and remediation sequence initiated for host '{hostname}' ({aid}).\nTelemetry sync queued."
        )

    def on_drawer_isolate(self, asset_data: Dict[str, Any]):
        """Containment toggle from the drawer."""
        asset_id = asset_data.get("id")
        hostname = asset_data.get("hostname", asset_id)
        is_isolated = "ISOLATED" in str(asset_data.get("isolated", "")).upper()

        if is_isolated:
            if messagebox.askyesno(
                "Restore Connectivity",
                f"Host '{hostname}' ({asset_id}) is currently ISOLATED.\n\nSimulate network reintegration and remove containment?"
            ):
                self.db.set_asset_isolation(asset_id, False, reason="Operator restored connectivity from Detail Drawer")
                messagebox.showinfo("Connectivity Restored", f"Host '{hostname}' is now reconnected to simulated network.")
                self.refresh_data(force=True)
                updated = self.modern_table.get_selected_item()
                if updated:
                    self.drawer.display_asset(updated)
        else:
            self.on_open_isolation_dialog()

    def set_view_mode(self, mode: str):
        """Toggle between List and Globe segmented views."""
        self.view_mode = mode
        if mode == "list":
            self.btn_view_list.config(
                bg=config.COLOR_SURFACE_ELEVATED,
                fg=config.COLOR_ACCENT,
                font=("Inter", 9, "bold")
            )
            self.btn_view_globe.config(
                bg=config.COLOR_CARD_SURFACE,
                fg=config.COLOR_TEXT_MUTED,
                font=("Inter", 9)
            )
            self.globe_card.grid_remove()
            self.grid_rowconfigure(1, weight=1)
            self.grid_rowconfigure(2, weight=0)
            self.table_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 4))
        else:
            self.btn_view_globe.config(
                bg=config.COLOR_SURFACE_ELEVATED,
                fg=config.COLOR_ACCENT,
                font=("Inter", 9, "bold")
            )
            self.btn_view_list.config(
                bg=config.COLOR_CARD_SURFACE,
                fg=config.COLOR_TEXT_MUTED,
                font=("Inter", 9)
            )
            self.grid_rowconfigure(1, weight=3)
            self.grid_rowconfigure(2, weight=2)
            self.globe_card.grid(row=1, column=0, sticky="nsew", padx=0, pady=(0, 8))
            self.table_card.grid(row=2, column=0, sticky="nsew", padx=0, pady=(0, 4))

        self.refresh_data(force=True)

    def on_filter_by_region(self, region_name: str):
        """Callback invoked from globe popover or accessible region list."""
        self.active_region_filter = region_name
        self.lbl_region_chip.config(text=f"Region: {region_name}")
        self.region_chip.pack(side="left", padx=(0, 10))
        self.refresh_data(force=True)

    def clear_region_filter(self):
        """Clear the region filter chip and restore all endpoints."""
        self.active_region_filter = None
        self.region_chip.pack_forget()
        self.refresh_data(force=True)

    def on_inspect_region(self, region_name: str):
        """Focus globe rotation and show popover for selected region."""
        if hasattr(self, "globe_canvas"):
            self.globe_canvas.select_region_by_name(region_name, pin=True)

    def refresh_data(self, force: bool = False):
        search_txt = self.entry_search.get().strip()
        group_flt = self.combo_group.get()
        region_flt = self.active_region_filter or "All"

        # 1. Update Globe telemetry (based on search & group filter)
        region_telemetry = self.db.get_region_telemetry(filter_text=search_txt, group_filter=group_flt)
        if hasattr(self, "globe_canvas"):
            self.globe_canvas.set_regions(region_telemetry)
        if hasattr(self, "accessible_region_list"):
            self.accessible_region_list.update_regions(region_telemetry)

        # 2. Update Table (incorporating region filter)
        assets = self.db.get_assets(filter_text=search_txt, group_filter=group_flt, region_filter=region_flt)

        data_fingerprint = tuple(
            (a.id, a.compliance_status, a.risk_score, a.is_isolated, a.reboot_pending, a.last_scanned, a.region)
            for a in assets
        ) + (region_flt, self.view_mode)

        if not force and hasattr(self, "_last_fingerprint") and self._last_fingerprint == data_fingerprint:
            return

        self._last_fingerprint = data_fingerprint

        selected_item = self.modern_table.get_selected_item()
        selected_aid = selected_item.get("id") if selected_item else None

        table_rows = []
        for a in assets:
            comp_str = "● COMPLIANT" if a.compliance_status == "COMPLIANT" else "■ NON-COMPLIANT"
            iso_str = "🚨 ISOLATED" if a.is_isolated else "🌐 CONNECTED"
            risk_badge = f"{a.risk_score:.1f}"
            reboot_str = "⚠️ PENDING" if a.reboot_pending else "NO"
            
            table_rows.append({
                "id": a.id,
                "hostname": a.hostname,
                "ip": a.ip_address,
                "os": f"{a.os_type} ({a.os_version})",
                "region": a.region,
                "group": a.group_name,
                "criticality": a.criticality,
                "owner": a.owner,
                "risk": risk_badge,
                "compliance": comp_str,
                "isolated": iso_str,
                "reboot": reboot_str,
                "scanned": a.last_scanned or "N/A"
            })

        self.modern_table.set_data(table_rows, preserve_key=("id", selected_aid))
        if self.drawer_visible:
            cur = self.modern_table.get_selected_item()
            if cur:
                self.drawer.display_asset(cur)

    def on_open_isolation_dialog(self):
        """Simulated incident-response isolation dialog with justification and duration."""
        selected_item = self.modern_table.get_selected_item()
        if not selected_item:
            messagebox.showwarning("Select Host", "Please select an endpoint host from the table to manage simulated incident containment.")
            return

        asset_id = selected_item["id"]
        hostname = selected_item["hostname"]
        is_already_isolated = "ISOLATED" in str(selected_item.get("isolated", ""))

        # If already isolated, allow reintegration
        if is_already_isolated:
            if messagebox.askyesno(
                "Restore Network Connectivity",
                f"Host '{hostname}' ({asset_id}) is currently ISOLATED.\n\nSimulate network reintegration and remove containment?"
            ):
                self.db.set_asset_isolation(asset_id, False, reason="Operator restored connectivity")
                messagebox.showinfo("Connectivity Restored", f"Host '{hostname}' is now reconnected to simulated network.")
                self.refresh_data(force=True)
            return

        # Open containment modal
        dialog = tk.Toplevel(self)
        dialog.title("Simulate Host Incident Isolation")
        dialog.geometry("500x340")
        dialog.configure(bg=config.COLOR_BG_DARK)
        dialog.transient(self)
        dialog.grab_set()

        pad = tk.Frame(dialog, bg=config.COLOR_BG_DARK, padx=20, pady=20)
        pad.pack(fill="both", expand=True)

        tk.Label(
            pad,
            text=f"Isolate Host: {hostname} ({asset_id})",
            bg=config.COLOR_BG_DARK,
            fg=config.COLOR_ROSE,
            font=("Segoe UI", 12, "bold")
        ).pack(anchor="w", pady=(0, 10))

        tk.Label(
            pad,
            text="Simulate immediate network containment to prevent lateral movement of unmitigated exploits. (No real network changes will be applied).",
            bg=config.COLOR_BG_DARK,
            fg=config.COLOR_TEXT_MUTED,
            font=("Segoe UI", 8),
            wraplength=460,
            justify="left"
        ).pack(anchor="w", pady=(0, 14))

        tk.Label(pad, text="Justification / Incident Ticket:", bg=config.COLOR_BG_DARK, fg=config.COLOR_TEXT_PRIMARY, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        entry_reason = ttk.Entry(pad, width=50, cursor=config.CURSOR_TEXT)
        entry_reason.insert(0, "SEC-INC-2026-088: Suspected compromised credentials & active exploit risk")
        entry_reason.pack(anchor="w", pady=(4, 12))

        tk.Label(pad, text="Simulated Containment Duration:", bg=config.COLOR_BG_DARK, fg=config.COLOR_TEXT_PRIMARY, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        combo_dur = ttk.Combobox(pad, values=["2 Hours (Triage)", "24 Hours (Forensics)", "Until Remediated", "Indefinite"], state="readonly", width=30, cursor=config.CURSOR_POINTER)
        combo_dur.current(0)
        combo_dur.pack(anchor="w", pady=(4, 20))

        def submit_isolation():
            reason = entry_reason.get().strip()
            if not reason:
                messagebox.showerror("Error", "Justification cannot be empty.")
                return

            self.db.set_asset_isolation(asset_id, True, reason=f"{reason} (Duration: {combo_dur.get()})")
            dialog.destroy()
            messagebox.showinfo(
                "Host Isolated (Simulated)",
                f"Host '{hostname}' has been quarantined in the simulation sandbox.\nAudit event logged."
            )
            self.refresh_data(force=True)

        btn_box = tk.Frame(pad, bg=config.COLOR_BG_DARK)
        btn_box.pack(fill="x")
        ttk.Button(btn_box, text="Cancel", cursor=config.CURSOR_POINTER, command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_box, text="Simulate Isolation", style="Danger.TButton", cursor=config.CURSOR_POINTER, command=submit_isolation).pack(side="right")
