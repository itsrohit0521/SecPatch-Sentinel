"""
Main Application GUI Window
SecPatch Sentinel — Flat Minimalist Multi-Page SaaS Architecture
Left Sidebar with Grouped Navigation, 2px Active Indicator Bar, Near-Black #0A0A0B Workspace.
"""
from datetime import datetime, timezone
import tkinter as tk
from tkinter import ttk, messagebox
import config
from gui.theme import ThemeManager
from gui.tabs.dashboard_tab import DashboardTab
from gui.tabs.assets_tab import AssetsTab
from gui.tabs.patches_tab import PatchesTab
from gui.tabs.deployments_tab import DeploymentsTab
from gui.tabs.audit_tab import AuditTab
from gui.tabs.simulator_tab import SimulatorTab

class App(tk.Tk):
    """
    Multi-Page Security Dashboard with Persistent Left Sidebar:
    - Background: near-black (#0A0A0B)
    - Flat panel surfaces: (#121214) with 1px hairline borders (#1E1E22)
    - Single accent color (#7C8CFF) used exclusively for active nav indicator & primary actions
    - Grouped nav categories: MONITOR, ACT, REVIEW
    """
    def __init__(self, db_manager, engine):
        super().__init__()
        self.db = db_manager
        self.engine = engine

        self.title(config.APP_TITLE)
        self.geometry("1420x920")
        self.minsize(1180, 740)
        self.configure(bg=config.COLOR_BG_DARK)

        ThemeManager.setup_ttk_theme(self)

        # 2-Column Root Layout: Column 0 = Sidebar (fixed width), Column 1 = Main Workspace (expanding)
        self.grid_columnconfigure(0, weight=0, minsize=230)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.nav_items = {}
        self.active_tab_key = "dashboard"

        self._build_sidebar()
        self._build_main_workspace()

        # Start on dashboard overview
        self.switch_tab("dashboard")

        # Start periodic GUI refresh loop
        self.after(config.TELEMETRY_INTERVAL_MS, self._periodic_gui_refresh)

    def _build_sidebar(self):
        """Persistent Left Navigation Sidebar with Section Category Headers and 2px Left Accent Bar."""
        self.sidebar = tk.Frame(
            self,
            bg=config.COLOR_SIDEBAR_BG,
            highlightbackground=config.COLOR_SIDEBAR_BORDER,
            highlightthickness=1,
            width=230,
            cursor=config.CURSOR_DEFAULT
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self.sidebar.grid_columnconfigure(0, weight=1)
        self.sidebar.grid_rowconfigure(1, weight=1)  # Navigation list expands

        # Top Brand Area
        brand_frame = tk.Frame(self.sidebar, bg=config.COLOR_SIDEBAR_BG, padx=16, pady=16)
        brand_frame.grid(row=0, column=0, sticky="ew")

        brand_top = tk.Frame(brand_frame, bg=config.COLOR_SIDEBAR_BG)
        brand_top.pack(fill="x")

        lbl_shield = tk.Label(brand_top, text="🛡️", bg=config.COLOR_SIDEBAR_BG, font=("Inter", 13))
        lbl_shield.pack(side="left", padx=(0, 8))

        lbl_title = tk.Label(
            brand_top,
            text="SECPATCH SENTINEL",
            bg=config.COLOR_SIDEBAR_BG,
            fg=config.COLOR_TEXT_PRIMARY,
            font=("Inter", 10, "bold")
        )
        lbl_title.pack(side="left")

        lbl_sub = tk.Label(
            brand_frame,
            text="Patch Operations Simulator",
            bg=config.COLOR_SIDEBAR_BG,
            fg=config.COLOR_TEXT_DARK,
            font=("Inter", 7)
        )
        lbl_sub.pack(anchor="w", pady=(2, 0))

        sep_brand = tk.Frame(self.sidebar, bg=config.COLOR_SIDEBAR_BORDER, height=1)
        sep_brand.grid(row=0, column=0, sticky="sew")

        # Navigation Groups List
        nav_container = tk.Frame(self.sidebar, bg=config.COLOR_SIDEBAR_BG, padx=0, pady=12)
        nav_container.grid(row=1, column=0, sticky="nsew")

        self.nav_groups = [
            ("MONITOR", [
                ("dashboard", "Overview"),
                ("assets", "Endpoints")
            ]),
            ("ACT", [
                ("patches", "Advisories & Approvals"),
                ("deployments", "Deployments"),
                ("simulator", "Scenario Simulator")
            ]),
            ("REVIEW", [
                ("audit", "Audit & Reports")
            ])
        ]

        for section_title, items in self.nav_groups:
            # Section Header Label
            sec_lbl = tk.Label(
                nav_container,
                text=section_title,
                bg=config.COLOR_SIDEBAR_BG,
                fg=config.COLOR_SIDEBAR_LABEL,
                font=("Inter", 7, "bold"),
                anchor="w",
                padx=18,
                pady=6
            )
            sec_lbl.pack(fill="x", pady=(6, 2))

            for key, label in items:
                item_frame = tk.Frame(nav_container, bg=config.COLOR_SIDEBAR_BG, height=32, cursor=config.CURSOR_POINTER)
                item_frame.pack(fill="x", pady=1)
                item_frame.pack_propagate(False)

                # Thin 2px Accent Bar on Left (Single #7C8CFF accent)
                accent_bar = tk.Frame(item_frame, bg=config.COLOR_SIDEBAR_BG, width=2)
                accent_bar.pack(side="left", fill="y")

                item_lbl = tk.Label(
                    item_frame,
                    text=label,
                    bg=config.COLOR_SIDEBAR_BG,
                    fg=config.COLOR_SIDEBAR_MUTED,
                    font=("Inter", 9),
                    anchor="w",
                    padx=14,
                    cursor=config.CURSOR_POINTER
                )
                item_lbl.pack(side="left", fill="both", expand=True)

                self.nav_items[key] = {
                    "frame": item_frame,
                    "bar": accent_bar,
                    "lbl": item_lbl,
                    "title": label,
                    "section": section_title
                }

                # Bind click and subtle hover
                for w in (item_frame, item_lbl):
                    w.bind("<Button-1>", lambda e, k=key: self.switch_tab(k))
                    w.bind("<Enter>", lambda e, k=key: self._on_nav_hover(k, True))
                    w.bind("<Leave>", lambda e, k=key: self._on_nav_hover(k, False))

        # Bottom Sidebar Footer
        footer_frame = tk.Frame(
            self.sidebar,
            bg=config.COLOR_SIDEBAR_BG,
            highlightbackground=config.COLOR_SIDEBAR_BORDER,
            highlightthickness=1,
            padx=14,
            pady=12
        )
        footer_frame.grid(row=2, column=0, sticky="ew")

        # DEFCON Threat Level Indicator
        self.lbl_threat_badge = tk.Label(
            footer_frame,
            text="● DEFCON 5: NORMAL",
            bg="#062A1F",
            fg="#10B981",
            font=("Inter", 8, "bold"),
            highlightbackground="#047857",
            highlightthickness=1,
            padx=8,
            pady=3
        )
        self.lbl_threat_badge.pack(fill="x", pady=(0, 8))

        lbl_kernel = tk.Label(
            footer_frame,
            text="LOCAL SANDBOX V2\nZERO NETWORK SOCKETS",
            bg=config.COLOR_SIDEBAR_BG,
            fg=config.COLOR_TEXT_DARK,
            font=("Consolas", 7),
            justify="left"
        )
        lbl_kernel.pack(anchor="w", pady=(0, 8))

        # Reset Demo Button
        btn_reset = tk.Button(
            footer_frame,
            text="↺ Reset Demo Data",
            bg="#16161A",
            fg=config.COLOR_TEXT_MUTED,
            activebackground="#1E1E24",
            activeforeground="#FFFFFF",
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1,
            font=("Inter", 8),
            relief="flat",
            padx=8,
            pady=3,
            cursor=config.CURSOR_POINTER,
            command=self.on_confirm_reset_demo_data
        )
        btn_reset.pack(fill="x")

    def _build_main_workspace(self):
        """Main Content Area: Topbar Breadcrumb + Stacked Pages."""
        self.workspace = tk.Frame(self, bg=config.COLOR_BG_DARK, cursor=config.CURSOR_DEFAULT)
        self.workspace.grid(row=0, column=1, sticky="nsew")
        self.workspace.grid_columnconfigure(0, weight=1)
        self.workspace.grid_rowconfigure(1, weight=1)

        # Topbar / Breadcrumbs Header
        self.topbar = tk.Frame(
            self.workspace,
            bg=config.COLOR_BG_DARK,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1,
            padx=20,
            pady=10
        )
        self.topbar.grid(row=0, column=0, sticky="ew")
        self.topbar.columnconfigure(0, weight=1)

        # Left: Breadcrumb / Page Title
        title_box = tk.Frame(self.topbar, bg=config.COLOR_BG_DARK)
        title_box.grid(row=0, column=0, sticky="w")

        self.lbl_breadcrumb = tk.Label(
            title_box,
            text="MONITOR / OVERVIEW",
            bg=config.COLOR_BG_DARK,
            fg=config.COLOR_TEXT_DARK,
            font=("Inter", 7, "bold")
        )
        self.lbl_breadcrumb.pack(anchor="w")

        self.lbl_page_title = tk.Label(
            title_box,
            text="Operations Overview",
            bg=config.COLOR_BG_DARK,
            fg=config.COLOR_TEXT_PRIMARY,
            font=("Inter", 13, "bold")
        )
        self.lbl_page_title.pack(anchor="w")

        # Right: Clock & Quick Sweep Action
        right_box = tk.Frame(self.topbar, bg=config.COLOR_BG_DARK)
        right_box.grid(row=0, column=1, sticky="e")

        self.lbl_clock = tk.Label(
            right_box,
            text=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            bg="#16161A",
            fg=config.COLOR_TEXT_MUTED,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1,
            font=("Consolas", 8),
            padx=10,
            pady=4
        )
        self.lbl_clock.pack(side="left", padx=(0, 10))

        self.btn_sweep = ttk.Button(
            right_box,
            text="Simulate Sweep",
            style="Secondary.TButton",
            cursor=config.CURSOR_POINTER,
            command=self.on_quick_sweep
        )
        self.btn_sweep.pack(side="left")

        # Tab Content Container
        self.content_container = tk.Frame(self.workspace, bg=config.COLOR_BG_DARK)
        self.content_container.grid(row=1, column=0, sticky="nsew", padx=16, pady=12)
        self.content_container.grid_columnconfigure(0, weight=1)
        self.content_container.grid_rowconfigure(0, weight=1)

        # Initialize all 6 tab pages
        self.tab_dashboard = DashboardTab(self.content_container, self.db, self.engine)
        self.tab_assets = AssetsTab(self.content_container, self.db, self.engine)
        self.tab_patches = PatchesTab(self.content_container, self.db, self.engine)
        self.tab_deployments = DeploymentsTab(self.content_container, self.db, self.engine)
        self.tab_audit = AuditTab(self.content_container, self.db, self.engine)
        self.tab_simulator = SimulatorTab(self.content_container, self.db, self.engine)

        self.tabs = {
            "dashboard": self.tab_dashboard,
            "assets": self.tab_assets,
            "patches": self.tab_patches,
            "deployments": self.tab_deployments,
            "audit": self.tab_audit,
            "simulator": self.tab_simulator
        }

        for tab in self.tabs.values():
            tab.grid(row=0, column=0, sticky="nsew")

    def switch_tab(self, tab_key: str):
        """Switches active page with thin 2px left accent bar and flat highlight."""
        if tab_key not in self.tabs:
            return

        self.active_tab_key = tab_key

        # Update sidebar visual state
        for key, item in self.nav_items.items():
            if key == tab_key:
                # Active: 2px indigo bar, subtle flat tint, crisp white text
                item["bar"].config(bg=config.COLOR_SIDEBAR_ACTIVE_BAR)
                item["frame"].config(bg=config.COLOR_SIDEBAR_ACTIVE_BG)
                item["lbl"].config(bg=config.COLOR_SIDEBAR_ACTIVE_BG, fg=config.COLOR_SIDEBAR_ACTIVE_FG, font=("Inter", 9, "bold"))
                
                # Update topbar titles
                self.lbl_breadcrumb.config(text=f"{item['section']} / {item['title'].upper()}")
                self.lbl_page_title.config(text=item['title'])
            else:
                # Inactive: flat neutral
                item["bar"].config(bg=config.COLOR_SIDEBAR_BG)
                item["frame"].config(bg=config.COLOR_SIDEBAR_BG)
                item["lbl"].config(bg=config.COLOR_SIDEBAR_BG, fg=config.COLOR_SIDEBAR_MUTED, font=("Inter", 9))

        # Raise active tab
        active_view = self.tabs[tab_key]
        active_view.tkraise()

        if hasattr(active_view, "refresh_data"):
            active_view.refresh_data()

    def _on_nav_hover(self, key: str, is_hover: bool):
        """Subtle flat background tint on hover (100ms feel, no border change, no glow)."""
        if key == self.active_tab_key:
            return
        item = self.nav_items.get(key)
        if not item:
            return

        if is_hover:
            item["frame"].config(bg=config.COLOR_HOVER_TINT)
            item["lbl"].config(bg=config.COLOR_HOVER_TINT, fg=config.COLOR_TEXT_PRIMARY)
        else:
            item["frame"].config(bg=config.COLOR_SIDEBAR_BG)
            item["lbl"].config(bg=config.COLOR_SIDEBAR_BG, fg=config.COLOR_SIDEBAR_MUTED)

    def on_quick_sweep(self):
        """Triggers a simulated configuration audit sweep from the topbar."""
        self.db.add_audit_log(
            "AUDIT", "SWEEP_TRIGGERED", "SecOps Director", "ALL_NODES", "SWEEP-GLOBAL",
            "Simulated sweep across enterprise asset inventory completed."
        )
        messagebox.showinfo(
            "Simulated Sweep Initiated",
            "Simulated configuration audit sweep triggered across all endpoints.\nNo real network sockets were opened."
        )
        if hasattr(self.tabs.get(self.active_tab_key), "refresh_data"):
            self.tabs[self.active_tab_key].refresh_data()

    def on_confirm_reset_demo_data(self):
        """Confirmation dialog to re-initialize baseline dataset."""
        if messagebox.askokcancel(
            "Reset Demo Data",
            "This will reset all simulated assets, advisories, deployment jobs, and exceptions back to default baseline.\n\nProceed?"
        ):
            self.db.reset_demo_data()
            messagebox.showinfo("Reset Complete", "Demo dataset restored to baseline.")
            if hasattr(self.tabs.get(self.active_tab_key), "refresh_data"):
                self.tabs[self.active_tab_key].refresh_data()

    def _periodic_gui_refresh(self):
        """Background refresh tick for live telemetry and clock."""
        try:
            self.lbl_clock.config(text=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"))

            if self.active_tab_key in ("dashboard", "deployments"):
                tab_widget = self.tabs.get(self.active_tab_key)
                if tab_widget and hasattr(tab_widget, "refresh_data"):
                    tab_widget.refresh_data()

            # Update threat badge based on unmitigated critical findings (strict semantic meaning)
            metrics = self.db.get_compliance_metrics()
            if metrics.critical_unpatched > 3:
                self.lbl_threat_badge.config(
                    text="● DEFCON 1: CRITICAL",
                    bg="#2D1214",
                    fg=config.COLOR_SEV_CRITICAL,
                    highlightbackground="#7F1D1D"
                )
            elif metrics.critical_unpatched > 0:
                self.lbl_threat_badge.config(
                    text="● DEFCON 3: ELEVATED",
                    bg="#2D1E0A",
                    fg=config.COLOR_SEV_HIGH,
                    highlightbackground="#78350F"
                )
            else:
                self.lbl_threat_badge.config(
                    text="● DEFCON 5: NORMAL",
                    bg="#062A1F",
                    fg="#10B981",
                    highlightbackground="#047857"
                )

        except Exception as e:
            print(f"[GUI Refresh Error] {e}")

        self.after(config.TELEMETRY_INTERVAL_MS, self._periodic_gui_refresh)

