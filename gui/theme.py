"""
GUI Theme Configuration & TTK Styling Engine
SecPatch Sentinel — Flat Minimalist SaaS Design System
Flat surfaces, hairline borders, single #7C8CFF accent, strict semantic severity colors.
"""
import tkinter as tk
from tkinter import ttk
import config

class ThemeManager:
    @staticmethod
    def setup_ttk_theme(root: tk.Tk):
        root.configure(bg=config.COLOR_BG_DARK, cursor=config.CURSOR_DEFAULT)
        
        # Global clean cursor behavior across widgets
        root.bind_class("TButton", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_POINTER))
        root.bind_class("TCombobox", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_POINTER))
        root.bind_class("TSpinbox", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_POINTER))
        root.bind_class("Button", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_POINTER))
        root.bind_class("TEntry", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_TEXT))
        root.bind_class("Entry", "<Enter>", lambda e: e.widget.config(cursor=config.CURSOR_TEXT))

        style = ttk.Style(root)
        style.theme_use("clam")

        # Configure Typography (Inter scale)
        FONT_FAMILY = "Inter" if tk.TkVersion >= 8.6 else "Helvetica"
        FONT_MONO = "Consolas" if tk.TkVersion >= 8.6 else "Courier"

        # Frame & Panels
        style.configure("TFrame", background=config.COLOR_BG_DARK)
        style.configure("Card.TFrame", background=config.COLOR_CARD_BG, relief="flat", borderwidth=0)
        style.configure("Header.TFrame", background=config.COLOR_HEADER_BG)
        style.configure("Sidebar.TFrame", background=config.COLOR_SIDEBAR_BG)

        # Labels
        style.configure("TLabel", background=config.COLOR_BG_DARK, foreground=config.COLOR_TEXT_PRIMARY, font=(FONT_FAMILY, 9))
        style.configure("Card.TLabel", background=config.COLOR_CARD_BG, foreground=config.COLOR_TEXT_PRIMARY, font=(FONT_FAMILY, 9))
        style.configure("HeaderTitle.TLabel", background=config.COLOR_HEADER_BG, foreground=config.COLOR_TEXT_PRIMARY, font=(FONT_FAMILY, 11, "bold"))
        style.configure("HeaderSubtitle.TLabel", background=config.COLOR_HEADER_BG, foreground=config.COLOR_TEXT_MUTED, font=(FONT_FAMILY, 8))
        style.configure("Muted.TLabel", foreground=config.COLOR_TEXT_MUTED, font=(FONT_FAMILY, 8))
        style.configure("Mono.TLabel", font=(FONT_MONO, 8))
        style.configure("KPILabel.TLabel", background=config.COLOR_CARD_BG, foreground=config.COLOR_TEXT_PRIMARY, font=(FONT_FAMILY, 20, "bold"))
        style.configure("KPISubtitle.TLabel", background=config.COLOR_CARD_BG, foreground=config.COLOR_TEXT_MUTED, font=(FONT_FAMILY, 8))

        # Buttons: Flat Styling
        # Default button: Flat neutral
        style.configure("TButton",
                        background="#16161A",
                        foreground=config.COLOR_TEXT_PRIMARY,
                        bordercolor=config.COLOR_CARD_BORDER,
                        borderwidth=1,
                        focuscolor="none",
                        padding=[12, 6],
                        font=(FONT_FAMILY, 9))
        style.map("TButton",
                  background=[("active", "#1E1E24"), ("disabled", "#121214")],
                  foreground=[("disabled", "#52525B")],
                  bordercolor=[("active", "#2A2A30")])

        # Secondary Button
        style.configure("Secondary.TButton",
                        background="#16161A",
                        foreground=config.COLOR_TEXT_PRIMARY,
                        bordercolor=config.COLOR_CARD_BORDER,
                        borderwidth=1,
                        focuscolor="none",
                        padding=[12, 6],
                        font=(FONT_FAMILY, 9))
        style.map("Secondary.TButton",
                  background=[("active", "#1E1E24")],
                  bordercolor=[("active", "#2A2A30")])

        # Tactical / Sweep Button
        style.configure("Tactical.TButton",
                        background="#16161A",
                        foreground=config.COLOR_TEXT_PRIMARY,
                        bordercolor=config.COLOR_CARD_BORDER,
                        borderwidth=1,
                        focuscolor="none",
                        padding=[12, 6],
                        font=(FONT_FAMILY, 9))
        style.map("Tactical.TButton",
                  background=[("active", "#1E1E24")],
                  bordercolor=[("active", "#2A2A30")])

        # Primary Accent Button (#7C8CFF Single Accent Color)
        style.configure("Accent.TButton",
                        background=config.COLOR_ACCENT,
                        foreground="#FFFFFF",
                        bordercolor=config.COLOR_ACCENT,
                        borderwidth=1,
                        focuscolor="none",
                        padding=[14, 6],
                        font=(FONT_FAMILY, 9, "bold"))
        style.map("Accent.TButton",
                  background=[("active", config.COLOR_ACCENT_HOVER)],
                  bordercolor=[("active", config.COLOR_ACCENT_HOVER)])

        # AuditGradient alias -> Flat Primary Accent
        style.configure("AuditGradient.TButton",
                        background=config.COLOR_ACCENT,
                        foreground="#FFFFFF",
                        bordercolor=config.COLOR_ACCENT,
                        borderwidth=1,
                        focuscolor="none",
                        padding=[14, 6],
                        font=(FONT_FAMILY, 9, "bold"))
        style.map("AuditGradient.TButton",
                  background=[("active", config.COLOR_ACCENT_HOVER)],
                  bordercolor=[("active", config.COLOR_ACCENT_HOVER)])

        # Semantic Danger Button (Critical Red)
        style.configure("Danger.TButton",
                        background="#450A0A",
                        foreground="#FCA5A5",
                        bordercolor="#7F1D1D",
                        borderwidth=1,
                        focuscolor="none",
                        padding=[12, 6],
                        font=(FONT_FAMILY, 9))
        style.map("Danger.TButton",
                  background=[("active", "#7F1D1D")])

        # Semantic Success Button
        style.configure("Success.TButton",
                        background="#064E3B",
                        foreground="#6EE7B7",
                        bordercolor="#047857",
                        borderwidth=1,
                        focuscolor="none",
                        padding=[12, 6],
                        font=(FONT_FAMILY, 9))
        style.map("Success.TButton",
                  background=[("active", "#065F46")])

        # Entry & Combobox: Flat Dark
        style.configure("TEntry",
                        fieldbackground=config.COLOR_CARD_BG,
                        foreground=config.COLOR_TEXT_PRIMARY,
                        bordercolor=config.COLOR_CARD_BORDER,
                        borderwidth=1,
                        relief="solid",
                        padding=[6, 4])
        style.configure("TCombobox",
                        fieldbackground=config.COLOR_CARD_BG,
                        background=config.COLOR_CARD_SURFACE,
                        foreground=config.COLOR_TEXT_PRIMARY,
                        bordercolor=config.COLOR_CARD_BORDER,
                        borderwidth=1,
                        padding=[4, 4])
        style.map("TCombobox",
                  fieldbackground=[("readonly", config.COLOR_CARD_BG)],
                  foreground=[("readonly", config.COLOR_TEXT_PRIMARY)])

        # Treeview / Data Grid
        style.configure("Treeview",
                        background=config.COLOR_CARD_BG,
                        foreground=config.COLOR_TEXT_PRIMARY,
                        fieldbackground=config.COLOR_CARD_BG,
                        rowheight=28,
                        borderwidth=0,
                        font=(FONT_FAMILY, 9))
        style.configure("Treeview.Heading",
                        background="#16161A",
                        foreground=config.COLOR_TEXT_MUTED,
                        relief="flat",
                        borderwidth=0,
                        font=(FONT_FAMILY, 8, "bold"),
                        padding=[8, 6])
        style.map("Treeview.Heading",
                  background=[("active", "#1A1A20")])
        style.map("Treeview",
                  background=[("selected", "!focus", "#1A1A22"), ("selected", "#1A1A22")],
                  foreground=[("selected", "!focus", "#FFFFFF"), ("selected", "#FFFFFF")])

        # Progressbar
        style.configure("Horizontal.TProgressbar",
                        background=config.COLOR_ACCENT,
                        troughcolor="#16161A",
                        borderwidth=0,
                        thickness=4)

        # Scrollbars
        style.configure("Vertical.TScrollbar",
                        background=config.COLOR_CARD_BG,
                        troughcolor=config.COLOR_BG_DARK,
                        bordercolor=config.COLOR_CARD_BORDER,
                        arrowcolor=config.COLOR_TEXT_MUTED,
                        borderwidth=0)

    @staticmethod
    def create_card_frame(parent, title: str = "", accent_color: str = None) -> tk.Frame:
        """
        Creates a clean flat panel container:
        - 1px hairline border (#1E1E22)
        - Flat panel surface (#121214)
        - Crisp neutral uppercase title with 1px divider
        """
        card = tk.Frame(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightcolor=config.COLOR_CARD_BORDER,
            highlightthickness=1
        )

        if title:
            header_bar = tk.Frame(card, bg=config.COLOR_CARD_BG)
            header_bar.pack(fill="x", padx=14, pady=(10, 6))

            lbl = tk.Label(
                header_bar,
                text=title.upper(),
                bg=config.COLOR_CARD_BG,
                fg=config.COLOR_TEXT_MUTED,
                font=("Inter", 8, "bold"),
                anchor="w"
            )
            lbl.pack(side="left")

            sep = tk.Frame(card, bg=config.COLOR_DIVIDER, height=1)
            sep.pack(fill="x", padx=14, pady=(0, 8))

        return card
