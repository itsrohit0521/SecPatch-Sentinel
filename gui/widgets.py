"""
Custom Interactive GUI Visualizations & Controls (Canvas Powered)
SecPatch Sentinel — Minimalist Glassmorphism Edition
Inspired by ConSentinel (MotionSites.ai) & Editorial Minimalism
"""
import math
from typing import Callable, Optional
import tkinter as tk
from tkinter import ttk
import config

class DonutGauge(tk.Canvas):
    """
    Flat Hairline SLA Compliance Donut Gauge.
    Clean flat circular arc, tabular percentage, and semantic status readout.
    """
    def __init__(self, parent, size=170, **kwargs):
        super().__init__(parent, width=size, height=size, bg=config.COLOR_CARD_BG, highlightthickness=0, **kwargs)
        self.size = size
        self.percentage = 0.0
        self.draw_gauge(0.0)

    def draw_gauge(self, percentage: float):
        self.percentage = max(0.0, min(100.0, percentage))
        self.delete("all")
        
        cx, cy = self.size / 2, self.size / 2
        r = (self.size / 2) - 18
        thickness = 8
        
        # 1. Background track ring
        self.create_arc(
            cx - r, cy - r, cx + r, cy + r,
            start=0, extent=359.9, style="arc",
            outline="#1E1E24", width=thickness
        )
        
        # Strict semantic color thresholds
        if self.percentage >= 85.0:
            core_color = "#10B981"
            status_text = "COMPLIANT"
            status_color = "#10B981"
        elif self.percentage >= 65.0:
            core_color = config.COLOR_SEV_HIGH
            status_text = "ELEVATED RISK"
            status_color = config.COLOR_SEV_HIGH
        else:
            core_color = config.COLOR_SEV_CRITICAL
            status_text = "SLA BREACH"
            status_color = config.COLOR_SEV_CRITICAL

        extent = (self.percentage / 100.0) * 360.0
        
        if extent > 0.5:
            # 2. Flat progress arc
            self.create_arc(
                cx - r, cy - r, cx + r, cy + r,
                start=90, extent=-extent, style="arc",
                outline=core_color, width=thickness
            )

        # 3. Central Telemetry Readout (Tabular numbers)
        self.create_text(
            cx, cy - 10,
            text=f"{self.percentage:.1f}%",
            fill=config.COLOR_TEXT_PRIMARY,
            font=("Consolas", 20, "bold")
        )
        self.create_text(
            cx, cy + 12,
            text=status_text,
            fill=status_color,
            font=("Inter", 8, "bold")
        )
        self.create_text(
            cx, cy + 26,
            text="SLA COMPLIANCE",
            fill=config.COLOR_TEXT_DARK,
            font=("Inter", 7)
        )


class CVSSBarChart(tk.Canvas):
    """
    Flat CVSS Severity Distribution.
    Strict semantic colors: Red = Critical, Amber = High, Blue = Medium, Gray = Low.
    """
    def __init__(self, parent, width=310, height=170, **kwargs):
        super().__init__(parent, width=width, height=height, bg=config.COLOR_CARD_BG, highlightthickness=0, **kwargs)
        self.w = width
        self.h = height

    def update_data(self, critical: int, high: int, medium: int, low: int):
        self.delete("all")
        data = [
            ("CRITICAL", critical, config.COLOR_SEV_CRITICAL),
            ("HIGH", high, config.COLOR_SEV_HIGH),
            ("MEDIUM", medium, config.COLOR_SEV_MEDIUM),
            ("LOW", low, config.COLOR_SEV_LOW)
        ]
        max_val = max(1, max(c[1] for c in data))
        
        bar_height = 14
        start_y = 16
        padding_y = 16
        max_bar_width = self.w - 110

        for i, (label, count, color) in enumerate(data):
            y = start_y + i * (bar_height + padding_y)
            
            # Severity Label
            self.create_text(
                12, y + bar_height/2,
                text=label,
                anchor="w",
                fill=config.COLOR_TEXT_MUTED,
                font=("Inter", 8, "bold")
            )
            
            # Flat background track
            self.create_rectangle(
                82, y, 82 + max_bar_width, y + bar_height,
                fill="#16161A", outline=""
            )
            
            # Flat Value Bar
            bar_w = (count / max_val) * max_bar_width if max_val > 0 else 0
            if bar_w > 0:
                self.create_rectangle(
                    82, y, 82 + bar_w, y + bar_height,
                    fill=color, outline=""
                )
            
            # Tabular Count Tag
            self.create_text(
                82 + max_bar_width + 16, y + bar_height/2,
                text=str(count),
                anchor="w",
                fill=config.COLOR_TEXT_PRIMARY,
                font=("Consolas", 8, "bold")
            )


class RealtimeLineGraph(tk.Canvas):
    """
    60 FPS Minimalist Oscilloscope Telemetry Stream with subpixel continuous
    smooth scrolling, organic micro-telemetry ripples, and a pulsing leading-edge beacon.
    """
    def __init__(self, parent, width=420, height=170, **kwargs):
        super().__init__(parent, width=width, height=height, bg=config.COLOR_CARD_BG, highlightthickness=0, **kwargs)
        self.w = width
        self.h = height

        self.dx = 6.0  # Spacing between points in pixels
        self.num_points = int(self.w / self.dx) + 4
        self.scroll_speed = 0.75  # Subpixels per frame at 60 FPS (Slow, continuous, liquid smooth)
        self.scroll_x = 0.0

        self.target_val = 15.0
        self.current_val = 15.0
        self.points = [15.0] * self.num_points

        self.phase = 0.0
        self.pulse_phase = 0.0
        self.running = True
        self._timer_id = None

        self.bind("<Destroy>", lambda e: self.stop())
        self._tick()

    def set_target_value(self, val: float):
        """Sets the new telemetry target value to which the graph smoothly eases."""
        self.target_val = max(0.0, float(val))

    def add_value(self, val: float):
        """Backwards-compatible alias for set_target_value."""
        self.set_target_value(val)

    def stop(self):
        """Halts the 60 FPS animation loop cleanly upon destruction."""
        self.running = False
        if self._timer_id is not None:
            try:
                self.after_cancel(self._timer_id)
            except Exception:
                pass
            self._timer_id = None

    def _tick(self):
        if not self.running:
            return

        try:
            if not self.winfo_exists():
                self.running = False
                return

            # 1. Smoothly ease current_val toward target_val (fluid organic transition)
            self.current_val += (self.target_val - self.current_val) * 0.035

            # 2. Advance subpixel scroll and phases
            self.scroll_x += self.scroll_speed
            self.phase += 0.04
            self.pulse_phase += 0.09

            # 3. When scrolled past one interval, shift point buffer
            if self.scroll_x >= self.dx:
                self.scroll_x -= self.dx
                self.points.pop(0)
                # Sample new point with subtle, organic micro-ripples
                ripple = math.sin(self.phase * 0.85) * 1.6 + math.cos(self.phase * 2.1) * 0.8
                new_val = max(1.5, self.current_val + ripple)
                self.points.append(new_val)

            # 4. Advance scan pulse if active
            if hasattr(self, "_scan_x") and self._scan_x is not None:
                self._scan_x += 14
                if self._scan_x > self.w + 20:
                    self._scan_x = None

            # 5. Redraw frame at 60 FPS
            self._draw_frame()

        except Exception as e:
            return

        # Schedule next frame at ~60 FPS (16ms)
        if self.running and self.winfo_exists():
            self._timer_id = self.after(16, self._tick)

    def trigger_scan_pulse(self):
        """Animates an AuditApp sweeping radar pulse across the telemetry graph."""
        self._scan_x = 0

    def _draw_frame(self):
        self.delete("all")

        # 1. Subtle dotted grid matrix (fine hairline ticks)
        for i in range(1, 5):
            gy = (self.h / 5) * i
            self.create_line(0, gy, self.w, gy, fill="#181824", dash=(2, 6))
        for j in range(1, 8):
            gx = (self.w / 8) * j
            self.create_line(gx, 0, gx, self.h, fill="#161622", dash=(1, 6))

        max_val = max(100.0, max(self.points) * 1.15)

        # 2. Generate subpixel coordinates
        coords = []
        for i, val in enumerate(self.points):
            x = i * self.dx - self.scroll_x
            y = self.h - ((val / max_val) * (self.h - 40) + 20)
            coords.extend([x, y])

        if len(coords) >= 4:
            # 3. Soft smoked underlay polygon
            polygon_coords = [0, self.h] + coords + [self.w, self.h]
            self.create_polygon(polygon_coords, fill="#0E0E14", outline="")

            # 4. Hairline Pearl trace line (smooth spline)
            self.create_line(coords, fill="#FDFCFA", width=1.5, smooth=True)

            # 5. Pinpoint Leading-Edge Beacon with gentle 60 FPS breathing pulse
            latest_x = self.w - 12
            latest_y = self.h - ((self.current_val / max_val) * (self.h - 40) + 20)
            pulse_r = 3.0 + 1.2 * math.sin(self.pulse_phase)
            self.create_oval(
                latest_x - pulse_r - 2, latest_y - pulse_r - 2,
                latest_x + pulse_r + 2, latest_y + pulse_r + 2,
                fill="#241E1A", outline=""
            )
            self.create_oval(
                latest_x - pulse_r, latest_y - pulse_r,
                latest_x + pulse_r, latest_y + pulse_r,
                fill=config.COLOR_BEIGE, outline="#FFFFFF", width=1
            )

        # 6. AuditApp Radar Scanning Pulse Beam (if active)
        if hasattr(self, "_scan_x") and self._scan_x is not None:
            self.create_line(self._scan_x, 0, self._scan_x, self.h, fill="#818CF8", width=2)
            self.create_line(self._scan_x - 1, 0, self._scan_x - 1, self.h, fill="#4F46E5", width=1)
            self.create_line(self._scan_x + 1, 0, self._scan_x + 1, self.h, fill="#4F46E5", width=1)

        # 7. Minimalist Header Readout
        self.create_text(
            12, 12,
            text="∿ 60 FPS TELEMETRY STREAM // CONTINUOUS FLOW",
            anchor="nw",
            fill=config.COLOR_TEXT_MUTED,
            font=("Segoe UI", 8)
        )
        self.create_text(
            self.w - 12, 12,
            text=f"[ {self.current_val:.1f} MB/s ]",
            anchor="ne",
            fill=config.COLOR_BEIGE,
            font=("Consolas", 8, "bold")
        )


class SeamlessKPIStrip(tk.Frame):
    """
    Unified seamless bordered KPI strip with 1px vertical hairline dividers.
    Displays 5 core operational metrics in a single continuous panel:
    1. Total Endpoints
    2. Compliance (SLA)
    3. Overdue Critical (Strict semantic red when > 0)
    4. Active Pipeline
    5. Verified Campaigns
    """
    def __init__(self, parent, **kwargs):
        super().__init__(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1,
            **kwargs
        )
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=0)
        self.columnconfigure(2, weight=1)
        self.columnconfigure(3, weight=0)
        self.columnconfigure(4, weight=1)
        self.columnconfigure(5, weight=0)
        self.columnconfigure(6, weight=1)
        self.columnconfigure(7, weight=0)
        self.columnconfigure(8, weight=1)

        self.cells = {}
        items = [
            ("endpoints", "TOTAL ENDPOINTS", "20", "Simulated Inventory", 0),
            ("compliance", "COMPLIANCE (SLA)", "25.0%", "Derived SLA Health", 2),
            ("overdue", "OVERDUE CRITICAL", "2", "Immediate SLA Breach", 4),
            ("pipeline", "ACTIVE PIPELINE", "0", "Active Deployments", 6),
            ("verified", "VERIFIED CAMPAIGNS", "0", "Completed in 24h", 8)
        ]

        for key, title, initial_val, sub, col in items:
            cell_frame = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=16, pady=12)
            cell_frame.grid(row=0, column=col, sticky="nsew")

            lbl_t = tk.Label(
                cell_frame, text=title, bg=config.COLOR_CARD_BG,
                fg=config.COLOR_TEXT_DARK, font=("Inter", 8, "bold")
            )
            lbl_t.pack(anchor="w")

            lbl_v = tk.Label(
                cell_frame, text=initial_val, bg=config.COLOR_CARD_BG,
                fg=config.COLOR_TEXT_PRIMARY, font=("Consolas", 20, "bold")
            )
            lbl_v.pack(anchor="w", pady=(4, 2))

            lbl_s = tk.Label(
                cell_frame, text=sub, bg=config.COLOR_CARD_BG,
                fg=config.COLOR_TEXT_MUTED, font=("Inter", 8)
            )
            lbl_s.pack(anchor="w")

            self.cells[key] = {
                "frame": cell_frame,
                "title": lbl_t,
                "val": lbl_v,
                "sub": lbl_s
            }

            # 1px vertical hairline divider (except after last cell)
            if col < 8:
                div = tk.Frame(self, bg=config.COLOR_DIVIDER, width=1)
                div.grid(row=0, column=col + 1, sticky="ns")

    def update_metrics(self, total_assets: int, compliant_pct: float, overdue_crit: int, active_pipeline: int, verified_count: int):
        self.cells["endpoints"]["val"].config(text=str(total_assets))
        self.cells["compliance"]["val"].config(text=f"{compliant_pct:.1f}%")
        
        # Overdue critical is strictly semantic red when > 0, white when 0
        if overdue_crit > 0:
            self.cells["overdue"]["val"].config(text=str(overdue_crit), fg=config.COLOR_SEV_CRITICAL)
            self.cells["overdue"]["sub"].config(text="Immediate SLA Breach", fg=config.COLOR_SEV_CRITICAL)
        else:
            self.cells["overdue"]["val"].config(text="0", fg=config.COLOR_TEXT_PRIMARY)
            self.cells["overdue"]["sub"].config(text="Zero Overdue Findings", fg=config.COLOR_TEXT_MUTED)

        self.cells["pipeline"]["val"].config(text=str(active_pipeline))
        self.cells["verified"]["val"].config(text=str(verified_count))


class KPICard(tk.Frame):
    """
    Frosted Glass Bento Metric Card.
    Features a 1px top specular light reflection, warm champagne micro-badge,
    crisp 20pt Pearl White value, and tactile subtle hover effect.
    """
    def __init__(self, parent, title: str, initial_val: str, subtitle: str, color_accent: str = config.COLOR_BEIGE, tag: str = "LIVE"):
        super().__init__(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1
        )
        self.color_accent = color_accent

        # Inner container
        self.inner = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        self.inner.pack(fill="both", expand=True)

        # Top row: Title + Micro Tag Chip
        top_row = tk.Frame(self.inner, bg=config.COLOR_CARD_BG)
        top_row.pack(fill="x")

        self.lbl_title = tk.Label(
            top_row,
            text=title.upper(),
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_MUTED,
            font=("Segoe UI", 8, "bold")
        )
        self.lbl_title.pack(side="left")

        self.lbl_tag = tk.Label(
            top_row,
            text=f" {tag} ",
            bg="#181822",
            fg=config.COLOR_BEIGE,
            font=("Consolas", 7, "bold"),
            highlightbackground="#242432",
            highlightthickness=1
        )
        self.lbl_tag.pack(side="right")

        # Metric Value
        self.lbl_val = tk.Label(
            self.inner,
            text=initial_val,
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_PRIMARY,
            font=("Segoe UI", 20, "bold")
        )
        self.lbl_val.pack(anchor="w", pady=(4, 2))

        # Subtitle / Trend
        self.lbl_sub = tk.Label(
            self.inner,
            text=subtitle,
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_MUTED,
            font=("Segoe UI", 8)
        )
        self.lbl_sub.pack(anchor="w")

        # Tactile subtle hover effect
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        for child in [self.inner, top_row, self.lbl_title, self.lbl_tag, self.lbl_val, self.lbl_sub]:
            child.bind("<Enter>", self._on_enter)
            child.bind("<Leave>", self._on_leave)

    def _on_enter(self, event=None):
        self.config(highlightbackground="#2E2E3A", highlightthickness=1)
        self.inner.config(bg="#15151C")
        self.lbl_val.config(bg="#15151C")
        self.lbl_title.config(bg="#15151C")
        self.lbl_sub.config(bg="#15151C")

    def _on_leave(self, event=None):
        self.config(highlightbackground=config.COLOR_CARD_BORDER, highlightthickness=1)
        self.inner.config(bg=config.COLOR_CARD_BG)
        self.lbl_val.config(bg=config.COLOR_CARD_BG)
        self.lbl_title.config(bg=config.COLOR_CARD_BG)
        self.lbl_sub.config(bg=config.COLOR_CARD_BG)

    def update_value(self, new_val: str, new_sub: str = None):
        self.lbl_val.config(text=new_val)
        if new_sub:
            self.lbl_sub.config(text=new_sub)


class AuditAppLiveEngineChip(tk.Frame):
    """
    AuditApp-inspired Live Risk Engine Floating Status Badge.
    Features dual-avatar indicators (✓ in emerald and ● in electric indigo),
    crisp 'Live Risk Engine' branding, and an animated breathing radar beacon.
    """
    def __init__(self, parent, **kwargs):
        super().__init__(
            parent,
            bg="#0B0B14",
            highlightbackground="#1E1E2E",
            highlightthickness=1,
            padx=10,
            pady=4,
            **kwargs
        )
        self._pulse_alpha = 0.0
        self._pulse_timer = None

        # Left: Dual-avatar circle container
        avatar_frame = tk.Frame(self, bg="#0B0B14")
        avatar_frame.pack(side="left", padx=(0, 8))

        # Checkmark pill
        lbl_check = tk.Label(
            avatar_frame, text="✓", bg="#064E3B", fg="#10B981",
            font=("Segoe UI", 8, "bold"), width=2, height=1
        )
        lbl_check.pack(side="left", padx=(0, 2))

        # Indigo dot pill
        lbl_dot = tk.Label(
            avatar_frame, text="●", bg="#312E81", fg="#6366F1",
            font=("Segoe UI", 8, "bold"), width=2, height=1
        )
        lbl_dot.pack(side="left")

        # Right: Labels
        text_frame = tk.Frame(self, bg="#0B0B14")
        text_frame.pack(side="left")

        self.lbl_title = tk.Label(
            text_frame,
            text="Live Risk Engine",
            bg="#0B0B14",
            fg="#FFFFFF",
            font=("Segoe UI", 8, "bold")
        )
        self.lbl_title.pack(anchor="w")

        self.lbl_status = tk.Label(
            text_frame,
            text="● READY TO SCAN",
            bg="#0B0B14",
            fg="#10B981",
            font=("Segoe UI", 7, "bold")
        )
        self.lbl_status.pack(anchor="w")

        self.bind("<Destroy>", self._on_destroy)
        self._tick_pulse()

    def _tick_pulse(self):
        if not self.winfo_exists():
            return
        self._pulse_alpha = (self._pulse_alpha + 0.12) % (2 * math.pi)
        glow_val = 0.5 + 0.5 * math.sin(self._pulse_alpha)
        if glow_val > 0.6:
            self.lbl_status.config(fg="#34D399")
        else:
            self.lbl_status.config(fg="#059669")
        self._pulse_timer = self.after(50, self._tick_pulse)

    def _on_destroy(self, event=None):
        if self._pulse_timer:
            try:
                self.after_cancel(self._pulse_timer)
            except Exception:
                pass
            self._pulse_timer = None


class FrameworksRibbon(tk.Frame):
    """
    AuditApp-inspired Horizontal Regulatory Standards Ribbon.
    Displays interactive pill capsules for ISO 27001, SOC 2 Type II, HIPAA,
    NIST CSF, GDPR, PCI DSS with active filtering and smooth hover highlights.
    """
    def __init__(self, parent, on_select: Callable[[str], None] = None, **kwargs):
        super().__init__(parent, bg=config.COLOR_BG_DARK, **kwargs)
        self.on_select = on_select
        self.active_framework = "ALL"
        self.pills = {}

        container = tk.Frame(self, bg=config.COLOR_BG_DARK)
        container.pack(fill="x", padx=2, pady=4)

        lbl_lead = tk.Label(
            container,
            text="COMPLIANCE STANDARDS:",
            bg=config.COLOR_BG_DARK,
            fg=config.COLOR_TEXT_MUTED,
            font=("Inter", 8, "bold")
        )
        lbl_lead.pack(side="left", padx=(0, 8))

        frameworks = [
            ("ALL", "ALL FRAMEWORKS"),
            ("ISO27001", "ISO 27001"),
            ("SOC2", "SOC 2 Type II"),
            ("HIPAA", "HIPAA"),
            ("NIST", "NIST CSF"),
            ("GDPR", "GDPR"),
            ("PCIDSS", "PCI DSS")
        ]

        for code, label in frameworks:
            p = tk.Label(
                container,
                text=label,
                bg=config.COLOR_SURFACE_ELEVATED if code == "ALL" else config.COLOR_CARD_BG,
                fg=config.COLOR_TEXT_PRIMARY if code == "ALL" else config.COLOR_TEXT_MUTED,
                highlightbackground=config.COLOR_ACCENT if code == "ALL" else config.COLOR_BORDER_HAIRLINE,
                highlightthickness=1,
                font=("Inter", 8, "bold"),
                padx=8,
                pady=3,
                cursor=config.CURSOR_POINTER
            )
            p.pack(side="left", padx=2)
            p.bind("<Button-1>", lambda e, c=code: self._select_framework(c))
            p.bind("<Enter>", lambda e, c=code: self._on_hover(c, True))
            p.bind("<Leave>", lambda e, c=code: self._on_hover(c, False))
            self.pills[code] = p

    def _on_hover(self, code: str, is_enter: bool):
        if code == self.active_framework:
            return
        p = self.pills.get(code)
        if p:
            if is_enter:
                p.config(bg=config.COLOR_SURFACE_HOVER, fg=config.COLOR_TEXT_PRIMARY)
            else:
                p.config(bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_MUTED)

    def _select_framework(self, code: str):
        self.active_framework = code
        for c, p in self.pills.items():
            if c == code:
                p.config(bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_PRIMARY, highlightbackground=config.COLOR_ACCENT)
            else:
                p.config(bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_MUTED, highlightbackground=config.COLOR_BORDER_HAIRLINE)
        if self.on_select:
            self.on_select(code)

    def select(self, code: str):
        """Programmatically select a framework code (e.g. 'ALL', 'ISO27001', 'SOC2')."""
        if code in self.pills:
            self._select_framework(code)
        else:
            for c in self.pills:
                if c in code.upper() or code.upper() in c:
                    self._select_framework(c)
                    return
            self._select_framework("ALL")


class EnterpriseGradeCard(tk.Frame):
    """
    Mathematical Enterprise Readiness Grade Card (A+ down to F).
    Evaluates system compliance against strict enterprise regulatory thresholds.
    """
    def __init__(self, parent, **kwargs):
        super().__init__(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightbackground=config.COLOR_BORDER_HAIRLINE,
            highlightthickness=1,
            **kwargs
        )
        inner = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=14, pady=10)
        inner.pack(fill="both", expand=True)

        top_row = tk.Frame(inner, bg=config.COLOR_CARD_BG)
        top_row.pack(fill="x")

        tk.Label(
            top_row, text="ENTERPRISE GRADING",
            bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8, "bold")
        ).pack(side="left")

        self.lbl_framework_count = tk.Label(
            top_row, text="7/7 FRAMEWORKS",
            bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_SECONDARY, font=("Consolas", 8, "bold"),
            highlightbackground=config.COLOR_BORDER_HAIRLINE, highlightthickness=1, padx=4, pady=1
        )
        self.lbl_framework_count.pack(side="right")

        content_row = tk.Frame(inner, bg=config.COLOR_CARD_BG)
        content_row.pack(fill="x", pady=(8, 2))

        # Grade Badge Box
        self.badge_box = tk.Frame(
            content_row, bg=config.COLOR_SURFACE_ELEVATED, highlightbackground=config.COLOR_BORDER_HAIRLINE, highlightthickness=1, padx=8, pady=2
        )
        self.badge_box.pack(side="left", padx=(0, 10))

        self.lbl_grade = tk.Label(
            self.badge_box, text="GRADE A", bg=config.COLOR_SURFACE_ELEVATED, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 15, "bold")
        )
        self.lbl_grade.pack()
        self.current_grade = "GRADE A"

        # Grade details
        detail_box = tk.Frame(content_row, bg=config.COLOR_CARD_BG)
        detail_box.pack(side="left")

        self.lbl_readiness = tk.Label(
            detail_box, text="Enterprise Ready", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 10, "bold")
        )
        self.lbl_readiness.pack(anchor="w")

        self.lbl_grade_sub = tk.Label(
            detail_box, text="Strict readiness verified", bg=config.COLOR_CARD_BG, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8)
        )
        self.lbl_grade_sub.pack(anchor="w")

    def update_grade(self, compliance_pct: float, overdue_count: int):
        if compliance_pct >= 95.0 and overdue_count == 0:
            grade = "GRADE A+"
            fg_color = "#34D399"
            bg_color = "#064E3B"
            readiness = "Pristine Audit State"
            sub = "Zero overdue findings across nodes"
        elif compliance_pct >= 85.0 and overdue_count == 0:
            grade = "GRADE A"
            fg_color = config.COLOR_TEXT_PRIMARY
            bg_color = config.COLOR_SURFACE_ELEVATED
            readiness = "Enterprise Ready"
            sub = "Compliant with SOC2 & ISO 27001"
        elif compliance_pct >= 70.0:
            grade = "GRADE B"
            fg_color = config.COLOR_SEV_MEDIUM
            bg_color = "#1E293B"
            readiness = "Minor Policy Gaps"
            sub = f"{overdue_count} overdue finding(s) require action"
        elif compliance_pct >= 50.0:
            grade = "GRADE C"
            fg_color = config.COLOR_SEV_HIGH
            bg_color = "#3D2B14"
            readiness = "Elevated Risk"
            sub = f"{overdue_count} critical SLA breaches active"
        else:
            grade = "GRADE F"
            fg_color = config.COLOR_SEV_CRITICAL
            bg_color = "#3B1219"
            readiness = "Severe Audit Failure"
            sub = f"Unmitigated high-risk vulnerabilities"

        self.current_grade = grade
        self.lbl_grade.config(text=grade, fg=fg_color, bg=bg_color)
        self.badge_box.config(bg=bg_color, highlightbackground=fg_color)
        self.lbl_readiness.config(text=readiness)
        self.lbl_grade_sub.config(text=sub)

