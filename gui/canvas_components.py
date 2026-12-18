"""
Custom Interactive Canvas UI Engine
SecPatch Sentinel — Modern Glassmorphism Edition
Features ModernGlassTable with hoverable row cards, floating 6px scrollbar,
and InteractiveDetailDrawer with 1-click remediation actions.
"""
import sys
import math
import tkinter as tk
from tkinter import ttk, messagebox
from typing import List, Dict, Any, Callable, Optional, Tuple
import config

class ModernGlassTable(tk.Canvas):
    """
    High-Performance Canvas-Rendered Data Grid with Frosted Glass Row Cards,
    Interactive Hover Illumination, Rounded Status Pills, and Floating Capsule Scrollbar.
    """
    def __init__(
        self,
        parent,
        columns: List[Tuple[str, str, int, str]],  # (col_id, header_title, width, anchor)
        badge_columns: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None,
        on_select: Optional[Callable[[Dict[str, Any]], None]] = None,
        height: int = 240,
        **kwargs
    ):
        super().__init__(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightthickness=0,
            height=height,
            cursor=config.CURSOR_DEFAULT,
            **kwargs
        )
        self.columns = columns
        self.badge_columns = badge_columns or {}
        self.on_select = on_select

        self.rows: List[Dict[str, Any]] = []
        self.selected_index: Optional[int] = None
        self.hover_index: Optional[int] = None

        self.row_height = 36
        self.header_height = 32
        self.scroll_y = 0
        self.max_scroll_y = 0
        self.target_scroll_y = 0.0
        self.current_scroll_y = 0.0

        # Horizontal Scroll & Drag-Panning State
        self.scroll_x = 0
        self.max_scroll_x = 0
        self.target_scroll_x = 0.0
        self.current_scroll_x = 0.0
        self.total_content_width = 0

        # AuditApp Kinetic Inertia Smooth Scroll State
        self._scroll_animating = False
        self._anim_timer_id = None

        # Vertical Scrollbar state
        self.scrollbar_width = 8
        self.scrollbar_dragging = False
        self.scrollbar_hover = False
        self.drag_start_y = 0
        self.drag_start_scroll = 0

        # Horizontal Scrollbar state
        self.h_scrollbar_height = 8
        self.h_scrollbar_dragging = False
        self.h_scrollbar_hover = False
        self.h_drag_start_x = 0
        self.h_drag_start_scroll = 0

        # Direct Pointer Drag-Panning state
        self.is_panning = False
        self.drag_start_x = 0
        self.drag_start_y = 0
        self.drag_start_scroll_x = 0
        self.drag_start_scroll_y = 0
        self.potential_click_y = 0

        # Event bindings
        self.bind("<Configure>", self._on_configure)
        self.bind("<Motion>", self._on_mouse_move)
        self.bind("<Leave>", self._on_mouse_leave)
        self.bind("<Button-1>", self._on_mouse_click)
        self.bind("<B1-Motion>", self._on_mouse_drag)
        self.bind("<ButtonRelease-1>", self._on_mouse_release)
        self.bind("<Destroy>", self._on_destroy)

        # Mouse wheel bindings (macOS & Windows/Linux)
        self.bind_all("<MouseWheel>", self._on_mouse_wheel, add="+")
        self.bind_all("<Shift-MouseWheel>", self._on_shift_mouse_wheel, add="+")
        for seq, fn in [
            ("<Button-4>", self._on_mouse_wheel),
            ("<Button-5>", self._on_mouse_wheel),
            ("<Button-6>", lambda e: self._on_h_wheel(-45)),
            ("<Button-7>", lambda e: self._on_h_wheel(45))
        ]:
            try:
                self.bind_all(seq, fn, add="+")
            except Exception:
                pass

    def _on_destroy(self, event=None):
        if self._anim_timer_id:
            try:
                self.after_cancel(self._anim_timer_id)
            except Exception:
                pass
            self._anim_timer_id = None

    def set_data(self, rows: List[Dict[str, Any]], preserve_key: Optional[Tuple[str, Any]] = None):
        """Sets data rows and updates layout, preserving active selection if matching key."""
        old_selected_item = None
        if self.selected_index is not None and 0 <= self.selected_index < len(self.rows):
            old_selected_item = self.rows[self.selected_index]

        self.rows = rows
        self._update_scroll_limits()

        # Restore selection
        self.selected_index = None
        if preserve_key and preserve_key[0] and preserve_key[1] is not None:
            k, v = preserve_key
            for i, r in enumerate(self.rows):
                if r.get(k) == v:
                    self.selected_index = i
                    break
        elif old_selected_item:
            # Fallback match by first column
            first_col = self.columns[0][0]
            target_val = old_selected_item.get(first_col)
            for i, r in enumerate(self.rows):
                if r.get(first_col) == target_val:
                    self.selected_index = i
                    break

        self.redraw()

    def get_selected_item(self) -> Optional[Dict[str, Any]]:
        if self.selected_index is not None and 0 <= self.selected_index < len(self.rows):
            return self.rows[self.selected_index]
        return None

    def _update_scroll_limits(self):
        w = max(1, self.winfo_width())
        h = max(1, self.winfo_height())

        # 1. Horizontal bounds
        self.total_content_width = sum(col_width for _, _, col_width, _ in self.columns) + 28
        visible_width = max(1, w - (self.scrollbar_width + 8 if self.max_scroll_y > 0 else 0))
        self.max_scroll_x = max(0, self.total_content_width - visible_width)
        self.target_scroll_x = max(0.0, min(self.target_scroll_x, float(self.max_scroll_x)))
        self.current_scroll_x = max(0.0, min(self.current_scroll_x, float(self.max_scroll_x)))
        self.scroll_x = int(round(self.current_scroll_x))

        # 2. Vertical bounds
        total_content_height = len(self.rows) * self.row_height
        visible_height = max(1, h - self.header_height - (self.h_scrollbar_height + 4 if self.max_scroll_x > 0 else 0))
        self.max_scroll_y = max(0, total_content_height - visible_height)
        self.target_scroll_y = max(0.0, min(self.target_scroll_y, float(self.max_scroll_y)))
        self.current_scroll_y = max(0.0, min(self.current_scroll_y, float(self.max_scroll_y)))
        self.scroll_y = int(round(self.current_scroll_y))

    def _on_configure(self, event):
        self._update_scroll_limits()
        self.redraw()

    def _on_mouse_wheel(self, event):
        if not self.winfo_ismapped() or not self.rows:
            return

        # Check if cursor is over this canvas
        x, y = self.winfo_pointerxy()
        widget_under_cursor = self.winfo_containing(x, y)
        if widget_under_cursor != self:
            return

        delta = 0
        if hasattr(event, "delta") and event.delta != 0:
            if sys.platform == "darwin":
                delta = -int(event.delta * 20)
            else:
                delta = -int(event.delta * 0.4)
        elif getattr(event, "num", None) == 4:
            delta = -45
        elif getattr(event, "num", None) == 5:
            delta = 45

        # If Shift key is held down, route to horizontal scroll
        is_shift = bool(getattr(event, "state", 0) & 0x0001)
        if is_shift and self.max_scroll_x > 0:
            self.target_scroll_x = max(0.0, min(self.target_scroll_x + delta, float(self.max_scroll_x)))
            self._start_smooth_scroll()
        elif self.max_scroll_y > 0:
            self.target_scroll_y = max(0.0, min(self.target_scroll_y + delta, float(self.max_scroll_y)))
            self._start_smooth_scroll()

    def _on_shift_mouse_wheel(self, event):
        if not self.winfo_ismapped() or self.max_scroll_x <= 0:
            return
        x, y = self.winfo_pointerxy()
        if self.winfo_containing(x, y) != self:
            return
        delta = 0
        if hasattr(event, "delta") and event.delta != 0:
            if sys.platform == "darwin":
                delta = -int(event.delta * 20)
            else:
                delta = -int(event.delta * 0.4)
        self.target_scroll_x = max(0.0, min(self.target_scroll_x + delta, float(self.max_scroll_x)))
        self._start_smooth_scroll()

    def _on_h_wheel(self, delta):
        if not self.winfo_ismapped() or self.max_scroll_x <= 0:
            return
        self.target_scroll_x = max(0.0, min(self.target_scroll_x + delta, float(self.max_scroll_x)))
        self._start_smooth_scroll()

    def _start_smooth_scroll(self):
        if not self._scroll_animating:
            self._scroll_animating = True
            self._tick_smooth_scroll()

    def _tick_smooth_scroll(self):
        if not self.winfo_exists():
            self._scroll_animating = False
            return

        diff_y = self.target_scroll_y - self.current_scroll_y
        diff_x = self.target_scroll_x - self.current_scroll_x
        anim_needed = False

        if abs(diff_y) > 0.4:
            self.current_scroll_y += diff_y * 0.25
            self.scroll_y = int(round(self.current_scroll_y))
            anim_needed = True
        else:
            self.current_scroll_y = self.target_scroll_y
            self.scroll_y = int(round(self.target_scroll_y))

        if abs(diff_x) > 0.4:
            self.current_scroll_x += diff_x * 0.25
            self.scroll_x = int(round(self.current_scroll_x))
            anim_needed = True
        else:
            self.current_scroll_x = self.target_scroll_x
            self.scroll_x = int(round(self.target_scroll_x))

        self.redraw()

        if anim_needed:
            self._anim_timer_id = self.after(16, self._tick_smooth_scroll)
        else:
            self._scroll_animating = False
            self._anim_timer_id = None

    def _on_mouse_move(self, event):
        w = self.winfo_width()
        h = self.winfo_height()

        # Check horizontal scrollbar hover
        if event.y >= h - self.h_scrollbar_height - 6 and self.max_scroll_x > 0:
            if not self.h_scrollbar_hover:
                self.h_scrollbar_hover = True
                self.config(cursor=config.CURSOR_POINTER)
                self.redraw()
            return
        elif self.h_scrollbar_hover:
            self.h_scrollbar_hover = False
            self.config(cursor=config.CURSOR_DEFAULT)
            self.redraw()

        # Check vertical scrollbar hover
        if event.x >= w - self.scrollbar_width - 8 and self.max_scroll_y > 0:
            if not self.scrollbar_hover:
                self.scrollbar_hover = True
                self.config(cursor=config.CURSOR_POINTER)
                self.redraw()
            return
        elif self.scrollbar_hover:
            self.scrollbar_hover = False
            self.config(cursor=config.CURSOR_DEFAULT)
            self.redraw()

        # Check row hover
        if event.y < self.header_height:
            new_hover = None
        else:
            rel_y = event.y - self.header_height + self.scroll_y
            idx = int(rel_y // self.row_height)
            new_hover = idx if 0 <= idx < len(self.rows) else None

        if new_hover != self.hover_index:
            self.hover_index = new_hover
            self.config(cursor=config.CURSOR_POINTER if new_hover is not None else config.CURSOR_DEFAULT)
            self.redraw()

    def _on_mouse_leave(self, event):
        if self.hover_index is not None or self.scrollbar_hover or self.h_scrollbar_hover:
            self.hover_index = None
            self.scrollbar_hover = False
            self.h_scrollbar_hover = False
            self.config(cursor=config.CURSOR_DEFAULT)
            self.redraw()

    def _on_mouse_click(self, event):
        w = self.winfo_width()
        h = self.winfo_height()

        # 1. Check horizontal scrollbar click
        if event.y >= h - self.h_scrollbar_height - 6 and self.max_scroll_x > 0:
            self.h_scrollbar_dragging = True
            self.h_drag_start_x = event.x
            self.h_drag_start_scroll = self.scroll_x
            return

        # 2. Check vertical scrollbar click
        if event.x >= w - self.scrollbar_width - 8 and self.max_scroll_y > 0:
            self.scrollbar_dragging = True
            self.drag_start_y = event.y
            self.drag_start_scroll = self.scroll_y
            return

        # 3. Direct table drag/pan preparation
        self.drag_start_x = event.x
        self.drag_start_y = event.y
        self.drag_start_scroll_x = self.scroll_x
        self.drag_start_scroll_y = self.scroll_y
        self.is_panning = False
        self.potential_click_y = event.y

    def _on_mouse_drag(self, event):
        w = self.winfo_width()
        h = self.winfo_height()

        # Horizontal scrollbar drag
        if self.h_scrollbar_dragging and self.max_scroll_x > 0:
            visible_w = max(1, w - (self.scrollbar_width + 8 if self.max_scroll_y > 0 else 0))
            thumb_w = max(36, int((visible_w / self.total_content_width) * visible_w))
            thumb_range = max(1, visible_w - thumb_w)
            ratio = float(self.max_scroll_x) / float(thumb_range)
            dx = event.x - self.h_drag_start_x
            new_scroll = max(0.0, min(self.h_drag_start_scroll + dx * ratio, float(self.max_scroll_x)))
            self.target_scroll_x = new_scroll
            self.current_scroll_x = new_scroll
            self.scroll_x = int(round(new_scroll))
            self.redraw()
            return

        # Vertical scrollbar drag
        if self.scrollbar_dragging and self.max_scroll_y > 0:
            visible_h = max(1, h - self.header_height - (self.h_scrollbar_height if self.max_scroll_x > 0 else 0))
            total_h = len(self.rows) * self.row_height
            thumb_h = max(24, int((visible_h / total_h) * visible_h))
            thumb_range = max(1, visible_h - thumb_h)
            ratio = float(self.max_scroll_y) / float(thumb_range)
            dy = event.y - self.drag_start_y
            new_scroll = max(0.0, min(self.drag_start_scroll + dy * ratio, float(self.max_scroll_y)))
            self.target_scroll_y = new_scroll
            self.current_scroll_y = new_scroll
            self.scroll_y = int(round(new_scroll))
            self.redraw()
            return

        # Direct pointer drag/panning across the table
        dx = event.x - self.drag_start_x
        dy = event.y - self.drag_start_y
        if abs(dx) > 3 or abs(dy) > 3:
            self.is_panning = True
            if self.max_scroll_x > 0:
                # Dragging left (dx < 0) pulls right columns into view (scroll_x increases)
                new_scroll_x = max(0.0, min(float(self.max_scroll_x), self.drag_start_scroll_x - dx))
                self.target_scroll_x = new_scroll_x
                self.current_scroll_x = new_scroll_x
                self.scroll_x = int(round(new_scroll_x))

            if self.max_scroll_y > 0:
                new_scroll_y = max(0.0, min(float(self.max_scroll_y), self.drag_start_scroll_y - dy))
                self.target_scroll_y = new_scroll_y
                self.current_scroll_y = new_scroll_y
                self.scroll_y = int(round(new_scroll_y))

            self.config(cursor="sb_h_double_arrow" if abs(dx) > abs(dy) else "fleur")
            self.redraw()

    def _on_mouse_release(self, event):
        self.scrollbar_dragging = False
        self.h_scrollbar_dragging = False

        if not self.is_panning and hasattr(self, "potential_click_y"):
            if self.potential_click_y >= self.header_height:
                rel_y = self.potential_click_y - self.header_height + self.scroll_y
                idx = int(rel_y // self.row_height)
                if 0 <= idx < len(self.rows):
                    self.selected_index = idx
                    self.redraw()
                    if self.on_select:
                        self.on_select(self.rows[idx])

        self.is_panning = False
        self.config(cursor=config.CURSOR_DEFAULT)

    def redraw(self):
        self.delete("all")
        w = self.winfo_width()
        h = self.winfo_height()
        if w <= 1 or h <= 1:
            return

        # 1. Render Table Rows (Flat rows with 1px hairline dividers)
        start_y = self.header_height - self.scroll_y
        for i, row in enumerate(self.rows):
            ry = start_y + i * self.row_height
            # Skip if row is out of visible viewport
            if ry + self.row_height < self.header_height or ry > h:
                continue

            is_selected = (i == self.selected_index)
            is_hover = (i == self.hover_index and not is_selected)

            # Flat background tint only — no glow, no shadow, no lift
            if is_selected:
                row_bg = "#1A1A22"
            elif is_hover:
                row_bg = config.COLOR_HOVER_TINT
            else:
                row_bg = config.COLOR_CARD_BG

            # Row background rect
            rw = max(w, self.total_content_width)
            self.create_rectangle(0, ry, rw, ry + self.row_height, fill=row_bg, outline="")

            # Active item indicator: Thin 2px accent bar on left edge (Single #7C8CFF accent)
            if is_selected:
                self.create_rectangle(0, ry, 2, ry + self.row_height, fill=config.COLOR_ACCENT, outline="")

            # 1px hairline bottom divider between rows
            self.create_line(0, ry + self.row_height, rw, ry + self.row_height, fill=config.COLOR_DIVIDER, width=1)

            # Draw Row Cells
            col_x = 14 - self.scroll_x
            for col_id, _, col_width, anchor in self.columns:
                cell_val = str(row.get(col_id, ""))
                cell_y = ry + self.row_height / 2

                # Check if cell should render as a flat pill badge
                badge_style = self._get_badge_style(col_id, cell_val)
                if badge_style:
                    badge_bg, badge_fg, badge_text = badge_style
                    bw = max(42, len(badge_text) * 6.2 + 12)
                    bh = 18
                    bx = col_x if anchor == "w" else max(col_x, col_x + (col_width - bw) / 2)
                    self._draw_rounded_rect(
                        bx, cell_y - bh/2, bx + bw, cell_y + bh/2,
                        radius=3, fill=badge_bg, outline=badge_fg, width=1
                    )
                    self.create_text(
                        bx + bw/2, cell_y,
                        text=badge_text,
                        fill=badge_fg,
                        font=("Inter", 7, "bold")
                    )
                else:
                    # Regular text with tabular number support
                    txt_color = config.COLOR_TEXT_PRIMARY if is_selected else (
                        "#FFFFFF" if is_hover else config.COLOR_TEXT_MUTED
                    )
                    font_name = "Consolas" if col_id in ("score", "id", "cve_id", "cvss", "ip_address", "created", "completed") else "Inter"
                    font_weight = "bold" if col_id in ("score", "id", "cve_id", "hostname") else "normal"
                    
                    max_chars = max(4, int((col_width - 8) / 6.8))
                    display_text = cell_val
                    if len(cell_val) > max_chars:
                        display_text = cell_val[:max_chars - 1] + "…"

                    self.create_text(
                        col_x if anchor == "w" else col_x + col_width / 2,
                        cell_y,
                        text=display_text,
                        anchor=anchor,
                        fill=txt_color,
                        font=(font_name, 9, font_weight)
                    )

                col_x += col_width

        # 2. Render Sticky Flat Header Bar
        self.create_rectangle(0, 0, w, self.header_height, fill=config.COLOR_CARD_BG, outline="")
        self.create_line(0, self.header_height, w, self.header_height, fill=config.COLOR_CARD_BORDER, width=1)

        head_x = 14 - self.scroll_x
        for _, title, col_width, anchor in self.columns:
            self.create_text(
                head_x if anchor == "w" else head_x + col_width / 2,
                self.header_height / 2,
                text=title.upper(),
                anchor=anchor,
                fill=config.COLOR_TEXT_DARK,
                font=("Inter", 8, "bold")
            )
            head_x += col_width

        # 3. Render Flat Vertical Capsule Scrollbar (subtle, no glow)
        if self.max_scroll_y > 0:
            visible_h = max(1, h - self.header_height - (self.h_scrollbar_height if self.max_scroll_x > 0 else 0))
            total_h = len(self.rows) * self.row_height
            thumb_h = max(24, int((visible_h / total_h) * visible_h))
            thumb_y = self.header_height + int((self.scroll_y / self.max_scroll_y) * (visible_h - thumb_h))

            sb_x = w - self.scrollbar_width - 2
            thumb_color = "#3F3F46" if (self.scrollbar_hover or self.scrollbar_dragging) else "#27272A"

            self._draw_rounded_rect(
                sb_x, thumb_y, sb_x + self.scrollbar_width, thumb_y + thumb_h,
                radius=3, fill=thumb_color, outline=""
            )

        # 4. Render Flat Horizontal Capsule Scrollbar (subtle, no glow)
        if self.max_scroll_x > 0:
            visible_w = max(1, w - (self.scrollbar_width + 8 if self.max_scroll_y > 0 else 0))
            thumb_w = max(36, int((visible_w / self.total_content_width) * visible_w))
            thumb_x = int((self.scroll_x / self.max_scroll_x) * (visible_w - thumb_w))

            sb_y = h - self.h_scrollbar_height - 2
            thumb_color = "#3F3F46" if (self.h_scrollbar_hover or self.h_scrollbar_dragging) else "#27272A"

            self._draw_rounded_rect(
                thumb_x, sb_y, thumb_x + thumb_w, sb_y + self.h_scrollbar_height,
                radius=3, fill=thumb_color, outline=""
            )

    def _get_badge_style(self, col_id: str, val: str) -> Optional[Tuple[str, str, str]]:
        """Maps cell statuses to strictly semantic flat colors (Red=Critical, Amber=High, Blue=Medium, Gray=Low)."""
        val_upper = val.upper().strip()
        for prefix in ["⚡", "✅", "⏸️", "🔴", "🟡", "ℹ️", "🟢", "🔄", "⚠️", "🚨", "🌐", "●", "■", "⏳", "🛡️"]:
            val_upper = val_upper.replace(prefix, "").strip()

        if "CRITICAL" in val_upper:
            return ("#2D1214", config.COLOR_SEV_CRITICAL, "CRITICAL")
        elif "HIGH" in val_upper:
            return ("#2D1E0A", config.COLOR_SEV_HIGH, "HIGH")
        elif "MEDIUM" in val_upper:
            return ("#0F1D33", config.COLOR_SEV_MEDIUM, "MEDIUM")
        elif "LOW" in val_upper:
            return ("#18181B", config.COLOR_SEV_LOW, "LOW")
        elif val_upper in ("COMPLETED", "VERIFIED"):
            return ("#062A1F", "#10B981", "COMPLETED")
        elif val_upper in ("RUNNING", "ACTIVE", "IN_PROGRESS"):
            return ("#171B38", config.COLOR_ACCENT, "RUNNING")
        elif "PAUSED" in val_upper:
            return ("#2D1E0A", config.COLOR_SEV_HIGH, "PAUSED")
        elif "CANCELLED" in val_upper or "FAILED" in val_upper:
            return ("#2D1214", config.COLOR_SEV_CRITICAL, "FAILED" if "FAILED" in val_upper else "CANCELLED")
        elif "REBOOT" in val_upper:
            return ("#2D1E0A", config.COLOR_SEV_HIGH, "REBOOT REQ")
        elif "COMPLIANT" in val_upper and "NON" not in val_upper:
            return ("#062A1F", "#10B981", "COMPLIANT")
        elif "NON-COMPLIANT" in val_upper or "BREACH" in val_upper or "OVERDUE" in val_upper:
            return ("#2D1214", config.COLOR_SEV_CRITICAL, "OVERDUE" if "OVERDUE" in val_upper else "NON-COMPLIANT")
        elif "WAIVER" in val_upper or "EXEMPT" in val_upper:
            return ("#18181B", config.COLOR_TEXT_MUTED, "WAIVER")
        elif "APPROVED" in val_upper:
            return ("#062A1F", "#10B981", "APPROVED")
        elif "PENDING" in val_upper:
            return ("#2D1E0A", config.COLOR_SEV_HIGH, "PENDING")
        elif "ISOLATED" in val_upper:
            return ("#2D1214", config.COLOR_SEV_CRITICAL, "ISOLATED")
        elif "CONNECTED" in val_upper or "NORMAL" in val_upper:
            return ("#062A1F", "#10B981", "CONNECTED")
        return None

    def _draw_rounded_rect(self, x1, y1, x2, y2, radius=4, fill="", outline="", width=1):
        """Draws a flat rounded rectangle on canvas."""
        points = [
            x1 + radius, y1,
            x2 - radius, y1,
            x2, y1,
            x2, y1 + radius,
            x2, y2 - radius,
            x2, y2,
            x2 - radius, y2,
            x1 + radius, y2,
            x1, y2,
            x1, y2 - radius,
            x1, y1 + radius,
            x1, y1
        ]
        return self.create_polygon(points, fill=fill, outline=outline, width=width, smooth=True)


class InteractiveDetailDrawer(tk.Frame):
    """
    Slide-Out Telemetry & Action Drawer.
    Opens when any finding or host is selected, revealing deep telemetry,
    CVE vulnerability breakdown, and 1-click contextual remediation triggers.
    """
    def __init__(self, parent, on_remediate: Callable, on_isolate: Callable, on_close: Callable):
        super().__init__(
            parent,
            bg=config.COLOR_CARD_BG,
            highlightbackground=config.COLOR_CARD_BORDER,
            highlightthickness=1,
            width=360,
            cursor=config.CURSOR_DEFAULT
        )
        self.pack_propagate(False)
        self.grid_propagate(False)
        self.on_remediate = on_remediate
        self.on_isolate = on_isolate
        self.on_close = on_close
        self.current_data: Optional[Dict[str, Any]] = None

        self._build_header()
        self._build_content()
        self._build_action_footer()

    def _build_header(self):
        h = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=16, pady=12)
        h.pack(fill="x")

        self.lbl_drawer_title = tk.Label(
            h,
            text="TELEMETRY INSPECTION",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_PRIMARY,
            font=("Inter", 9, "bold")
        )
        self.lbl_drawer_title.pack(side="left")

        btn_close = tk.Label(
            h,
            text="✕",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_MUTED,
            font=("Inter", 9, "bold"),
            cursor=config.CURSOR_POINTER
        )
        btn_close.pack(side="right")
        btn_close.bind("<Button-1>", lambda e: self.on_close())
        btn_close.bind("<Enter>", lambda e: btn_close.config(fg="#FFFFFF"))
        btn_close.bind("<Leave>", lambda e: btn_close.config(fg=config.COLOR_TEXT_MUTED))

        sep = tk.Frame(self, bg=config.COLOR_DIVIDER, height=1)
        sep.pack(fill="x")

    def _build_content(self):
        self.body = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=16, pady=12)
        self.body.pack(fill="both", expand=True)

        # 1. Host Identity Card
        self.host_card = tk.Frame(self.body, bg=config.COLOR_CARD_SURFACE, highlightbackground=config.COLOR_CARD_BORDER, highlightthickness=1, padx=12, pady=10)
        self.host_card.pack(fill="x", pady=(0, 10))

        tk.Label(self.host_card, text="TARGET ENDPOINT NODE", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_DARK, font=("Inter", 8, "bold")).pack(anchor="w")
        self.lbl_host_name = tk.Label(self.host_card, text="dc-srv-01.corp", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_PRIMARY, font=("Inter", 11, "bold"))
        self.lbl_host_name.pack(anchor="w", pady=(2, 2))
        self.lbl_host_meta = tk.Label(self.host_card, text="Tier 1 Mission Critical", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_MUTED, font=("Inter", 8))
        self.lbl_host_meta.pack(anchor="w")

        # 2. Vulnerability / Finding Card
        self.cve_card = tk.Frame(self.body, bg=config.COLOR_CARD_SURFACE, highlightbackground=config.COLOR_CARD_BORDER, highlightthickness=1, padx=12, pady=10)
        self.cve_card.pack(fill="x", pady=(0, 10))

        tk.Label(self.cve_card, text="SECURITY ADVISORY DETAILS", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_DARK, font=("Inter", 8, "bold")).pack(anchor="w")
        self.lbl_cve_id = tk.Label(self.cve_card, text="CVE-2024-21413", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_SEV_CRITICAL, font=("Consolas", 11, "bold"))
        self.lbl_cve_id.pack(anchor="w", pady=(2, 2))
        self.lbl_cve_score = tk.Label(self.cve_card, text="Priority Score: 178.0 • CVSS 9.8", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_PRIMARY, font=("Consolas", 8, "bold"))
        self.lbl_cve_score.pack(anchor="w")

        # 3. SLA & Operational Telemetry Card
        self.ops_card = tk.Frame(self.body, bg=config.COLOR_CARD_SURFACE, highlightbackground=config.COLOR_CARD_BORDER, highlightthickness=1, padx=12, pady=10)
        self.ops_card.pack(fill="x", pady=(0, 10))

        tk.Label(self.ops_card, text="COMPLIANCE & THREAT TELEMETRY", bg=config.COLOR_CARD_SURFACE, fg=config.COLOR_TEXT_DARK, font=("Inter", 8, "bold")).pack(anchor="w")
        self.lbl_ops_details = tk.Label(
            self.ops_card,
            text="Exploit: ACTIVE IN THE WILD\nSLA Status: OVERDUE (BREACHED)\nSLA Deadline: 2026-09-20 00:00\nWaiver Status: NONE",
            bg=config.COLOR_CARD_SURFACE,
            fg=config.COLOR_TEXT_MUTED,
            font=("Consolas", 8),
            justify="left"
        )
        self.lbl_ops_details.pack(anchor="w", pady=(4, 0))

        # Formula hint
        lbl_formula = tk.Label(
            self.body,
            text="Rank: (CVSS×10) + AssetTier + Exploit + SLA - Waiver",
            bg=config.COLOR_CARD_BG,
            fg=config.COLOR_TEXT_DARK,
            font=("Inter", 7)
        )
        lbl_formula.pack(anchor="w", pady=(2, 0))

    def _build_action_footer(self):
        f = tk.Frame(self, bg=config.COLOR_CARD_BG, padx=16, pady=12)
        f.pack(fill="x", side="bottom")

        sep = tk.Frame(self, bg=config.COLOR_DIVIDER, height=1)
        sep.pack(fill="x", side="bottom")

        # 1-Click Action Buttons
        self.btn_remediate = ttk.Button(
            f,
            text="Launch Remediation →",
            style="Accent.TButton",
            cursor=config.CURSOR_POINTER,
            command=self._handle_remediate
        )
        self.btn_remediate.pack(fill="x", pady=(0, 6))

        self.btn_isolate = ttk.Button(
            f,
            text="Simulate Host Isolation",
            style="Secondary.TButton",
            cursor=config.CURSOR_POINTER,
            command=self._handle_isolate
        )
        self.btn_isolate.pack(fill="x")

    def animate_open(self, target_width: int = 360):
        """Smoothly expands drawer with exponential spring easing."""
        self._target_width = target_width
        self._current_width = 80
        self.config(width=self._current_width)
        self._step_drawer_open()

    def _step_drawer_open(self):
        if not self.winfo_exists():
            return
        diff = self._target_width - self._current_width
        if diff > 4:
            self._current_width += max(6, int(diff * 0.38))
            self.config(width=self._current_width)
            self.after(16, self._step_drawer_open)
        else:
            self.config(width=self._target_width)

    def display_finding(self, finding: Dict[str, Any]):
        """Populates the drawer with findings data."""
        self.current_data = finding
        hostname = finding.get("hostname", "Unknown Host")
        cve_id = finding.get("cve_id", "N/A")
        criticality = finding.get("criticality", "General")
        score = finding.get("score", finding.get("priority_score", 0.0))
        severity = finding.get("severity", "N/A")
        exploit = finding.get("exploit", "NONE")
        sla_due = finding.get("sla_due", "N/A")
        overdue = finding.get("overdue", "ON TRACK")
        waiver = finding.get("waiver", "NONE")

        self.lbl_host_name.config(text=hostname)
        self.lbl_host_meta.config(text=f"Asset Criticality: {criticality}")

        self.lbl_cve_id.config(text=cve_id)
        self.lbl_cve_score.config(text=f"Deterministic Score: {float(score):.1f}  •  {severity}")
        self.lbl_ops_details.config(
            text=f"Exploit State: {exploit}\nSLA Deadline: {sla_due}\nSLA Overdue: {overdue}\nRisk Waiver: {waiver}"
        )

    def display_asset(self, asset: Dict[str, Any]):
        """Populates the drawer with endpoint asset telemetry and contextual actions."""
        self.current_data = asset
        hostname = asset.get("hostname", "Unknown Host")
        asset_id = asset.get("id", "N/A")
        group = asset.get("group", "General")
        os_info = asset.get("os", "Unknown OS")
        ip = asset.get("ip", "0.0.0.0")
        region = asset.get("region", "Global")
        owner = asset.get("owner", "IT Operations")
        risk = asset.get("risk", "1.0")
        compliance = asset.get("compliance", "NON-COMPLIANT")
        isolated = asset.get("isolated", "🌐 CONNECTED")
        reboot = asset.get("reboot", "NO")
        scanned = asset.get("scanned", "N/A")

        self.lbl_drawer_title.config(text=f"ENDPOINT NODE: {asset_id}")
        self.lbl_host_name.config(text=hostname)
        self.lbl_host_meta.config(text=f"{group} · {region}")

        is_comp = "COMPLIANT" in str(compliance).upper() and "NON" not in str(compliance).upper()
        comp_col = config.COLOR_SEV_LOW if is_comp else config.COLOR_SEV_CRITICAL
        self.lbl_cve_id.config(text=f"Risk Score: {risk}", fg=comp_col)
        self.lbl_cve_score.config(text=f"Status: {compliance}  •  OS: {os_info}")
        self.lbl_ops_details.config(
            text=f"IP Address: {ip}\nOwner: {owner}\nContainment: {isolated}\nReboot Pending: {reboot}\nLast Telemetry: {scanned}"
        )

        is_iso = "ISOLATED" in str(isolated).upper()
        self.btn_isolate.config(text="Re-connect Host to Network" if is_iso else "Simulate Host Isolation")
        self.btn_remediate.config(text="Launch Remediation Sweep →")

    def _handle_remediate(self):
        if self.current_data and self.on_remediate:
            self.on_remediate(self.current_data)

    def _handle_isolate(self):
        if self.current_data and self.on_isolate:
            self.on_isolate(self.current_data)
