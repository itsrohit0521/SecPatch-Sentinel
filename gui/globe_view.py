"""
Globe View Component: Interactive 3D Earth Visualization & Region Telemetry
SecPatch Sentinel — Modern Minimalist SaaS Edition
High-Performance Architecture (60Hz / 120Hz / 144Hz Smoothness Optimization):
- Variable refresh rate delta-time animation loop (time.perf_counter kinematics)
- Precomputed unit-sphere matrix projection (zero per-vertex trig overhead)
- Continuous polyline coordinate batching with horizon clipping (z = 0)
- Layer-separated rendering: persistent base sphere, rotation-gated vector geometry,
  and micro-second coordinate updates for pulse & markers
- Viscous exponential momentum physics on release (iOS/macOS fluid scrolling feel)
- Popover update throttling & zero layout thrashing during drag interactions
- Keyboard-accessible region inventory list with focus synchronization
"""
import math
import time
import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Optional, Tuple, Callable

from PIL import Image, ImageDraw, ImageTk

import config
from gui.theme import ThemeManager

# Comprehensive vector continent coastlines (lat, lon) in degrees
CONTINENT_POLYLINES = [
    # North America
    [
        (71, -156), (69, -141), (69, -135), (60, -125), (55, -130), (49, -123),
        (38, -123), (34, -119), (28, -114), (23, -110), (19, -104), (16, -97),
        (15, -92), (18, -88), (21, -87), (25, -80), (30, -81), (35, -75),
        (41, -73), (44, -66), (47, -64), (52, -56), (58, -62), (62, -64),
        (66, -86), (69, -96), (71, -120), (71, -156)
    ],
    # Alaska & Aleutian Peninsula
    [
        (65, -168), (60, -165), (56, -158), (55, -162), (59, -150), (60, -140),
        (65, -141), (71, -156), (65, -168)
    ],
    # Central America & Mexico
    [
        (26, -97), (22, -97), (18, -94), (15, -88), (10, -83), (8, -78),
        (8, -82), (12, -87), (15, -93), (21, -105), (26, -97)
    ],
    # South America
    [
        (11, -75), (8, -77), (2, -80), (-5, -81), (-14, -76), (-23, -70),
        (-33, -72), (-43, -74), (-53, -74), (-55, -67), (-49, -67), (-42, -62),
        (-35, -57), (-28, -48), (-22, -41), (-13, -38), (-5, -35), (1, -50),
        (6, -55), (10, -62), (11, -71), (11, -75)
    ],
    # Western Europe & Mediterranean
    [
        (36, -6), (43, -9), (44, -1), (48, -4), (50, 1), (54, 8), (57, 8),
        (58, 12), (63, 10), (71, 28), (68, 40), (64, 40), (59, 30), (54, 20),
        (46, 14), (43, 16), (40, 18), (38, 24), (37, 15), (36, -6)
    ],
    # Scandinavia
    [
        (58, 11), (63, 20), (65, 24), (70, 28), (71, 25), (66, 14), (60, 5),
        (58, 11)
    ],
    # British Isles (Great Britain & Ireland)
    [
        (50, -5), (52, -5), (55, -6), (58, -5), (58, -2), (54, 0), (51, 1),
        (50, -5)
    ],
    [
        (52, -10), (55, -10), (55, -6), (52, -6), (52, -10)
    ],
    # Africa
    [
        (36, -5), (32, 10), (32, 25), (31, 32), (28, 34), (22, 37), (12, 44),
        (12, 51), (4, 48), (-5, 40), (-16, 40), (-28, 32), (-34, 18), (-34, 26),
        (-22, 14), (-15, 12), (-5, 12), (4, 9), (5, 0), (4, -8), (10, -14),
        (15, -17), (24, -16), (33, -9), (36, -5)
    ],
    # Madagascar
    [
        (-12, 49), (-16, 50), (-25, 47), (-25, 44), (-16, 44), (-12, 49)
    ],
    # Eurasia & Asia Coastline
    [
        (71, 28), (73, 55), (75, 90), (76, 110), (70, 140), (66, 170), (60, 165),
        (56, 156), (48, 142), (43, 132), (38, 120), (32, 122), (22, 114),
        (13, 109), (8, 103), (1, 104), (13, 100), (22, 91), (15, 80),
        (8, 77), (18, 73), (25, 62), (25, 57), (15, 52), (13, 45), (28, 34),
        (37, 36), (41, 28), (42, 40), (46, 50), (55, 60), (65, 60), (71, 28)
    ],
    # Indian Subcontinent
    [
        (25, 68), (20, 73), (15, 74), (8, 77), (10, 80), (16, 82), (22, 89),
        (25, 68)
    ],
    # Japan Archipelago
    [
        (45, 142), (43, 145), (38, 141), (35, 140), (33, 136), (33, 130),
        (35, 133), (38, 138), (43, 140), (45, 142)
    ],
    # Australia
    [
        (-12, 132), (-14, 136), (-12, 142), (-18, 146), (-25, 153), (-32, 153),
        (-38, 147), (-38, 140), (-35, 136), (-32, 132), (-32, 125), (-35, 116),
        (-28, 114), (-22, 114), (-15, 124), (-12, 132)
    ],
    # New Zealand
    [
        (-35, 174), (-38, 178), (-41, 175), (-41, 172), (-35, 174)
    ],
    [
        (-41, 174), (-46, 170), (-46, 166), (-42, 171), (-41, 174)
    ],
    # Greenland
    [
        (60, -45), (65, -40), (72, -25), (78, -20), (82, -30), (81, -60),
        (76, -70), (70, -55), (65, -50), (60, -45)
    ]
]

# --- Static Geometry Precomputation (Unit 3D Coordinates) ---
def _lat_lon_to_unit(lat_deg: float, lon_deg: float) -> Tuple[float, float, float]:
    phi = math.radians(lat_deg)
    lam = math.radians(lon_deg)
    cos_p = math.cos(phi)
    return (cos_p * math.sin(lam), math.sin(phi), cos_p * math.cos(lam))

# Precompute unit vectors (x0, y0, z0) for all continents
CONTINENT_UNIT_POLYLINES: List[List[Tuple[float, float, float]]] = [
    [_lat_lon_to_unit(lat, lon) for lat, lon in poly]
    for poly in CONTINENT_POLYLINES
]

# Precompute parallels: every 20 degrees, sampled every 4 degrees
PARALLEL_UNIT_POLYLINES: List[Tuple[List[Tuple[float, float, float]], str]] = []
for lat in range(-80, 85, 20):
    col = "#262634" if lat == 0 else "#1C1C26"
    poly = [_lat_lon_to_unit(lat, lon) for lon in range(-180, 185, 4)]
    PARALLEL_UNIT_POLYLINES.append((poly, col))

# Precompute meridians: every 20 degrees, sampled every 4 degrees
MERIDIAN_UNIT_POLYLINES: List[Tuple[List[Tuple[float, float, float]], str]] = []
for lon in range(-180, 180, 20):
    col = "#262634" if lon in (0, 180) else "#1C1C26"
    poly = [_lat_lon_to_unit(lat, lon) for lat in range(-85, 86, 4)]
    MERIDIAN_UNIT_POLYLINES.append((poly, col))


class GlobeViewCanvas(tk.Canvas):
    """
    High-Performance 3D Orthographic Spherical Canvas.
    Supports variable refresh rates (60Hz, 120Hz, 144Hz) with delta-time physics,
    precomputed unit-sphere vector transformations, layer-separated rendering,
    damped viscous momentum, and throttled popovers.
    """
    def __init__(self, parent, on_select_region: Optional[Callable[[str], None]] = None, **kwargs):
        kwargs.setdefault("bg", config.COLOR_CARD_BG)
        kwargs.setdefault("highlightthickness", 0)
        super().__init__(parent, **kwargs)

        self.on_select_region = on_select_region
        self.regions_data: List[Dict] = []

        # 3D Spherical Angles (radians)
        self.rot_y: float = -0.75
        self.rot_x: float = 0.28
        self.zoom_radius: float = 140.0
        self.target_zoom: float = 140.0

        # Cached Shaded Sphere PhotoImage & Canvas Item ID
        self._cached_sphere_radius: int = 0
        self.sphere_photo: Optional[ImageTk.PhotoImage] = None
        self._sphere_img_item: Optional[int] = None

        # Interaction & Momentum Drag State
        self.is_dragging: bool = False
        self.drag_start_x: float = 0.0
        self.drag_start_y: float = 0.0
        self.last_drag_x: float = 0.0
        self.last_drag_y: float = 0.0
        self._last_drag_time: float = time.perf_counter()
        self.drag_vel_y: float = 0.0  # in rad/sec
        self.drag_vel_x: float = 0.0  # in rad/sec
        self.auto_rotate: bool = True

        # Projection Mode: Default to 3D on desktop (only falls back to 2D if < 380px)
        self.projection_mode: str = "3d"

        # Active Marker & Animation State
        self.hovered_region_name: Optional[str] = None
        self.selected_region_name: Optional[str] = None
        self.marker_scales: Dict[str, float] = {}
        self.marker_target_scales: Dict[str, float] = {}
        self.marker_screen_positions: Dict[str, Tuple[float, float, float]] = {}  # (px, py, z)

        # Persistent canvas items for dynamic layer (markers & pulse)
        self._marker_canvas_items: Dict[str, Dict[str, int]] = {}
        self._pulse_items: List[int] = []

        # Precomputed cluster arc data: List of (points_3d, color)
        self._cluster_arcs_3d: List[Tuple[List[Tuple[float, float, float]], str]] = []

        # Pulse animation progress along cross-region cluster arcs [0.0, 1.0]
        self.pulse_phase: float = 0.0

        # Popover floating widget reference
        self.popover_frame: Optional[tk.Frame] = None
        self.popover_window_id: Optional[int] = None
        self.popover_pinned: bool = False

        # Delta-time tracking
        self._last_tick_time: float = time.perf_counter()
        self._last_rendered_state: Optional[Tuple] = None

        # Bind pointer events
        self.bind("<Configure>", self._on_resize)
        self.bind("<ButtonPress-1>", self._on_mouse_down)
        self.bind("<B1-Motion>", self._on_mouse_drag)
        self.bind("<ButtonRelease-1>", self._on_mouse_up)
        self.bind("<Motion>", self._on_mouse_move)
        self.bind("<Leave>", self._on_mouse_leave)
        self.bind("<MouseWheel>", self._on_mouse_wheel)
        self.bind("<Button-4>", lambda e: self._zoom(1.1))
        self.bind("<Button-5>", lambda e: self._zoom(0.9))

        # Start adaptive animation loop
        self._is_alive = True
        self._after_id = None
        self._tick()

    def destroy(self):
        self._is_alive = False
        aid = self._after_id
        self._after_id = None
        if aid is not None:
            try:
                self.after_cancel(aid)
            except Exception:
                pass
        super().destroy()

    def set_regions(self, regions: List[Dict]):
        """Update region telemetry data, precompute cluster arc paths, and synchronize markers."""
        self.regions_data = regions
        for r in regions:
            name = r["name"]
            if name not in self.marker_scales:
                self.marker_scales[name] = 1.0
                self.marker_target_scales[name] = 1.0

        self._rebuild_cluster_arcs()
        self._sync_marker_canvas_items()
        self._render_all()

    def select_region_by_name(self, name: str, pin: bool = True):
        """Focus and rotate globe towards region coordinates (used by keyboard/list nav)."""
        target = next((r for r in self.regions_data if r["name"] == name), None)
        if not target:
            return

        self.selected_region_name = name
        self.hovered_region_name = name
        self.popover_pinned = pin

        # Smoothly orient globe towards target latitude and longitude
        target_rot_y = math.radians(target["lon"])
        target_rot_x = math.radians(max(-50.0, min(50.0, target["lat"] * 0.7)))

        self.rot_y = target_rot_y
        self.rot_x = target_rot_x

        for r_name in self.marker_target_scales:
            self.marker_target_scales[r_name] = 1.5 if r_name == name else 1.0

        self._render_all()
        self._update_popover(target)

    def _on_resize(self, event):
        w = max(100, event.width)
        h = max(100, event.height)

        # Enforce 3D on desktop (only fall back to 2D if width is extremely small < 380px)
        if w < 380:
            self.projection_mode = "2d"
        else:
            self.projection_mode = "3d"

        avail_r = min((w - 40) / 2.6, (h - 40) / 2.1)
        self.zoom_radius = max(90.0, min(220.0, avail_r))
        self.target_zoom = self.zoom_radius
        self._update_sphere_texture()
        self._render_all()

    def _update_sphere_texture(self):
        """Generate high-performance radial shaded 3D sphere texture and cache as PhotoImage."""
        R_int = int(round(self.zoom_radius))
        if hasattr(self, "_cached_sphere_radius") and self._cached_sphere_radius == R_int and self.sphere_photo:
            return

        self._cached_sphere_radius = R_int
        size = R_int * 2 + 4
        img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)

        # Light vector: camera-facing, slightly upper-left
        lx, ly, lz = -0.25, -0.35, 0.90
        l_mag = math.sqrt(lx*lx + ly*ly + lz*lz)
        lx, ly, lz = lx / l_mag, ly / l_mag, lz / l_mag

        # Smooth concentric radial lighting model
        for r_step in range(R_int, 0, -1):
            frac = r_step / R_int
            nz = math.sqrt(max(0.0, 1.0 - frac * frac))
            diff = 0.32 + 0.68 * (nz * lz)
            limb = math.pow(nz, 0.30)
            brightness = diff * limb

            # Subtle gradient: deep dark edge #09090D to dark slate center #1A1A24
            r_col = int(9 + 17 * brightness)
            g_col = int(9 + 17 * brightness)
            b_col = int(13 + 23 * brightness)
            draw.ellipse(
                [R_int + 2 - r_step, R_int + 2 - r_step, R_int + 2 + r_step, R_int + 2 + r_step],
                fill=(r_col, g_col, b_col, 255)
            )

        # 1px hairline circular horizon rim
        draw.ellipse([2, 2, R_int * 2 + 2, R_int * 2 + 2], outline=(44, 44, 56, 255), width=1)
        self.sphere_photo = ImageTk.PhotoImage(img)

    def _rebuild_cluster_arcs(self):
        """Precompute elevated 3D arc vertices for distributed Kubernetes cluster connections."""
        self._cluster_arcs_3d.clear()
        k8s_regions = [r for r in self.regions_data if "Kubernetes Cluster" in r.get("asset_groups", [])]
        if len(k8s_regions) < 2:
            return

        connections = []
        for i in range(len(k8s_regions)):
            for j in range(i + 1, len(k8s_regions)):
                connections.append((k8s_regions[i], k8s_regions[j]))

        steps = 32
        for r1, r2 in connections:
            v1 = _lat_lon_to_unit(r1["lat"], r1["lon"])
            v2 = _lat_lon_to_unit(r2["lat"], r2["lon"])

            dot = max(-1.0, min(1.0, v1[0] * v2[0] + v1[1] * v2[1] + v1[2] * v2[2]))
            omega = math.acos(dot)
            if omega < 0.001:
                continue

            sin_omega = math.sin(omega)
            arc_pts = []
            for s in range(steps + 1):
                t = s / steps
                s1 = math.sin((1.0 - t) * omega) / sin_omega
                s2 = math.sin(t * omega) / sin_omega
                vx = s1 * v1[0] + s2 * v2[0]
                vy = s1 * v1[1] + s2 * v2[1]
                vz = s1 * v1[2] + s2 * v2[2]
                mag = math.sqrt(vx * vx + vy * vy + vz * vz)
                if mag > 0:
                    vx, vy, vz = vx / mag, vy / mag, vz / mag

                # Parabolic 3D altitude lift
                elev = 1.0 + 0.18 * math.sin(math.pi * t)
                arc_pts.append((vx * elev, vy * elev, vz * elev))

            self._cluster_arcs_3d.append((arc_pts, "#3A4678"))

    def _sync_marker_canvas_items(self):
        """Ensure persistent canvas items exist for all region markers."""
        active_names = {r["name"] for r in self.regions_data}

        # Remove stale markers
        for name in list(self._marker_canvas_items.keys()):
            if name not in active_names:
                items = self._marker_canvas_items.pop(name)
                for item_id in items.values():
                    self.delete(item_id)

        # Create persistent items for new markers
        for r in self.regions_data:
            name = r["name"]
            if name not in self._marker_canvas_items:
                sev_color = config.SEVERITY_COLORS.get(r["worst_severity"], config.COLOR_SEV_LOW)
                ring_id = self.create_oval(0, 0, 0, 0, outline=sev_color, width=1, tags="globe_marker", state="hidden")
                disc_id = self.create_oval(0, 0, 0, 0, fill=sev_color, outline="#0A0A0B", width=1, tags="globe_marker", state="hidden")
                dot_id = self.create_oval(0, 0, 0, 0, fill="#FFFFFF", outline="", tags="globe_marker", state="hidden")
                self._marker_canvas_items[name] = {"ring": ring_id, "disc": disc_id, "dot": dot_id}

        # Synchronize pulse items (1 pulse dot per active cluster arc)
        needed_pulses = len(self._cluster_arcs_3d)
        while len(self._pulse_items) < needed_pulses:
            pid = self.create_oval(0, 0, 0, 0, fill=config.COLOR_ACCENT, outline="", tags="globe_pulse", state="hidden")
            self._pulse_items.append(pid)
        while len(self._pulse_items) > needed_pulses:
            pid = self._pulse_items.pop()
            self.delete(pid)

    # --- Mouse & Interaction Event Handlers ---

    def _on_mouse_down(self, event):
        self.is_dragging = True
        self.drag_start_x = event.x
        self.drag_start_y = event.y
        self.last_drag_x = event.x
        self.last_drag_y = event.y
        self._last_drag_time = time.perf_counter()
        self.drag_vel_y = 0.0
        self.drag_vel_x = 0.0

        clicked_region = self._find_marker_at(event.x, event.y)
        if clicked_region:
            self.select_region_by_name(clicked_region["name"], pin=True)
        else:
            if self.popover_pinned:
                self.popover_pinned = False
                self.selected_region_name = None
                self._dismiss_popover()

    def _on_mouse_drag(self, event):
        if not self.is_dragging:
            return

        now = time.perf_counter()
        dt = max(0.001, now - self._last_drag_time)
        self._last_drag_time = now

        dx = event.x - self.last_drag_x
        dy = event.y - self.last_drag_y
        self.last_drag_x = event.x
        self.last_drag_y = event.y

        # Drag sensitivity
        sens = 0.0065
        self.rot_y += dx * sens
        self.rot_x = max(-1.1, min(1.1, self.rot_x - dy * sens))

        # Rolling exponential smoothing of instantaneous velocity (in rad/s)
        inst_vel_y = (dx * sens) / dt
        inst_vel_x = (-dy * sens) / dt
        alpha = min(1.0, dt * 25.0)
        self.drag_vel_y = self.drag_vel_y * (1.0 - alpha) + inst_vel_y * alpha
        self.drag_vel_x = self.drag_vel_x * (1.0 - alpha) + inst_vel_x * alpha

        self._render_all()

        # Throttled popover positioning during drag (avoids destroying/rebuilding widgets)
        if self.selected_region_name:
            self._position_popover(self.selected_region_name)

    def _on_mouse_up(self, event):
        self.is_dragging = False
        # If the pointer stayed still for > 70ms before release, kill momentum
        now = time.perf_counter()
        if (now - self._last_drag_time) > 0.07:
            self.drag_vel_y = 0.0
            self.drag_vel_x = 0.0
        else:
            # Cap maximum initial velocity to prevent uncontrolled spinning
            max_v = 6.0  # rad/s
            self.drag_vel_y = max(-max_v, min(max_v, self.drag_vel_y))
            self.drag_vel_x = max(-max_v, min(max_v, self.drag_vel_x))

    def _on_mouse_move(self, event):
        if self.is_dragging:
            return

        found = self._find_marker_at(event.x, event.y)
        if found:
            self.config(cursor=config.CURSOR_POINTER)
            if self.hovered_region_name != found["name"]:
                self.hovered_region_name = found["name"]
                for r_name in self.marker_target_scales:
                    self.marker_target_scales[r_name] = 1.5 if r_name == found["name"] else 1.0
                if not self.popover_pinned:
                    self._update_popover(found)
        else:
            self.config(cursor=config.CURSOR_DEFAULT)
            if not self.popover_pinned and self.hovered_region_name:
                self.hovered_region_name = None
                for r_name in self.marker_target_scales:
                    self.marker_target_scales[r_name] = 1.0
                self._dismiss_popover()

    def _on_mouse_leave(self, event):
        if not self.popover_pinned:
            self.hovered_region_name = None
            for r_name in self.marker_target_scales:
                self.marker_target_scales[r_name] = 1.0
            self._dismiss_popover()

    def _on_mouse_wheel(self, event):
        if event.delta > 0:
            self._zoom(1.08)
        else:
            self._zoom(0.92)

    def _zoom(self, factor: float):
        self.target_zoom = max(80.0, min(240.0, self.target_zoom * factor))

    def _find_marker_at(self, x: float, y: float) -> Optional[Dict]:
        """Check if (x, y) coordinates hit any visible region marker using cached screen positions."""
        for r in self.regions_data:
            name = r["name"]
            if name in self.marker_screen_positions:
                px, py, z = self.marker_screen_positions[name]
                if z > 0:  # Must be visible on front hemisphere
                    base_r = self._get_marker_base_radius(r["count"])
                    curr_scale = self.marker_scales.get(name, 1.0)
                    hit_radius = (base_r * curr_scale) + 7.0
                    dist = math.hypot(x - px, y - py)
                    if dist <= hit_radius:
                        return r
        return None

    def _get_marker_base_radius(self, count: int) -> float:
        """Calculate resting radius ensuring single-endpoint regions remain readable."""
        return max(7.0, min(18.0, 6.0 + 1.5 * count))

    # --- High-Frequency Animation Tick Loop (Delta-Time Kinematics) ---

    def _tick(self):
        """
        Adaptive delta-time animation step.
        Supports 60Hz, 120Hz, and 144Hz displays with frame-rate independent interpolation.
        """
        if not self._is_alive:
            return
        try:
            if not self.winfo_exists():
                self._is_alive = False
                return
        except Exception:
            self._is_alive = False
            return

        now = time.perf_counter()
        dt = now - self._last_tick_time
        self._last_tick_time = now
        # Clamp dt to prevent teleportation on window defocus/suspend
        dt = max(0.001, min(dt, 0.05))

        need_geo_render = False

        # 1. Inertia momentum on drag release with analytical viscous damping
        if not self.is_dragging:
            vel_mag = math.hypot(self.drag_vel_y, self.drag_vel_x)
            if vel_mag > 0.005:  # rad/s threshold
                gamma = 3.8
                friction = math.exp(-gamma * dt)
                # Exact analytical integration: delta_pos = v * (1 - exp(-gamma*dt)) / gamma
                disp_factor = (1.0 - friction) / gamma
                self.rot_y += self.drag_vel_y * disp_factor
                self.rot_x = max(-1.1, min(1.1, self.rot_x + self.drag_vel_x * disp_factor))
                self.drag_vel_y *= friction
                self.drag_vel_x *= friction
                need_geo_render = True
            else:
                self.drag_vel_y = 0.0
                self.drag_vel_x = 0.0
                if self.auto_rotate and not self.hovered_region_name and not self.popover_pinned:
                    # Smooth resting auto-rotation: 0.10 rad/s
                    self.rot_y += 0.10 * dt
                    need_geo_render = True

        # 2. Smooth zoom easing (delta-time independent)
        if abs(self.target_zoom - self.zoom_radius) > 0.08:
            zoom_lerp = 1.0 - math.exp(-14.0 * dt)
            self.zoom_radius += (self.target_zoom - self.zoom_radius) * zoom_lerp
            self._update_sphere_texture()
            need_geo_render = True

        # 3. Smooth marker scale easing (delta-time independent)
        marker_scales_changed = False
        scale_lerp = 1.0 - math.exp(-18.0 * dt)
        for name, target_s in self.marker_target_scales.items():
            curr_s = self.marker_scales.get(name, 1.0)
            if abs(target_s - curr_s) > 0.005:
                self.marker_scales[name] = curr_s + (target_s - curr_s) * scale_lerp
                marker_scales_changed = True
            else:
                if curr_s != target_s:
                    self.marker_scales[name] = target_s
                    marker_scales_changed = True

        # 4. Traveling pulse progress (loops smoothly every 2.0s)
        self.pulse_phase = (self.pulse_phase + 0.50 * dt) % 1.0

        # 5. Layer-separated render execution
        if need_geo_render:
            self._render_all()
        else:
            if marker_scales_changed:
                self._update_markers()
            self._update_pulse()

        # Reposition active popover if present
        active_name = self.selected_region_name or self.hovered_region_name
        if active_name and self.popover_frame:
            self._position_popover(active_name)

        # 6. Adaptive high-refresh scheduling (yields to event queue, capable of 120Hz/144Hz)
        calc_elapsed = time.perf_counter() - now
        # Target 144Hz (~6.9ms). Sleep remainder of frame budget
        delay_ms = max(1, int(round((0.0069 - calc_elapsed) * 1000)))

        if self._is_alive:
            if self._after_id is not None:
                try:
                    self.after_cancel(self._after_id)
                except Exception:
                    pass
            self._after_id = self.after(delay_ms, lambda: self._tick() if getattr(self, "_is_alive", False) else None)

    # --- Projection & Math Helpers ---

    def _project_point(self, lat: float, lon: float, cx: float, cy: float, R: float) -> Tuple[float, float, float]:
        """
        Orthographic 3D spherical projection for external callers / tests.
        Returns: (pixel_x, pixel_y, z_depth) where z > 0 is visible hemisphere.
        """
        if self.projection_mode == "2d":
            px = cx + (R * 1.85) * (lon / 180.0)
            py = cy - (R * 0.95) * (lat / 90.0)
            return px, py, 1.0

        phi = math.radians(lat)
        lam = math.radians(lon)
        delta_lam = lam - self.rot_y
        phi_0 = self.rot_x

        cos_phi = math.cos(phi)
        sin_phi = math.sin(phi)
        cos_dlam = math.cos(delta_lam)
        sin_dlam = math.sin(delta_lam)
        cos_phi0 = math.cos(phi_0)
        sin_phi0 = math.sin(phi_0)

        x = cos_phi * sin_dlam
        y = cos_phi0 * sin_phi - sin_phi0 * cos_phi * cos_dlam
        z = sin_phi0 * sin_phi + cos_phi0 * cos_phi * cos_dlam

        px = cx + R * x
        py = cy - R * y
        return px, py, z

    def _draw_projected_polyline(
        self,
        poly_unit: List[Tuple[float, float, float]],
        cx: float,
        cy: float,
        R: float,
        cos_y: float,
        sin_y: float,
        cos_x: float,
        sin_x: float,
        color: str,
        width: int = 1
    ):
        """
        Transform precomputed unit 3D polyline with matrix rotation,
        perform horizon clipping at z = 0, and emit native batch polylines.
        """
        run: List[float] = []
        n = len(poly_unit)
        if n < 2:
            return

        for i in range(n - 1):
            x0_a, y0_a, z0_a = poly_unit[i]
            x0_b, y0_b, z0_b = poly_unit[i + 1]

            # Fast matrix rotation (4 operations per vertex)
            x1_a = x0_a * cos_y - z0_a * sin_y
            z1_a = x0_a * sin_y + z0_a * cos_y
            y2_a = y0_a * cos_x - z1_a * sin_x
            z2_a = y0_a * sin_x + z1_a * cos_x

            x1_b = x0_b * cos_y - z0_b * sin_y
            z1_b = x0_b * sin_y + z0_b * cos_y
            y2_b = y0_b * cos_x - z1_b * sin_x
            z2_b = y0_b * sin_x + z1_b * cos_x

            p1_x = cx + R * x1_a
            p1_y = cy - R * y2_a
            p2_x = cx + R * x1_b
            p2_y = cy - R * y2_b

            if z2_a > 0 and z2_b > 0:
                if not run:
                    run = [p1_x, p1_y, p2_x, p2_y]
                else:
                    run.extend([p2_x, p2_y])
            elif z2_a > 0 and z2_b <= 0:
                t = z2_a / (z2_a - z2_b)
                clip_x = p1_x + t * (p2_x - p1_x)
                clip_y = p1_y + t * (p2_y - p1_y)
                if not run:
                    run = [p1_x, p1_y, clip_x, clip_y]
                else:
                    run.extend([clip_x, clip_y])
                if len(run) >= 4:
                    self.create_line(*run, fill=color, width=width, tags="globe_geo")
                run = []
            elif z2_a <= 0 and z2_b > 0:
                t = z2_b / (z2_b - z2_a)
                clip_x = p2_x + t * (p1_x - p2_x)
                clip_y = p2_y + t * (p1_y - p2_y)
                run = [clip_x, clip_y, p2_x, p2_y]
            else:
                if len(run) >= 4:
                    self.create_line(*run, fill=color, width=width, tags="globe_geo")
                run = []

        if len(run) >= 4:
            self.create_line(*run, fill=color, width=width, tags="globe_geo")

    # --- Render Pipeline ---

    def _render(self):
        """Backward-compatible wrapper for full redraw."""
        self._render_all()

    def _render_all(self):
        """
        Execute full scene redraw: base sphere, rotation-dependent vector geometry,
        cluster arcs, region markers, and pulse points.
        """
        w = self.winfo_width()
        h = self.winfo_height()
        if w < 10 or h < 10:
            return

        cx = w / 2.0
        cy = h / 2.0
        R = self.zoom_radius

        if not self.regions_data:
            self._render_empty_state(cx, cy, R)
            return

        # 1. Base Shaded Sphere Image (Created once, updated on radius change)
        if not self.sphere_photo or self._cached_sphere_radius != int(round(R)):
            self._update_sphere_texture()

        if self.projection_mode == "3d":
            if self._sphere_img_item is None:
                self._sphere_img_item = self.create_image(cx, cy, image=self.sphere_photo, tags="sphere_base")
            else:
                self.coords(self._sphere_img_item, cx, cy)
                self.itemconfigure(self._sphere_img_item, image=self.sphere_photo, state="normal")
        else:
            if self._sphere_img_item is not None:
                self.itemconfigure(self._sphere_img_item, state="hidden")

        # 2. Vector Geometry Redraw (Parallels, Meridians, Continents, Arcs)
        self.delete("globe_geo")

        if self.projection_mode == "3d":
            cos_y = math.cos(self.rot_y)
            sin_y = math.sin(self.rot_y)
            cos_x = math.cos(self.rot_x)
            sin_x = math.sin(self.rot_x)

            # Curved Latitude Parallels
            for poly, col in PARALLEL_UNIT_POLYLINES:
                self._draw_projected_polyline(poly, cx, cy, R, cos_y, sin_y, cos_x, sin_x, col, 1)

            # Curved Longitude Meridians
            for poly, col in MERIDIAN_UNIT_POLYLINES:
                self._draw_projected_polyline(poly, cx, cy, R, cos_y, sin_y, cos_x, sin_x, col, 1)

            # Continental Vector Coastlines
            for poly in CONTINENT_UNIT_POLYLINES:
                self._draw_projected_polyline(poly, cx, cy, R, cos_y, sin_y, cos_x, sin_x, "#2C2C3A", 1)

            # 3D Elevated Great-Circle Arcs
            for arc_pts, col in self._cluster_arcs_3d:
                self._draw_projected_polyline(arc_pts, cx, cy, R, cos_y, sin_y, cos_x, sin_x, col, 1)

        else:
            # 2D Map fallback
            map_w = R * 3.7
            map_h = R * 1.9
            self.create_rectangle(
                cx - map_w / 2, cy - map_h / 2, cx + map_w / 2, cy + map_h / 2,
                fill=config.COLOR_CARD_BG, outline=config.COLOR_CARD_BORDER, width=1, tags="globe_geo"
            )
            self.create_line(cx - map_w / 2, cy, cx + map_w / 2, cy, fill="#1C1C26", width=1, tags="globe_geo")
            self.create_line(cx, cy - map_h / 2, cx, cy + map_h / 2, fill="#1C1C26", width=1, tags="globe_geo")
            for poly in CONTINENT_POLYLINES:
                pts = []
                for lat, lon in poly:
                    px, py, _ = self._project_point(lat, lon, cx, cy, R)
                    pts.extend([px, py])
                if len(pts) >= 4:
                    self.create_line(*pts, fill="#2C2C3A", width=1, tags="globe_geo")

        # 3. Update Region Markers & Occlusion
        self._update_markers()

        # 4. Update Traveling Pulse Packet
        self._update_pulse()

        # 5. Ensure markers, pulse, and popover remain on top of vector geometry
        self.tag_raise("globe_marker")
        self.tag_raise("globe_pulse")
        if self.popover_window_id:
            self.tag_raise(self.popover_window_id)

    def _update_markers(self):
        """Update screen coordinates, foreshortening, and visibility for region markers."""
        w = self.winfo_width()
        h = self.winfo_height()
        cx = w / 2.0
        cy = h / 2.0
        R = self.zoom_radius

        self.marker_screen_positions.clear()
        for r in self.regions_data:
            name = r["name"]
            lat = r["lat"]
            lon = r["lon"]
            count = r["count"]

            px, py, z = self._project_point(lat, lon, cx, cy, R)
            self.marker_screen_positions[name] = (px, py, z)

            items = self._marker_canvas_items.get(name)
            if not items:
                continue

            if z > 0:
                base_r = self._get_marker_base_radius(count)
                scale = self.marker_scales.get(name, 1.0)
                foreshorten = 0.85 + 0.15 * z
                marker_r = base_r * scale * foreshorten

                # Disc & Dot
                self.coords(items["disc"], px - marker_r, py - marker_r, px + marker_r, py + marker_r)
                self.itemconfigure(items["disc"], state="normal")

                center_dot_r = max(1.5, marker_r * 0.28)
                self.coords(items["dot"], px - center_dot_r, py - center_dot_r, px + center_dot_r, py + center_dot_r)
                self.itemconfigure(items["dot"], state="normal")

                # Active/Hovered Ring
                if scale > 1.05:
                    ring_r = marker_r + 4.0
                    self.coords(items["ring"], px - ring_r, py - ring_r, px + ring_r, py + ring_r)
                    self.itemconfigure(items["ring"], state="normal")
                else:
                    self.itemconfigure(items["ring"], state="hidden")
            else:
                # Occluded on far side of globe
                self.itemconfigure(items["disc"], state="hidden")
                self.itemconfigure(items["dot"], state="hidden")
                self.itemconfigure(items["ring"], state="hidden")

    def _update_pulse(self):
        """Update pulse dot position along the elevated 3D arcs (< 0.02ms execution)."""
        if not self._cluster_arcs_3d or not self._pulse_items:
            return

        w = self.winfo_width()
        h = self.winfo_height()
        cx = w / 2.0
        cy = h / 2.0
        R = self.zoom_radius

        cos_y = math.cos(self.rot_y)
        sin_y = math.sin(self.rot_y)
        cos_x = math.cos(self.rot_x)
        sin_x = math.sin(self.rot_x)

        for idx, (arc_pts, _) in enumerate(self._cluster_arcs_3d):
            if idx >= len(self._pulse_items):
                break
            pid = self._pulse_items[idx]
            n_pts = len(arc_pts)
            if n_pts < 2:
                self.itemconfigure(pid, state="hidden")
                continue

            # Fractional index along the arc
            float_idx = self.pulse_phase * (n_pts - 1)
            i0 = int(float_idx)
            i1 = min(n_pts - 1, i0 + 1)
            frac = float_idx - i0

            p0 = arc_pts[i0]
            p1 = arc_pts[i1]
            x0 = p0[0] + frac * (p1[0] - p0[0])
            y0 = p0[1] + frac * (p1[1] - p0[1])
            z0 = p0[2] + frac * (p1[2] - p0[2])

            x1 = x0 * cos_y - z0 * sin_y
            z1 = x0 * sin_y + z0 * cos_y
            y2 = y0 * cos_x - z1 * sin_x
            z2 = y0 * sin_x + z1 * cos_x

            if z2 > -0.02:
                px = cx + R * x1
                py = cy - R * y2
                self.coords(pid, px - 2.5, py - 2.5, px + 2.5, py + 2.5)
                self.itemconfigure(pid, state="normal")
            else:
                self.itemconfigure(pid, state="hidden")

    def _render_empty_state(self, cx: float, cy: float, R: float):
        """Clean centered empty state when search/filter returns zero matching regions."""
        self.delete("globe_geo")
        for items in self._marker_canvas_items.values():
            for item_id in items.values():
                self.itemconfigure(item_id, state="hidden")
        for pid in self._pulse_items:
            self.itemconfigure(pid, state="hidden")

        if not self.sphere_photo or self._cached_sphere_radius != int(round(R)):
            self._update_sphere_texture()
        if self._sphere_img_item is None:
            self._sphere_img_item = self.create_image(cx, cy, image=self.sphere_photo, tags="sphere_base")
        else:
            self.coords(self._sphere_img_item, cx, cy)
            self.itemconfigure(self._sphere_img_item, image=self.sphere_photo, state="normal")

        self.create_text(
            cx, cy - 12,
            text="No endpoints match current filter",
            font=("Inter", 11, "bold"),
            fill=config.COLOR_TEXT_PRIMARY,
            justify="center",
            tags="globe_geo"
        )
        self.create_text(
            cx, cy + 12,
            text="Adjust search keywords or reset Group Filter",
            font=("Inter", 9),
            fill=config.COLOR_TEXT_MUTED,
            justify="center",
            tags="globe_geo"
        )
        self._dismiss_popover()

    # --- Anchored Flat Popover ---

    def _update_popover(self, region_data: Dict):
        """Display anchored flat popover for the active region."""
        region_name = region_data["name"]
        if region_name not in self.marker_screen_positions:
            self._dismiss_popover()
            return

        px, py, z = self.marker_screen_positions[region_name]
        if z <= 0:  # Far side occlusion
            self._dismiss_popover()
            return

        if self.popover_frame is None:
            self.popover_frame = tk.Frame(
                self,
                bg=config.COLOR_CARD_SURFACE,
                highlightthickness=1,
                highlightbackground=config.COLOR_CARD_BORDER,
                padx=14,
                pady=12
            )
            self.popover_window_id = self.create_window(
                px + 20, py - 40,
                window=self.popover_frame,
                anchor="nw"
            )

        for widget in self.popover_frame.winfo_children():
            widget.destroy()

        # 1. Region name (title weight)
        top_bar = tk.Frame(self.popover_frame, bg=config.COLOR_CARD_SURFACE)
        top_bar.pack(fill="x", pady=(0, 4))

        tk.Label(
            top_bar,
            text=region_data["name"],
            font=("Inter", 11, "bold"),
            fg=config.COLOR_TEXT_PRIMARY,
            bg=config.COLOR_CARD_SURFACE
        ).pack(side="left")

        tk.Label(
            top_bar,
            text=f" · {region_data['country']}",
            font=("Inter", 9),
            fg=config.COLOR_TEXT_DARK,
            bg=config.COLOR_CARD_SURFACE
        ).pack(side="left", padx=(2, 0))

        # 2. Endpoint count & 3. Severity badge
        stat_bar = tk.Frame(self.popover_frame, bg=config.COLOR_CARD_SURFACE)
        stat_bar.pack(fill="x", pady=(2, 8))

        lbl_count = tk.Label(
            stat_bar,
            text=str(region_data["count"]),
            font=("Inter", 18, "bold"),
            fg=config.COLOR_TEXT_PRIMARY,
            bg=config.COLOR_CARD_SURFACE
        )
        lbl_count.pack(side="left", padx=(0, 6))

        tk.Label(
            stat_bar,
            text="endpoints",
            font=("Inter", 9),
            fg=config.COLOR_TEXT_MUTED,
            bg=config.COLOR_CARD_SURFACE
        ).pack(side="left", padx=(0, 12))

        worst_sev = region_data["worst_severity"]
        sev_color = config.SEVERITY_COLORS.get(worst_sev, config.COLOR_SEV_LOW)
        badge_box = tk.Frame(
            stat_bar,
            bg="#18181C",
            highlightthickness=1,
            highlightbackground=sev_color,
            padx=6,
            pady=2
        )
        badge_box.pack(side="left")
        tk.Label(
            badge_box,
            text=f"● {worst_sev}",
            font=("Inter", 8, "bold"),
            fg=sev_color,
            bg="#18181C"
        ).pack()

        # 4. Compact compliance breakdown & overdue count
        comp_bar = tk.Frame(self.popover_frame, bg=config.COLOR_CARD_SURFACE)
        comp_bar.pack(fill="x", pady=(0, 6))

        c_count = region_data["compliant_count"]
        nc_count = region_data["non_compliant_count"]
        comp_text = f"{c_count} compliant · {nc_count} non-compliant"
        tk.Label(
            comp_bar,
            text=comp_text,
            font=("Inter", 9),
            fg=config.COLOR_TEXT_SECONDARY,
            bg=config.COLOR_CARD_SURFACE
        ).pack(side="left")

        if region_data["overdue_count"] > 0:
            od_box = tk.Frame(
                comp_bar,
                bg="#261215",
                highlightthickness=1,
                highlightbackground=config.COLOR_SEV_CRITICAL,
                padx=4,
                pady=1
            )
            od_box.pack(side="left", padx=(8, 0))
            tk.Label(
                od_box,
                text=f"⚠️ {region_data['overdue_count']} Overdue",
                font=("Inter", 8, "bold"),
                fg=config.COLOR_SEV_CRITICAL,
                bg="#261215"
            ).pack()

        # 5. Asset groups present
        groups_str = ", ".join(region_data["asset_groups"])
        tk.Label(
            self.popover_frame,
            text=f"Asset Groups: {groups_str}",
            font=("Inter", 8),
            fg=config.COLOR_TEXT_DARK,
            bg=config.COLOR_CARD_SURFACE,
            wraplength=270,
            justify="left"
        ).pack(anchor="w", pady=(0, 8))

        # 6. "View endpoints →" text link
        btn_link = tk.Label(
            self.popover_frame,
            text="View endpoints →",
            font=("Inter", 9, "bold"),
            fg=config.COLOR_ACCENT,
            bg=config.COLOR_CARD_SURFACE,
            cursor=config.CURSOR_POINTER
        )
        btn_link.pack(anchor="w")

        def on_link_click(e=None):
            if self.on_select_region:
                self.on_select_region(region_data["name"])

        btn_link.bind("<Button-1>", on_link_click)
        btn_link.bind("<Enter>", lambda e: btn_link.config(fg="#9AA6FF"))
        btn_link.bind("<Leave>", lambda e: btn_link.config(fg=config.COLOR_ACCENT))

        self._position_popover(region_name)

    def _position_popover(self, region_name: str):
        """Clamp anchored popover within canvas viewport to eliminate clipping."""
        if not self.popover_frame or not self.popover_window_id or region_name not in self.marker_screen_positions:
            return

        px, py, z = self.marker_screen_positions[region_name]
        if z <= 0:
            self._dismiss_popover()
            return

        w = self.winfo_width()
        h = self.winfo_height()

        pop_w = 300
        pop_h = 165

        target_x = px + 16
        target_y = py - 30

        if target_x + pop_w > w - 10:
            target_x = px - pop_w - 16
        if target_y < 10:
            target_y = 10
        if target_y + pop_h > h - 10:
            target_y = max(10, h - pop_h - 10)

        self.coords(self.popover_window_id, target_x, target_y)

    def _dismiss_popover(self):
        if self.popover_window_id:
            self.delete(self.popover_window_id)
            self.popover_window_id = None
        if self.popover_frame:
            self.popover_frame.destroy()
            self.popover_frame = None


class AccessibleRegionList(tk.Frame):
    """
    Keyboard-Accessible Region Inventory List.
    Reachable via Tab / Shift-Tab and activatable via Return / Space.
    Produces the same popover, rotation, and filter behavior as pointer interactions.
    """
    def __init__(self, parent, on_activate_region: Callable[[str], None], on_filter_region: Callable[[str], None]):
        super().__init__(parent, bg=config.COLOR_CARD_BG)
        self.on_activate_region = on_activate_region
        self.on_filter_region = on_filter_region

        header = tk.Frame(self, bg=config.COLOR_CARD_BG, pady=6)
        header.pack(fill="x", padx=12)

        tk.Label(
            header,
            text="GEOGRAPHIC REGIONS",
            font=("Inter", 8, "bold"),
            fg=config.COLOR_TEXT_DARK,
            bg=config.COLOR_CARD_BG
        ).pack(side="left")

        tk.Label(
            header,
            text="(Tab to navigate · Enter to inspect)",
            font=("Inter", 8),
            fg=config.COLOR_TEXT_DARK,
            bg=config.COLOR_CARD_BG
        ).pack(side="right")

        self.list_container = tk.Frame(self, bg=config.COLOR_CARD_BG)
        self.list_container.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        self.region_items: List[Dict] = []
        self.active_index: int = 0

    def update_regions(self, regions: List[Dict]):
        """Re-render accessible region cards."""
        self.region_items = regions
        for widget in self.list_container.winfo_children():
            widget.destroy()

        if not regions:
            tk.Label(
                self.list_container,
                text="No active regions for current filter.",
                font=("Inter", 9),
                fg=config.COLOR_TEXT_MUTED,
                bg=config.COLOR_CARD_BG,
                pady=16
            ).pack()
            return

        for idx, r in enumerate(regions):
            card = tk.Frame(
                self.list_container,
                bg=config.COLOR_CARD_SURFACE,
                highlightthickness=1,
                highlightbackground=config.COLOR_CARD_BORDER,
                padx=12,
                pady=8,
                takefocus=True,
                cursor=config.CURSOR_POINTER
            )
            card.pack(fill="x", pady=2)

            left_f = tk.Frame(card, bg=config.COLOR_CARD_SURFACE)
            left_f.pack(side="left", fill="both", expand=True)

            r_name = r["name"]
            tk.Label(
                left_f,
                text=r_name,
                font=("Inter", 9, "bold"),
                fg=config.COLOR_TEXT_PRIMARY,
                bg=config.COLOR_CARD_SURFACE
            ).pack(anchor="w")

            tk.Label(
                left_f,
                text=f"{r['country']} · {', '.join(r['asset_groups'])}",
                font=("Inter", 8),
                fg=config.COLOR_TEXT_DARK,
                bg=config.COLOR_CARD_SURFACE
            ).pack(anchor="w")

            right_f = tk.Frame(card, bg=config.COLOR_CARD_SURFACE)
            right_f.pack(side="right")

            worst_sev = r["worst_severity"]
            sev_color = config.SEVERITY_COLORS.get(worst_sev, config.COLOR_SEV_LOW)

            pill = tk.Frame(right_f, bg="#18181C", highlightthickness=1, highlightbackground=sev_color, padx=5, pady=1)
            pill.pack(side="left", padx=(0, 8))
            tk.Label(pill, text=worst_sev, font=("Inter", 8, "bold"), fg=sev_color, bg="#18181C").pack()

            tk.Label(
                right_f,
                text=f"{r['count']} hosts",
                font=("Inter", 9, "bold"),
                fg=config.COLOR_TEXT_PRIMARY,
                bg=config.COLOR_CARD_SURFACE
            ).pack(side="left", padx=(0, 8))

            btn_filter = tk.Label(
                right_f,
                text="Filter →",
                font=("Inter", 8, "bold"),
                fg=config.COLOR_ACCENT,
                bg=config.COLOR_CARD_SURFACE,
                cursor=config.CURSOR_POINTER
            )
            btn_filter.pack(side="left")

            def make_handler(reg_data=r, card_w=card):
                def activate(e=None):
                    self.on_activate_region(reg_data["name"])

                def filter_table(e=None):
                    self.on_filter_region(reg_data["name"])

                def on_focus(e=None):
                    card_w.config(highlightbackground=config.COLOR_ACCENT)
                    self.on_activate_region(reg_data["name"])

                def on_blur(e=None):
                    card_w.config(highlightbackground=config.COLOR_CARD_BORDER)

                card_w.bind("<Button-1>", activate)
                card_w.bind("<Return>", activate)
                card_w.bind("<space>", activate)
                card_w.bind("<FocusIn>", on_focus)
                card_w.bind("<FocusOut>", on_blur)
                btn_filter.bind("<Button-1>", filter_table)

            make_handler(r, card)
