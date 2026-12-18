"""
Application Configuration and Theme Constants
SecPatch Sentinel — Patch Operations Simulator
"""
import os
from datetime import datetime, timezone

# Application Meta
APP_TITLE = "SecPatch Sentinel — Patch Operations Simulator"
APP_VERSION = "v3.6.0-SIMULATOR"
ORGANIZATION = "CyberShield Defense Operations (Portfolio Demo)"
DEMO_BANNER_TEXT = "DEMO MODE — SIMULATED DATA / NO LIVE ENDPOINT ACTIONS"

# Database Configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "patch_management.db")

import platform

# Standard Clean Cursor Constants
if platform.system() == "Darwin":
    CURSOR_POINTER = "pointinghand"
    CURSOR_DEFAULT = "arrow"
    CURSOR_TEXT = "ibeam"
else:
    CURSOR_POINTER = "hand2"
    CURSOR_DEFAULT = "arrow"
    CURSOR_TEXT = "xterm"

# Theme & Palette: Flat Minimalist SaaS Design System
# Flat surfaces, no glassmorphism, no glow effects, no gradients, no blur anywhere.
COLOR_BG_DARK = "#0A0A0B"        # Near-black canvas background
COLOR_CARD_BG = "#121214"        # Flat panel surface
COLOR_CARD_SURFACE = "#16161A"   # Secondary flat surface
COLOR_SURFACE_ELEVATED = "#16161A" # Secondary flat surface
COLOR_CARD_BORDER = "#1E1E22"    # 1px hairline border (rgba(255,255,255,0.07))
COLOR_BORDER_HAIRLINE = "#1E1E22" # 1px hairline border
COLOR_CARD_SPECULAR = "#1E1E22"  # Flat hairline edge
COLOR_CARD_BORDER_GLOW = "#1E1E22" # Flat border (no glow)
COLOR_BORDER_GLOW = "#1E1E22"
COLOR_DIVIDER = "#1A1A1E"        # 1px flat internal divider
COLOR_HOVER_TINT = "#18181C"     # Subtle flat background hover tint
COLOR_SURFACE_HOVER = "#18181C"

# Single Accent Color (Muted Indigo): USED ONLY on active sidebar item & primary buttons
COLOR_ACCENT = "#7C8CFF"
COLOR_ACCENT_HOVER = "#6B7AFF"
COLOR_ACCENT_FG = "#FFFFFF"

# Compatibility aliases
COLOR_AUDIT_INDIGO = "#7C8CFF"
COLOR_AUDIT_PURPLE = "#7C8CFF"
COLOR_AUDIT_VIOLET = "#7C8CFF"
COLOR_AUDIT_SLATE = "#A1A1AA"
COLOR_AUDIT_BORDER = "#1E1E22"
COLOR_AUDIT_SPECULAR = "#1E1E22"
COLOR_AUDIT_READY = "#10B981"

# Enterprise Regulatory Frameworks
REGULATORY_FRAMEWORKS = [
    ("ALL", "All Controls", "Global"),
    ("ISO27001", "ISO 27001", "A.12.6.1 Technical Vulnerability Management"),
    ("SOC2", "SOC 2 Type II", "CC6.8 / CC7.1 Vulnerability Mitigation"),
    ("HIPAA", "HIPAA Security", "§164.308(a)(1)(ii)(B) Risk Management"),
    ("NIST", "NIST CSF 2.0", "PR.IP-12 / DE.CM-8 Vulnerability Remediation"),
    ("GDPR", "GDPR Article 32", "Security of Processing & Confidentiality"),
    ("PCIDSS", "PCI DSS v4.0", "Requirement 6.3.3 Security Patch Installation")
]

# Sidebar & Navigation
COLOR_SIDEBAR_BG = "#121214"      # Flat panel sidebar
COLOR_SIDEBAR_BORDER = "#1E1E22"  # 1px hairline right border
COLOR_SIDEBAR_ACTIVE_BG = "#16161A" # Subtle flat tint for active item
COLOR_SIDEBAR_ACTIVE_BAR = "#7C8CFF" # Thin 2px accent bar on left
COLOR_SIDEBAR_ACTIVE_FG = "#F4F4F5" # Crisp flat white text
COLOR_SIDEBAR_MUTED = "#8E8E93"   # Plain text nav items
COLOR_SIDEBAR_LABEL = "#52525B"   # Small section category headers

# Topbar / Workspace Header
COLOR_HEADER_BG = "#0A0A0B"      # Clean top bar background
COLOR_NAV_BG = "#121214"
COLOR_NAV_PILL_BG = "#16161A"
COLOR_NAV_PILL_ACTIVE = "#7C8CFF"
COLOR_NAV_PILL_ACTIVE_FG = "#FFFFFF"
COLOR_NAV_PILL_BORDER = "#1E1E22"

# Grayscale Typography: Inter scale (400/500/600), Tabular Numbers
COLOR_TEXT_PRIMARY = "#F4F4F5"   # Pure flat off-white
COLOR_TEXT_SECONDARY = "#A1A1AA" # Neutral secondary gray
COLOR_TEXT_MUTED = "#A1A1AA"     # Neutral gray
COLOR_TEXT_DARK = "#71717A"      # Dark neutral / labels
COLOR_TEXT_TERTIARY = "#71717A"  # Dark neutral / tertiary
COLOR_BEIGE = "#F4F4F5"          # Normalized to clean neutral
COLOR_BEIGE_LIGHT = "#FFFFFF"
COLOR_BEIGE_MUTED = "#A1A1AA"

# Simulator Demo Indicator
COLOR_BANNER_BG = "#121214"
COLOR_BANNER_BORDER = "#1E1E22"
COLOR_BANNER_TEXT = "#A1A1AA"

# Severity Colors: STRICTLY RESERVED FOR MEANING (Never decorative)
# Red = Critical, Amber = High, Blue = Medium, Gray = Low
COLOR_SEV_CRITICAL = "#EF4444"
COLOR_SEV_HIGH = "#F59E0B"
COLOR_SEV_MEDIUM = "#3B82F6"
COLOR_SEV_LOW = "#6B7280"

COLOR_ROSE = COLOR_SEV_CRITICAL
COLOR_AMBER = COLOR_SEV_HIGH
COLOR_CYAN = COLOR_SEV_MEDIUM
COLOR_EMERALD = "#10B981"
COLOR_INDIGO = COLOR_ACCENT
COLOR_PURPLE = COLOR_ACCENT

SEVERITY_COLORS = {
    "CRITICAL": COLOR_SEV_CRITICAL,
    "HIGH": COLOR_SEV_HIGH,
    "MEDIUM": COLOR_SEV_MEDIUM,
    "LOW": COLOR_SEV_LOW
}

# Status Colors
STATUS_COLORS = {
    "COMPLIANT": "#10B981",
    "NON-COMPLIANT": COLOR_SEV_CRITICAL,
    "PENDING_APPROVAL": COLOR_SEV_HIGH,
    "APPROVED": "#10B981",
    "PLANNED": COLOR_TEXT_MUTED,
    "SCHEDULED": COLOR_SEV_MEDIUM,
    "RUNNING": COLOR_ACCENT,
    "REBOOT_PENDING": COLOR_SEV_HIGH,
    "VERIFYING": COLOR_ACCENT,
    "COMPLETED": "#10B981",
    "FAILED": COLOR_SEV_CRITICAL,
    "PAUSED": COLOR_SEV_HIGH,
    "CANCELLED": COLOR_TEXT_DARK
}

# SLA Policy Windows (Hours)
SLA_HOURS = {
    "CRITICAL": 48,
    "HIGH": 120,
    "MEDIUM": 360,
    "LOW": 720
}

# Criticality Weights for Prioritization
CRITICALITY_SCORES = {
    "TIER_1_MISSION_CRITICAL": 25,
    "TIER_2_BUSINESS_OPS": 15,
    "TIER_3_SUPPORT": 5
}

# Real-Time Telemetry Intervals
TELEMETRY_INTERVAL_MS = 1500  # 1.5 seconds live GUI refresh

def get_utc_now_iso() -> str:
    """Returns the current UTC time formatted as an ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
