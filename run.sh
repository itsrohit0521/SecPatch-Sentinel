#!/usr/bin/env bash
# SecPatch Sentinel - Unix/macOS Launcher
cd "$(dirname "$0")" || exit 1

echo "===================================================================="
echo "  SecPatch Sentinel — Patch Operations Simulator (Demo Mode)"
echo "===================================================================="
echo ""

if command -v python3 >/dev/null 2>&1; then
    exec python3 main.py "$@"
elif command -v python >/dev/null 2>&1; then
    exec python main.py "$@"
else
    echo "[!] Neither 'python3' nor 'python' was found in PATH."
    echo "[!] Please install Python 3.8+ with Tkinter."
    exit 1
fi
