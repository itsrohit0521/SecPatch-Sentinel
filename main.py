"""
Application Entry Point - SecPatch Sentinel — Patch Operations Simulator
"""
import sys
from core.database import DatabaseManager
from core.engine import PatchEngine
from gui.app import App

def main():
    print("=" * 68)
    print("  SecPatch Sentinel — Patch Operations Simulator")
    print("  [DEMO MODE — SIMULATED DATA / NO LIVE ENDPOINT ACTIONS]")
    print("=" * 68)
    print("[+] Initializing simulation SQLite database engine & baseline dataset...")
    db_manager = DatabaseManager()

    print("[+] Starting background telemetry loop & deployment pipeline workers...")
    engine = PatchEngine(db_manager)
    engine.start()

    print("[+] Launching Patch Operations Simulator GUI Interface...")
    app = App(db_manager, engine)

    def on_closing():
        print("[+] Gracefully stopping background engine workers...")
        engine.stop()
        app.destroy()
        sys.exit(0)

    app.protocol("WM_DELETE_WINDOW", on_closing)
    app.mainloop()

if __name__ == "__main__":
    main()
