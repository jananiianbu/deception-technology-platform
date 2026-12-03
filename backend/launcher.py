"""
Unified Single-Software Launcher for the Deception Technology Platform.
Runs all 12 deception modules (Honeypot, Honeynet, Honeytoken, Honeyfile,
Decoy DB, Decoy Web, Cloud Infra, Network IDS, AI/ML Engine, Real-Time Alerts,
Centralized Dashboard, and PDF/CSV Reporting) inside one process and serves
the Web UI in the user's browser.
"""
import argparse
import os
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn


def _open_browser_when_ready(url: str):
    for _ in range(40):
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=1) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return
        except Exception:
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description="Deception Technology Platform Server")
    parser.add_argument("--host", default=os.environ.get("SERVER_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SERVER_PORT", "8000")))
    parser.add_argument("--no-browser", action="store_true", help="Run headless without opening browser")
    args = parser.parse_args()

    # Ensure multiprocessing / PyInstaller frozen imports work cleanly
    from app.main import app  # noqa: E402
    from app.config import DATA_DIR, settings  # noqa: E402

    browser_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{browser_host}:{args.port}"

    print("=" * 68)
    print("  DECEPTION TECHNOLOGY - All-in-One Cyber Threat Detection Software")
    print("=" * 68)
    print(f"  Web Dashboard : {url}")
    print(f"  API Docs      : {url}/docs")
    print(f"  SSH Honeypot  : {settings.SSH_HONEYPOT_HOST}:{settings.SSH_HONEYPOT_PORT}")
    print(f"  HTTP Honeypot : {settings.HTTP_HONEYPOT_HOST}:{settings.HTTP_HONEYPOT_PORT}")
    print(f"  Data Vault    : {DATA_DIR}")
    print("=" * 68)
    print("  All 12 modules active. Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Thread(target=_open_browser_when_ready, args=(url,), daemon=True).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    if sys.platform == "win32":
        import multiprocessing
        multiprocessing.freeze_support()
    main()
