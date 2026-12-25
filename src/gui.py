#!/usr/bin/env python3
"""Optional native desktop wrapper using the same loopback server."""
from pathlib import Path
import sys
import threading

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.web_app import launch_url, local_server


def main():
    try:
        import webview
    except ImportError:
        from app import run_web
        return run_web()
    server = local_server()
    threading.Thread(target=server.run, daemon=True).start()
    webview.create_window("SecurePass", launch_url(), width=900, height=700, min_size=(800, 600))
    webview.start(debug=False)


if __name__ == "__main__":
    main()
