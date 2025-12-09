#!/usr/bin/env python3
"""
Password Generator GUI Launcher
Opens the modern neon/cyberpunk UI in a native desktop window.
"""
import threading
import time
import webbrowser
import sys
import os

# Add parent directory to path so we can import from src
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import webview
    HAS_WEBVIEW = True
except ImportError:
    HAS_WEBVIEW = False

from src.web_app import app

def run_flask():
    """Run Flask server in background (no console output)"""
    app.run(
        host='127.0.0.1',
        port=5000,
        debug=False,
        use_reloader=False,
        threaded=True
    )

def main():
    """Start Flask and open GUI"""
    # Start Flask in a background thread
    flask_thread = threading.Thread(target=run_flask, daemon=True)
    flask_thread.start()

    # Wait for Flask to start
    time.sleep(2)

    url = 'http://127.0.0.1:5000'

    if HAS_WEBVIEW:
        # Open as native desktop window
        webview.create_window(
            title='SecurePass - Password Generator',
            url=url,
            width=900,
            height=700,
            min_size=(800, 600)
        )
        webview.start(debug=False)
    else:
        # Fallback: open in default browser
        print("Opening in browser... (webview not installed)")
        print(f"URL: {url}")
        webbrowser.open(url)
        print("\nPress Ctrl+C to exit...")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nGoodbye!")
            sys.exit(0)

if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
