# app.py

import os
import sys
import signal
import atexit
import importlib.util
import socket



# Ensure 'app' package is importable
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
APP_DIR = os.path.join(BASE_DIR, "app")

if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from app import create_app, db, socketio

app = create_app()

def cleanup_on_exit(*args):
    print("\n[server] Shutting down gracefully...")

# Register cleanup handlers
signal.signal(signal.SIGINT, cleanup_on_exit)
signal.signal(signal.SIGTERM, cleanup_on_exit)
atexit.register(cleanup_on_exit)

if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    # Detect LAN IP automatically
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        local_ip = "localhost"

    ssl_cert = os.getenv("SHIELDNET_TLS_CERT")
    ssl_key = os.getenv("SHIELDNET_TLS_KEY")
    if bool(ssl_cert) != bool(ssl_key):
        raise RuntimeError("Set both SHIELDNET_TLS_CERT and SHIELDNET_TLS_KEY to enable HTTPS.")
    ssl_context = (ssl_cert, ssl_key) if ssl_cert and ssl_key else None
    scheme = "https" if ssl_context else "http"

    print("[server] Secure Transfer Server running:")
    print(f"   -> Local access: {scheme}://127.0.0.1:5000")
    print(f"   -> LAN access:   {scheme}://{local_ip}:5000")
    if ssl_context:
        print("   -> HTTPS is enabled. Ensure all client devices trust this certificate.")
    else:
        print("   -> HTTPS is not configured; remote browser transfers require HTTPS.")
    print("---------------------------------------------------")

    socketio.run(app, host='0.0.0.0', port=5000, debug=True, use_reloader=False, ssl_context=ssl_context)
