"""
Production WSGI Entry Point for Poly AI Workspace.
Can be invoked directly via Python:
    python wsgi.py
Or served via Waitress CLI / Gunicorn:
    waitress-serve --port=5000 wsgi:app
    gunicorn -w 4 -b 0.0.0.0:5000 wsgi:app
"""
import os
import sys
from app import app
from poly.config import Config

# Expose WSGI application object
application = app

if __name__ == "__main__":
    port = int(os.getenv("PORT", Config.PORT))
    host = os.getenv("HOST", Config.HOST)
    threads = int(os.getenv("WAITRESS_THREADS", 32))
    
    from waitress import serve
    print(f"============================================================")
    print(f" Poly Production Server (Waitress WSGI)")
    print(f" Listening on http://{host}:{port}")
    print(f" Worker threads: {threads} | Connection limit: 512 | Timeout: 180s")
    print(f" Logs writing to: {Config.LOG_FILE}")
    print(f"============================================================")
    # ident="" suppresses the "Server: waitress" response header (reduces fingerprinting)
    # When HOST=127.0.0.1, bind IPv4 & IPv6 loopback so localhost works cleanly without exposing LAN
    if host == "127.0.0.1":
        serve(
            app,
            listen=f"127.0.0.1:{port} [::1]:{port}",
            threads=threads,
            channel_timeout=180,
            connection_limit=512,
            max_request_header_size=16384,
            max_request_body_size=Config.MAX_CONTENT_LENGTH,
            cleanup_interval=10,
            ident="",
        )
    else:
        serve(
            app,
            host=host,
            port=port,
            threads=threads,
            channel_timeout=180,
            connection_limit=512,
            max_request_header_size=16384,
            max_request_body_size=Config.MAX_CONTENT_LENGTH,
            cleanup_interval=10,
            ident="",
        )
