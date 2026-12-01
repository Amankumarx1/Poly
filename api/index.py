"""Vercel Python Serverless WSGI entrypoint for Poly AI Workspace."""

import sys
import traceback
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from app import app  # noqa: E402
except Exception as exc:
    from flask import Flask, jsonify

    _err_summary = f"{type(exc).__name__}: {exc}"
    _tb = traceback.format_exc()
    print(f"[VERCEL BOOT FAILURE] {_err_summary}\n{_tb}", file=sys.stderr, flush=True)

    app = Flask(__name__)

    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def _vercel_boot_error(path: str):
        return jsonify({
            "ok": False,
            "error": "Poly startup failed on serverless runtime.",
            "detail": _err_summary,
        }), 500

application = app
