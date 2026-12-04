from pathlib import Path
import sys

# Ensure project root is on sys.path when executed directly as `python backend/app.py`
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from flask import Flask, g, jsonify, request, send_from_directory
from urllib.parse import urlparse

from backend.core import auth
from backend.core.db import init_db
from backend.core.errors import AppError, ForbiddenError
from backend.core.safety import SandboxGuard
from backend.routes.audit import audit_bp
from backend.routes.auth import auth_bp
from backend.routes.cases import cases_bp
from backend.routes.devices import devices_bp
from backend.routes.erasure import erasure_bp
from backend.routes.filesystems import filesystems_bp
from backend.routes.fixtures import fixtures_bp
from backend.routes.jobs import jobs_bp
from backend.routes.recovery import recovery_bp
from backend.routes.reports import reports_bp
from backend.routes.safety import safety_bp


_PUBLIC_API_ROUTES = {
    ("GET", "/api/health"),
    ("GET", "/api/auth/status"),
    ("POST", "/api/auth/setup"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/logout"),
}


def create_app(
    sandbox_root: Path | None = None,
    db_path: Path | None = None,
    session_ttl_seconds: int = auth.DEFAULT_SESSION_TTL_SECONDS,
) -> Flask:
    project_root = _PROJECT_ROOT
    dist_dir = project_root / "dist"
    resolved_sandbox = sandbox_root if sandbox_root is not None else (project_root / "sandbox_workspace")
    resolved_db = db_path if db_path is not None else (project_root / "data" / "forensics.db")
    resolved_keys = resolved_db.parent / "keys"

    app = Flask(
        __name__,
        static_folder=None,
    )

    sandbox_guard = SandboxGuard(resolved_sandbox)
    init_db(resolved_db)
    app.config["SANDBOX_GUARD"] = sandbox_guard
    app.config["DB_PATH"] = resolved_db
    app.config["KEYS_DIR"] = resolved_keys
    app.config["PROJECT_ROOT"] = project_root
    app.config["SESSION_TTL_SECONDS"] = session_ttl_seconds
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

    app.register_blueprint(auth_bp)
    app.register_blueprint(safety_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(fixtures_bp)
    app.register_blueprint(erasure_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(jobs_bp)
    app.register_blueprint(filesystems_bp)
    app.register_blueprint(devices_bp)

    @app.before_request
    def enforce_api_authentication_and_csrf():
        if not request.path.startswith("/api/"):
            return None

        # CSRF defense: reject cross-site browser requests on state-changing API calls
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sec_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_site == "cross-site":
                raise ForbiddenError("Cross-site state-changing API requests are forbidden (CSRF)")
            origin = (request.headers.get("Origin") or "").strip()
            if origin:
                parsed_origin = urlparse(origin)
                expected_host = request.host.split(":")[0].lower()
                origin_host = (parsed_origin.hostname or "").lower()
                if origin_host and origin_host != expected_host and origin_host not in ("127.0.0.1", "localhost"):
                    raise ForbiddenError("Cross-origin API request rejected (CSRF policy)")

        if (request.method, request.path) in _PUBLIC_API_ROUTES:
            return None

        raw_token = request.cookies.get(auth.SESSION_COOKIE_NAME)
        user = auth.validate_session_token(resolved_db, raw_token)
        g.current_user = user
        return None

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "mode": "sandbox_only"}), 200

    @app.errorhandler(AppError)
    def handle_app_error(err: AppError):
        return jsonify(err.to_dict()), err.status_code

    @app.errorhandler(OSError)
    def handle_os_error(err: OSError):
        return jsonify({"error": f"I/O error: {err}", "code": "IO_ERROR"}), 500

    @app.get("/")
    def serve_index():
        if dist_dir.exists() and (dist_dir / "index.html").is_file():
            return send_from_directory(dist_dir, "index.html")
        return jsonify(
            {
                "service": "STRIVE Secure Forensics Flask Backend",
                "frontend_built": False,
                "hint": "Run `npm run dev` for Vite dev server or `npm run build` to serve dist/.",
            }
        ), 200

    @app.get("/<path:subpath>")
    def serve_spa_or_static(subpath: str):
        if subpath.startswith("api/") or subpath == "api":
            return jsonify({"error": f"API endpoint '/{subpath}' not found", "code": "NOT_FOUND"}), 404

        if dist_dir.exists():
            candidate = (dist_dir / subpath).resolve()
            if candidate.is_relative_to(dist_dir.resolve()) and candidate.is_file():
                return send_from_directory(dist_dir, subpath)
            if (dist_dir / "index.html").is_file():
                return send_from_directory(dist_dir, "index.html")

        return jsonify({"error": "Frontend build (dist/) not found", "code": "NOT_FOUND"}), 404

    return app


if __name__ == "__main__":
    flask_app = create_app()
    flask_app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)

