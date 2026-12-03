from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, make_response, request

from backend.core import auth
from backend.core.errors import InvalidInput

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_ttl() -> int:
    return int(current_app.config.get("SESSION_TTL_SECONDS", auth.DEFAULT_SESSION_TTL_SECONDS))


def _set_session_cookie(response, raw_token: str, max_age: int):
    response.set_cookie(
        auth.SESSION_COOKIE_NAME,
        raw_token,
        max_age=max_age,
        httponly=True,
        samesite="Lax",
        secure=False,  # Localhost HTTP 127.0.0.1
        path="/",
    )
    return response


@auth_bp.get("/status")
def auth_status_endpoint():
    db_path = _get_db_path()
    setup_required = not auth.has_any_user(db_path)
    raw_token = request.cookies.get(auth.SESSION_COOKIE_NAME)

    if setup_required or not raw_token:
        return (
            jsonify(
                {
                    "authenticated": False,
                    "setup_required": setup_required,
                    "user": None,
                }
            ),
            200,
        )

    try:
        user = auth.validate_session_token(db_path, raw_token)
        return (
            jsonify(
                {
                    "authenticated": True,
                    "setup_required": False,
                    "user": user,
                }
            ),
            200,
        )
    except Exception:
        resp = make_response(
            jsonify(
                {
                    "authenticated": False,
                    "setup_required": False,
                    "user": None,
                }
            ),
            200,
        )
        resp.delete_cookie(auth.SESSION_COOKIE_NAME, path="/")
        return resp


@auth_bp.post("/setup")
def setup_examiner_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")

    db_path = _get_db_path()
    auth.setup_initial_examiner(
        db_path,
        username=payload.get("username"),
        display_name=payload.get("display_name"),
        password=payload.get("password"),
    )
    user_info, raw_token = auth.login_examiner(
        db_path,
        username=payload.get("username"),
        password=payload.get("password"),
        ttl_seconds=_get_ttl(),
    )
    resp = make_response(jsonify({"user": user_info}), 201)
    return _set_session_cookie(resp, raw_token, _get_ttl())


@auth_bp.post("/login")
def login_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")

    db_path = _get_db_path()
    user_info, raw_token = auth.login_examiner(
        db_path,
        username=payload.get("username"),
        password=payload.get("password"),
        ttl_seconds=_get_ttl(),
    )
    resp = make_response(jsonify({"user": user_info}), 200)
    return _set_session_cookie(resp, raw_token, _get_ttl())


@auth_bp.post("/logout")
def logout_endpoint():
    raw_token = request.cookies.get(auth.SESSION_COOKIE_NAME)
    auth.logout_session(_get_db_path(), raw_token)
    resp = make_response(jsonify({"logged_out": True}), 200)
    resp.delete_cookie(auth.SESSION_COOKIE_NAME, path="/")
    return resp


@auth_bp.post("/change-password")
def change_password_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")

    user = getattr(g, "current_user", None)
    if not user:
        return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401

    auth.change_examiner_password(
        _get_db_path(),
        user_id=user["user_id"],
        current_password=payload.get("current_password"),
        new_password=payload.get("new_password"),
    )
    resp = make_response(jsonify({"updated": True, "reauth_required": True}), 200)
    resp.delete_cookie(auth.SESSION_COOKIE_NAME, path="/")
    return resp


@auth_bp.get("/events")
def list_auth_events_endpoint():
    events = auth.list_auth_events(_get_db_path())
    return jsonify({"events": events}), 200

