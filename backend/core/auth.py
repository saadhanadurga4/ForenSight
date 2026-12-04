from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import uuid

from werkzeug.security import check_password_hash, generate_password_hash

from backend.core.crypto import sha256_bytes
from backend.core.errors import (
    ConflictError,
    ForbiddenError,
    InvalidInput,
    RateLimitError,
    UnauthorizedError,
)

USERNAME_PATTERN = re.compile(r"^[a-z0-9._-]{3,32}$")
SESSION_COOKIE_NAME = "strive_session"
DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60  # 8 hours
EXAMINER_ROLE = "EXAMINER"
LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 5
LOGIN_RATE_LIMIT_WINDOW_SECONDS = 60

_RATE_LOCK = threading.Lock()
_FAILED_ATTEMPTS: dict[tuple[str, str], list[float]] = {}


def reset_rate_limits() -> None:
    with _RATE_LOCK:
        _FAILED_ATTEMPTS.clear()


def _check_rate_limit(db_path: Path, username: str) -> None:
    key = (str(db_path.resolve()), username)
    now = time.monotonic()
    with _RATE_LOCK:
        recent = [ts for ts in _FAILED_ATTEMPTS.get(key, []) if now - ts < LOGIN_RATE_LIMIT_WINDOW_SECONDS]
        _FAILED_ATTEMPTS[key] = recent
        if len(recent) >= LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
            raise RateLimitError(
                f"Too many failed login attempts for '{username}'. Retry in {LOGIN_RATE_LIMIT_WINDOW_SECONDS} seconds."
            )


def _record_failed_attempt(db_path: Path, username: str) -> None:
    key = (str(db_path.resolve()), username)
    now = time.monotonic()
    with _RATE_LOCK:
        recent = [ts for ts in _FAILED_ATTEMPTS.get(key, []) if now - ts < LOGIN_RATE_LIMIT_WINDOW_SECONDS]
        recent.append(now)
        _FAILED_ATTEMPTS[key] = recent


def _clear_failed_attempts(db_path: Path, username: str) -> None:
    key = (str(db_path.resolve()), username)
    with _RATE_LOCK:
        _FAILED_ATTEMPTS.pop(key, None)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_username(username: object) -> str:
    if not isinstance(username, str) or not username.strip():
        raise InvalidInput("username is required")
    cleaned = username.strip().lower()
    if not USERNAME_PATTERN.match(cleaned):
        raise InvalidInput(
            "username must be 3–32 characters using lowercase letters, digits, '.', '_', or '-'"
        )
    return cleaned


def _validate_display_name(display_name: object) -> str:
    if not isinstance(display_name, str) or not display_name.strip():
        raise InvalidInput("display_name is required")
    cleaned = display_name.strip()
    if len(cleaned) < 2 or len(cleaned) > 80:
        raise InvalidInput("display_name must be between 2 and 80 characters")
    return cleaned


def _validate_password(password: object) -> str:
    if not isinstance(password, str):
        raise InvalidInput("password must be a string")
    if len(password) < 8 or len(password) > 128:
        raise InvalidInput("password must be between 8 and 128 characters")
    return password


def _record_auth_event(
    conn: sqlite3.Connection, username: str, event_type: str, detail: str
) -> None:
    conn.execute(
        """
        INSERT INTO auth_events (event_id, username, event_type, detail, timestamp)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            f"AUTH-{uuid.uuid4().hex[:10].upper()}",
            username,
            event_type,
            detail,
            _utc_now().isoformat(),
        ),
    )


def has_any_user(db_path: Path) -> bool:
    from backend.core.db import get_connection

    with get_connection(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    return int(row["cnt"]) > 0 if row else False


def setup_initial_examiner(
    db_path: Path,
    username: object,
    display_name: object,
    password: object,
) -> dict:
    """Creates the single initial local examiner account when no accounts exist yet."""
    from backend.core.db import get_connection

    clean_user = _validate_username(username)
    clean_name = _validate_display_name(display_name)
    clean_pw = _validate_password(password)
    pw_hash = generate_password_hash(clean_pw, method="scrypt")
    user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
    now = _utc_now().isoformat()

    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if existing and int(existing["cnt"]) > 0:
            raise ForbiddenError(
                "Initial examiner account is already configured; setup is locked"
            )
        try:
            conn.execute(
                """
                INSERT INTO users (
                    user_id, username, display_name, role, password_hash, is_active, created_at
                )
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (user_id, clean_user, clean_name, EXAMINER_ROLE, pw_hash, now),
            )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"Username '{clean_user}' already exists") from exc

        _record_auth_event(
            conn,
            clean_user,
            "EXAMINER_REGISTERED",
            f"Initial local examiner '{clean_user}' ({EXAMINER_ROLE}) configured.",
        )
        conn.commit()

    return {
        "user_id": user_id,
        "username": clean_user,
        "display_name": clean_name,
        "role": EXAMINER_ROLE,
        "created_at": now,
    }


def login_examiner(
    db_path: Path,
    username: object,
    password: object,
    ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
) -> tuple[dict, str]:
    """Authenticates examiner credentials and returns (user_dict, raw_session_token)."""
    from backend.core.db import get_connection

    clean_user = _validate_username(username)
    if not isinstance(password, str) or not password:
        raise InvalidInput("password is required")
    _check_rate_limit(db_path, clean_user)

    now_dt = _utc_now()
    now_iso = now_dt.isoformat()
    expires_iso = (now_dt + timedelta(seconds=ttl_seconds)).isoformat()

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT user_id, username, display_name, role, password_hash, is_active
            FROM users
            WHERE username = ?
            """,
            (clean_user,),
        ).fetchone()

        if row is None or not check_password_hash(row["password_hash"], password):
            _record_failed_attempt(db_path, clean_user)
            _record_auth_event(
                conn,
                clean_user,
                "LOGIN_FAILED",
                "Invalid examiner username or password.",
            )
            conn.commit()
            raise UnauthorizedError("Invalid username or password")

        if int(row["is_active"]) != 1:
            _record_failed_attempt(db_path, clean_user)
            _record_auth_event(
                conn,
                clean_user,
                "LOGIN_FAILED",
                "Disabled examiner account attempted login.",
            )
            conn.commit()
            raise ForbiddenError("Examiner account is disabled")

        if row["role"] != EXAMINER_ROLE:
            raise ForbiddenError("Insufficient role permissions")

        _clear_failed_attempts(db_path, clean_user)

        raw_token = secrets.token_urlsafe(32)
        token_hash = sha256_bytes(raw_token.encode("utf-8"))
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"

        conn.execute(
            """
            INSERT INTO user_sessions (
                session_id, token_hash, user_id, created_at, expires_at, revoked
            )
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (session_id, token_hash, row["user_id"], now_iso, expires_iso),
        )
        conn.execute(
            "UPDATE users SET last_login_at = ? WHERE user_id = ?",
            (now_iso, row["user_id"]),
        )
        _record_auth_event(
            conn,
            clean_user,
            "LOGIN_SUCCESS",
            f"Examiner session {session_id} started.",
        )
        conn.commit()

        user_info = {
            "user_id": row["user_id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
            "session_id": session_id,
            "expires_at": expires_iso,
        }
    return user_info, raw_token


def validate_session_token(db_path: Path, raw_token: str | None) -> dict:
    """Verifies an opaque session token against user_sessions and active EXAMINER status."""
    from backend.core.db import get_connection

    if not raw_token or not isinstance(raw_token, str):
        raise UnauthorizedError("Authentication required")

    token_hash = sha256_bytes(raw_token.encode("utf-8"))
    now_iso = _utc_now().isoformat()

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.session_id, s.expires_at, s.revoked,
                   u.user_id, u.username, u.display_name, u.role, u.is_active
            FROM user_sessions s
            JOIN users u ON u.user_id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if row is None or int(row["revoked"]) == 1:
            raise UnauthorizedError("Invalid or revoked session")

        if row["expires_at"] <= now_iso:
            conn.execute(
                "UPDATE user_sessions SET revoked = 1, revoked_at = ? WHERE session_id = ?",
                (now_iso, row["session_id"]),
            )
            conn.commit()
            raise UnauthorizedError("Session expired; please sign in again")

        if int(row["is_active"]) != 1:
            raise ForbiddenError("Examiner account is disabled")

        if row["role"] != EXAMINER_ROLE:
            raise ForbiddenError("Insufficient role permissions")

    return {
        "user_id": row["user_id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "session_id": row["session_id"],
        "expires_at": row["expires_at"],
    }


def logout_session(db_path: Path, raw_token: str | None) -> None:
    from backend.core.db import get_connection

    if not raw_token:
        return
    token_hash = sha256_bytes(raw_token.encode("utf-8"))
    now_iso = _utc_now().isoformat()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.session_id, u.username
            FROM user_sessions s
            JOIN users u ON u.user_id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if row is not None:
            conn.execute(
                "UPDATE user_sessions SET revoked = 1, revoked_at = ? WHERE session_id = ?",
                (now_iso, row["session_id"]),
            )
            _record_auth_event(
                conn,
                row["username"],
                "LOGOUT",
                f"Examiner session {row['session_id']} terminated.",
            )
            conn.commit()


def change_examiner_password(
    db_path: Path, user_id: str, current_password: object, new_password: object
) -> None:
    from backend.core.db import get_connection

    if not isinstance(current_password, str) or not current_password:
        raise InvalidInput("current_password is required")
    clean_new = _validate_password(new_password)
    new_hash = generate_password_hash(clean_new, method="scrypt")
    now_iso = _utc_now().isoformat()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT username, password_hash FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None or not check_password_hash(row["password_hash"], current_password):
            raise UnauthorizedError("Current password is incorrect")

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE user_id = ?",
            (new_hash, user_id),
        )
        revoked_cur = conn.execute(
            """
            UPDATE user_sessions
            SET revoked = 1, revoked_at = ?
            WHERE user_id = ? AND revoked = 0
            """,
            (now_iso, user_id),
        )
        _record_auth_event(
            conn,
            row["username"],
            "PASSWORD_CHANGED",
            f"Examiner password updated; revoked {revoked_cur.rowcount} active session(s).",
        )
        conn.commit()


def list_auth_events(db_path: Path, limit: int = 50) -> list[dict]:
    from backend.core.db import get_connection

    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT event_id, username, event_type, detail, timestamp
            FROM auth_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "event_id": r["event_id"],
            "username": r["username"],
            "event_type": r["event_type"],
            "detail": r["detail"],
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]

