from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import time

from backend.app import create_app


def _make_app(tmp_path: Path, ttl_seconds: int = 3600):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(
        sandbox_root=sandbox_dir,
        db_path=db_file,
        session_ttl_seconds=ttl_seconds,
    )
    return app, app.test_client(), db_file


def test_unauthenticated_requests_rejected_across_all_protected_endpoints(tmp_path: Path):
    _, client, _ = _make_app(tmp_path)

    # Public endpoints remain accessible
    assert client.get("/api/health").status_code == 200
    status = client.get("/api/auth/status").get_json()
    assert status["authenticated"] is False
    assert status["setup_required"] is True

    # Every protected endpoint across all modules must return 401 when unauthenticated
    protected = [
        ("GET", "/api/safety/status", None),
        ("POST", "/api/safety/validate-path", {"candidatePath": "wipe_targets/x.txt", "mode": "wipe_target"}),
        ("POST", "/api/safety/sha256", {"candidatePath": "wipe_targets/x.txt"}),
        ("GET", "/api/safety/files", None),
        ("GET", "/api/cases", None),
        ("POST", "/api/cases", {"case_id": "UNAUTH-1", "title": "Test", "investigator": "Anon"}),
        ("GET", "/api/cases/UNAUTH-1", None),
        ("PUT", "/api/cases/UNAUTH-1", {"title": "X", "investigator": "Y"}),
        ("PATCH", "/api/cases/UNAUTH-1/close", None),
        ("GET", "/api/audit/cases/UNAUTH-1", None),
        ("GET", "/api/audit/verify", None),
        ("POST", "/api/audit/cases/UNAUTH-1/notes", {"description": "Hack"}),
        ("GET", "/api/fixtures", None),
        ("POST", "/api/fixtures/generate", {"case_id": "UNAUTH-1", "fixture_id": "F1"}),
        ("GET", "/api/erasure/targets", None),
        ("POST", "/api/erasure/targets/generate", {"case_id": "UNAUTH-1", "filename": "a.txt"}),
        ("POST", "/api/erasure/plan", {"case_id": "UNAUTH-1", "target": "T1", "method": "ZERO_FILL"}),
        ("POST", "/api/erasure/execute", {"plan_id": "P1", "confirmed": True, "confirm_filename": "a.txt"}),
        ("GET", "/api/erasure/results", None),
        ("GET", "/api/recovery/evidence", None),
        ("POST", "/api/recovery/scan", {"case_id": "UNAUTH-1", "fixture_id": "F1"}),
        ("GET", "/api/recovery/scans", None),
        ("POST", "/api/recovery/export", {"candidate_id": "C1"}),
        ("GET", "/api/recovery/history", None),
        ("GET", "/api/reports", None),
        ("GET", "/api/reports/preview/UNAUTH-1", None),
        ("POST", "/api/reports/generate", {"case_id": "UNAUTH-1", "format": "JSON"}),
        ("GET", "/api/reports/RPT-1/download", None),
        ("POST", "/api/auth/change-password", {"current_password": "a", "new_password": "b"}),
        ("GET", "/api/auth/events", None),
    ]
    for method, path, body in protected:
        resp = client.open(path, method=method, json=body)
        assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"
        assert resp.get_json()["code"] == "UNAUTHORIZED"


def test_setup_lockdown_scrypt_hashing_and_security_headers(tmp_path: Path):
    _, client, db_file = _make_app(tmp_path)

    # Weak password or invalid username rejected
    assert (
        client.post(
            "/api/auth/setup",
            json={"username": "examiner1", "display_name": "Examiner", "password": "short"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/auth/setup",
            json={"username": "bad user!", "display_name": "Examiner", "password": "StrongPass!23"},
        ).status_code
        == 400
    )

    # Valid initial setup
    setup_resp = client.post(
        "/api/auth/setup",
        json={
            "username": "lead_examiner",
            "display_name": "Alex Rivera",
            "password": "ForensicPass!2026",
        },
    )
    assert setup_resp.status_code == 201
    user = setup_resp.get_json()["user"]
    assert user["username"] == "lead_examiner"
    assert user["role"] == "EXAMINER"

    # Security headers & HttpOnly/SameSite cookie present
    set_cookie = setup_resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert setup_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert setup_resp.headers.get("X-Frame-Options") == "DENY"
    assert setup_resp.headers.get("Cache-Control") == "no-store"
    assert "Content-Security-Policy" in setup_resp.headers

    # Password stored as scrypt hash; session token stored only as SHA-256 hash
    with sqlite3.connect(str(db_file)) as conn:
        pw_hash = conn.execute(
            "SELECT password_hash FROM users WHERE username = 'lead_examiner'"
        ).fetchone()[0]
        assert pw_hash.startswith("scrypt:")
        assert "ForensicPass!2026" not in pw_hash

        sess_hash = conn.execute("SELECT token_hash FROM user_sessions").fetchone()[0]
        assert len(sess_hash) == 64

    # Subsequent setup attempt must be permanently blocked
    second_setup = client.post(
        "/api/auth/setup",
        json={
            "username": "attacker",
            "display_name": "Rogue",
            "password": "AnotherStrongPassword!1",
        },
    )
    assert second_setup.status_code == 403


def test_login_logout_token_revocation_and_session_expiry(tmp_path: Path):
    app, client, db_file = _make_app(tmp_path, ttl_seconds=1)

    client.post(
        "/api/auth/setup",
        json={
            "username": "examiner_a",
            "display_name": "Examiner A",
            "password": "SecurePassword!99",
        },
    )
    assert client.get("/api/cases").status_code == 200

    # Logout revokes session and clears cookie
    logout = client.post("/api/auth/logout")
    assert logout.status_code == 200
    assert client.get("/api/cases").status_code == 401

    # Invalid password rejected & recorded in auth_events
    bad_login = client.post(
        "/api/auth/login",
        json={"username": "examiner_a", "password": "WrongPassword!99"},
    )
    assert bad_login.status_code == 401

    # Valid login works, then expires after 1 second TTL
    good_login = client.post(
        "/api/auth/login",
        json={"username": "examiner_a", "password": "SecurePassword!99"},
    )
    assert good_login.status_code == 200
    assert client.get("/api/cases").status_code == 200

    # Backdate expires_at slightly past now to test expiry deterministically without flaky sleep
    expired_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE user_sessions SET expires_at = ?", (expired_ts,))
        conn.commit()

    expired_resp = client.get("/api/cases")
    assert expired_resp.status_code == 401
    assert "expired" in expired_resp.get_json()["error"].lower()

    # Also test natural 1s wall-clock expiry
    client.post(
        "/api/auth/login",
        json={"username": "examiner_a", "password": "SecurePassword!99"},
    )
    time.sleep(1.15)
    assert client.post("/api/erasure/targets/generate", json={"case_id": "X", "filename": "a.txt"}).status_code == 401

    # Auth events logged cleanly
    client.post(
        "/api/auth/login",
        json={"username": "examiner_a", "password": "SecurePassword!99"},
    )
    events = client.get("/api/auth/events").get_json()["events"]
    event_types = {e["event_type"] for e in events}
    assert {"EXAMINER_REGISTERED", "LOGIN_FAILED", "LOGIN_SUCCESS", "LOGOUT"}.issubset(event_types)


def test_disabled_account_and_password_change_enforcement(tmp_path: Path):
    app, client, db_file = _make_app(tmp_path)
    secondary_client = app.test_client()

    setup_resp = client.post(
        "/api/auth/setup",
        json={
            "username": "examiner_pw",
            "display_name": "Examiner PW",
            "password": "OldPassword!123",
        },
    )
    assert setup_resp.status_code == 201
    primary_cookie = setup_resp.headers.get("Set-Cookie", "").split(";", 1)[0].split("=", 1)[1]

    # Log in from a separate client/session and confirm both sessions can access protected APIs
    sec_login = secondary_client.post(
        "/api/auth/login",
        json={"username": "examiner_pw", "password": "OldPassword!123"},
    )
    assert sec_login.status_code == 200
    assert client.get("/api/cases").status_code == 200
    assert secondary_client.get("/api/cases").status_code == 200

    # Wrong current password rejected without revoking sessions
    assert (
        client.post(
            "/api/auth/change-password",
            json={"current_password": "WrongOldPassword!", "new_password": "NewPassword!456"},
        ).status_code
        == 401
    )
    assert secondary_client.get("/api/cases").status_code == 200

    # Valid password change must revoke ALL existing active sessions immediately
    cp_resp = client.post(
        "/api/auth/change-password",
        json={"current_password": "OldPassword!123", "new_password": "NewPassword!456"},
    )
    assert cp_resp.status_code == 200
    assert cp_resp.get_json()["reauth_required"] is True

    # Verify both the cleared primary client, a replay of the raw primary cookie, and the
    # untouched secondary session cookie are all rejected with 401 across protected endpoints
    assert client.get("/api/cases").status_code == 401
    assert (
        client.get(
            "/api/cases",
            headers={"Cookie": f"strive_session={primary_cookie}"},
        ).status_code
        == 401
    )
    for method, path in [
        ("GET", "/api/cases"),
        ("GET", "/api/auth/events"),
        ("GET", "/api/audit/verify"),
        ("GET", "/api/recovery/evidence"),
        ("GET", "/api/erasure/targets"),
    ]:
        assert secondary_client.open(path, method=method).status_code == 401
    assert client.get("/api/auth/events").status_code == 401

    # Database must reflect revoked=1 and non-null revoked_at for all sessions
    with sqlite3.connect(str(db_file)) as conn:
        rows = conn.execute("SELECT revoked, revoked_at FROM user_sessions").fetchall()
        assert len(rows) == 2
        assert all(int(r[0]) == 1 and r[1] for r in rows)

    # Old password fails; new password authenticates cleanly
    assert (
        client.post(
            "/api/auth/login",
            json={"username": "examiner_pw", "password": "OldPassword!123"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"username": "examiner_pw", "password": "NewPassword!456"},
        ).status_code
        == 200
    )
    assert client.get("/api/cases").status_code == 200

    # Auth events include registration, logins, failure, and password change
    events = client.get("/api/auth/events").get_json()["events"]
    event_types = [e["event_type"] for e in events]
    assert "PASSWORD_CHANGED" in event_types
    assert "LOGIN_FAILED" in event_types
    assert "LOGIN_SUCCESS" in event_types

    # Disabling user account blocks all sensitive operations server-side immediately
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE users SET is_active = 0 WHERE username = 'examiner_pw'")
        conn.commit()

    for method, path, body in [
        ("POST", "/api/cases", {"case_id": "C1", "title": "Case", "investigator": "Ex"}),
        ("POST", "/api/recovery/scan", {"case_id": "C1", "fixture_id": "F1"}),
        ("POST", "/api/recovery/export", {"candidate_id": "CAND1"}),
        ("POST", "/api/erasure/plan", {"case_id": "C1", "target": "T1", "method": "ZERO_FILL"}),
        ("POST", "/api/erasure/execute", {"plan_id": "P1", "confirmed": True, "confirm_filename": "a.txt"}),
    ]:
        r = client.open(path, method=method, json=body)
        assert r.status_code == 403

