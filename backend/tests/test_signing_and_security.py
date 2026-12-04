from pathlib import Path
import sqlite3
import time

from backend.app import create_app
from backend.core.audit import append_audit_entry, compute_audit_hash
from backend.core.auth import reset_rate_limits
from backend.core.db import create_case
from backend.core.jobs import get_job, submit_background_job
from backend.tests.auth_helper import authenticate_test_client


def _setup(tmp_path: Path):
    reset_rate_limits()
    app = create_app(sandbox_root=tmp_path / "sandbox", db_path=tmp_path / "data" / "forensics.db")
    client = app.test_client()
    authenticate_test_client(client)
    return app, client, tmp_path / "data" / "forensics.db", tmp_path / "sandbox"


def test_ed25519_merkle_checkpoint_detects_recomputed_chain_forgery(tmp_path: Path):
    app, client, db_file, _ = _setup(tmp_path)
    create_case(db_file, "SIGN-CASE-01", "Signing Test", "Audit signing", "Examiner")
    append_audit_entry(db_file, "SIGN-CASE-01", "EVIDENCE_NOTE", "Original event 1")
    append_audit_entry(db_file, "SIGN-CASE-01", "EVIDENCE_NOTE", "Original event 2")

    cp_resp = client.post("/api/audit/checkpoints")
    assert cp_resp.status_code == 201
    cp = cp_resp.get_json()
    assert cp["algorithm"] == "Ed25519"
    assert len(cp["merkle_root"]) == 64

    verify_ok = client.get("/api/audit/checkpoints")
    assert verify_ok.status_code == 200
    assert verify_ok.get_json()["all_valid"] is True

    # Simulate an attacker with DB write access modifying entry #2 and recalculating the entire
    # unkeyed SHA-256 chain cleanly so verify_audit_chain() alone would see valid links:
    with sqlite3.connect(str(db_file)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute(
            "UPDATE audit_logs SET description = 'Forged clean event' WHERE sequence_num = 2"
        )
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        prev_h = "0" * 64
        for r in rows:
            new_h = compute_audit_hash(
                int(r["sequence_num"]),
                r["log_id"],
                r["case_id"],
                r["operation_type"],
                "Forged clean event" if int(r["sequence_num"]) == 2 else r["description"],
                r["timestamp"],
                prev_h,
            )
            conn.execute(
                "UPDATE audit_logs SET prev_hash = ?, entry_hash = ? WHERE id = ?",
                (prev_h, new_h, r["id"]),
            )
            prev_h = new_h
        conn.commit()

    # Signed Merkle checkpoint MUST catch the rewritten history!
    verify_forged = client.get("/api/audit/checkpoints").get_json()
    assert verify_forged["all_valid"] is False
    assert verify_forged["checkpoints"][0]["merkle_matches_history"] is False


def test_signed_reports_and_tamper_detection(tmp_path: Path):
    _, client, db_file, sandbox = _setup(tmp_path)
    create_case(db_file, "SIGN-CASE-02", "Report Signing", "PDF signing", "Examiner")

    gen_resp = client.post(
        "/api/reports/generate",
        json={"case_id": "SIGN-CASE-02", "format": "JSON"},
    )
    assert gen_resp.status_code == 201
    meta = gen_resp.get_json()
    assert meta["signature_algorithm"] == "Ed25519"
    assert meta["signature_file"].endswith(".sig.json")

    ver_ok = client.get(f"/api/reports/{meta['report_id']}/verify").get_json()
    assert ver_ok["valid"] is True
    assert ver_ok["hash_matches"] is True
    assert ver_ok["signature_valid"] is True

    # Tamper 1 byte in exported JSON report
    report_file = sandbox / meta["relative_path"]
    raw = report_file.read_bytes()
    report_file.write_bytes(raw + b" ")

    ver_bad = client.get(f"/api/reports/{meta['report_id']}/verify").get_json()
    assert ver_bad["valid"] is False
    assert ver_bad["hash_matches"] is False


def test_login_rate_limit_and_csrf_protection(tmp_path: Path):
    reset_rate_limits()
    app = create_app(sandbox_root=tmp_path / "sandbox", db_path=tmp_path / "data" / "forensics.db")
    client = app.test_client()
    client.post(
        "/api/auth/setup",
        json={"username": "rate_user", "display_name": "Rate User", "password": "StrongPass!23"},
    )
    client.post("/api/auth/logout")

    # Cross-site header blocked on POST
    csrf_resp = client.post(
        "/api/auth/login",
        json={"username": "rate_user", "password": "StrongPass!23"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert csrf_resp.status_code == 403

    csrf_origin = client.post(
        "/api/auth/login",
        json={"username": "rate_user", "password": "StrongPass!23"},
        headers={"Origin": "https://attacker.invalid"},
    )
    assert csrf_origin.status_code == 403

    # 5 bad logins succeed with 401; 6th triggers 429 RATE_LIMITED
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            json={"username": "rate_user", "password": "WrongPassword!"},
        )
        assert r.status_code == 401

    locked = client.post(
        "/api/auth/login",
        json={"username": "rate_user", "password": "StrongPass!23"},
    )
    assert locked.status_code == 429
    assert locked.get_json()["code"] == "RATE_LIMITED"


def test_background_job_runner_and_api(tmp_path: Path):
    _, client, db_file, _ = _setup(tmp_path)

    def work(progress):
        progress(50, "Halfway done")
        return {"processed": 42}

    job = submit_background_job(db_file, "TEST_OP", None, work, "Starting")
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        cur = get_job(db_file, job["job_id"])
        if cur["status"] in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.05)

    resp = client.get(f"/api/jobs/{job['job_id']}")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "COMPLETED"
    assert body["progress_pct"] == 100
    assert body["result"]["processed"] == 42
