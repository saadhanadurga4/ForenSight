from pathlib import Path
import sqlite3

import pytest

from backend.app import create_app
from backend.core.audit import GENESIS_PREV_HASH, append_audit_entry, compute_audit_hash
from backend.core.errors import NotFound
from backend.tests.auth_helper import authenticate_test_client


def _setup_case_with_logs(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    r = client.post(
        "/api/cases",
        json={
            "case_id": "AUDIT-CASE-01",
            "title": "Audit Chain Verification Case",
            "description": "Testing tamper-evident logging",
            "investigator": "Examiner Zero",
        },
    )
    assert r.status_code == 201

    r_up = client.put(
        "/api/cases/AUDIT-CASE-01",
        json={
            "title": "Audit Chain Updated",
            "description": "Updated scope",
            "investigator": "Examiner Zero",
        },
    )
    assert r_up.status_code == 200

    r_note = client.post(
        "/api/audit/cases/AUDIT-CASE-01/notes",
        json={"description": "Checked evidence seal intact."},
    )
    assert r_note.status_code == 201

    r_close = client.patch("/api/cases/AUDIT-CASE-01/close")
    assert r_close.status_code == 200

    return app, client, db_file


def test_hash_chain_links_and_deterministic_serialization(tmp_path: Path):
    _, client, _ = _setup_case_with_logs(tmp_path)

    resp = client.get("/api/audit/cases/AUDIT-CASE-01")
    assert resp.status_code == 200
    logs = resp.get_json()["logs"]
    assert len(logs) == 4
    assert [l["operation_type"] for l in logs] == [
        "CASE_CREATED",
        "CASE_UPDATED",
        "INVESTIGATOR_NOTE",
        "CASE_CLOSED",
    ]

    assert logs[0]["sequence_num"] == 1
    assert logs[0]["prev_hash"] == GENESIS_PREV_HASH

    for i, entry in enumerate(logs):
        if i > 0:
            assert entry["prev_hash"] == logs[i - 1]["entry_hash"]
        recomputed = compute_audit_hash(
            sequence_num=entry["sequence_num"],
            log_id=entry["log_id"],
            case_id=entry["case_id"],
            operation_type=entry["operation_type"],
            description=entry["description"],
            timestamp=entry["timestamp"],
            prev_hash=entry["prev_hash"],
        )
        assert entry["entry_hash"] == recomputed

    verify = client.get("/api/audit/cases/AUDIT-CASE-01/verify")
    assert verify.status_code == 200
    v_json = verify.get_json()
    assert v_json["valid"] is True
    assert v_json["total_entries"] == 4
    assert v_json["case_entry_count"] == 4
    assert v_json["issues"] == []


def test_audit_requires_existing_case_and_rejects_bad_input(tmp_path: Path):
    _, client, db_file = _setup_case_with_logs(tmp_path)

    with pytest.raises(NotFound):
        append_audit_entry(db_file, "NON-EXISTENT", "SCAN", "Should fail")

    assert client.get("/api/audit/cases/NON-EXISTENT").status_code == 404
    assert client.get("/api/audit/cases/NON-EXISTENT/verify").status_code == 404
    assert (
        client.post(
            "/api/audit/cases/NON-EXISTENT/notes",
            json={"description": "Missing case"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/audit/cases/AUDIT-CASE-01/notes",
            json={"description": ""},
        ).status_code
        == 400
    )


def test_detects_modified_entry(tmp_path: Path):
    _, client, db_file = _setup_case_with_logs(tmp_path)

    with sqlite3.connect(str(db_file)) as conn:
        conn.execute(
            "UPDATE audit_logs SET description = 'Tampered note' WHERE sequence_num = 2"
        )
        conn.commit()

    v = client.get("/api/audit/verify").get_json()
    assert v["valid"] is False
    issue_types = {i["issue_type"] for i in v["issues"]}
    assert "MODIFIED_ENTRY" in issue_types


def test_detects_deleted_middle_first_and_tail_entries(tmp_path: Path):
    # 1. Middle entry deletion
    t1 = tmp_path / "mid"
    _, c1, db1 = _setup_case_with_logs(t1)
    with sqlite3.connect(str(db1)) as conn:
        conn.execute("DELETE FROM audit_logs WHERE sequence_num = 2")
        conn.commit()
    v1 = c1.get("/api/audit/verify").get_json()
    assert v1["valid"] is False
    types1 = {i["issue_type"] for i in v1["issues"]}
    assert "DELETED_ENTRY" in types1
    assert "BROKEN_HASH_LINK" in types1

    # 2. First (genesis) entry deletion
    t2 = tmp_path / "first"
    _, c2, db2 = _setup_case_with_logs(t2)
    with sqlite3.connect(str(db2)) as conn:
        conn.execute("DELETE FROM audit_logs WHERE sequence_num = 1")
        conn.commit()
    v2 = c2.get("/api/audit/verify").get_json()
    assert v2["valid"] is False
    types2 = {i["issue_type"] for i in v2["issues"]}
    assert "DELETED_ENTRY" in types2
    assert "BROKEN_HASH_LINK" in types2

    # 3. Tail (last) entry deletion
    t3 = tmp_path / "tail"
    _, c3, db3 = _setup_case_with_logs(t3)
    with sqlite3.connect(str(db3)) as conn:
        conn.execute("DELETE FROM audit_logs WHERE sequence_num = 4")
        conn.commit()
    v3 = c3.get("/api/audit/verify").get_json()
    assert v3["valid"] is False
    types3 = {i["issue_type"] for i in v3["issues"]}
    assert "DELETED_ENTRY" in types3


def test_detects_reordered_entries_and_broken_hash_links(tmp_path: Path):
    # 1. Reorder two rows' sequence_num & timestamps
    t1 = tmp_path / "reorder"
    _, c1, db1 = _setup_case_with_logs(t1)
    with sqlite3.connect(str(db1)) as conn:
        conn.execute("UPDATE audit_logs SET sequence_num = 99 WHERE id = 2")
        conn.execute("UPDATE audit_logs SET sequence_num = 2 WHERE id = 3")
        conn.execute("UPDATE audit_logs SET sequence_num = 3 WHERE id = 2")
        conn.commit()
    v1 = c1.get("/api/audit/verify").get_json()
    assert v1["valid"] is False
    types1 = {i["issue_type"] for i in v1["issues"]}
    assert "REORDERED_ENTRY" in types1
    assert "MODIFIED_ENTRY" in types1

    # 2. Broken prev_hash link
    t2 = tmp_path / "broken_link"
    _, c2, db2 = _setup_case_with_logs(t2)
    with sqlite3.connect(str(db2)) as conn:
        conn.execute(
            "UPDATE audit_logs SET prev_hash = ? WHERE sequence_num = 3",
            ("f" * 64,),
        )
        conn.commit()
    v2 = c2.get("/api/audit/verify").get_json()
    assert v2["valid"] is False
    types2 = {i["issue_type"] for i in v2["issues"]}
    assert "BROKEN_HASH_LINK" in types2
    assert "MODIFIED_ENTRY" in types2

