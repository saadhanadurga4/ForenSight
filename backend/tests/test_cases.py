from pathlib import Path

from backend.app import create_app
from backend.tests.auth_helper import authenticate_test_client


def _make_client(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())
    return app, client, sandbox_dir, db_file


def test_create_list_get_case_lifecycle(tmp_path: Path):
    _, client, _, _ = _make_client(tmp_path)

    # Initially empty
    empty = client.get("/api/cases")
    assert empty.status_code == 200
    assert empty.get_json()["cases"] == []

    # Create case
    created = client.post(
        "/api/cases",
        json={
            "case_id": "CASE-2026-001",
            "title": "USB Thumb Drive Triage",
            "description": "Synthetic image inspection for demo.",
            "investigator": "Alice Morgan",
        },
    )
    assert created.status_code == 201
    c = created.get_json()
    assert c["case_id"] == "CASE-2026-001"
    assert c["title"] == "USB Thumb Drive Triage"
    assert c["investigator"] == "Alice Morgan"
    assert c["status"] == "Open"
    assert c["created_at"]
    assert c["updated_at"]

    # List all
    listed = client.get("/api/cases")
    assert listed.status_code == 200
    assert len(listed.get_json()["cases"]) == 1

    # Get single
    fetched = client.get("/api/cases/CASE-2026-001")
    assert fetched.status_code == 200
    assert fetched.get_json()["title"] == "USB Thumb Drive Triage"


def test_duplicate_id_missing_case_and_input_validation(tmp_path: Path):
    _, client, _, _ = _make_client(tmp_path)

    # Create initial
    res1 = client.post(
        "/api/cases",
        json={
            "case_id": "CASE_DUP_1",
            "title": "Initial Case",
            "investigator": "Bob Lee",
        },
    )
    assert res1.status_code == 201

    # Duplicate ID -> 409 Conflict
    dup = client.post(
        "/api/cases",
        json={
            "case_id": "CASE_DUP_1",
            "title": "Duplicate Attempt",
            "investigator": "Bob Lee",
        },
    )
    assert dup.status_code == 409
    assert dup.get_json()["code"] == "CONFLICT"

    # Invalid case_id / missing fields -> 400
    bad_payloads = [
        {"case_id": "bad id with spaces", "title": "Valid", "investigator": "Jane"},
        {"case_id": "A", "title": "Valid", "investigator": "Jane"},
        {"case_id": "VALID-1", "title": "", "investigator": "Jane"},
        {"case_id": "VALID-2", "title": "Valid Title", "investigator": ""},
    ]
    for bad in bad_payloads:
        resp = client.post("/api/cases", json=bad)
        assert resp.status_code == 400
        assert resp.get_json()["code"] == "INVALID_INPUT"

    # Missing case -> 404
    assert client.get("/api/cases/NO-SUCH-CASE").status_code == 404
    assert (
        client.put(
            "/api/cases/NO-SUCH-CASE",
            json={"title": "Valid Title", "description": "", "investigator": "Valid Examiner"},
        ).status_code
        == 404
    )
    assert client.patch("/api/cases/NO-SUCH-CASE/close").status_code == 404


def test_update_close_and_status_filtering(tmp_path: Path):
    _, client, _, _ = _make_client(tmp_path)

    client.post(
        "/api/cases",
        json={
            "case_id": "CASE-EDIT-1",
            "title": "Original Title",
            "description": "Before edit",
            "investigator": "Examiner A",
        },
    )

    # Update open case
    updated = client.put(
        "/api/cases/CASE-EDIT-1",
        json={
            "title": "Updated Title",
            "description": "After edit",
            "investigator": "Examiner B",
        },
    )
    assert updated.status_code == 200
    u_json = updated.get_json()
    assert u_json["title"] == "Updated Title"
    assert u_json["description"] == "After edit"
    assert u_json["investigator"] == "Examiner B"
    assert u_json["status"] == "Open"

    # Close case
    closed = client.patch("/api/cases/CASE-EDIT-1/close")
    assert closed.status_code == 200
    assert closed.get_json()["status"] == "Closed"

    # Editing closed case is rejected
    edit_closed = client.put(
        "/api/cases/CASE-EDIT-1",
        json={"title": "Should Fail", "description": "", "investigator": "Examiner B"},
    )
    assert edit_closed.status_code == 400

    # Double-closing returns 409 Conflict
    double_close = client.patch("/api/cases/CASE-EDIT-1/close")
    assert double_close.status_code == 409

    # Status filter query parameter
    client.post(
        "/api/cases",
        json={
            "case_id": "CASE-OPEN-2",
            "title": "Still Open",
            "investigator": "Examiner C",
        },
    )
    open_list = client.get("/api/cases?status=Open").get_json()["cases"]
    closed_list = client.get("/api/cases?status=Closed").get_json()["cases"]
    assert [c["case_id"] for c in open_list] == ["CASE-OPEN-2"]
    assert [c["case_id"] for c in closed_list] == ["CASE-EDIT-1"]


def test_persists_across_app_restart_and_stored_outside_frontend(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"

    app1 = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    c1 = authenticate_test_client(app1.test_client())
    res = c1.post(
        "/api/cases",
        json={
            "case_id": "PERSIST-01",
            "title": "Restart Persistence Check",
            "description": "Verify SQLite durability",
            "investigator": "Dr. Forensic",
        },
    )
    assert res.status_code == 201

    # Simulate fresh application restart pointing to same SQLite file
    app2 = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    c2 = authenticate_test_client(app2.test_client())
    fetched = c2.get("/api/cases/PERSIST-01")
    assert fetched.status_code == 200
    assert fetched.get_json()["title"] == "Restart Persistence Check"

    # Verify default app DB path is inside data/ and outside src/, public/, dist/
    default_app = create_app(sandbox_root=sandbox_dir)
    default_db: Path = default_app.config["DB_PATH"]
    assert default_db.parent.name == "data"
    assert "public" not in default_db.parts
    assert "dist" not in default_db.parts
    assert "src" not in default_db.parts
