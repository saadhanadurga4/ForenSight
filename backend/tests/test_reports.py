import json
from pathlib import Path
import sqlite3

from pypdf import PdfReader
import pytest

from backend.app import create_app
from backend.core.crypto import sha256_file_readonly
from backend.reporting import service as report_service
from backend.tests.auth_helper import authenticate_test_client


def _seed_full_case(client, case_id: str, fixture_id: str, wipe_name: str):
    assert (
        client.post(
            "/api/cases",
            json={
                "case_id": case_id,
                "title": f"Investigation {case_id}",
                "description": f"Integrated workflow for {case_id}",
                "investigator": "Lead Examiner",
            },
        ).status_code
        == 201
    )

    gen = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": case_id,
            "fixture_id": fixture_id,
            "image_size_kb": 128,
            "file_types": ["JPEG", "PNG", "PDF"],
        },
    )
    assert gen.status_code == 201

    scan = client.post(
        "/api/recovery/scan",
        json={"case_id": case_id, "fixture_id": fixture_id},
    )
    assert scan.status_code == 201
    scan_data = scan.get_json()
    cand_id = scan_data["candidates"][0]["candidate_id"]
    assert (
        client.post(
            "/api/recovery/export",
            json={"candidate_id": cand_id},
        ).status_code
        == 200
    )

    tgt = client.post(
        "/api/erasure/targets/generate",
        json={
            "case_id": case_id,
            "filename": wipe_name,
            "size_kb": 64,
            "content_type": "TEXT",
        },
    )
    assert tgt.status_code == 201
    plan = client.post(
        "/api/erasure/plan",
        json={
            "case_id": case_id,
            "target": tgt.get_json()["target_id"],
            "method": "ZERO_FILL",
        },
    )
    assert plan.status_code == 201
    assert (
        client.post(
            "/api/erasure/execute",
            json={
                "plan_id": plan.get_json()["plan_id"],
                "confirmed": True,
                "confirm_filename": wipe_name,
            },
        ).status_code
        == 200
    )
    return gen.get_json()["manifest"], scan_data


def test_integrated_json_and_pdf_reports_hashes_and_non_mutation(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    manifest, _ = _seed_full_case(client, "RPT-CASE-A", "RPT-FIX-A", "wipe_a.txt")
    evidence_path = sandbox_dir / "evidence_images" / manifest["image_name"]
    _, evidence_sha_before = sha256_file_readonly(evidence_path)

    with sqlite3.connect(str(db_file)) as conn:
        audit_before = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

    # Preview endpoint
    prev_resp = client.get("/api/reports/preview/RPT-CASE-A")
    assert prev_resp.status_code == 200
    assert prev_resp.get_json()["summary"]["audit_integrity_status"] == "VALID"

    # Generate JSON report
    json_resp = client.post(
        "/api/reports/generate",
        json={"case_id": "RPT-CASE-A", "format": "JSON"},
    )
    assert json_resp.status_code == 201
    json_meta = json_resp.get_json()
    assert json_meta["format"] == "JSON"
    assert json_meta["audit_integrity_status"] == "VALID"
    assert json_meta["relative_path"].startswith("exports/reports/RPT-CASE-A/")

    json_file = (sandbox_dir / json_meta["relative_path"]).resolve()
    assert json_file.is_relative_to((sandbox_dir / "exports").resolve())
    jsize, jsha = sha256_file_readonly(json_file)
    assert jsize == json_meta["file_size"]
    assert jsha == json_meta["file_sha256"]

    parsed_json = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed_json["report_schema_version"] == "1.0.0"
    assert parsed_json["case"]["case_id"] == "RPT-CASE-A"
    assert len(parsed_json["evidence_fixtures"]) == 1
    assert len(parsed_json["recovery_scans"]) == 1
    assert len(parsed_json["recovered_candidates"]) == 3
    assert len(parsed_json["erasure_operations"]) == 1
    assert parsed_json["audit"]["integrity_status"] == "VALID"
    assert "synthetic_vs_real_evidence" in parsed_json["disclosures"]

    # Generate PDF report
    pdf_resp = client.post(
        "/api/reports/generate",
        json={"case_id": "RPT-CASE-A", "format": "PDF"},
    )
    assert pdf_resp.status_code == 201
    pdf_meta = pdf_resp.get_json()
    assert pdf_meta["format"] == "PDF"
    assert pdf_meta["audit_integrity_status"] == "VALID"

    pdf_file = (sandbox_dir / pdf_meta["relative_path"]).resolve()
    assert pdf_file.is_relative_to((sandbox_dir / "exports").resolve())
    psize, psha = sha256_file_readonly(pdf_file)
    assert psize == pdf_meta["file_size"]
    assert psha == pdf_meta["file_sha256"]

    # Open & parse generated PDF with pypdf
    reader = PdfReader(str(pdf_file))
    assert len(reader.pages) >= 1
    raw_pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    normalized_text = " ".join(raw_pdf_text.split())
    assert "RPT-CASE-A" in normalized_text
    assert "RPT-FIX-A.img" in normalized_text
    assert "ZERO_FILL" in normalized_text
    assert "AUDIT CHAIN INTEGRITY STATUS: VALID" in normalized_text
    assert "NOT NIST SP 800-88" in normalized_text

    # Download endpoint returns exact file bytes
    dl = client.get(f"/api/reports/{pdf_meta['report_id']}/download")
    assert dl.status_code == 200
    assert dl.data == pdf_file.read_bytes()

    # Evidence image and audit_logs must be completely untouched by report generation
    _, evidence_sha_after = sha256_file_readonly(evidence_path)
    assert evidence_sha_after == evidence_sha_before
    with sqlite3.connect(str(db_file)) as conn:
        audit_after = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    assert audit_after == audit_before
    assert client.get("/api/audit/verify").get_json()["valid"] is True


def test_multi_case_isolation_closed_case_and_missing_case(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    _seed_full_case(client, "CASE-ALPHA", "FIX-ALPHA", "alpha_wipe.txt")
    _seed_full_case(client, "CASE-BETA", "FIX-BETA", "beta_wipe.txt")

    # Missing case -> 404
    assert (
        client.post(
            "/api/reports/generate",
            json={"case_id": "NO-SUCH-CASE", "format": "JSON"},
        ).status_code
        == 404
    )
    assert client.get("/api/reports/preview/NO-SUCH-CASE").status_code == 404

    # Closed case CAN still generate read-only forensic reports per policy
    assert client.patch("/api/cases/CASE-ALPHA/close").status_code == 200
    alpha_resp = client.post(
        "/api/reports/generate",
        json={"case_id": "CASE-ALPHA", "format": "JSON"},
    )
    assert alpha_resp.status_code == 201
    alpha_json = json.loads(
        (sandbox_dir / alpha_resp.get_json()["relative_path"]).read_text(encoding="utf-8")
    )
    assert alpha_json["case"]["status"] == "Closed"
    assert [f["fixture_id"] for f in alpha_json["evidence_fixtures"]] == ["FIX-ALPHA"]
    assert [e["relative_path"] for e in alpha_json["erasure_operations"]] == [
        "wipe_targets/alpha_wipe.txt"
    ]
    assert all(e["case_id"] == "CASE-ALPHA" for e in alpha_json["audit"]["entries"])

    beta_resp = client.post(
        "/api/reports/generate",
        json={"case_id": "CASE-BETA", "format": "JSON"},
    )
    assert beta_resp.status_code == 201
    beta_json = json.loads(
        (sandbox_dir / beta_resp.get_json()["relative_path"]).read_text(encoding="utf-8")
    )
    assert [f["fixture_id"] for f in beta_json["evidence_fixtures"]] == ["FIX-BETA"]
    assert [e["relative_path"] for e in beta_json["erasure_operations"]] == [
        "wipe_targets/beta_wipe.txt"
    ]

    assert len(client.get("/api/reports?case_id=CASE-ALPHA").get_json()["reports"]) == 1
    assert len(client.get("/api/reports?case_id=CASE-BETA").get_json()["reports"]) == 1


def test_tampered_audit_chain_reflected_in_reports(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    _seed_full_case(client, "TAMPER-RPT-01", "TAMPER-FIX-01", "tamper_wipe.txt")

    # Tamper directly with audit_logs
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute(
            "UPDATE audit_logs SET description = 'FORGED RECORD' WHERE sequence_num = 2"
        )
        conn.commit()

    json_meta = client.post(
        "/api/reports/generate",
        json={"case_id": "TAMPER-RPT-01", "format": "JSON"},
    ).get_json()
    assert json_meta["audit_integrity_status"] == "TAMPERED"
    jdata = json.loads(
        (sandbox_dir / json_meta["relative_path"]).read_text(encoding="utf-8")
    )
    assert jdata["audit"]["integrity_status"] == "TAMPERED"
    assert jdata["audit"]["verification"]["valid"] is False
    assert len(jdata["audit"]["verification"]["issues"]) >= 1

    pdf_meta = client.post(
        "/api/reports/generate",
        json={"case_id": "TAMPER-RPT-01", "format": "PDF"},
    ).get_json()
    assert pdf_meta["audit_integrity_status"] == "TAMPERED"
    reader = PdfReader(str(sandbox_dir / pdf_meta["relative_path"]))
    pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "AUDIT CHAIN INTEGRITY STATUS: TAMPERED" in pdf_text
    assert "MODIFIED_ENTRY" in pdf_text


def test_non_overwrite_and_failed_report_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    assert (
        client.post(
            "/api/cases",
            json={"case_id": "SAFE-RPT-01", "title": "Safe Report", "investigator": "QA"},
        ).status_code
        == 201
    )

    # 1. Existing report file collision must return 409 and preserve existing bytes
    fixed_uuid = type("U", (), {"hex": "11111111112222222222333333333344"})
    monkeypatch.setattr(report_service.uuid, "uuid4", lambda: fixed_uuid)
    pre_dir = sandbox_dir / "exports" / "reports" / "SAFE-RPT-01"
    pre_dir.mkdir(parents=True, exist_ok=True)
    pre_file = pre_dir / "SAFE-RPT-01_RPT-1111111111.json"
    pre_file.write_bytes(b"KEEP-EXISTING-REPORT")

    collision = client.post(
        "/api/reports/generate",
        json={"case_id": "SAFE-RPT-01", "format": "JSON"},
    )
    assert collision.status_code == 409
    assert pre_file.read_bytes() == b"KEEP-EXISTING-REPORT"
    monkeypatch.undo()

    # 2. Failed PDF generation cleans up partial file and inserts no orphan DB row
    def fail_pdf(*args, **kwargs):
        raise OSError("Simulated PDF write failure")

    monkeypatch.setattr(report_service, "write_pdf_report", fail_pdf)
    failed = client.post(
        "/api/reports/generate",
        json={"case_id": "SAFE-RPT-01", "format": "PDF"},
    )
    assert failed.status_code == 500
    assert client.get("/api/reports?case_id=SAFE-RPT-01").get_json()["reports"] == []
    assert list(pre_dir.glob("*.pdf")) == []
