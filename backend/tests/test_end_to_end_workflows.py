from pathlib import Path

from backend.app import create_app
from backend.tests.auth_helper import authenticate_test_client


def test_complete_ntro_workflow_end_to_end_and_live_http_spa(tmp_path: Path):
    """
    Exercises the entire NTRO workflow end-to-end through Flask HTTP endpoints and
    verifies serving of the production Vite bundle against an isolated temp DB/sandbox.
    """
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    dist_dir = Path(__file__).resolve().parent.parent.parent / "dist"
    assert (dist_dir / "index.html").is_file(), "Production frontend dist/index.html missing; run npm run build"

    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    anon_client = app.test_client()
    for route in ("/", "/recovery", "/erasure", "/fixtures", "/audit", "/reports"):
        resp = anon_client.get(route)
        assert resp.status_code == 200
        assert '<div id="root"></div>' in resp.get_data(as_text=True)
    assert anon_client.get("/api/auth/status").status_code == 200

    # 2. Full authenticated workflow
    client = authenticate_test_client(anon_client)

    assert (
        client.post(
            "/api/cases",
            json={
                "case_id": "E2E-NTRO-01",
                "title": "End-to-End NTRO Demonstration Case",
                "description": "Verifies every NTRO requirement against an isolated sandbox",
                "investigator": "Lead Forensic Examiner",
            },
        ).status_code
        == 201
    )

    # A. Shuffled fragmented fixture -> blind scan -> scatter-gather export
    f_resp = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "E2E-NTRO-01",
            "fixture_id": "E2E-SHUF-01",
            "image_size_kb": 512,
            "file_types": ["PNG", "JPEG", "PDF"],
            "layout": "fragmented_shuffled",
        },
    )
    assert f_resp.status_code == 201
    exp_map = {e["file_type"]: e["sha256"] for e in f_resp.get_json()["manifest"]["embedded_files"]}

    scan = client.post(
        "/api/recovery/scan",
        json={"case_id": "E2E-NTRO-01", "fixture_id": "E2E-SHUF-01", "enable_fragment_reassembly": True},
    ).get_json()
    for ftype in ("PNG", "JPEG", "PDF"):
        cand = next(c for c in scan["candidates"] if c["file_type"] == ftype and c["validation_status"] == "VALIDATED")
        assert cand["is_fragmented"] is True
        assert cand["candidate_sha256"] == exp_map[ftype]
        exp = client.post("/api/recovery/export", json={"candidate_id": cand["candidate_id"]}).get_json()
        assert exp["exported_sha256"] == exp_map[ftype]

    # B. FAT32 inspection
    fat = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "E2E-NTRO-01",
            "fixture_id": "E2E-FAT32-01",
            "image_size_kb": 512,
            "file_types": ["PNG", "DOCX"],
            "layout": "fat32",
        },
    )
    assert fat.status_code == 201
    fs_info = client.get("/api/filesystems/inspect/E2E-FAT32-01").get_json()
    assert fs_info["filesystems"][0]["filesystem"] == "FAT32"

    # C. Metadata cleansing -> Folder wipe -> Virtual Drive wipe
    tgt = client.post(
        "/api/erasure/targets/generate",
        json={"case_id": "E2E-NTRO-01", "filename": "e2e_photo.jpg", "size_kb": 8, "content_type": "JPEG"},
    ).get_json()
    clean = client.post(
        "/api/erasure/metadata/cleanse",
        json={"case_id": "E2E-NTRO-01", "target": tgt["target_id"]},
    ).get_json()
    assert clean["fields_removed_count"] >= 1

    assert (
        client.post(
            "/api/erasure/folders/generate",
            json={"case_id": "E2E-NTRO-01", "folder_name": "e2e_bundle"},
        ).status_code
        == 201
    )
    fwipe = client.post(
        "/api/erasure/folders/execute",
        json={
            "case_id": "E2E-NTRO-01",
            "folder": "e2e_bundle",
            "method": "DOD_3PASS",
            "confirmed": True,
            "confirm_folder_name": "e2e_bundle",
            "unlink_after_wipe": True,
            "rename_obfuscate": True,
        },
    ).get_json()
    assert fwipe["completed_count"] == 5 and fwipe["folder_removed"] is True

    vd = client.post(
        "/api/devices/virtual-disks/create",
        json={"case_id": "E2E-NTRO-01", "disk_name": "e2e_disk.img", "size_kb": 128},
    ).get_json()
    dwipe = client.post(
        "/api/devices/erase/execute",
        json={
            "case_id": "E2E-NTRO-01",
            "device_id": vd["device_id"],
            "mode": "VIRTUAL_CONTAINER",
            "method": "NIST_CLEAR",
            "confirmed": True,
            "confirm_device_id": vd["device_id"],
        },
    ).get_json()
    assert dwipe["verification_passed"] is True

    # D. Signed Merkle checkpoint + Signed JSON & PDF reports
    ck = client.post("/api/audit/checkpoints", json={})
    assert ck.status_code == 201
    ver_ck = client.get("/api/audit/checkpoints").get_json()
    assert ver_ck["all_valid"] is True

    for fmt in ("JSON", "PDF"):
        rpt = client.post("/api/reports/generate", json={"case_id": "E2E-NTRO-01", "format": fmt}).get_json()
        sig_ver = client.get(f"/api/reports/{rpt['report_id']}/verify").get_json()
        assert sig_ver["valid"] is True
        assert sig_ver["signature_valid"] is True
        assert sig_ver["hash_matches"] is True
