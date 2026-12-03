from pathlib import Path
import struct

import pytest

from backend.app import create_app
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.db import get_connection
from backend.fixtures.sample_builders import build_valid_jpeg, build_valid_pdf, build_valid_png
from backend.recovery import scanner
from backend.tests.auth_helper import authenticate_test_client


def _setup_with_fixture(tmp_path: Path, fixture_id: str = "REC-FIX-01"):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    assert (
        client.post(
            "/api/cases",
            json={
                "case_id": "REC-CASE-01",
                "title": "Read-Only Signature Carving Test",
                "investigator": "Forensic Analyst",
            },
        ).status_code
        == 201
    )

    gen = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "REC-CASE-01",
            "fixture_id": fixture_id,
            "image_size_kb": 256,
            "file_types": ["JPEG", "PNG", "PDF"],
        },
    )
    assert gen.status_code == 201
    manifest = gen.get_json()["manifest"]
    return app, client, sandbox_dir, db_file, manifest


def test_carves_validates_and_exports_matching_manifest_oracle(tmp_path: Path):
    _, client, sandbox_dir, _, manifest = _setup_with_fixture(tmp_path)
    evidence_path = sandbox_dir / "evidence_images" / manifest["image_name"]
    _, evidence_hash_initial = sha256_file_readonly(evidence_path)

    # List registered evidence only
    ev_list = client.get("/api/recovery/evidence?case_id=REC-CASE-01").get_json()["evidence"]
    assert len(ev_list) == 1
    assert ev_list[0]["fixture_id"] == "REC-FIX-01"

    # Run recovery scan (manifest is NOT read by scanner; used only as test oracle below)
    scan_resp = client.post(
        "/api/recovery/scan",
        json={"case_id": "REC-CASE-01", "fixture_id": "REC-FIX-01"},
    )
    assert scan_resp.status_code == 201
    scan = scan_resp.get_json()

    assert scan["status"] == "COMPLETED"
    assert scan["evidence_unchanged"] is True
    assert scan["evidence_sha256_before"] == evidence_hash_initial
    assert scan["evidence_sha256_after"] == evidence_hash_initial
    assert scan["validated_count"] == 3
    assert scan["candidates_found"] == 3

    # Verify exact offsets & SHA-256 hashes against ground-truth manifest oracle
    by_type = {c["file_type"]: c for c in scan["candidates"]}
    for oracle in manifest["embedded_files"]:
        carved = by_type[oracle["file_type"]]
        assert carved["validation_status"] == "VALIDATED"
        assert carved["start_offset"] == oracle["start_offset"]
        assert carved["end_offset"] == oracle["end_offset"]
        assert carved["carved_size"] == oracle["file_size"]
        assert carved["candidate_sha256"] == oracle["sha256"]

    # Export each validated candidate and verify destination, hash, and unchanged source
    for cand in scan["candidates"]:
        exp_resp = client.post(
            "/api/recovery/export",
            json={"candidate_id": cand["candidate_id"]},
        )
        assert exp_resp.status_code == 200
        exp = exp_resp.get_json()
        assert exp["hash_verified"] is True
        assert exp["exported_sha256"] == cand["candidate_sha256"]
        assert exp["evidence_unchanged"] is True
        assert exp["exported_path"].startswith("exports/")

        exported_file = (sandbox_dir / exp["exported_path"]).resolve()
        assert exported_file.is_relative_to((sandbox_dir / "exports").resolve())
        _, actual_exp_sha = sha256_file_readonly(exported_file)
        assert actual_exp_sha == cand["candidate_sha256"]

        # Re-exporting same candidate or overwriting existing export is blocked
        dup_exp = client.post(
            "/api/recovery/export",
            json={"candidate_id": cand["candidate_id"]},
        )
        assert dup_exp.status_code == 409

    # Source evidence SHA-256 remains identical after scanning + all exports
    _, evidence_hash_final = sha256_file_readonly(evidence_path)
    assert evidence_hash_final == evidence_hash_initial

    # Scan history, scan detail, candidate detail, and export history endpoints
    assert len(client.get("/api/recovery/scans?case_id=REC-CASE-01").get_json()["scans"]) == 1
    assert client.get(f"/api/recovery/scans/{scan['scan_id']}").status_code == 200
    assert (
        client.get(f"/api/recovery/candidates/{scan['candidates'][0]['candidate_id']}").status_code
        == 200
    )
    assert len(client.get("/api/recovery/history?case_id=REC-CASE-01").get_json()["history"]) == 3

    # Verify audit trail entries & chain integrity
    logs = client.get("/api/audit/cases/REC-CASE-01").get_json()["logs"]
    op_types = [l["operation_type"] for l in logs]
    assert "RECOVERY_SCAN_STARTED" in op_types
    assert "RECOVERY_CANDIDATE_FOUND" in op_types
    assert "RECOVERY_SCAN_COMPLETED" in op_types
    assert op_types.count("RECOVERY_EXPORT_COMPLETED") == 3
    assert client.get("/api/audit/cases/REC-CASE-01/verify").get_json()["valid"] is True


def test_detects_signatures_crossing_chunk_boundaries(tmp_path: Path):
    _, client, sandbox_dir, db_file, manifest = _setup_with_fixture(tmp_path, "BOUNDARY-01")
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    guard = app.config["SANDBOX_GUARD"]

    # Force a tiny prime chunk size (e.g., 13 bytes) so 8-byte PNG & 5-byte PDF & 3-byte JPEG
    # signatures cross chunk boundaries, and assert identical candidate detection
    scan = scanner.run_recovery_scan(
        sandbox=guard,
        db_path=db_file,
        case_id="REC-CASE-01",
        fixture_id="BOUNDARY-01",
        scan_chunk_size=13,
    )
    assert scan["validated_count"] == 3
    by_type = {c["file_type"]: c for c in scan["candidates"]}
    for oracle in manifest["embedded_files"]:
        assert by_type[oracle["file_type"]]["start_offset"] == oracle["start_offset"]
        assert by_type[oracle["file_type"]]["candidate_sha256"] == oracle["sha256"]


def test_png_crc32_malformed_partial_invalid_and_overlapping_candidates(tmp_path: Path):
    _, client, sandbox_dir, db_file, _ = _setup_with_fixture(tmp_path, "EDGE-FIX-01")
    img_path = sandbox_dir / "evidence_images" / "EDGE-FIX-01.img"

    # Build a synthetic buffer with:
    # 1) Malformed JPEG header (FF D8 FF 00 garbage -> INVALID)
    # 2) PNG with corrupt CRC32 inside IDAT (IHDR valid -> PARTIAL, NOT VALIDATED)
    # 3) Truncated PDF with %PDF-1.4 + 1 0 obj, no %%EOF (-> PARTIAL)
    # 4) Valid JPEG containing a nested duplicate FF D8 FF inside its APP1/COM comment (-> overlapping handled safely)
    valid_png = bytearray(build_valid_png(seed=9, width=16, height=16))
    # Corrupt last byte of IDAT CRC32
    idat_idx = valid_png.find(b"IDAT")
    assert idat_idx != -1
    idat_len = struct.unpack(">I", valid_png[idat_idx - 4 : idat_idx])[0]
    valid_png[idat_idx + 4 + idat_len] ^= 0xFF

    valid_jpeg = bytearray(build_valid_jpeg(seed=2, blocks_per_side=2))
    # Inject a COM marker containing duplicate JPEG SOI+marker bytes inside valid JPEG
    nested_com = b"\xFF\xFE" + struct.pack(">H", 7) + b"\xFF\xD8\xFF\xE0\x00"
    jpeg_with_overlap = bytes(valid_jpeg[:2]) + nested_com + bytes(valid_jpeg[2:])

    valid_pdf = build_valid_pdf("Overlap Check", "EDGE-FIX-01")
    truncated_pdf = valid_pdf[: len(valid_pdf) // 2]

    buf = bytearray(b"\x00" * 32768)
    buf[512 : 512 + 12] = b"\xFF\xD8\xFF\x00BADJPEG!"
    buf[2048 : 2048 + len(valid_png)] = valid_png
    buf[8192 : 8192 + len(truncated_pdf)] = truncated_pdf
    buf[16384 : 16384 + len(jpeg_with_overlap)] = jpeg_with_overlap
    img_path.write_bytes(bytes(buf))

    scan_resp = client.post(
        "/api/recovery/scan",
        json={"case_id": "REC-CASE-01", "fixture_id": "EDGE-FIX-01"},
    )
    assert scan_resp.status_code == 201
    cands = scan_resp.get_json()["candidates"]

    statuses = {(c["file_type"], c["start_offset"]): c for c in cands}

    # Malformed JPEG is INVALID and cannot be exported
    bad_jpeg = statuses[("JPEG", 512)]
    assert bad_jpeg["validation_status"] == "INVALID"
    assert (
        client.post(
            "/api/recovery/export",
            json={"candidate_id": bad_jpeg["candidate_id"], "approve_partial": True},
        ).status_code
        == 400
    )

    # CRC-corrupted PNG is PARTIAL (never VALIDATED) and requires approve_partial=True
    bad_png = statuses[("PNG", 2048)]
    assert bad_png["validation_status"] == "PARTIAL"
    assert "CRC32" in bad_png["validation_detail"]
    assert (
        client.post(
            "/api/recovery/export",
            json={"candidate_id": bad_png["candidate_id"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/recovery/export",
            json={"candidate_id": bad_png["candidate_id"], "approve_partial": True},
        ).status_code
        == 200
    )

    # Truncated PDF is PARTIAL
    part_pdf = statuses[("PDF", 8192)]
    assert part_pdf["validation_status"] == "PARTIAL"

    # Outer JPEG is VALIDATED, and nested overlapping hit inside COM does not crash or corrupt it
    outer_jpeg = statuses[("JPEG", 16384)]
    assert outer_jpeg["validation_status"] == "VALIDATED"
    assert outer_jpeg["candidate_sha256"] == sha256_bytes(jpeg_with_overlap)
    assert any(
        c["metadata"].get("overlaps_validated_candidate") == outer_jpeg["candidate_id"]
        for c in cands
    )


def test_rejects_unregistered_outside_paths_closed_case_and_export_overwrite(tmp_path: Path):
    _, client, sandbox_dir, db_file, _ = _setup_with_fixture(tmp_path)

    # Unregistered .img file inside evidence_images/ must be rejected
    rogue_img = sandbox_dir / "evidence_images" / "ROGUE-UNREGISTERED.img"
    rogue_img.write_bytes(build_valid_png())
    assert (
        client.post(
            "/api/recovery/scan",
            json={"case_id": "REC-CASE-01", "fixture_id": "ROGUE-UNREGISTERED"},
        ).status_code
        == 403
    )

    # Outside/traversal paths rejected
    for bad in ["../outside", r"C:\Windows\System32", r"\\.\PhysicalDrive0"]:
        r = client.post(
            "/api/recovery/scan",
            json={"case_id": "REC-CASE-01", "fixture_id": bad},
        )
        assert r.status_code in (400, 403)

    # Scan valid image, then verify export cannot overwrite pre-existing export file or traverse outside exports/
    scan = client.post(
        "/api/recovery/scan",
        json={"case_id": "REC-CASE-01", "fixture_id": "REC-FIX-01"},
    ).get_json()
    cand = scan["candidates"][0]

    # Traversal export_subdir rejected
    bad_export = client.post(
        "/api/recovery/export",
        json={"candidate_id": cand["candidate_id"], "export_subdir": "../evidence_images"},
    )
    assert bad_export.status_code == 403

    # Pre-existing export file collision must fail with 409 and preserve original content
    ext = {"JPEG": "jpg", "PNG": "png", "PDF": "pdf"}[cand["file_type"]]
    collide_dir = sandbox_dir / "exports" / "collision_dir"
    collide_dir.mkdir(parents=True, exist_ok=True)
    collide_file = collide_dir / f"{cand['candidate_id']}_{cand['file_type'].lower()}_off_{cand['start_offset']}.{ext}"
    collide_file.write_bytes(b"EXISTING-EXPORT-PROTECTED")

    collision_resp = client.post(
        "/api/recovery/export",
        json={"candidate_id": cand["candidate_id"], "export_subdir": "collision_dir"},
    )
    assert collision_resp.status_code == 409
    assert collide_file.read_bytes() == b"EXISTING-EXPORT-PROTECTED"

    # Closed case cannot scan or export
    assert client.patch("/api/cases/REC-CASE-01/close").status_code == 200
    assert (
        client.post(
            "/api/recovery/scan",
            json={"case_id": "REC-CASE-01", "fixture_id": "REC-FIX-01"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/recovery/export",
            json={"candidate_id": cand["candidate_id"]},
        ).status_code
        == 400
    )


def test_interrupted_scan_records_failure_and_preserves_audit_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, client, _, _, _ = _setup_with_fixture(tmp_path)

    def boom(*args, **kwargs):
        raise OSError("Simulated read-only scan I/O failure")

    monkeypatch.setattr(scanner, "scan_for_signatures_readonly", boom)

    resp = client.post(
        "/api/recovery/scan",
        json={"case_id": "REC-CASE-01", "fixture_id": "REC-FIX-01"},
    )
    assert resp.status_code == 500
    assert resp.get_json()["code"] == "IO_ERROR"

    scans = client.get("/api/recovery/scans?case_id=REC-CASE-01").get_json()["scans"]
    assert len(scans) == 1
    assert scans[0]["status"] == "FAILED"
    assert "Simulated read-only scan I/O failure" in scans[0]["error_message"]

    logs = client.get("/api/audit/cases/REC-CASE-01").get_json()["logs"]
    op_types = [l["operation_type"] for l in logs]
    assert "RECOVERY_SCAN_STARTED" in op_types
    assert "RECOVERY_SCAN_FAILED" in op_types
    assert client.get("/api/audit/cases/REC-CASE-01/verify").get_json()["valid"] is True

