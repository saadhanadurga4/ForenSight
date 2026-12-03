import json
from pathlib import Path
import struct
import zlib

from backend.app import create_app
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.tests.auth_helper import authenticate_test_client


def _setup_client_with_case(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    res = client.post(
        "/api/cases",
        json={
            "case_id": "FIXTURE-CASE-01",
            "title": "Synthetic Evidence Verification",
            "investigator": "Lab Examiner",
        },
    )
    assert res.status_code == 201
    return app, client, sandbox_dir


def _verify_png_chunks(data: bytes) -> None:
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    pos = 8
    seen_types: list[bytes] = []
    idat_payload = bytearray()
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_data = data[pos + 8 : pos + 8 + length]
        stored_crc = struct.unpack(">I", data[pos + 8 + length : pos + 12 + length])[0]
        assert (zlib.crc32(ctype + chunk_data) & 0xFFFFFFFF) == stored_crc
        seen_types.append(ctype)
        if ctype == b"IDAT":
            idat_payload.extend(chunk_data)
        pos += 12 + length
    assert pos == len(data)
    assert seen_types[0] == b"IHDR"
    assert seen_types[-1] == b"IEND"
    # Verify IDAT decompresses cleanly
    decompressed = zlib.decompress(bytes(idat_payload))
    assert len(decompressed) > 0


def _verify_jpeg_structure(data: bytes) -> None:
    assert data.startswith(b"\xFF\xD8\xFF\xE0")
    assert b"JFIF\x00" in data[:20]
    assert data.endswith(b"\xFF\xD9")
    assert b"\xFF\xDB" in data  # DQT
    assert b"\xFF\xC0" in data  # SOF0
    assert b"\xFF\xC4" in data  # DHT
    assert b"\xFF\xDA" in data  # SOS


def _verify_pdf_structure(data: bytes) -> None:
    assert data.startswith(b"%PDF-1.4")
    assert b"%%EOF" in data[-16:]
    marker = b"startxref\n"
    idx = data.rfind(marker)
    assert idx != -1
    after = data[idx + len(marker) :].splitlines()[0]
    xref_off = int(after.decode("ascii"))
    assert data[xref_off : xref_off + 4] == b"xref"


def test_generates_valid_synthetic_image_manifest_and_audit(tmp_path: Path):
    _, client, sandbox_dir = _setup_client_with_case(tmp_path)

    resp = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "FIXTURE-CASE-01",
            "fixture_id": "SYNTH-IMG-001",
            "image_size_kb": 256,
            "file_types": ["JPEG", "PNG", "PDF"],
        },
    )
    assert resp.status_code == 201
    body = resp.get_json()
    manifest = body["manifest"]
    assert manifest["fixture_id"] == "SYNTH-IMG-001"
    assert manifest["is_synthetic"] is True
    assert "NOT a physical disk image" in manifest["disclaimer"]
    assert len(manifest["embedded_files"]) == 3

    # Verify files reside strictly inside sandbox_workspace/evidence_images
    evidence_dir = (sandbox_dir / "evidence_images").resolve()
    img_path = (evidence_dir / manifest["image_name"]).resolve()
    manifest_path = (evidence_dir / manifest["manifest_name"]).resolve()
    assert img_path.is_file()
    assert manifest_path.is_file()
    assert img_path.parent == evidence_dir
    assert manifest_path.parent == evidence_dir

    # Verify full image size and SHA-256
    actual_size, actual_img_sha = sha256_file_readonly(img_path)
    assert actual_size == manifest["image_size_bytes"]
    assert actual_img_sha == manifest["image_sha256"]

    # Verify manifest JSON on disk matches response
    disk_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert disk_manifest == manifest

    # Verify exact byte offsets, SHA-256 hashes, and structural validity of each sample
    raw_image = img_path.read_bytes()
    prev_end = 0
    for entry in manifest["embedded_files"]:
        start = entry["start_offset"]
        end = entry["end_offset"]
        assert start >= prev_end
        assert start % 512 == 0
        assert end - start == entry["file_size"]
        slice_bytes = raw_image[start:end]
        assert sha256_bytes(slice_bytes) == entry["sha256"]

        if entry["file_type"] == "JPEG":
            _verify_jpeg_structure(slice_bytes)
        elif entry["file_type"] == "PNG":
            _verify_png_chunks(slice_bytes)
        elif entry["file_type"] == "PDF":
            _verify_pdf_structure(slice_bytes)

        prev_end = end

    # Verify list and detail APIs
    listed = client.get("/api/fixtures?case_id=FIXTURE-CASE-01")
    assert listed.status_code == 200
    assert len(listed.get_json()["fixtures"]) == 1

    fetched = client.get("/api/fixtures/SYNTH-IMG-001")
    assert fetched.status_code == 200
    assert fetched.get_json()["image_sha256"] == actual_img_sha

    # Verify audit log entry and intact hash chain
    audit_resp = client.get("/api/audit/cases/FIXTURE-CASE-01").get_json()
    ops = [entry["operation_type"] for entry in audit_resp["logs"]]
    assert ops == ["CASE_CREATED", "EVIDENCE_GENERATED"]
    verify_resp = client.get("/api/audit/cases/FIXTURE-CASE-01/verify").get_json()
    assert verify_resp["valid"] is True


def test_rejects_invalid_inputs_traversal_and_existing_file_overwrite(tmp_path: Path):
    _, client, sandbox_dir = _setup_client_with_case(tmp_path)

    # Path traversal and invalid fixture_id
    for bad_id in ["../evil", "dir/sub", "x", "bad id spaces"]:
        r = client.post(
            "/api/fixtures/generate",
            json={
                "case_id": "FIXTURE-CASE-01",
                "fixture_id": bad_id,
                "image_size_kb": 128,
                "file_types": ["PNG"],
            },
        )
        assert r.status_code == 400

    # Invalid image size & invalid file types
    assert (
        client.post(
            "/api/fixtures/generate",
            json={
                "case_id": "FIXTURE-CASE-01",
                "fixture_id": "BAD-SIZE",
                "image_size_kb": 4,
                "file_types": ["PNG"],
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fixtures/generate",
            json={
                "case_id": "FIXTURE-CASE-01",
                "fixture_id": "BAD-TYPE",
                "image_size_kb": 128,
                "file_types": ["EXE"],
            },
        ).status_code
        == 400
    )

    # Missing case
    assert (
        client.post(
            "/api/fixtures/generate",
            json={
                "case_id": "MISSING-CASE",
                "fixture_id": "ORPHAN-01",
                "image_size_kb": 128,
                "file_types": ["PNG"],
            },
        ).status_code
        == 404
    )

    # Prevent overwriting pre-existing file inside evidence_images
    existing_img = sandbox_dir / "evidence_images" / "DO-NOT-OVERWRITE.img"
    existing_img.write_bytes(b"ORIGINAL-CONTENT-MUST-STAY")
    conflict = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "FIXTURE-CASE-01",
            "fixture_id": "DO-NOT-OVERWRITE",
            "image_size_kb": 128,
            "file_types": ["PDF"],
        },
    )
    assert conflict.status_code == 409
    assert existing_img.read_bytes() == b"ORIGINAL-CONTENT-MUST-STAY"

    # Closed case cannot generate evidence
    assert client.patch("/api/cases/FIXTURE-CASE-01/close").status_code == 200
    closed_req = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "FIXTURE-CASE-01",
            "fixture_id": "AFTER-CLOSE",
            "image_size_kb": 128,
            "file_types": ["JPEG"],
        },
    )
    assert closed_req.status_code == 400

    # Missing fixture detail
    assert client.get("/api/fixtures/DOES-NOT-EXIST").status_code == 404

