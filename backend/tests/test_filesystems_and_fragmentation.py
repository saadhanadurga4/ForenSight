import hashlib
import sqlite3
from pathlib import Path

from backend.app import create_app
from backend.core.crypto import sha256_file_readonly
from backend.filesystems.builder import (
    build_synthetic_ext4_test_image,
    build_synthetic_ntfs_test_image,
)
from backend.filesystems.parsers import inspect_image_filesystems
from backend.recovery.reader import ResilientSectorReader
from backend.tests.auth_helper import authenticate_test_client


def _setup_client(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())
    assert (
        client.post(
            "/api/cases",
            json={
                "case_id": "NTRO-FRAG-CASE",
                "title": "Fragmented & Multi-Format Recovery Case",
                "description": "Milestone 2 & 3 acceptance verification",
                "investigator": "Examiner NTRO",
            },
        ).status_code
        == 201
    )
    return app, client, sandbox_dir, db_file


def test_multiformat_carving_confidence_filtering_and_export(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup_client(tmp_path)
    all_formats = ["JPEG", "PNG", "PDF", "GIF", "BMP", "ZIP", "DOCX", "SQLITE", "MP4", "EML", "PE"]

    gen_resp = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "NTRO-FRAG-CASE",
            "fixture_id": "MULTI-FMT-01",
            "image_size_kb": 512,
            "file_types": all_formats,
            "layout": "contiguous",
        },
    )
    assert gen_resp.status_code == 201
    manifest = gen_resp.get_json()["manifest"]
    expected_by_type = {item["file_type"]: item for item in manifest["embedded_files"]}
    assert set(expected_by_type.keys()) == set(all_formats)

    scan_resp = client.post(
        "/api/recovery/scan",
        json={"case_id": "NTRO-FRAG-CASE", "fixture_id": "MULTI-FMT-01"},
    )
    assert scan_resp.status_code == 201
    scan = scan_resp.get_json()
    assert scan["evidence_unchanged"] is True

    validated = [c for c in scan["candidates"] if c["validation_status"] == "VALIDATED"]
    found_types = {c["file_type"] for c in validated}
    assert set(all_formats).issubset(found_types), f"Missing types: {set(all_formats) - found_types}"

    for ftype, exp_item in expected_by_type.items():
        same_type = [c for c in validated if c["file_type"] == ftype]
        match = next((c for c in same_type if c["candidate_sha256"] == exp_item["sha256"]), None)
        assert match is not None, (
            f"SHA mismatch for {ftype}: expected size={exp_item['file_size']} sha={exp_item['sha256'][:12]}, "
            f"got={[ (c['carved_size'], c['candidate_sha256'][:12]) for c in same_type ]}"
        )
        assert match["confidence_score"] is not None
        assert match["confidence_score"] >= 80.0
        assert match["confidence_factors"] is not None
        assert match["is_fragmented"] is False

        # Export & confirm recovered file SHA-256 matches original payload
        exp_resp = client.post("/api/recovery/export", json={"candidate_id": match["candidate_id"]})
        assert exp_resp.status_code == 200
        exp_body = exp_resp.get_json()
        assert exp_body["hash_verified"] is True
        assert exp_body["exported_sha256"] == exp_item["sha256"]

    # Test filtering & sorting API
    high_conf = client.get(
        f"/api/recovery/candidates?scan_id={scan['scan_id']}&file_type=DOCX&min_confidence=70&sort_by=confidence_desc"
    ).get_json()["candidates"]
    assert len(high_conf) == 1
    assert high_conf[0]["file_type"] == "DOCX"


def test_blind_fragmented_and_shuffled_reconstruction(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup_client(tmp_path)

    for idx, layout in enumerate(["fragmented", "fragmented_shuffled"], start=1):
        fix_id = f"FRAG-FIX-{idx:02d}"
        gen_resp = client.post(
            "/api/fixtures/generate",
            json={
                "case_id": "NTRO-FRAG-CASE",
                "fixture_id": fix_id,
                "image_size_kb": 512,
                "file_types": ["PNG", "JPEG", "PDF"],
                "layout": layout,
            },
        )
        assert gen_resp.status_code == 201
        manifest = gen_resp.get_json()["manifest"]
        expected = {item["file_type"]: item for item in manifest["embedded_files"]}
        for item in manifest["embedded_files"]:
            assert item["is_fragmented"] is True
            assert len(item["fragments"]) >= 2

        scan_resp = client.post(
            "/api/recovery/scan",
            json={
                "case_id": "NTRO-FRAG-CASE",
                "fixture_id": fix_id,
                "enable_fragment_reassembly": True,
            },
        )
        assert scan_resp.status_code == 201
        scan = scan_resp.get_json()

        # Verify blind reconstruction of every fragmented PNG, JPEG, PDF without reading manifest!
        for ftype in ("PNG", "JPEG", "PDF"):
            reconstructed = [
                c
                for c in scan["candidates"]
                if c["file_type"] == ftype and c["is_fragmented"] and c["validation_status"] == "VALIDATED"
            ]
            assert len(reconstructed) >= 1, f"Failed to reconstruct fragmented {ftype} in layout={layout}"
            cand = reconstructed[0]
            assert cand["fragment_count"] >= 2
            assert len(cand["fragments"]) >= 2
            assert cand["candidate_sha256"] == expected[ftype]["sha256"]
            assert cand["confidence_score"] >= 80.0

            # Export scatter-gather fragments and confirm final exported byte stream hash equals expected payload
            exp_resp = client.post("/api/recovery/export", json={"candidate_id": cand["candidate_id"]})
            assert exp_resp.status_code == 200
            exp_body = exp_resp.get_json()
            assert exp_body["is_fragmented"] is True
            assert exp_body["fragment_count"] >= 2
            assert exp_body["exported_sha256"] == expected[ftype]["sha256"]

            # Confirm exported file exists inside sandbox exports and decrypts/matches byte-for-byte
            exported_file = (sandbox_dir / exp_body["exported_path"]).resolve()
            _, actual_sha = sha256_file_readonly(exported_file)
            assert actual_sha == expected[ftype]["sha256"]


def test_filesystem_parsers_mbr_fat32_quick_format_ntfs_ext4(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup_client(tmp_path)

    # 1. Live FAT32 image + deleted directory entry (0xE5) + REST API inspection
    gen_fat = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "NTRO-FRAG-CASE",
            "fixture_id": "FAT32-IMG-01",
            "image_size_kb": 512,
            "file_types": ["PNG", "JPEG", "PDF", "DOCX"],
            "layout": "fat32",
        },
    )
    assert gen_fat.status_code == 201

    insp = client.get("/api/filesystems/inspect/FAT32-IMG-01")
    assert insp.status_code == 200
    fs_report = insp.get_json()
    assert fs_report["partition_scheme"] in ("MBR", "DOS_MBR", "SUPERFLOPPY_VBR") or len(fs_report["partitions"]) == 1
    assert fs_report["filesystems"][0]["filesystem"] == "FAT32"
    entries = fs_report["filesystems"][0]["entries"]
    assert any(e["deleted"] is True for e in entries)
    assert any(e["deleted"] is False for e in entries)

    # 2. Quick-formatted FAT32: metadata zeroed, raw carving still recovers intact payloads
    gen_qf = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "NTRO-FRAG-CASE",
            "fixture_id": "FAT32-QF-01",
            "image_size_kb": 512,
            "file_types": ["PNG", "JPEG", "PDF", "DOCX"],
            "layout": "fat32_quick_format",
        },
    )
    assert gen_qf.status_code == 201
    manifest_qf = gen_qf.get_json()["manifest"]
    qf_scan = client.post(
        "/api/recovery/scan",
        json={"case_id": "NTRO-FRAG-CASE", "fixture_id": "FAT32-QF-01"},
    ).get_json()
    recovered_shas = {c["candidate_sha256"] for c in qf_scan["candidates"] if c["validation_status"] == "VALIDATED"}
    for embedded in manifest_qf["embedded_files"]:
        assert embedded["sha256"] in recovered_shas

    # 3. Direct pure-Python NTFS & ext4 partition/filesystem parsers
    ntfs_path = tmp_path / "ntfs_test.img"
    ntfs_path.write_bytes(build_synthetic_ntfs_test_image(256))
    ntfs_info = inspect_image_filesystems(ntfs_path)
    assert ntfs_info["filesystems"][0]["filesystem"] == "NTFS"
    assert ntfs_info["filesystems"][0]["mft_records_parsed"] == 2
    assert any(e["deleted"] and "DELETED_EXHIBIT" in e["name"] for e in ntfs_info["filesystems"][0]["entries"])

    ext4_path = tmp_path / "ext4_test.img"
    ext4_path.write_bytes(build_synthetic_ext4_test_image("LAB_EXT4", 128))
    ext4_info = inspect_image_filesystems(ext4_path)
    assert ext4_info["filesystems"][0]["filesystem"] == "ext4"
    assert ext4_info["filesystems"][0]["volume_label"] == "LAB_EXT4"
    assert ext4_info["filesystems"][0]["block_size"] == 4096


def test_bad_sector_resilience_and_duplicate_detection(tmp_path: Path):
    _, client, _, _ = _setup_client(tmp_path)

    # Bad sector test via ResilientSectorReader and recovery scan API
    gen_resp = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "NTRO-FRAG-CASE",
            "fixture_id": "BADSEC-01",
            "image_size_kb": 128,
            "file_types": ["PNG", "PDF"],
            "layout": "contiguous",
        },
    )
    assert gen_resp.status_code == 201

    scan_resp = client.post(
        "/api/recovery/scan",
        json={
            "case_id": "NTRO-FRAG-CASE",
            "fixture_id": "BADSEC-01",
            "corrupt_sectors": [1, 3],
        },
    )
    assert scan_resp.status_code == 201
    scan = scan_resp.get_json()
    assert 1 in scan["bad_sectors"]
    assert 3 in scan["bad_sectors"]
    assert scan["evidence_unchanged"] is True
    assert scan["candidates_found"] >= 2

    # ResilientSectorReader standalone verification
    img_path = tmp_path / "sandbox" / "evidence_images" / "BADSEC-01.img"
    reader = ResilientSectorReader(img_path, fault_inject_sectors={2})
    buf = reader.read_range(512, 1024)
    assert len(buf) == 1024
    assert buf[512:] == b"\x00" * 512
    assert reader.bad_sectors == [2]
