import io
from pathlib import Path
import zipfile

from PIL import Image
from pypdf import PdfReader

from backend.app import create_app
from backend.core.crypto import sha256_file_readonly
from backend.tests.auth_helper import authenticate_test_client


def _setup(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())
    assert (
        client.post(
            "/api/cases",
            json={
                "case_id": "NTRO-ERASE-CASE",
                "title": "Sanitization & Metadata Scrubbing Case",
                "description": "Milestone 4 acceptance suite",
                "investigator": "Examiner NTRO",
            },
        ).status_code
        == 201
    )
    return app, client, sandbox_dir, db_file


def test_standards_methods_and_unlink_after_wipe(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    std_resp = client.get("/api/erasure/standards")
    assert std_resp.status_code == 200
    std = std_resp.get_json()
    assert any(p["standard_id"] == "NIST_800_88_CLEAR" for p in std["profiles"])
    assert any(m["media_type"] == "SSD_NVME" for m in std["media_guidance"])

    for method, fname in [
        ("NIST_CLEAR", "nist_tgt.txt"),
        ("DOD_3PASS", "dod_tgt.txt"),
        ("GUTMANN_7PASS", "gut_tgt.txt"),
    ]:
        gen = client.post(
            "/api/erasure/targets/generate",
            json={"case_id": "NTRO-ERASE-CASE", "filename": fname, "size_kb": 16, "content_type": "TEXT"},
        )
        assert gen.status_code == 201
        plan = client.post(
            "/api/erasure/plan",
            json={"case_id": "NTRO-ERASE-CASE", "target": gen.get_json()["target_id"], "method": method},
        )
        assert plan.status_code == 201
        plan_body = plan.get_json()

        exe = client.post(
            "/api/erasure/execute",
            json={
                "plan_id": plan_body["plan_id"],
                "confirmed": True,
                "confirm_filename": fname,
                "unlink_after_wipe": method == "GUTMANN_7PASS",
                "rename_obfuscate": True,
            },
        )
        assert exe.status_code == 200
        res = exe.get_json()
        assert res["readback_verified"] is True
        if method == "GUTMANN_7PASS":
            assert res["passes_completed"] == 7
            assert res["unlinked"] is True
            assert not (sandbox_dir / "wipe_targets" / fname).exists()


def test_metadata_inspection_and_cleansing_across_formats(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    for ctype, fname in [
        ("JPEG", "meta_photo.jpg"),
        ("PNG", "meta_capture.png"),
        ("PDF", "meta_report.pdf"),
        ("DOCX", "meta_brief.docx"),
    ]:
        gen = client.post(
            "/api/erasure/targets/generate",
            json={"case_id": "NTRO-ERASE-CASE", "filename": fname, "size_kb": 8, "content_type": ctype},
        )
        assert gen.status_code == 201
        tid = gen.get_json()["target_id"]

        before = client.post(
            "/api/erasure/metadata/inspect",
            json={"case_id": "NTRO-ERASE-CASE", "target": tid},
        ).get_json()
        assert before["metadata_present"] is True

        clean = client.post(
            "/api/erasure/metadata/cleanse",
            json={"case_id": "NTRO-ERASE-CASE", "target": tid},
        )
        assert clean.status_code == 200
        cbody = clean.get_json()
        assert cbody["fields_removed_count"] >= 1
        assert cbody["sha256_before"] != cbody["sha256_after"]

        # Verify cleansed file remains structurally readable and metadata-clean
        fpath = sandbox_dir / "wipe_targets" / fname
        raw = fpath.read_bytes()
        if ctype in ("JPEG", "PNG"):
            with Image.open(io.BytesIO(raw)) as im:
                im.load()
            after = client.post(
                "/api/erasure/metadata/inspect",
                json={"case_id": "NTRO-ERASE-CASE", "target": tid},
            ).get_json()
            assert after["metadata_present"] is False
        elif ctype == "PDF":
            reader = PdfReader(io.BytesIO(raw))
            assert len(reader.pages) >= 1
            assert not reader.metadata
        elif ctype == "DOCX":
            assert before["metadata"]["docx_metadata_fields"]
            after_docx = client.post(
                "/api/erasure/metadata/inspect",
                json={"case_id": "NTRO-ERASE-CASE", "target": tid},
            ).get_json()
            assert after_docx["metadata_present"] is False
            assert after_docx["metadata"]["docx_metadata_fields"] == {}
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                assert zf.testzip() is None
                assert b"Examiner Alex Rivera" not in zf.read("docProps/core.xml")
                assert b"STRIVE Synthetic Wipe Document" in zf.read("word/document.xml")


def test_recursive_folder_and_batch_erasure_with_sandbox_safety(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    # 1. Folder safety check: outside paths blocked
    esc = client.post(
        "/api/erasure/folders/dry-run",
        json={"case_id": "NTRO-ERASE-CASE", "folder": "../../outside", "method": "THREE_PASS"},
    )
    assert esc.status_code in (400, 403)

    # 2. Synthetic nested folder creation, dry-run, and confirmed recursive wipe + unlink
    fgen = client.post(
        "/api/erasure/folders/generate",
        json={"case_id": "NTRO-ERASE-CASE", "folder_name": "evidence_staging_dir"},
    )
    assert fgen.status_code == 201
    assert fgen.get_json()["file_count"] == 5

    fdry = client.post(
        "/api/erasure/folders/dry-run",
        json={"case_id": "NTRO-ERASE-CASE", "folder": "evidence_staging_dir", "method": "DOD_3PASS"},
    )
    assert fdry.status_code == 200
    assert fdry.get_json()["file_count"] == 5

    fexe = client.post(
        "/api/erasure/folders/execute",
        json={
            "case_id": "NTRO-ERASE-CASE",
            "folder": "evidence_staging_dir",
            "method": "DOD_3PASS",
            "confirmed": True,
            "confirm_folder_name": "evidence_staging_dir",
            "unlink_after_wipe": True,
            "rename_obfuscate": True,
        },
    )
    assert fexe.status_code == 200
    fres = fexe.get_json()
    assert fres["completed_count"] == 5
    assert fres["failed_count"] == 0
    assert fres["folder_removed"] is True
    assert not (sandbox_dir / "wipe_targets" / "folders" / "evidence_staging_dir").exists()

    # 3. Batch multi-target wipe
    tids = []
    for idx in range(1, 4):
        g = client.post(
            "/api/erasure/targets/generate",
            json={"case_id": "NTRO-ERASE-CASE", "filename": f"batch_item_{idx}.pdf", "size_kb": 8, "content_type": "PDF"},
        )
        tids.append(g.get_json()["target_id"])

    batch_resp = client.post(
        "/api/erasure/batch/execute",
        json={
            "case_id": "NTRO-ERASE-CASE",
            "target_ids": tids,
            "method": "THREE_PASS",
            "confirmed": True,
            "confirm_count": 3,
            "cleanse_metadata_first": True,
            "unlink_after_wipe": True,
        },
    )
    assert batch_resp.status_code == 200
    bbody = batch_resp.get_json()
    assert bbody["completed_count"] == 3
    assert bbody["failed_count"] == 0
    assert len(client.get("/api/erasure/batch?case_id=NTRO-ERASE-CASE").get_json()["batches"]) == 2


def test_drive_inventory_os_protection_and_virtual_container_wipe(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    # 1. Create sandbox virtual disk (.img)
    vresp = client.post(
        "/api/devices/virtual-disks/create",
        json={"case_id": "NTRO-ERASE-CASE", "disk_name": "usb_sim_01.img", "size_kb": 128},
    )
    assert vresp.status_code == 201
    vbody = vresp.get_json()
    disk_path = sandbox_dir / "wipe_targets" / "virtual_disks" / "usb_sim_01.img"
    _, init_sha = sha256_file_readonly(disk_path)
    assert init_sha == vbody["initial_sha256"]

    # 2. Inventory lists virtual disk + attached drives with OS drive protected
    inv = client.get("/api/devices").get_json()
    assert inv["physical_live_writes_blocked"] is True
    assert inv["os_drive_protection_active"] is True
    vdev = next(d for d in inv["devices"] if d["device_id"] == "VDRIVE:usb_sim_01.img")
    assert vdev["erasure_eligible"] is True

    os_devs = [d for d in inv["devices"] if d["is_system_os_drive"]]
    if os_devs:
        blocked = client.post(
            "/api/devices/erase/execute",
            json={
                "case_id": "NTRO-ERASE-CASE",
                "device_id": os_devs[0]["device_id"],
                "mode": "SIMULATION",
                "method": "ZERO_FILL",
                "confirmed": True,
                "confirm_device_id": os_devs[0]["device_id"],
            },
        )
        assert blocked.status_code == 403

    # 3. Direct PHYSICAL_LIVE mode is permanently blocked
    phys_blocked = client.post(
        "/api/devices/erase/execute",
        json={
            "case_id": "NTRO-ERASE-CASE",
            "device_id": "VDRIVE:usb_sim_01.img",
            "mode": "PHYSICAL_LIVE",
            "method": "ZERO_FILL",
            "confirmed": True,
            "confirm_device_id": "VDRIVE:usb_sim_01.img",
        },
    )
    assert phys_blocked.status_code == 403

    # 4. Execute verified sector-by-sector ZERO_FILL on Virtual Container
    dexe = client.post(
        "/api/devices/erase/execute",
        json={
            "case_id": "NTRO-ERASE-CASE",
            "device_id": "VDRIVE:usb_sim_01.img",
            "mode": "VIRTUAL_CONTAINER",
            "method": "NIST_CLEAR",
            "confirmed": True,
            "confirm_device_id": "VDRIVE:usb_sim_01.img",
        },
    )
    assert dexe.status_code == 200
    dres = dexe.get_json()
    assert dres["verification_passed"] is True
    assert dres["sectors_wiped"] == dres["sectors_total"] == 256
    assert disk_path.read_bytes() == b"\x00" * (128 * 1024)

    # 5. Also verify PDF report includes drive operations & batch jobs cleanly
    rpt = client.post("/api/reports/generate", json={"case_id": "NTRO-ERASE-CASE", "format": "PDF"})
    assert rpt.status_code == 201
    ver = client.get(f"/api/reports/{rpt.get_json()['report_id']}/verify").get_json()
    assert ver["signature_valid"] is True


def test_closed_case_blocks_drive_dry_run_and_execution(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    # Create virtual disk while case is Open
    vresp = client.post(
        "/api/devices/virtual-disks/create",
        json={"case_id": "NTRO-ERASE-CASE", "disk_name": "closed_case_disk.img", "size_kb": 64},
    )
    assert vresp.status_code == 201
    dev_id = vresp.get_json()["device_id"]
    init_sha = vresp.get_json()["initial_sha256"]
    disk_path = sandbox_dir / "wipe_targets" / "virtual_disks" / "closed_case_disk.img"

    # Dry-run succeeds while case is Open
    assert (
        client.post(
            "/api/devices/erase/dry-run",
            json={"case_id": "NTRO-ERASE-CASE", "device_id": dev_id, "method": "NIST_CLEAR"},
        ).status_code
        == 200
    )

    # Close the case
    assert client.patch("/api/cases/NTRO-ERASE-CASE/close").status_code == 200

    # Creating virtual disk, dry-run, and execution on Closed case must ALL be rejected (400)
    assert (
        client.post(
            "/api/devices/virtual-disks/create",
            json={"case_id": "NTRO-ERASE-CASE", "disk_name": "another_disk.img", "size_kb": 64},
        ).status_code
        == 400
    )
    dry_closed = client.post(
        "/api/devices/erase/dry-run",
        json={"case_id": "NTRO-ERASE-CASE", "device_id": dev_id, "method": "NIST_CLEAR"},
    )
    assert dry_closed.status_code == 400
    assert "closed" in dry_closed.get_json()["error"].lower()

    for mode in ("VIRTUAL_CONTAINER", "SIMULATION"):
        exec_closed = client.post(
            "/api/devices/erase/execute",
            json={
                "case_id": "NTRO-ERASE-CASE",
                "device_id": dev_id,
                "mode": mode,
                "method": "NIST_CLEAR",
                "confirmed": True,
                "confirm_device_id": dev_id,
            },
        )
        assert exec_closed.status_code == 400
        assert "closed" in exec_closed.get_json()["error"].lower()

    # Non-existent case returns 404
    assert (
        client.post(
            "/api/devices/erase/dry-run",
            json={"case_id": "MISSING-CASE-99", "device_id": dev_id, "method": "NIST_CLEAR"},
        ).status_code
        == 404
    )

    # Virtual disk bytes on disk must remain 100% untouched
    _, after_sha = sha256_file_readonly(disk_path)
    assert after_sha == init_sha
