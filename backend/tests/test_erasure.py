from pathlib import Path

import pytest

from backend.app import create_app
from backend.core.crypto import sha256_file_readonly
from backend.erasure import wiper
from backend.tests.auth_helper import authenticate_test_client


def _setup(tmp_path: Path):
    sandbox_dir = tmp_path / "sandbox"
    db_file = tmp_path / "data" / "forensics.db"
    app = create_app(sandbox_root=sandbox_dir, db_path=db_file)
    client = authenticate_test_client(app.test_client())

    r = client.post(
        "/api/cases",
        json={
            "case_id": "ERASE-CASE-01",
            "title": "Controlled Logical Erasure Test",
            "investigator": "Sanitization QA",
        },
    )
    assert r.status_code == 201
    return app, client, sandbox_dir, db_file


def test_dry_run_immutability_and_explicit_confirmation(tmp_path: Path):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    reg = client.post(
        "/api/erasure/targets/generate",
        json={
            "case_id": "ERASE-CASE-01",
            "filename": "dryrun_sample.txt",
            "size_kb": 64,
            "content_type": "TEXT",
        },
    )
    assert reg.status_code == 201
    target = reg.get_json()
    target_path = sandbox_dir / "wipe_targets" / "dryrun_sample.txt"
    before_bytes = target_path.read_bytes()

    # Dry-run plan must not alter file bytes
    plan_resp = client.post(
        "/api/erasure/plan",
        json={
            "case_id": "ERASE-CASE-01",
            "target": target["target_id"],
            "method": "ZERO_FILL",
        },
    )
    assert plan_resp.status_code == 201
    plan = plan_resp.get_json()
    assert plan["file_size"] == 64 * 1024
    assert plan["original_sha256"] == target["initial_sha256"]
    assert "NIST" in plan["disclosure"]
    assert "SSD" in plan["disclosure"]
    assert target_path.read_bytes() == before_bytes

    # Execution without explicit confirmation or wrong filename must fail without modifying bytes
    no_confirm = client.post(
        "/api/erasure/execute",
        json={
            "plan_id": plan["plan_id"],
            "confirmed": False,
            "confirm_filename": "dryrun_sample.txt",
        },
    )
    assert no_confirm.status_code == 400
    assert target_path.read_bytes() == before_bytes

    wrong_name = client.post(
        "/api/erasure/execute",
        json={
            "plan_id": plan["plan_id"],
            "confirmed": True,
            "confirm_filename": "wrong.txt",
        },
    )
    assert wrong_name.status_code == 400
    assert target_path.read_bytes() == before_bytes


@pytest.mark.parametrize(
    "method,size_kb,ctype,expected_passes",
    [
        ("ZERO_FILL", 128, "TEXT", 1),
        ("CSPRNG_FILL", 128, "PDF", 1),
        ("THREE_PASS", 96, "PNG", 3),
        ("ZERO_FILL", 0, "TEXT", 1),
        ("THREE_PASS", 0, "BINARY", 3),
    ],
)
def test_all_overwrite_methods_sizes_and_readback_verification(
    tmp_path: Path, method: str, size_kb: int, ctype: str, expected_passes: int
):
    _, client, sandbox_dir, _ = _setup(tmp_path)
    fname = f"target_{method.lower()}_{size_kb}.bin"

    reg = client.post(
        "/api/erasure/targets/generate",
        json={
            "case_id": "ERASE-CASE-01",
            "filename": fname,
            "size_kb": size_kb,
            "content_type": ctype,
        },
    )
    assert reg.status_code == 201
    target = reg.get_json()
    target_path = sandbox_dir / "wipe_targets" / fname

    plan_resp = client.post(
        "/api/erasure/plan",
        json={
            "case_id": "ERASE-CASE-01",
            "target": target["target_id"],
            "method": method,
        },
    )
    assert plan_resp.status_code == 201
    plan = plan_resp.get_json()

    exec_resp = client.post(
        "/api/erasure/execute",
        json={
            "plan_id": plan["plan_id"],
            "confirmed": True,
            "confirm_filename": fname,
        },
    )
    assert exec_resp.status_code == 200
    res = exec_resp.get_json()
    assert res["status"] == "COMPLETED"
    assert res["readback_verified"] is True
    assert res["passes_completed"] == expected_passes
    assert res["file_size"] == size_kb * 1024

    actual_size, actual_sha = sha256_file_readonly(target_path)
    assert actual_size == size_kb * 1024
    assert actual_sha == res["final_sha256"]

    if size_kb > 0:
        assert res["final_sha256"] != res["original_sha256"]
    if method == "ZERO_FILL" and size_kb > 0:
        assert target_path.read_bytes() == b"\x00" * (size_kb * 1024)

    # Results retrieval endpoints
    listed = client.get("/api/erasure/results?case_id=ERASE-CASE-01").get_json()["results"]
    assert len(listed) == 1
    single = client.get(f"/api/erasure/results/{res['operation_id']}")
    assert single.status_code == 200
    assert single.get_json()["final_sha256"] == actual_sha

    # Audit log events & chain integrity
    logs = client.get("/api/audit/cases/ERASE-CASE-01").get_json()["logs"]
    op_types = [l["operation_type"] for l in logs]
    assert op_types == [
        "CASE_CREATED",
        "WIPE_TARGET_REGISTERED",
        "ERASURE_PLANNED",
        "ERASURE_STARTED",
        "ERASURE_COMPLETED",
        "ERASURE_VERIFIED",
    ]
    verify = client.get("/api/audit/cases/ERASE-CASE-01/verify").get_json()
    assert verify["valid"] is True


def test_rejects_unregistered_evidence_manifests_databases_and_outside_paths(tmp_path: Path):
    _, client, sandbox_dir, db_file = _setup(tmp_path)

    # 1. Unregistered file manually placed inside wipe_targets/ must be rejected
    unregistered = sandbox_dir / "wipe_targets" / "manual_user_file.txt"
    unregistered.write_bytes(b"DO-NOT-WIPE-UNREGISTERED")
    r_unreg = client.post(
        "/api/erasure/plan",
        json={
            "case_id": "ERASE-CASE-01",
            "target": "wipe_targets/manual_user_file.txt",
            "method": "ZERO_FILL",
        },
    )
    assert r_unreg.status_code == 403
    assert unregistered.read_bytes() == b"DO-NOT-WIPE-UNREGISTERED"

    # 2. Evidence image and manifest must NEVER be erasable
    gen = client.post(
        "/api/fixtures/generate",
        json={
            "case_id": "ERASE-CASE-01",
            "fixture_id": "PROTECTED-EVIDENCE",
            "image_size_kb": 128,
            "file_types": ["PNG"],
        },
    )
    assert gen.status_code == 201
    img_path = sandbox_dir / "evidence_images" / "PROTECTED-EVIDENCE.img"
    man_path = sandbox_dir / "evidence_images" / "PROTECTED-EVIDENCE.manifest.json"
    img_hash_before = sha256_file_readonly(img_path)
    man_bytes_before = man_path.read_bytes()

    for protected in [
        str(img_path),
        "evidence_images/PROTECTED-EVIDENCE.img",
        "evidence_images/PROTECTED-EVIDENCE.manifest.json",
        str(db_file),
        r"C:\Windows\System32\cmd.exe",
        r"\\.\PhysicalDrive0",
        "../../outside.txt",
        str(sandbox_dir / "wipe_targets"),
    ]:
        r = client.post(
            "/api/erasure/plan",
            json={
                "case_id": "ERASE-CASE-01",
                "target": protected,
                "method": "ZERO_FILL",
            },
        )
        assert r.status_code in (400, 403, 404)

    assert sha256_file_readonly(img_path) == img_hash_before
    assert man_path.read_bytes() == man_bytes_before
    assert db_file.exists()


def test_interrupted_operation_records_failure_and_preserves_audit_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, client, sandbox_dir, _ = _setup(tmp_path)

    reg = client.post(
        "/api/erasure/targets/generate",
        json={
            "case_id": "ERASE-CASE-01",
            "filename": "fail_target.bin",
            "size_kb": 64,
            "content_type": "TEXT",
        },
    )
    target = reg.get_json()
    plan = client.post(
        "/api/erasure/plan",
        json={
            "case_id": "ERASE-CASE-01",
            "target": target["target_id"],
            "method": "THREE_PASS",
        },
    ).get_json()

    # Simulate I/O interruption on pass 2
    orig_write = wiper._write_chunked_pass
    calls = {"count": 0}

    def flaky_write(fh, total_size: int, pass_kind: str) -> str:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("Simulated disk write interruption")
        return orig_write(fh, total_size, pass_kind)

    monkeypatch.setattr(wiper, "_write_chunked_pass", flaky_write)

    failed_resp = client.post(
        "/api/erasure/execute",
        json={
            "plan_id": plan["plan_id"],
            "confirmed": True,
            "confirm_filename": "fail_target.bin",
        },
    )
    assert failed_resp.status_code == 500
    assert failed_resp.get_json()["code"] == "IO_ERROR"

    # Failure recorded in results & audit log, and hash chain stays valid
    results = client.get("/api/erasure/results?case_id=ERASE-CASE-01").get_json()["results"]
    assert len(results) == 1
    assert results[0]["status"] == "FAILED"
    assert results[0]["readback_verified"] is False
    assert "Simulated disk write interruption" in results[0]["error_message"]

    logs = client.get("/api/audit/cases/ERASE-CASE-01").get_json()["logs"]
    op_types = [l["operation_type"] for l in logs]
    assert "ERASURE_STARTED" in op_types
    assert "ERASURE_FAILED" in op_types

    verify = client.get("/api/audit/cases/ERASE-CASE-01/verify").get_json()
    assert verify["valid"] is True

    # Ensure restarting app never automatically erases anything
    target_bytes_after_fail = (sandbox_dir / "wipe_targets" / "fail_target.bin").read_bytes()
    app2 = create_app(sandbox_root=sandbox_dir, db_path=tmp_path / "data" / "forensics.db")
    assert app2 is not None
    assert (sandbox_dir / "wipe_targets" / "fail_target.bin").read_bytes() == target_bytes_after_fail

