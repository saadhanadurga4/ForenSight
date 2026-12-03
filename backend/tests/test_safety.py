from pathlib import Path

import pytest

from backend.app import create_app
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.errors import InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard
from backend.tests.auth_helper import authenticate_test_client


def test_rejects_physical_drive_and_system_paths(tmp_path: Path):
    guard = SandboxGuard(tmp_path)

    dangerous = [
        r"\\.\PhysicalDrive0",
        r"\\?\PhysicalDrive1",
        r"\\?\HarddiskVolume1",
        r"C:\Windows\System32\cmd.exe",
        r"C:\\",
        r"..\..\Windows\win.ini",
    ]
    for candidate in dangerous:
        with pytest.raises((SafetyViolation, NotFound, InvalidInput)):
            guard.resolve_wipe_target_file(candidate)

    with pytest.raises(InvalidInput):
        guard.resolve_wipe_target_file("")


def test_allows_wipe_target_and_blocks_outside_wipe_targets(tmp_path: Path):
    guard = SandboxGuard(tmp_path)

    valid_file = guard.wipe_targets_dir / "sample.bin"
    valid_file.write_bytes(b"forensic-test-data")

    resolved = guard.resolve_wipe_target_file(str(valid_file))
    assert resolved.name == "sample.bin"

    # Relative path inside sandbox also works for wipe_targets/sample.bin
    rel_resolved = guard.resolve_wipe_target_file("wipe_targets/sample.bin")
    assert rel_resolved == resolved

    # File in evidence_images must NOT be accepted as a wipe target
    evidence_file = guard.evidence_images_dir / "evidence.img"
    evidence_file.write_bytes(b"evidence-bytes")
    with pytest.raises(SafetyViolation):
        guard.resolve_wipe_target_file(str(evidence_file))


def test_enforces_distinct_export_destination(tmp_path: Path):
    guard = SandboxGuard(tmp_path)

    evidence_file = guard.evidence_images_dir / "disk.img"
    evidence_file.write_bytes(b"raw-img")

    # Same directory as evidence must fail
    with pytest.raises(SafetyViolation):
        guard.resolve_export_destination(
            str(guard.evidence_images_dir), evidence_file=str(evidence_file)
        )

    # Traversal inside export destination must fail
    with pytest.raises(SafetyViolation):
        guard.resolve_export_destination("exports/../evidence_images")

    # Subdirectory inside exports/ succeeds even before creation
    resolved = guard.resolve_export_destination(
        "exports/case_001/recovered", evidence_file=str(evidence_file)
    )
    assert resolved.parts[-2:] == ("case_001", "recovered")


def test_rejects_junction_and_symlink_escape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    guard = SandboxGuard(tmp_path)

    nested_dir = guard.wipe_targets_dir / "nested"
    nested_dir.mkdir()
    nested_file = nested_dir / "target.txt"
    nested_file.write_bytes(b"data")

    # 1. Direct symlink target inside wipe_targets must be rejected
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self.name == "target.txt" else orig_is_symlink(self),
    )
    with pytest.raises(SafetyViolation):
        guard.resolve_wipe_target_file(str(nested_file))
    monkeypatch.undo()

    # 2. Intermediate junction directory inside wipe_targets must be rejected
    if hasattr(Path, "is_junction"):
        orig_is_junction = Path.is_junction
        monkeypatch.setattr(
            Path,
            "is_junction",
            lambda self: True if self.name == "nested" else orig_is_junction(self),
        )
        with pytest.raises(SafetyViolation):
            guard.resolve_wipe_target_file(str(nested_file))
        monkeypatch.undo()

    # 3. Any target whose canonical resolution leaves wipe_targets_dir must be rejected
    outside_file = tmp_path / "outside.txt"
    outside_file.write_bytes(b"secret")
    orig_resolve = Path.resolve
    monkeypatch.setattr(
        Path,
        "resolve",
        lambda self, strict=False: outside_file if self.name == "target.txt" else orig_resolve(self, strict=strict),
    )
    with pytest.raises(SafetyViolation):
        guard.resolve_wipe_target_file(str(nested_file))


def test_sha256_file_matches_in_memory_digest(tmp_path: Path):
    guard = SandboxGuard(tmp_path)
    target = guard.wipe_targets_dir / "hash_test.txt"
    payload = b"STRIVE-FORENSIC-HASH-CHECK"
    target.write_bytes(payload)

    size, file_hash = sha256_file_readonly(target)
    assert size == len(payload)
    assert file_hash == sha256_bytes(payload)


def test_flask_safety_endpoints_live_contract(tmp_path: Path):
    app = create_app(sandbox_root=tmp_path, db_path=tmp_path / "data" / "forensics.db")
    client = authenticate_test_client(app.test_client())

    # Health & status
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json()["mode"] == "sandbox_only"

    status_resp = client.get("/api/safety/status")
    assert status_resp.status_code == 200
    status_data = status_resp.get_json()
    assert status_data["physical_drive_access_blocked"] is True
    assert status_data["admin_elevation_disabled"] is True
    assert "SSD" in status_data["ssd_disclosure"]

    # Create a safe target file inside wipe_targets
    target = tmp_path / "wipe_targets" / "demo.txt"
    target.write_bytes(b"hello-forensics")

    # Validate blocked physical drive path
    blocked = client.post(
        "/api/safety/validate-path",
        json={"candidatePath": r"\\.\PhysicalDrive0", "mode": "wipe_target"},
    )
    assert blocked.status_code == 200
    assert blocked.get_json()["allowed"] is False

    # Validate allowed sandbox file
    allowed = client.post(
        "/api/safety/validate-path",
        json={"candidatePath": "wipe_targets/demo.txt", "mode": "wipe_target"},
    )
    assert allowed.status_code == 200
    assert allowed.get_json()["allowed"] is True

    # Compute SHA-256 via Flask API
    hashed = client.post(
        "/api/safety/sha256",
        json={"candidatePath": "wipe_targets/demo.txt"},
    )
    assert hashed.status_code == 200
    hash_json = hashed.get_json()
    assert hash_json["size_bytes"] == 15
    assert hash_json["sha256"] == sha256_bytes(b"hello-forensics")

    # Reject SHA-256 outside sandbox with 403/404
    outside_hash = client.post(
        "/api/safety/sha256",
        json={"candidatePath": r"C:\Windows\System32\drivers\etc\hosts"},
    )
    assert outside_hash.status_code in (403, 404)

    # List sandbox files
    listed = client.get("/api/safety/files")
    assert listed.status_code == 200
    assert "wipe_targets/demo.txt" in listed.get_json()["wipe_targets"]

