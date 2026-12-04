import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.errors import InvalidInput, NotFound

SIGNING_ALGORITHM = "Ed25519"
KEY_FILENAME = "workstation_ed25519.pem"
PUB_FILENAME = "workstation_ed25519.pub.pem"


def _canonical_json(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def ensure_signing_keypair(keys_dir: Path) -> tuple[ed25519.Ed25519PrivateKey, str, str]:
    """Loads or generates the workstation Ed25519 signing keypair inside data/keys/."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / KEY_FILENAME
    pub_path = keys_dir / PUB_FILENAME

    if priv_path.exists():
        raw_priv = priv_path.read_bytes()
        private_key = serialization.load_pem_private_key(raw_priv, password=None)
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise InvalidInput("Unsupported signing key format; expected Ed25519")
    else:
        private_key = ed25519.Ed25519PrivateKey.generate()
        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        tmp_priv = keys_dir / f".tmp_{uuid.uuid4().hex}_{KEY_FILENAME}"
        with open(tmp_priv, "xb") as fh:
            fh.write(pem_priv)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_priv, priv_path)
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass

    pub_key = private_key.public_key()
    pub_pem_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not pub_path.exists():
        tmp_pub = keys_dir / f".tmp_{uuid.uuid4().hex}_{PUB_FILENAME}"
        with open(tmp_pub, "xb") as fh:
            fh.write(pub_pem_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pub, pub_path)

    raw_pub = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = sha256_bytes(raw_pub)[:16]
    return private_key, key_id, pub_pem_bytes.decode("ascii")


def compute_merkle_root(hashes: list[str]) -> str:
    """Computes a deterministic SHA-256 binary Merkle tree root over hex entry hashes."""
    if not hashes:
        return "0" * 64
    layer = list(hashes)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        next_layer: list[str] = []
        for idx in range(0, len(layer), 2):
            combined = (layer[idx] + layer[idx + 1]).encode("ascii")
            next_layer.append(sha256_bytes(combined))
        layer = next_layer
    return layer[0]


def create_audit_checkpoint(db_path: Path, keys_dir: Path) -> dict:
    """Computes a Merkle root over audit_logs and signs an Ed25519 checkpoint record."""
    from backend.core.db import get_connection

    priv_key, key_id, pub_pem = ensure_signing_keypair(keys_dir)
    now_iso = datetime.now(timezone.utc).isoformat()
    checkpoint_id = f"CHK-{uuid.uuid4().hex[:10].upper()}"

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT sequence_num, entry_hash FROM audit_logs ORDER BY id ASC"
        ).fetchall()

        entry_hashes = [r["entry_hash"] for r in rows]
        total_entries = len(entry_hashes)
        head_seq = int(rows[-1]["sequence_num"]) if rows else 0
        head_hash = rows[-1]["entry_hash"] if rows else ("0" * 64)
        merkle_root = compute_merkle_root(entry_hashes)

        signed_payload = {
            "checkpoint_id": checkpoint_id,
            "total_entries": total_entries,
            "head_sequence": head_seq,
            "head_hash": head_hash,
            "merkle_root": merkle_root,
            "key_id": key_id,
            "created_at": now_iso,
        }
        sig_bytes = priv_key.sign(_canonical_json(signed_payload))
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

        conn.execute(
            """
            INSERT INTO audit_checkpoints (
                checkpoint_id, total_entries, head_sequence, head_hash,
                merkle_root, key_id, signature_b64, public_key_pem, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint_id,
                total_entries,
                head_seq,
                head_hash,
                merkle_root,
                key_id,
                sig_b64,
                pub_pem,
                now_iso,
            ),
        )
        conn.commit()

    return {
        **signed_payload,
        "algorithm": SIGNING_ALGORITHM,
        "signature_b64": sig_b64,
        "public_key_pem": pub_pem,
    }


def verify_audit_checkpoints(db_path: Path) -> dict:
    """Verifies all persisted Ed25519 audit checkpoints and compares latest Merkle root to live audit_logs."""
    from backend.core.db import get_connection

    with get_connection(db_path) as conn:
        cps = conn.execute(
            """
            SELECT checkpoint_id, total_entries, head_sequence, head_hash,
                   merkle_root, key_id, signature_b64, public_key_pem, created_at
            FROM audit_checkpoints
            ORDER BY id ASC
            """
        ).fetchall()
        live_hashes = [
            r["entry_hash"]
            for r in conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id ASC").fetchall()
        ]

    live_merkle = compute_merkle_root(live_hashes)
    verified_list: list[dict] = []
    all_valid = True

    for cp in cps:
        payload = {
            "checkpoint_id": cp["checkpoint_id"],
            "total_entries": int(cp["total_entries"]),
            "head_sequence": int(cp["head_sequence"]),
            "head_hash": cp["head_hash"],
            "merkle_root": cp["merkle_root"],
            "key_id": cp["key_id"],
            "created_at": cp["created_at"],
        }
        sig_ok = False
        error_note = None
        try:
            pub_key = serialization.load_pem_public_key(cp["public_key_pem"].encode("ascii"))
            if not isinstance(pub_key, ed25519.Ed25519PublicKey):
                raise InvalidInput("Invalid public key algorithm")
            pub_key.verify(base64.b64decode(cp["signature_b64"]), _canonical_json(payload))
            sig_ok = True
        except (InvalidSignature, Exception) as exc:
            all_valid = False
            error_note = f"Signature verification failed: {exc}"

        prefix_merkle = compute_merkle_root(live_hashes[: int(cp["total_entries"])])
        merkle_matches_history = (
            len(live_hashes) >= int(cp["total_entries"])
            and prefix_merkle == cp["merkle_root"]
        )
        if not merkle_matches_history:
            all_valid = False
            if error_note is None:
                error_note = "Historical audit entries diverge from signed Merkle root."

        verified_list.append(
            {
                **payload,
                "algorithm": SIGNING_ALGORITHM,
                "signature_valid": sig_ok,
                "merkle_matches_history": merkle_matches_history,
                "valid": sig_ok and merkle_matches_history,
                "error": error_note,
            }
        )

    return {
        "checkpoint_count": len(verified_list),
        "all_valid": all_valid,
        "live_entry_count": len(live_hashes),
        "live_merkle_root": live_merkle,
        "checkpoints": verified_list,
    }


def sign_report_artifact(
    report_meta: dict,
    report_path: Path,
    audit_merkle_root: str,
    keys_dir: Path,
) -> tuple[Path, dict]:
    """Signs an exported JSON or PDF report artifact with Ed25519 and writes a companion .sig.json."""
    priv_key, key_id, pub_pem = ensure_signing_keypair(keys_dir)
    signed_at = datetime.now(timezone.utc).isoformat()

    signed_payload = {
        "report_id": report_meta["report_id"],
        "case_id": report_meta["case_id"],
        "format": report_meta["format"],
        "filename": report_meta["filename"],
        "file_size": int(report_meta["file_size"]),
        "file_sha256": report_meta["file_sha256"],
        "audit_integrity_status": report_meta["audit_integrity_status"],
        "audit_merkle_root": audit_merkle_root,
        "generated_at": report_meta["generated_at"],
        "key_id": key_id,
        "algorithm": SIGNING_ALGORITHM,
        "signed_at": signed_at,
    }
    sig_bytes = priv_key.sign(_canonical_json(signed_payload))
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    envelope = {
        **signed_payload,
        "signature_b64": sig_b64,
        "public_key_pem": pub_pem,
    }
    sig_path = report_path.with_name(f"{report_path.name}.sig.json")
    tmp_sig = sig_path.parent / f".tmp_{uuid.uuid4().hex}_{sig_path.name}"
    with open(tmp_sig, "xb") as fh:
        fh.write(json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_sig, sig_path)
    return sig_path, envelope


def verify_report_signature(report_path: Path, sig_path: Path) -> dict:
    """Verifies a report artifact's SHA-256 digest and Ed25519 companion signature."""
    if not report_path.is_file():
        raise NotFound(f"Report file missing: {report_path.name}")
    if not sig_path.is_file():
        raise NotFound(f"Signature manifest missing: {sig_path.name}")

    envelope = json.loads(sig_path.read_text(encoding="utf-8"))
    actual_size, actual_sha = sha256_file_readonly(report_path)

    signed_payload = {
        "report_id": envelope["report_id"],
        "case_id": envelope["case_id"],
        "format": envelope["format"],
        "filename": envelope["filename"],
        "file_size": int(envelope["file_size"]),
        "file_sha256": envelope["file_sha256"],
        "audit_integrity_status": envelope["audit_integrity_status"],
        "audit_merkle_root": envelope["audit_merkle_root"],
        "generated_at": envelope["generated_at"],
        "key_id": envelope["key_id"],
        "algorithm": envelope["algorithm"],
        "signed_at": envelope["signed_at"],
    }

    hash_matches = (actual_sha == envelope["file_sha256"]) and (actual_size == int(envelope["file_size"]))
    sig_valid = False
    error_detail = None
    try:
        pub_key = serialization.load_pem_public_key(envelope["public_key_pem"].encode("ascii"))
        if not isinstance(pub_key, ed25519.Ed25519PublicKey):
            raise InvalidInput("Unsupported public key algorithm")
        pub_key.verify(base64.b64decode(envelope["signature_b64"]), _canonical_json(signed_payload))
        sig_valid = True
    except (InvalidSignature, Exception) as exc:
        error_detail = f"Ed25519 signature invalid: {exc}"

    if not hash_matches and error_detail is None:
        error_detail = "Report file bytes modified after signing (SHA-256 mismatch)."

    return {
        "report_id": envelope["report_id"],
        "algorithm": envelope["algorithm"],
        "key_id": envelope["key_id"],
        "signed_at": envelope["signed_at"],
        "expected_sha256": envelope["file_sha256"],
        "actual_sha256": actual_sha,
        "hash_matches": hash_matches,
        "signature_valid": sig_valid,
        "valid": hash_matches and sig_valid,
        "error": error_detail,
    }
