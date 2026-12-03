import hashlib
from pathlib import Path

HASH_CHUNK_SIZE = 64 * 1024


def sha256_bytes(data: bytes) -> str:
    """Computes lowercase hex SHA-256 digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def sha256_file_readonly(path: Path) -> tuple[int, str]:
    """Streams a file in strict read-only binary mode and returns (size_bytes, sha256_hex)."""
    hasher = hashlib.sha256()
    total_bytes = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total_bytes += len(chunk)
    return total_bytes, hasher.hexdigest()

