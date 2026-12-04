# STRIVE Secure Forensics — Performance Evaluation

## 1. Benchmark Methodology

All measurements were collected programmatically using the reproducible benchmark harness [`backend/tests/benchmark_eval.py`](file:///C:/Users/hello/OneDrive/Desktop/STRIVE-SECURE-FORENSICS/backend/tests/benchmark_eval.py) inside isolated temporary directories (`sandbox_workspace/` + temporary SQLite databases) with real byte I/O, SHA-256 verification, cryptographic Ed25519 signing, and structural file validation enabled.

## 2. File Carving, Multi-Format Validation & Fragment Reconstruction

### Observed Results

| Scenario | Image Size | Scan Time (s) | Throughput (MB/s) | Expected Files | Validated & Exact SHA-256 Match | Precision | Recall / Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|
| Contiguous 1 MB (11 formats: JPEG, PNG, PDF, GIF, BMP, ZIP, DOCX, SQLITE, MP4, EML, PE) | 1.00 MB | 0.135 s | 7.43 MB/s | 11 | 11 / 11 | 1.000 | 1.000 |
| Contiguous 4 MB (11 formats) | 4.00 MB | 0.268 s | 14.94 MB/s | 11 | 11 / 11 | 1.000 | 1.000 |
| Contiguous 8 MB (11 formats) | 8.00 MB | 0.433 s | 18.48 MB/s | 11 | 11 / 11 | 1.000 | 1.000 |
| Blind Fragmented Reconstruction (In-Order: PNG, JPEG, PDF; 3 clusters each) | 0.50 MB | 0.158 s | — | 3 | 3 / 3 | 1.000 | 1.000 |
| Blind Fragmented Reconstruction (Out-of-Order / Shuffled Clusters: PNG, JPEG, PDF) | 0.50 MB | 0.157 s | — | 3 | 3 / 3 | 1.000 | 1.000 |
| FAT32 Quick-Formatted Recovery (FAT cleared; PNG, JPEG, PDF, DOCX) | 0.50 MB | 0.068 s | — | 4 | 4 / 4 | 1.000 | 1.000 |

- **FAT32 Partition & Filesystem Parse Time**: `0.0361 s` (`512 KB` MBR + FAT32 volume).
- **Streaming Memory Model**: Signature scanning reads 64 KB overlapping windows sequentially (`DEFAULT_SCAN_CHUNK_SIZE = 65536`) via `ResilientSectorReader`, avoiding full-image RAM residency during scanning.

## 3. Secure Erasure & Sector-Level Virtual Drive Throughput

All overwrite benchmarks verify `readback_verified = True` with an independent post-close read-only SHA-256 verification pass and `os.fsync()`.

| Erasure Method / Profile | Target Size | Passes | Elapsed Time (s) | Effective Throughput (MB/s) | Total Write Throughput (MB/s) | Read-Back Verified |
|---|---:|---:|---:|---:|---:|---|
| `NIST_CLEAR` (1-Pass 0x00) | 4.00 MB | 1 | 0.4348 s | 9.20 MB/s | 9.20 MB/s | Verified (`True`) |
| `CSPRNG_FILL` (1-Pass `secrets.token_bytes`) | 4.00 MB | 1 | 0.1081 s | 36.99 MB/s | 36.99 MB/s | Verified (`True`) |
| `DOD_3PASS` (`0x00 -> 0xFF -> CSPRNG`) | 4.00 MB | 3 | 0.1248 s | 32.06 MB/s | 96.17 MB/s | Verified (`True`) |
| `GUTMANN_7PASS` (7-Pass Deterministic + CSPRNG) | 2.00 MB | 7 | 0.1213 s | 16.49 MB/s | 115.43 MB/s | Verified (`True`) |
| `DRIVE_VIRTUAL_CONTAINER` (`DOD_3PASS`, 4,096 x 512B sectors) | 2.00 MB | 3 | 4.1744 s | 0.48 MB/s | — | Verified (`True`) |

> Note: Single-pass throughput variations (`NIST_CLEAR` vs `CSPRNG_FILL`) reflect OS page-cache flush/`fsync` timing on the test host disk. Sector-by-sector virtual drive mode flushes 512-byte blocks explicitly for granular sector simulation (`4,096` sectors x `3` passes).

## 4. Audit Verification, Merkle Signing & Forensic Reporting Latency

Measured at `105` hash-chained `audit_logs` records generated across the benchmark run:

| Operation | Latency (s) | Result |
|---|---:|---|
| Full SHA-256 Audit Chain Verification (`105` entries) | 0.0126 s | `valid = True` |
| Ed25519 Binary Merkle Checkpoint Sign & Verify (`CHK-CC2B788C06`) | 0.0815 s | `all_valid = True` |
| Case JSON Report + `.sig.json` Generation | 0.3981 s | Signed cleanly |
| Case Multi-Page PDF Report + `.sig.json` Generation & Verify | 1.0440 s | `signature_valid = True` |

## 5. Honest Performance & Recovery Scope Boundaries

1. Contiguous 11-format accuracy (`1.0` precision/recall) holds on unencrypted, intact embedded payloads with clean sector boundaries.
2. Blind fragment reconstruction currently targets 2–3 cluster fragmented **PNG** (chunk CRC32 + `zlib` stream continuity), **JPEG** (DRI restart-interval + sequential `RSTn` + Pillow bitstream decode), and **PDF** (object numbering + `startxref` exact table verification). Arbitrarily encrypted streams or fragments missing sequential structural anchors remain unrecoverable (`PARTIAL`/`INVALID`) by design rather than guessed.
3. Erasure throughput reflects logical host-OS writes to sandboxed files/virtual containers and does not measure vendor hardware NVMe/ATA firmware `Crypto Erase` or `Sanitize` command latency.
