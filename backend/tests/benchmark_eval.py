"""
Controlled Synthetic Performance Benchmark Suite for STRIVE Secure Forensics.

Executes real timed operations inside an isolated TemporaryDirectory sandbox:
- Synthetic raw & fragmented & FAT32 disk image generation (1 MB, 4 MB, 8 MB)
- Multi-format contiguous & blind fragmented file carving + validation + precision/recall
- Logical erasure throughput across ZERO_FILL / NIST_CLEAR, CSPRNG_FILL, DOD_3PASS, GUTMANN_7PASS
- SHA-256 hash-chain verification + Ed25519 Merkle checkpoint signing + PDF/JSON report latency
"""

import json
import sys
import tempfile
import time
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.core.audit import verify_audit_chain
from backend.core.db import create_case, init_db
from backend.core.safety import SandboxGuard
from backend.core.signing import create_audit_checkpoint, verify_audit_checkpoints, verify_report_signature
from backend.devices.drive_eraser import create_virtual_disk_container, execute_drive_erasure
from backend.erasure.planner import create_erasure_plan, generate_registered_wipe_target
from backend.erasure.wiper import execute_erasure_plan
from backend.filesystems.parsers import inspect_image_filesystems
from backend.fixtures.synthetic_image import generate_synthetic_fixture
from backend.recovery.carver import export_recovery_candidate
from backend.recovery.scanner import run_recovery_scan
from backend.reporting.service import generate_case_report


def run_benchmarks() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sandbox = SandboxGuard(root / "sandbox")
        db_path = root / "data" / "bench.db"
        keys_dir = root / "data" / "keys"
        init_db(db_path)

        case_id = "BENCH-CASE-01"
        create_case(db_path, case_id, "NTRO Benchmark Evaluation", "Automated quantitative evaluation", "Benchmark Runner")

        carving_results = []

        # 1. Contiguous multi-format benchmarks (1 MB, 4 MB, 8 MB)
        all_types = ["JPEG", "PNG", "PDF", "GIF", "BMP", "ZIP", "DOCX", "SQLITE", "MP4", "EML", "PE"]
        for size_kb in (1024, 4096, 8192):
            fix_id = f"BENCH-CONTIG-{size_kb}K"
            t0 = time.perf_counter()
            gen = generate_synthetic_fixture(
                sandbox=sandbox,
                db_path=db_path,
                case_id=case_id,
                fixture_id=fix_id,
                image_size_kb=size_kb,
                file_types=all_types,
                layout="contiguous",
            )
            gen_s = time.perf_counter() - t0
            manifest = gen["manifest"]
            expected_shas = {e["sha256"] for e in manifest["embedded_files"]}

            t1 = time.perf_counter()
            scan = run_recovery_scan(sandbox, db_path, case_id, fix_id)
            scan_s = time.perf_counter() - t1

            validated = [c for c in scan["candidates"] if c["validation_status"] == "VALIDATED"]
            recovered_expected = {c["candidate_sha256"] for c in validated} & expected_shas
            true_pos = len(recovered_expected)
            precision = round(true_pos / max(1, len(validated)), 4)
            recall = round(true_pos / max(1, len(expected_shas)), 4)
            mb = manifest["image_size_bytes"] / (1024 * 1024)
            carving_results.append(
                {
                    "scenario": f"Contiguous {size_kb // 1024} MB (11 formats)",
                    "image_mb": round(mb, 2),
                    "generate_sec": round(gen_s, 3),
                    "scan_sec": round(scan_s, 3),
                    "scan_throughput_mb_s": round(mb / max(0.001, scan_s), 2),
                    "expected_files": len(expected_shas),
                    "validated_candidates": len(validated),
                    "exact_sha_matched": true_pos,
                    "precision": precision,
                    "recall": recall,
                }
            )

        # 2. Blind fragmented & shuffled benchmarks (PNG, JPEG, PDF)
        for layout in ("fragmented", "fragmented_shuffled"):
            fix_id = f"BENCH-{layout.upper()}"
            gen = generate_synthetic_fixture(
                sandbox=sandbox,
                db_path=db_path,
                case_id=case_id,
                fixture_id=fix_id,
                image_size_kb=512,
                file_types=["PNG", "JPEG", "PDF"],
                layout=layout,
            )
            manifest = gen["manifest"]
            expected_shas = {e["sha256"] for e in manifest["embedded_files"]}
            t1 = time.perf_counter()
            scan = run_recovery_scan(sandbox, db_path, case_id, fix_id, enable_fragment_reassembly=True)
            scan_s = time.perf_counter() - t1
            frag_valid = [
                c
                for c in scan["candidates"]
                if c["is_fragmented"] and c["validation_status"] == "VALIDATED"
            ]
            matched = {c["candidate_sha256"] for c in frag_valid} & expected_shas
            for c in frag_valid:
                if c["candidate_sha256"] in expected_shas:
                    export_recovery_candidate(sandbox, db_path, c["candidate_id"])
            carving_results.append(
                {
                    "scenario": f"Blind Reconstruction ({layout}, 512 KB)",
                    "image_mb": round(manifest["image_size_bytes"] / (1024 * 1024), 2),
                    "scan_sec": round(scan_s, 3),
                    "expected_files": len(expected_shas),
                    "validated_candidates": len(frag_valid),
                    "exact_sha_matched": len(matched),
                    "reconstruction_accuracy": round(len(matched) / max(1, len(expected_shas)), 4),
                }
            )

        # 3. FAT32 quick-format benchmark
        gen_qf = generate_synthetic_fixture(
            sandbox=sandbox,
            db_path=db_path,
            case_id=case_id,
            fixture_id="BENCH-FAT32-QF",
            image_size_kb=512,
            file_types=["PNG", "JPEG", "PDF", "DOCX"],
            layout="fat32_quick_format",
        )
        t_fs = time.perf_counter()
        fs_meta = inspect_image_filesystems(sandbox.resolve_evidence_file_readonly("evidence_images/BENCH-FAT32-QF.img"))
        fs_s = time.perf_counter() - t_fs
        t1 = time.perf_counter()
        qf_scan = run_recovery_scan(sandbox, db_path, case_id, "BENCH-FAT32-QF")
        qf_s = time.perf_counter() - t1
        exp_qf = {e["sha256"] for e in gen_qf["manifest"]["embedded_files"]}
        got_qf = {c["candidate_sha256"] for c in qf_scan["candidates"] if c["validation_status"] == "VALIDATED"} & exp_qf
        carving_results.append(
            {
                "scenario": "FAT32 Quick-Formatted Recovery (512 KB)",
                "filesystem_parse_sec": round(fs_s, 4),
                "detected_fs": fs_meta["filesystems"][0]["filesystem"],
                "scan_sec": round(qf_s, 3),
                "expected_files": len(exp_qf),
                "exact_sha_matched": len(got_qf),
                "recall": round(len(got_qf) / max(1, len(exp_qf)), 4),
            }
        )

        # 4. Erasure & Drive Wipe Throughput Benchmarks (4 MB files + 4 MB Virtual Disk)
        erasure_results = []
        for idx, (method, size_kb) in enumerate(
            [
                ("NIST_CLEAR", 4096),
                ("CSPRNG_FILL", 4096),
                ("DOD_3PASS", 4096),
                ("GUTMANN_7PASS", 2048),
            ],
            start=1,
        ):
            fname = f"wipe_bench_{idx}.bin"
            tgt = generate_registered_wipe_target(sandbox, db_path, case_id, fname, size_kb=size_kb, content_type="BINARY")
            plan = create_erasure_plan(sandbox, db_path, case_id, tgt["target_id"], method)
            t0 = time.perf_counter()
            res = execute_erasure_plan(sandbox, db_path, plan["plan_id"], confirmed=True, confirm_filename=fname)
            elapsed = time.perf_counter() - t0
            mb = size_kb / 1024
            erasure_results.append(
                {
                    "method": method,
                    "size_mb": round(mb, 2),
                    "passes": res["passes_completed"],
                    "elapsed_sec": round(elapsed, 4),
                    "effective_mb_s": round(mb / max(0.0001, elapsed), 2),
                    "total_write_mb_s": round((mb * res["passes_completed"]) / max(0.0001, elapsed), 2),
                    "readback_verified": res["readback_verified"],
                }
            )

        vdisk = create_virtual_disk_container(sandbox, db_path, case_id, "bench_disk.img", size_kb=2048)
        t0 = time.perf_counter()
        drv_res = execute_drive_erasure(
            sandbox,
            db_path,
            case_id,
            vdisk["device_id"],
            mode="VIRTUAL_CONTAINER",
            method="DOD_3PASS",
            confirmed=True,
            confirm_device_id=vdisk["device_id"],
        )
        drv_s = time.perf_counter() - t0
        erasure_results.append(
            {
                "method": "DRIVE_VIRTUAL_CONTAINER (DOD_3PASS)",
                "size_mb": 2.0,
                "passes": 3,
                "sectors_wiped": drv_res["sectors_wiped"],
                "elapsed_sec": round(drv_s, 4),
                "effective_mb_s": round(2.0 / max(0.0001, drv_s), 2),
                "readback_verified": drv_res["verification_passed"],
            }
        )

        # 5. Audit chain verification + Ed25519 Merkle checkpoint + JSON & PDF report signing latency
        t0 = time.perf_counter()
        chain_ver = verify_audit_chain(db_path)
        chain_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        ckpt = create_audit_checkpoint(db_path, keys_dir)
        ckpt_ver = verify_audit_checkpoints(db_path)
        ckpt_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        json_rpt = generate_case_report(sandbox, db_path, case_id, "JSON", keys_dir=keys_dir)
        json_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        pdf_rpt = generate_case_report(sandbox, db_path, case_id, "PDF", keys_dir=keys_dir)
        pdf_s = time.perf_counter() - t0

        pdf_sig_path = (sandbox.sandbox_root / f"{pdf_rpt['relative_path']}.sig.json").resolve()
        pdf_file_path = (sandbox.sandbox_root / pdf_rpt["relative_path"]).resolve()
        pdf_sig_ver = verify_report_signature(pdf_file_path, pdf_sig_path)

        return {
            "carving_benchmarks": carving_results,
            "erasure_benchmarks": erasure_results,
            "audit_and_reporting": {
                "audit_entries": chain_ver["total_entries"],
                "audit_chain_valid": chain_ver["valid"],
                "audit_verify_sec": round(chain_s, 4),
                "merkle_checkpoint_id": ckpt["checkpoint_id"],
                "merkle_checkpoint_valid": ckpt_ver["all_valid"],
                "merkle_sign_verify_sec": round(ckpt_s, 4),
                "json_report_sec": round(json_s, 4),
                "pdf_report_sec": round(pdf_s, 4),
                "pdf_ed25519_sig_valid": pdf_sig_ver["signature_valid"],
            },
        }


if __name__ == "__main__":
    summary = run_benchmarks()
    print(json.dumps(summary, indent=2))
