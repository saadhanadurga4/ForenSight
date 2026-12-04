import io
import os
from pathlib import Path
import uuid
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.core.errors import ConflictError


class _NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, report_id: str = "", generated_at: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict] = []
        self._report_id = report_id
        self._generated_at = generated_at

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_header_footer(num_pages)
            super().showPage()
        super().save()

    def _draw_header_footer(self, page_count: int):
        page_num = self._pageNumber
        width, height = LETTER
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#475569"))
        self.drawString(
            0.55 * inch,
            height - 0.42 * inch,
            f"STRIVE Secure Forensics & Data Sanitization | Report {self._report_id}",
        )
        self.drawRightString(
            width - 0.55 * inch,
            height - 0.42 * inch,
            f"Generated (UTC): {self._generated_at[:19]}Z",
        )
        self.line(0.55 * inch, height - 0.48 * inch, width - 0.55 * inch, height - 0.48 * inch)

        self.line(0.55 * inch, 0.52 * inch, width - 0.55 * inch, 0.52 * inch)
        self.drawString(
            0.55 * inch,
            0.36 * inch,
            "Controlled Sandbox Demonstration — Not NIST Certified / No Physical Drive Access",
        )
        self.drawRightString(
            width - 0.55 * inch,
            0.36 * inch,
            f"Page {page_num} of {page_count}",
        )
        self.restoreState()


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "—")), style)


def _styled_table(data: list[list], col_widths: list[float], header_bg: str = "#0f172a") -> Table:
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
        )
    )
    return tbl


def write_pdf_report(target_path: Path, report_id: str, report_data: dict) -> None:
    """Atomically builds a multi-page forensic PDF report using ReportLab."""
    if target_path.exists():
        raise ConflictError(f"Report file already exists: {target_path.name}")

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "StriveTitle",
        parent=styles["Heading1"],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "StriveH2",
        parent=styles["Heading2"],
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "StriveBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "StriveCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1e293b"),
        wordWrap="CJK",
    )
    hdr_cell_style = ParagraphStyle(
        "StriveHdrCell",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.white,
    )

    case = report_data["case"]
    summary = report_data["summary"]
    audit = report_data["audit"]
    disclosures = report_data["disclosures"]
    integrity_status = audit["integrity_status"]
    generated_at = report_data["generated_at"]

    usable_width = LETTER[0] - (1.1 * inch)
    story: list = []

    story.append(_p("FORENSIC INVESTIGATION & DATA SANITIZATION REPORT", title_style))
    story.append(
        _p(
            f"Report ID: {report_id} | Schema v{report_data['report_schema_version']} | "
            f"Generated: {generated_at}",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    # Integrity Status Callout
    is_valid = integrity_status == "VALID"
    banner_bg = "#ecfdf5" if is_valid else "#fef2f2"
    banner_fg = "#065f46" if is_valid else "#991b1b"
    banner_border = "#10b981" if is_valid else "#ef4444"
    banner_style = ParagraphStyle(
        "Banner",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=9.5,
        textColor=colors.HexColor(banner_fg),
    )
    banner_tbl = Table(
        [
            [
                _p(
                    f"AUDIT CHAIN INTEGRITY STATUS: {integrity_status} "
                    f"(Total Chain Entries: {audit['verification']['total_entries']}, "
                    f"Case Entries: {len(audit['entries'])}, "
                    f"Issues Detected: {len(audit['verification']['issues'])})",
                    banner_style,
                )
            ]
        ],
        colWidths=[usable_width],
    )
    banner_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(banner_bg)),
                ("BOX", (0, 0), (-1, -1), 1.0, colors.HexColor(banner_border)),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(banner_tbl)
    story.append(Spacer(1, 8))

    # 1. Case Overview
    story.append(_p("1. Case Overview", h2_style))
    case_rows = [
        [_p("Field", hdr_cell_style), _p("Value", hdr_cell_style)],
        [_p("Case ID", cell_style), _p(case["case_id"], cell_style)],
        [_p("Title", cell_style), _p(case["title"], cell_style)],
        [_p("Investigator", cell_style), _p(case["investigator"], cell_style)],
        [_p("Status", cell_style), _p(case["status"], cell_style)],
        [_p("Created At (UTC)", cell_style), _p(case["created_at"], cell_style)],
        [_p("Updated At (UTC)", cell_style), _p(case["updated_at"], cell_style)],
        [_p("Description", cell_style), _p(case["description"] or "None", cell_style)],
    ]
    story.append(_styled_table(case_rows, [1.6 * inch, usable_width - 1.6 * inch]))

    # 2. Scope Limitations & Mandatory Technical Disclaimers
    story.append(_p("2. Scope Limitations & Mandatory Technical Disclosures", h2_style))
    disc_rows = [
        [_p("Domain", hdr_cell_style), _p("Disclosure", hdr_cell_style)],
        [_p("Synthetic vs. Real Evidence", cell_style), _p(disclosures["synthetic_vs_real_evidence"], cell_style)],
        [_p("Logical Overwrite vs. Physical Sanitization", cell_style), _p(disclosures["logical_overwrite_vs_physical_sanitization"], cell_style)],
        [_p("Signature Carving vs. Filesystem Recovery", cell_style), _p(disclosures["signature_carving_vs_filesystem_recovery"], cell_style)],
        [_p("Tamper-Evident vs. Immutable Logs", cell_style), _p(disclosures["tamper_evident_vs_immutable_logging"], cell_style)],
    ]
    story.append(_styled_table(disc_rows, [1.8 * inch, usable_width - 1.8 * inch], header_bg="#334155"))

    # 3. Registered Synthetic Evidence Images
    story.append(_p(f"3. Registered Synthetic Evidence Images ({summary['evidence_image_count']})", h2_style))
    fixtures = report_data["evidence_fixtures"]
    if not fixtures:
        story.append(_p("No synthetic evidence images generated for this case.", body_style))
    else:
        fx_rows = [
            [
                _p("Fixture ID", hdr_cell_style),
                _p("Image Name", hdr_cell_style),
                _p("Size (B)", hdr_cell_style),
                _p("Sample Types", hdr_cell_style),
                _p("Image SHA-256", hdr_cell_style),
            ]
        ]
        for f in fixtures:
            fx_rows.append(
                [
                    _p(f["fixture_id"], cell_style),
                    _p(f["image_name"], cell_style),
                    _p(f["image_size_bytes"], cell_style),
                    _p(", ".join(f["embedded_types"]) or "—", cell_style),
                    _p(f["image_sha256"], cell_style),
                ]
            )
        story.append(
            _styled_table(
                fx_rows,
                [1.05 * inch, 1.35 * inch, 0.75 * inch, 0.95 * inch, usable_width - 4.10 * inch],
            )
        )

    # 4. Recovery Scans & Carved Candidates
    story.append(
        _p(
            f"4. Read-Only File Recovery ({summary['recovery_scan_count']} scan(s), "
            f"{summary['recovered_candidate_count']} candidate(s))",
            h2_style,
        )
    )
    scans = report_data["recovery_scans"]
    if not scans:
        story.append(_p("No recovery scans executed for this case.", body_style))
    else:
        sc_rows = [
            [
                _p("Scan ID", hdr_cell_style),
                _p("Image", hdr_cell_style),
                _p("Status", hdr_cell_style),
                _p("Found (Val/Part/Inv)", hdr_cell_style),
                _p("Source SHA-256 Before/After", hdr_cell_style),
            ]
        ]
        for s in scans:
            hash_status = (
                f"UNCHANGED: {s['evidence_sha256_before']}"
                if s["evidence_unchanged"]
                else f"BEFORE {s['evidence_sha256_before']} / AFTER {s['evidence_sha256_after']}"
            )
            sc_rows.append(
                [
                    _p(s["scan_id"], cell_style),
                    _p(s["image_name"], cell_style),
                    _p(s["status"], cell_style),
                    _p(f"{s['candidates_found']} ({s['validated_count']}/{s['partial_count']}/{s['invalid_count']})", cell_style),
                    _p(hash_status, cell_style),
                ]
            )
        story.append(
            _styled_table(
                sc_rows,
                [1.0 * inch, 1.2 * inch, 0.75 * inch, 1.15 * inch, usable_width - 4.10 * inch],
            )
        )
        story.append(Spacer(1, 6))

    candidates = report_data["recovered_candidates"]
    if candidates:
        c_rows = [
            [
                _p("Candidate", hdr_cell_style),
                _p("Type", hdr_cell_style),
                _p("Offset (B)", hdr_cell_style),
                _p("Size (B)", hdr_cell_style),
                _p("Validation", hdr_cell_style),
                _p("Candidate SHA-256", hdr_cell_style),
                _p("Export Location", hdr_cell_style),
            ]
        ]
        for c in candidates:
            exp_txt = c["exported_path"] if c["exported_path"] else "Not exported"
            conf_note = f"{c['validation_status']} ({c.get('confidence_score', 100.0)}%)"
            if c.get("is_fragmented"):
                conf_note += f" [{c.get('fragment_count', 1)} frags]"
            c_rows.append(
                [
                    _p(c["candidate_id"], cell_style),
                    _p(c["file_type"], cell_style),
                    _p(f"{c['start_offset']}..{c['end_offset']}", cell_style),
                    _p(c["carved_size"], cell_style),
                    _p(conf_note, cell_style),
                    _p(c["candidate_sha256"], cell_style),
                    _p(exp_txt, cell_style),
                ]
            )
        story.append(
            _styled_table(
                c_rows,
                [0.9 * inch, 0.45 * inch, 0.85 * inch, 0.55 * inch, 0.75 * inch, 2.0 * inch, usable_width - 5.50 * inch],
            )
        )

    # 5. Controlled Logical Data Erasure Operations
    story.append(_p(f"5. Secure Data Erasure Operations ({summary['erasure_operation_count']})", h2_style))
    erasure_ops = report_data["erasure_operations"]
    if not erasure_ops:
        story.append(_p("No erasure operations recorded for this case.", body_style))
    else:
        er_rows = [
            [
                _p("Target", hdr_cell_style),
                _p("Method", hdr_cell_style),
                _p("Original SHA-256", hdr_cell_style),
                _p("Final SHA-256", hdr_cell_style),
                _p("Verification", hdr_cell_style),
                _p("Completed (UTC)", hdr_cell_style),
            ]
        ]
        for e in erasure_ops:
            ver_txt = "VERIFIED (LOGICAL)" if e["readback_verified"] else f"FAILED: {e.get('error_message') or 'Unverified'}"
            er_rows.append(
                [
                    _p(e["relative_path"], cell_style),
                    _p(e["method"], cell_style),
                    _p(e["original_sha256"], cell_style),
                    _p(e["final_sha256"] or "—", cell_style),
                    _p(ver_txt, cell_style),
                    _p(e["completed_at"], cell_style),
                ]
            )
        story.append(
            _styled_table(
                er_rows,
                [1.1 * inch, 0.85 * inch, 1.55 * inch, 1.55 * inch, 1.05 * inch, usable_width - 6.10 * inch],
            )
        )

    batch_jobs = report_data.get("batch_erasure_jobs", [])
    if batch_jobs:
        story.append(_p(f"5a. Folder & Batch Sanitization Jobs ({len(batch_jobs)})", h2_style))
        b_rows = [[_p("Batch ID", hdr_cell_style), _p("Profile / Method", hdr_cell_style), _p("Targets (OK/Total)", hdr_cell_style), _p("Status", hdr_cell_style), _p("Completed", hdr_cell_style)]]
        for b in batch_jobs:
            b_rows.append([
                _p(b["batch_id"], cell_style),
                _p(f"{b['standards_profile']} / {b['method']}", cell_style),
                _p(f"{b['completed_count']}/{b['target_count']}", cell_style),
                _p(b["status"], cell_style),
                _p(b["completed_at"], cell_style),
            ])
        story.append(_styled_table(b_rows, [1.05 * inch, 1.85 * inch, 1.05 * inch, 0.85 * inch, usable_width - 4.80 * inch]))

    drive_ops = report_data.get("drive_erasure_operations", [])
    if drive_ops:
        story.append(_p(f"5b. Drive / Virtual Container Erasure Operations ({len(drive_ops)})", h2_style))
        d_rows = [[_p("Op ID", hdr_cell_style), _p("Device / Mode", hdr_cell_style), _p("Profile / Method", hdr_cell_style), _p("Sectors Wiped", hdr_cell_style), _p("Verification", hdr_cell_style)]]
        for d in drive_ops:
            d_rows.append([
                _p(d["operation_id"], cell_style),
                _p(f"{d['device_id']} [{d['mode']}]", cell_style),
                _p(f"{d['standards_profile']} / {d['method']}", cell_style),
                _p(f"{d['sectors_wiped']}/{d['sectors_total']}", cell_style),
                _p("VERIFIED" if d["verification_passed"] else "UNVERIFIED", cell_style),
            ])
        story.append(_styled_table(d_rows, [0.95 * inch, 1.55 * inch, 1.75 * inch, 0.95 * inch, usable_width - 5.20 * inch]))

    # 6. Failed Operations
    failed_ops = report_data["failed_operations"]
    story.append(_p(f"6. Failed or Interrupted Operations ({len(failed_ops)})", h2_style))
    if not failed_ops:
        story.append(_p("No failed operations recorded for this case.", body_style))
    else:
        fail_rows = [
            [
                _p("Module", hdr_cell_style),
                _p("Operation ID", hdr_cell_style),
                _p("Target", hdr_cell_style),
                _p("Error Detail", hdr_cell_style),
                _p("Timestamp", hdr_cell_style),
            ]
        ]
        for fop in failed_ops:
            fail_rows.append(
                [
                    _p(fop["module"], cell_style),
                    _p(fop["operation_id"], cell_style),
                    _p(fop["target"], cell_style),
                    _p(fop["error_message"], cell_style),
                    _p(fop["timestamp"], cell_style),
                ]
            )
        story.append(
            _styled_table(
                fail_rows,
                [1.05 * inch, 0.95 * inch, 1.15 * inch, usable_width - 4.35 * inch, 1.2 * inch],
                header_bg="#7f1d1d",
            )
        )

    # 7. Audit Chain & Verification Issues
    story.append(_p(f"7. Audit Trail & Hash-Chain Verification ({len(audit['entries'])} entries)", h2_style))
    if not is_valid:
        for iss in audit["verification"]["issues"]:
            story.append(
                _p(
                    f"TAMPER ISSUE [{iss['issue_type']}] Seq #{iss['sequence_num']}: {iss['detail']}",
                    banner_style,
                )
            )
        story.append(Spacer(1, 4))

    if not audit["entries"]:
        story.append(_p("No audit entries recorded for this case.", body_style))
    else:
        au_rows = [
            [
                _p("Seq", hdr_cell_style),
                _p("Timestamp (UTC)", hdr_cell_style),
                _p("Operation", hdr_cell_style),
                _p("Description", hdr_cell_style),
                _p("Entry Hash", hdr_cell_style),
            ]
        ]
        for a in audit["entries"]:
            au_rows.append(
                [
                    _p(f"#{a['sequence_num']}", cell_style),
                    _p(a["timestamp"], cell_style),
                    _p(a["operation_type"], cell_style),
                    _p(a["description"], cell_style),
                    _p(a["entry_hash"], cell_style),
                ]
            )
        story.append(
            _styled_table(
                au_rows,
                [0.42 * inch, 1.25 * inch, 1.25 * inch, usable_width - 4.42 * inch, 1.50 * inch],
            )
        )

    tmp_path = target_path.parent / f".tmp_{uuid.uuid4().hex}_{target_path.name}"
    try:
        pdf_buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            pdf_buffer,
            pagesize=LETTER,
            leftMargin=0.55 * inch,
            rightMargin=0.55 * inch,
            topMargin=0.65 * inch,
            bottomMargin=0.68 * inch,
            title=f"Forensic Report - {case['case_id']}",
            author="STRIVE Secure Forensics",
        )
        doc.build(
            story,
            canvasmaker=lambda *args, **kwargs: _NumberedCanvas(
                *args, report_id=report_id, generated_at=generated_at, **kwargs
            ),
        )
        with open(tmp_path, "xb") as wf:
            wf.write(pdf_buffer.getvalue())
            wf.flush()
            os.fsync(wf.fileno())
        if target_path.exists():
            raise ConflictError(f"Report file already exists: {target_path.name}")
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
