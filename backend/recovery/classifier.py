from collections import Counter
import math


def compute_shannon_entropy(data: bytes) -> float:
    """Computes Shannon entropy (0.0 to 8.0 bits/byte) of a byte buffer."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def classify_block_profile(data: bytes) -> dict:
    """Classifies raw bytes using entropy, printable ASCII density, and null ratio."""
    if not data:
        return {"profile": "EMPTY", "entropy": 0.0, "ascii_ratio": 0.0, "null_ratio": 1.0}

    entropy = compute_shannon_entropy(data)
    printable = sum(1 for b in data if (32 <= b <= 126) or b in (9, 10, 13))
    nulls = data.count(0)
    ascii_ratio = round(printable / len(data), 4)
    null_ratio = round(nulls / len(data), 4)

    if null_ratio > 0.95:
        profile = "ZERO_SLACK"
    elif ascii_ratio > 0.72 and entropy < 6.2:
        profile = "TEXT_OR_STRUCTURED"
    elif entropy >= 7.85:
        profile = "HIGH_ENTROPY_COMPRESSED_OR_RANDOM"
    elif entropy >= 5.5:
        profile = "COMPRESSED_MEDIA_OR_ARCHIVE"
    else:
        profile = "STRUCTURED_BINARY"

    return {
        "profile": profile,
        "entropy": entropy,
        "ascii_ratio": ascii_ratio,
        "null_ratio": null_ratio,
    }


def score_candidate_confidence(
    file_type: str,
    validation_status: str,
    data: bytes,
    metadata: dict,
    is_fragmented: bool = False,
    fragment_count: int = 1,
    ambiguity_detected: bool = False,
) -> tuple[float, dict]:
    """
    Computes an explainable 0-100 confidence score for a carved/reconstructed candidate.
    """
    entropy_info = classify_block_profile(data[: min(len(data), 65536)])
    entropy = entropy_info["entropy"]

    header_pts = 25.0
    structure_pts = 0.0
    footer_pts = 0.0
    entropy_pts = 0.0
    fragment_adj = 0.0

    if validation_status == "VALIDATED":
        structure_pts = 40.0
        footer_pts = 25.0
    elif validation_status == "PARTIAL":
        structure_pts = 22.0
        footer_pts = 5.0
    else:
        header_pts = 15.0 if len(data) >= 8 else 5.0
        structure_pts = 4.0
        footer_pts = 0.0

    # Format-appropriate entropy sanity score (max 10 pts)
    if file_type in ("JPEG", "PNG", "ZIP", "DOCX", "XLSX", "MP4", "GIF"):
        entropy_pts = 10.0 if entropy >= 4.0 else 4.0
    elif file_type in ("PDF", "EML"):
        entropy_pts = 10.0 if (2.5 <= entropy <= 7.5 and entropy_info["ascii_ratio"] >= 0.25) else 5.0
    elif file_type in ("SQLITE", "BMP", "PE", "ELF"):
        entropy_pts = 10.0 if entropy >= 0.5 else 3.0
    else:
        entropy_pts = 6.0

    if is_fragmented:
        fragment_adj = -5.0 if validation_status == "VALIDATED" else -15.0
        if fragment_count > 3:
            fragment_adj -= 3.0
    if ambiguity_detected:
        fragment_adj -= 20.0

    raw_score = header_pts + structure_pts + footer_pts + entropy_pts + fragment_adj
    final_score = round(max(0.0, min(100.0, raw_score)), 1)

    factors = {
        "header_signature_pts": header_pts,
        "structural_validation_pts": structure_pts,
        "footer_integrity_pts": footer_pts,
        "entropy_alignment_pts": entropy_pts,
        "fragmentation_adjustment_pts": fragment_adj,
        "block_entropy": entropy,
        "block_profile": entropy_info["profile"],
        "is_fragmented": is_fragmented,
        "fragment_count": fragment_count,
        "ambiguity_detected": ambiguity_detected,
    }
    return final_score, factors
