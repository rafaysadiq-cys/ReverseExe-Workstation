"""
ReverseX File Intelligence Detector
Aggregates file identification, cryptographic hashes, entropy, and metadata.
"""

import os
from typing import Dict, Any
from reversex.core.file_intelligence.signatures import identify_format
from reversex.core.file_intelligence.hashing import compute_hashes
from reversex.core.file_intelligence.entropy import calculate_file_entropy


def analyze_file_profile(file_path: str) -> Dict[str, Any]:
    """
    Performs comprehensive universal file intelligence pass on target file.
    Returns structured metadata dictionary.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Target sample not found: {file_path}")

    file_size = os.path.getsize(file_path)

    # Read first 4 KB for signature matching and header triage
    with open(file_path, "rb") as f:
        header_sample = f.read(4096)

    format_info = identify_format(header_sample)
    hashes = compute_hashes(file_path)
    entropy_info = calculate_file_entropy(file_path)

    # Check extension mismatch
    _, ext = os.path.splitext(file_path)
    extension_clean = ext.lower().lstrip(".")
    mismatch_warning = False
    if extension_clean in ["jpg", "png", "gif", "txt", "pdf"] and "PE" in format_info["format"]:
        mismatch_warning = True

    return {
        "file_path": file_path,
        "filename": os.path.basename(file_path),
        "file_size": file_size,
        "format": format_info["format"],
        "category": format_info["category"],
        "mime": format_info["mime"],
        "hashes": hashes,
        "entropy": entropy_info["overall_entropy"],
        "entropy_blocks": entropy_info["block_entropy"],
        "is_packed": entropy_info["is_packed"],
        "extension_mismatch": mismatch_warning,
    }
