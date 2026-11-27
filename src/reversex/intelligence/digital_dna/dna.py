"""
ReverseX Cross-Format Digital DNA Engine
Generates multi-dimensional structural fingerprint vectors for cross-artifact similarity matching.
"""

from typing import Dict, Any, List
import math


def generate_digital_dna(
    file_hashes: Dict[str, str],
    entropy_blocks: List[float],
    format_type: str,
    file_size: int,
    imported_libraries: List[str],
    imphash: str = "",
) -> Dict[str, Any]:
    """
    Synthesizes a standardized Digital DNA profile applicable across PE, ELF, Mach-O, and firmware.
    """
    # Downsample entropy vector to fixed 32-bin fingerprint
    num_bins = 32
    if entropy_blocks:
        bin_size = max(1, len(entropy_blocks) // num_bins)
        sampled_entropy = [
            round(sum(entropy_blocks[i:i + bin_size]) / len(entropy_blocks[i:i + bin_size]), 2)
            for i in range(0, len(entropy_blocks), bin_size)
        ][:num_bins]
    else:
        sampled_entropy = [0.0] * num_bins

    # Complexity score: variance across entropy bins
    mean_e = sum(sampled_entropy) / len(sampled_entropy) if sampled_entropy else 0.0
    var_e = sum((x - mean_e) ** 2 for x in sampled_entropy) / len(sampled_entropy) if sampled_entropy else 0.0

    return {
        "dna_version": "1.0",
        "format": format_type,
        "file_size": file_size,
        "primary_hash": file_hashes.get("sha256", ""),
        "imphash": imphash,
        "entropy_vector_32": sampled_entropy,
        "entropy_variance": round(var_e, 4),
        "library_count": len(imported_libraries),
        "libraries": sorted(list(set(lib.lower() for lib in imported_libraries))),
        "structural_profile": {
            "is_high_entropy": mean_e > 6.8,
            "has_uniform_packing": var_e < 0.1 and mean_e > 7.0,
        }
    }


def compute_dna_similarity(dna_a: Dict[str, Any], dna_b: Dict[str, Any]) -> float:
    """
    Computes cosine similarity between two Digital DNA entropy vectors [0.0 to 1.0].
    """
    vec_a = dna_a.get("entropy_vector_32", [])
    vec_b = dna_b.get("entropy_vector_32", [])

    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0

    dot_product = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))

    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0

    similarity = dot_product / (norm_a * norm_b)
    return round(max(0.0, min(1.0, similarity)), 4)
