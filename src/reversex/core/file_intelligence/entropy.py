"""
ReverseX Shannon Entropy Calculation Engine
Calculates overall entropy and block-level entropy sequences for packer and encryption detection.
"""

import math
from typing import List, Dict


def calculate_entropy(data: bytes) -> float:
    """
    Calculates the Shannon entropy of a byte buffer.
    Returns float between 0.0 (completely uniform) and 8.0 (completely random / encrypted / compressed).
    """
    if not data:
        return 0.0

    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1

    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)

    return round(entropy, 4)


def calculate_file_entropy(file_path: str, block_size: int = 1024) -> Dict[str, any]:
    """
    Streams file and computes both the global Shannon entropy and a sequence of
    block-level entropy values for visual entropy density profiling.
    """
    byte_counts = [0] * 256
    total_bytes = 0
    entropy_blocks: List[float] = []

    with open(file_path, "rb") as f:
        while chunk := f.read(block_size):
            total_bytes += len(chunk)
            for b in chunk:
                byte_counts[b] += 1
            entropy_blocks.append(calculate_entropy(chunk))

    if total_bytes == 0:
        return {"overall_entropy": 0.0, "block_entropy": []}

    overall_entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p_x = count / total_bytes
            overall_entropy -= p_x * math.log2(p_x)

    return {
        "overall_entropy": round(overall_entropy, 4),
        "block_entropy": entropy_blocks,
        "is_packed": overall_entropy > 7.2,
    }
