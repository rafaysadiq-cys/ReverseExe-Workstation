"""
ReverseX Cryptographic Streaming Hashing Engine
Computes SHA-256, SHA-512, and MD5 in a single sequential streaming pass.
"""

import hashlib
from typing import Dict

BUFFER_SIZE = 65536  # 64 KB chunk size


def compute_hashes(file_path: str) -> Dict[str, str]:
    """
    Computes cryptographic hashes (MD5, SHA-1, SHA-256, SHA-512) for a file using streaming reads.
    Guarantees sub-linear memory footprint even for gigabyte-scale disk/memory images.
    """
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    md5 = hashlib.md5()

    with open(file_path, "rb") as f:
        while chunk := f.read(BUFFER_SIZE):
            sha1.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)
            md5.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


def compute_buffer_hashes(data: bytes) -> Dict[str, str]:
    """Computes cryptographic hashes for an in-memory byte buffer."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
    }
