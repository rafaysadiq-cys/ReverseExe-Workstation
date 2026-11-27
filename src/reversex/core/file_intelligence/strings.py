"""
ReverseX High-Speed String Extraction Engine
Extracts ASCII and Unicode (UTF-16LE/BE) strings with byte offset and indicator classification.
"""

import re
from typing import List, Dict

ASCII_REGEX = re.compile(b"[\x20-\x7E]{4,}")
UNICODE_REGEX = re.compile(b"(?:[\x20-\x7E]\x00){4,}")

IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
URL_PATTERN = re.compile(r"(?:https?|ftp|wss?)://[a-zA-Z0-9\.\-_/:\?\#\[\]\@\!\$\&\'\(\)\*\+\,\;\=]+")
REGISTRY_PATTERN = re.compile(r"(HKEY_[A-Z_]+|HKLM|HKCU)\\[a-zA-Z0-9_\\]+", re.IGNORECASE)
UNIX_PATH_PATTERN = re.compile(r"(?:^|\s)/(?:bin|sbin|usr|lib|lib64|etc|proc|dev|tmp|var|opt|home|root|sys)/[a-zA-Z0-9._/\-]+")
WIN_PATH_PATTERN = re.compile(r"[A-Za-z]:\\[a-zA-Z0-9._\\ \-]+")
FORMAT_PATTERN = re.compile(r"%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?(?:hh|h|l|ll|z|j|t)?[diuoxXfFeEgGaAcspn]")


def extract_strings(data: bytes, min_length: int = 4, max_count: int = 5000) -> List[Dict[str, any]]:
    """
    Extracts ASCII and Unicode strings from a byte buffer.
    Returns list of dicts with offset, encoding, string value, and indicator tag.
    """
    results: List[Dict[str, any]] = []

    # ASCII extraction
    for match in ASCII_REGEX.finditer(data):
        raw_val = match.group()
        if len(raw_val) >= min_length:
            try:
                decoded = raw_val.decode("ascii")
                tag = classify_string(decoded)
                results.append({
                    "offset": match.start(),
                    "encoding": "ASCII",
                    "value": decoded,
                    "length": len(decoded),
                    "indicator_tag": tag,
                })
                if len(results) >= max_count:
                    return results
            except UnicodeDecodeError:
                continue

    # Unicode (UTF-16LE) extraction
    for match in UNICODE_REGEX.finditer(data):
        raw_val = match.group()
        if len(raw_val) >= min_length * 2:
            try:
                decoded = raw_val.decode("utf-16le")
                tag = classify_string(decoded)
                results.append({
                    "offset": match.start(),
                    "encoding": "UTF-16LE",
                    "value": decoded,
                    "length": len(decoded),
                    "indicator_tag": tag,
                })
                if len(results) >= max_count:
                    return results
            except UnicodeDecodeError:
                continue

    return results


def classify_string(s: str) -> str:
    """Classifies string into security and forensic categories."""
    low = s.lower().strip()
    if URL_PATTERN.search(s):
        return "URL / C2"
    if IPV4_PATTERN.search(s):
        return "IPv4 Address"
    if REGISTRY_PATTERN.search(s):
        return "Registry Key"
    if low.startswith(("cmd.exe", "powershell", "/bin/sh", "/bin/bash", "bash -c", "chmod ", "curl ", "wget ")):
        return "Command Shell"
    if low.endswith((".dll", ".exe", ".sys", ".drv", ".so")) or ".so." in low:
        return "Executable / Library"
    if UNIX_PATH_PATTERN.search(s) or WIN_PATH_PATTERN.search(s):
        return "File Path"
    if FORMAT_PATTERN.search(s):
        return "Format String"
    return "Text"
