#!/usr/bin/env python3
"""
inspector.py

Simple validator for raw drive images.
Checks first 512 bytes for MBR/NTFS signatures.
"""

import os


def inspect_image(fn):
    """
    Validate a raw disk/partition image.
    Returns (valid: bool, message: str).
    """
    if not os.path.exists(fn):
        return False, f"File not found: {fn}"

    try:
        with open(fn, "rb") as f:
            hdr = f.read(512)
    except Exception as e:
        return False, f"Error reading file: {e}"

    if len(hdr) < 512:
        return False, "File too small to be a valid raw disk image."

    # Debug prints (optional)
    print("Bytes read:", len(hdr))
    print("Hex:", hdr[:64].hex())
    print("ASCII:", ''.join(chr(b) if 32 <= b < 127 else '.' for b in hdr[:64]))

    # Check MBR signature
    if hdr[510:512] == b'\x55\xaa':
        return True, "MBR signature (0x55AA) FOUND - looks like a raw disk image with MBR."

    # Check NTFS signature
    if hdr[3:8] == b'NTFS ' or b'NTFS' in hdr:
        return True, "NTFS signature found - likely an NTFS boot sector (raw partition/disk)."

    return False, "Invalid drive image: no MBR or NTFS signature detected."

