"""
secure_delete.py

Securely encrypts-then-overwrites-and-deletes a target file on Windows.
Requires: pip install cryptography

Usage:
    python secure_delete.py "C:\path\to\target.file" --passes 3 --chunk 4MB

Notes:
 - This is file-level secure deletion. It cannot reliably sanitize SSDs, cloud backups, VSS, or other copies.
 - Use with care. Test on disposable files first.
"""
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

import os
import argparse
import tempfile
import secrets
import hashlib
import math

# -----------------------
# Helpers
# -----------------------
def derive_key_from_file_head(file_path, head_read=4096):
    """Return (key_bytes, salt, head_hash) where key is 32 bytes."""
    # read first head_read bytes (or whole file if smaller)
    with open(file_path, "rb") as f:
        head = f.read(head_read)
    head_hash = hashlib.sha256(head).digest()
    salt = secrets.token_bytes(32)  # not stored anywhere intentionally
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"secure-delete-key-derive",
        backend=default_backend()
    )
    key = hkdf.derive(head_hash)
    return key, salt, head_hash

def safe_flush_and_fsync(f):
    f.flush()
    os.fsync(f.fileno())

def stream_encrypt_to_file(src_path, dest_path, key, chunk_size=1024*1024):
    """
    Stream-encrypt src_path to dest_path using AES-CTR (deterministic length).
    Does NOT write any metadata (no salt/nonce stored). Caller must manage nonce.
    Returns nonce (16 bytes).
    """
    nonce = secrets.token_bytes(16)  # 128-bit nonce for CTR (unique per encryption)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
    encryptor = cipher.encryptor()

    with open(src_path, "rb") as fin, open(dest_path, "wb") as fout:
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            fout.write(ct)
        # finalize (CTR has no extra bytes on finalize, but keep finalize call)
        try:
            last = encryptor.finalize()
            if last:
                fout.write(last)
        except Exception:
            pass
        safe_flush_and_fsync(fout)
    return nonce

def overwrite_file_with_pattern(path, pattern_func, passes=1, chunk_size=1024*1024):
    """
    Overwrite file at path with bytes from pattern_func(size)->bytes.
    pattern_func will be called for each chunk and should return exactly 'size' bytes.
    """
    size = os.path.getsize(path)
    if size == 0:
        return
    with open(path, "r+b") as f:
        for p in range(passes):
            f.seek(0)
            remaining = size
            while remaining > 0:
                write_size = min(chunk_size, remaining)
                data = pattern_func(write_size)
                f.write(data)
                remaining -= write_size
            safe_flush_and_fsync(f)
    # after overwriting, try to change file timestamps/attributes (best-effort)
    try:
        os.utime(path, None)
    except Exception:
        pass

def random_pattern(n):
    return os.urandom(n)

def ff_pattern(n):
    return b'\xFF' * n

def zero_pattern(n):
    return b'\x00' * n

def secure_delete(path, passes=3, chunk_size=4*1024*1024):
    """
    High-level secure delete:
      1) derive key from file head
      2) encrypt file to temporary ciphertext file (no metadata stored)
      3) overwrite original file with multiple passes (random/ff/zero)
      4) rename original to randomized name and delete
      5) securely overwrite the ciphertext temp file similarly and delete
    """
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    if not os.path.isfile(path):
        raise ValueError("Path must be a regular file.")

    # 1) derive key
    key, salt, head_hash = derive_key_from_file_head(path)
    # note: salt is intentionally not written to disk; this makes ciphertext
    # undecryptable once the salt and key are lost.

    # 2) encrypt to temp file (in same directory to ensure same volume)
    dirn = os.path.dirname(path) or "."
    fd, temp_cipher_path = tempfile.mkstemp(prefix=".sdenc_", dir=dirn)
    os.close(fd)  # we'll open it with normal Python file handles
    try:
        nonce = stream_encrypt_to_file(path, temp_cipher_path, key, chunk_size=chunk_size)
    except Exception as e:
        # If encryption fails, remove temp and re-raise
        try:
            os.remove(temp_cipher_path)
        except Exception:
            pass
        raise

    # overwrite key material in memory (best-effort)
    try:
        # attempt to overwrite key mutable view if possible
        if isinstance(key, bytearray):
            for i in range(len(key)):
                key[i] = 0
        else:
            # overwrite variable with new bytes
            key = b'\x00' * len(key)
    except Exception:
        pass

    # 3) overwrite original with multiple passes
    # pass pattern order: random, 0xFF, zeros, then random again (configurable by passes)
    patterns = [random_pattern, ff_pattern, zero_pattern]
    # ensure at least 'passes' passes by cycling patterns
    for i in range(passes):
        pattern_func = patterns[i % len(patterns)]
        overwrite_file_with_pattern(path, pattern_func, passes=1, chunk_size=chunk_size)

    # attempt to rename the original to random name to remove filename traces
    try:
        dirname = os.path.dirname(path)
        randname = ".sdw_" + secrets.token_hex(12)
        randpath = os.path.join(dirname, randname)
        try:
            os.replace(path, randpath)
            # now path refers to randpath for deletion
            target_to_remove = randpath
        except Exception:
            # fallback: remove original and set temp name
            target_to_remove = path
    except Exception:
        target_to_remove = path

    # final unlink of the overwritten original (if it still exists)
    try:
        if os.path.exists(target_to_remove):
            os.remove(target_to_remove)
    except Exception:
        pass

    # 4) securely overwrite and remove the ciphertext file
    try:
        # multiple overwrite passes on ciphertext as well
        for i in range(max(1, passes)):
            overwrite_file_with_pattern(temp_cipher_path, random_pattern, passes=1, chunk_size=chunk_size)
        # try rename ciphertext file before delete
        try:
            c_rand = ".sdenc_" + secrets.token_hex(10)
            c_randpath = os.path.join(dirn, c_rand)
            os.replace(temp_cipher_path, c_randpath)
            temp_cipher_path = c_randpath
        except Exception:
            pass
        if os.path.exists(temp_cipher_path):
            os.remove(temp_cipher_path)
    except Exception:
        # best-effort; ignore
        pass

    # done
    return True