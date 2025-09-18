#!/usr/bin/env python3
"""
recover_no_pytsk3_fixed.py

Fixed signature-based carver for JPEG/PNG/PDF/GIF that runs on Windows without pytsk3.
This fixes incorrect absolute offset computation that produced negative offsets.
"""

import os
import argparse
import errno

# Define signatures: name -> (SOI, EOI, extension)
SIGNATURES = {
    "jpg": (b'\xff\xd8\xff', b'\xff\xd9', "jpg"),            # JPEG start & end
    "png": (b'\x89PNG\r\n\x1a\n', b'IEND\xae\x42\x60\x82', "png"),  # PNG and IEND+CRC
    "pdf": (b'%PDF-', b'%%EOF', "pdf"),                      # PDF start and EOF marker
    "gif": (b'GIF87a', b'\x3b', "gif"),                      # GIF header and trailer ';' (0x3B)
}

# Tunables
DEFAULT_CHUNK = 4 * 1024 * 1024  # read chunk size while scanning (4 MB)
CARVE_CHUNK = 1024 * 1024        # read chunk size while carving (1 MB)

def ensure_dir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as e:
        if e.errno != errno.EEXIST:
            raise

def human(n):
    # pretty print bytes
    for u in ['B','KB','MB','GB','TB']:
        if n < 1024:
            return f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}PB"

def carve_one(f, abs_soi, eoi, outpath, carve_chunk=CARVE_CHUNK, max_carve_size=None):
    """
    Carve starting at absolute offset abs_soi in file object f.
    Writes to outpath until eoi is found or EOF or max_carve_size reached.
    Returns actual_end_offset (absolute file offset where carving stopped), bytes_written.
    """
    if abs_soi < 0:
        raise ValueError("abs_soi must be >= 0")

    f.seek(abs_soi)
    total_written = 0
    prev_tail = b''
    eoi_len = len(eoi)

    with open(outpath, "wb") as out:
        while True:
            chunk = f.read(carve_chunk)
            if not chunk:
                # reached EOF without finding EOI
                break
            out.write(chunk)
            total_written += len(chunk)

            # check for EOI possibly split across prev_tail + chunk
            to_search = prev_tail + chunk
            idx = to_search.find(eoi)
            if idx != -1:
                # eoi found within the combined buffer.
                pos_in_chunk = idx - len(prev_tail)
                keep_in_chunk = pos_in_chunk + eoi_len
                bytes_to_keep = (total_written - len(chunk)) + keep_in_chunk
                # truncate file to bytes_to_keep
                out.truncate(bytes_to_keep)
                f.seek(abs_soi + bytes_to_keep)  # absolute position right after the EOI
                return abs_soi + bytes_to_keep, bytes_to_keep

            # update prev_tail for next iteration (keep up to eoi_len-1 bytes)
            if eoi_len > 1:
                prev_tail = (to_search[-(eoi_len - 1):]) if len(to_search) >= (eoi_len - 1) else to_search
            else:
                prev_tail = b''

            # optional safety limit
            if max_carve_size is not None and total_written >= max_carve_size:
                # reached safety limit; stop carving
                return abs_soi + total_written, total_written

    # if we reach here, EOF reached without eoi
    return f.tell(), total_written

def scan_and_carve(image_path, outdir, max_files=1000, min_size=1, chunk_size=DEFAULT_CHUNK):

    ensure_dir(outdir)

    # compute maximum signature length so we keep adequate overlap
    max_sig = max(len(v[0]) for v in SIGNATURES.values())
    total_carved = 0
    file_size = None
    try:
        file_size = os.path.getsize(image_path)
    except Exception:
        file_size = None

    print(f"Scanning '{image_path}' -> '{outdir}' (chunk {human(chunk_size)})")
    if file_size:
        print("Image size:", human(file_size))
    print("Max files:", max_files, "Min-size:", min_size, "bytes")

    with open(image_path, "rb", buffering=0) as f:
        buf = b''
        offset = 0  # previous scanning position
        while True:
            data = f.read(chunk_size)
            if not data:
                break
            buf += data

            # compute current file position and base for this buffer
            curr_pos = f.tell()  # position after reading data
            base_offset = curr_pos - len(buf)  # absolute offset corresponding to buf[0]

            # find earliest signature occurrence in buffer
            search_pos = 0
            while True:
                found_any = None
                found_abs = None
                found_rel = None
                # check all signatures for earliest match
                for sig_name, (soi, eoi, ext) in SIGNATURES.items():
                    idx = buf.find(soi, search_pos)
                    if idx != -1:
                        abs_idx = base_offset + idx
                        if found_abs is None or abs_idx < found_abs:
                            found_any = sig_name
                            found_abs = abs_idx
                            found_rel = idx
                if not found_any:
                    break

                sig_name = found_any
                soi, eoi, ext = SIGNATURES[sig_name]
                abs_soi = found_abs
                rel_soi = found_rel

                # safety: skip negative offsets (shouldn't happen now)
                if abs_soi < 0:
                    print("Skipping negative offset", abs_soi)
                    search_pos = rel_soi + len(soi)
                    continue

                outname = os.path.join(outdir, f"carved_{abs_soi}_{sig_name}.{ext}")
                # ensure unique name
                base, extn = os.path.splitext(outname)
                counter = 1
                while os.path.exists(outname):
                    outname = f"{base}.{counter}{extn}"
                    counter += 1

                print(f"[{total_carved+1}] Found {sig_name.upper()} SOI at offset {abs_soi}, carving -> {outname} ...")

                # Carve: note carve_one will move file pointer; remember current scanning pos
                try:
                    carve_end_offset, bytes_written = carve_one(f, abs_soi, eoi, outname)
                except Exception as e:
                    print("    Carve failed:", e)
                    # restore scanning pointer and continue
                    f.seek(curr_pos)
                    search_pos = rel_soi + len(soi)
                    continue

                if bytes_written >= min_size:
                    print(f"    Carved {bytes_written} bytes (stopped at offset {carve_end_offset}).")
                    total_carved += 1
                else:
                    # too small - remove file
                    try:
                        os.remove(outname)
                    except Exception:
                        pass
                    print(f"    Discarded carved file (size {bytes_written} < min_size).")

                # restore scanning file pointer and buffer:
                f.seek(curr_pos)  # go back to scanning position after the read
                # advance search_pos to avoid re-finding same SOI in this buffer
                search_pos = rel_soi + len(soi)
                if total_carved >= max_files:
                    print("Reached max files limit.")
                    return total_carved

            # preserve last bytes of buf so we don't miss signatures split across chunk boundary
            if len(buf) > max_sig:
                buf = buf[-max_sig:]
            # update offset to current scanning pointer
            offset = f.tell()

    print(f"Done. total carved: {total_carved}")
    return total_carved
