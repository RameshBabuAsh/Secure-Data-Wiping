# Secure Recover — Secure Delete & Drive Image Recovery

**Secure Recover** is a single-file Python application for Windows/Linux that combines two handy utilities in one GUI:

* **Secure Delete** — encrypt-then-overwrite-and-delete a file (best-effort secure deletion).
* **Recovery Tool** — validate raw disk/partition images (MBR/NTFS checks) and carve common file types (JPEG, PNG, GIF, PDF) with live scan + carve progress and an in-window thumbnail gallery and preview.

Everything runs inside a single window: pick **Secure Delete** or **Recovery Tool** from the home page and navigate the whole workflow without extra popups.

---

## Features

* Single-window Tkinter GUI with a simple landing page (Secure Delete / Recovery Tool).
* Image validation for raw disk images (MBR `0x55AA` and NTFS detection).
* Signature-based carving for: **jpg**, **png**, **gif**, **pdf**.
* Live scanning progress bar (determinate if image size known).
* Per-file carve progress updates.
* Inline thumbnail gallery and preview pane — no separate windows required.
* Secure-delete implementation: derive key from file head, stream-encrypt to temp file, overwrite original with configurable passes, and securely remove ciphertext — best-effort approach.
* Background worker threads so GUI remains responsive.
* Portable single-file app (`secure_recover_ui.py`) that bundles inspector, carver, and secure-delete helpers.

---

## Requirements

* Python 3.8+ (tested with 3.8 / 3.9 / 3.10)
* `pip`
* Python packages:

  * `Pillow`
  * `cryptography`

Install dependencies:

```bash
pip install pillow cryptography
```

---

## Quick Start

1. Clone or download this repository (or place `secure_recover_ui.py` in a folder).

2. (Optional) Create and activate a virtual environment:

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate
```

3. Install dependencies:

```bash
pip install pillow cryptography
```

4. Run the GUI:

```bash
python ui.py
```

5. Use the landing page to choose:

   * **Secure Delete** — browse to select a file and click **Securely Delete**. The operation runs in a background thread; status appears in the same window.
   * **Recovery Tool** — choose a raw disk image (.img, .001, .bin, etc). Validate the image, choose an output directory, then click **Start Recovery**. Watch the scan progress and carved files appear in the recovered list and thumbnails. Select a file to preview it inline.

---

## How it works (brief)

* **Validation** — reads the first 512 bytes of the selected image and tests for the MBR magic bytes (`0x55AA` at offset 510) or NTFS boot sector markers.
* **Scanning** — reads the input image in large chunks (configurable `DEFAULT_CHUNK`) and searches for Start-of-Image (SOI) signatures.
* **Carving** — once a SOI is found the program calls `carve_one()` to stream the carved file to disk until the End-of-Image (EOI) marker is found.
* **Secure Delete** — derives a 32-byte key from the file head (HKDF over SHA256), encrypts the file to a temp ciphertext, then overwrites the original with multiple patterns (random, `0xFF`, zeros) and finally deletes the ciphertext after overwriting it too.

---

## Configuration / Tunables

Inside `ui.py` you can change:

* `DEFAULT_CHUNK` — read chunk size while scanning (default 4 MB).
* `CARVE_CHUNK` — chunk size while carving a file (default 1 MB).
* `SIGNATURES` — add or tweak file signatures and their EOI markers.
* Secure-delete parameters: number of passes in `secure_delete(path, passes=3, ...)`.

---

## Limitations & Security Notes

* **Not guaranteed for SSDs, backup copies, or cloud storage.** Overwriting a file on modern SSDs (or files that are backed up, included in snapshots, or copied elsewhere) does not guarantee that the data is irrecoverable. This tool performs *file-level* secure deletion on the active filesystem and is best-effort.
* **VSS / Shadow copies / Remote backups** or other copies of the file will not be affected.
* **Encryption salts/nonce**: The secure-delete routine intentionally does not persist salts/nonces so the ciphertext is undecipherable after completion — this is by design (prevents accidental recovery).
* **Large images**: Carving large images is I/O heavy. Ensure you have sufficient disk space for the output folder.
* **No forensic guarantees**: This tool is intended for convenience and small-scale use, not for formal forensic sanitization.

---

## Troubleshooting

* **GUI hangs or freezes** — make sure you have installed `Pillow` and `cryptography`. Also verify Python version 3.8+.
* **Recovery seems slow** — scanning and carving are I/O bound; faster drives and larger memory caches will help. Tune `DEFAULT_CHUNK` smaller if you experience memory pressure.
* **Permission errors when deleting or writing** — run the app with sufficient privileges or choose output/use folders you have write/delete permissions for.
* **No files carved** — check that the image actually contains files and that signature markers are present. Also try adjusting `SIGNATURES` if carving a custom format.

---

## Testing

* Use a small test image (or create one with `dd` or other tools with known content) to verify that carving and validation work as expected.
* Try creating a small text or binary file, copy it into the image with an offset, and verify carving result.