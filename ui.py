#!/usr/bin/env python3
"""
secure_recover_ui.py

Single-file Tkinter application with a small landing page to choose:
 1) Secure Delete
 2) Recovery Tool

Everything stays in a single window. The Recovery Tool shows
validation, a scanning progress bar, and a thumbnail gallery + an
inline preview pane (no Toplevel windows). The Secure Delete page
lets you pick a file and securely delete it.

Dependencies: pillow, cryptography
    pip install pillow cryptography
"""

import os
import threading
import queue
import tempfile
import secrets
import hashlib
import errno
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from PIL import Image, ImageTk

# -------------------------- Inspector (validate image) ------------------------

def inspect_image(fn):
    if not os.path.exists(fn):
        return False, f"File not found: {fn}"
    try:
        with open(fn, "rb") as f:
            hdr = f.read(512)
    except Exception as e:
        return False, f"Error reading file: {e}"
    if len(hdr) < 512:
        return False, "File too small to be a valid raw disk image."
    if hdr[510:512] == b'\x55\xaa':
        return True, "MBR signature (0x55AA) FOUND - looks like a raw disk image with MBR."
    if hdr[3:8] == b'NTFS ' or b'NTFS' in hdr:
        return True, "NTFS signature found - likely an NTFS boot sector (raw partition/disk)."
    return False, "Invalid drive image: no MBR or NTFS signature detected."

# -------------------------- Carver logic (modified) --------------------------
SIGNATURES = {
    "jpg": (b'\xff\xd8\xff', b'\xff\xd9', "jpg"),
    "png": (b'\x89PNG\r\n\x1a\n', b'IEND\xae\x42\x60\x82', "png"),
    "pdf": (b'%PDF-', b'%%EOF', "pdf"),
    "gif": (b'GIF87a', b'\x3b', "gif"),
}
DEFAULT_CHUNK = 4 * 1024 * 1024
CARVE_CHUNK = 1024 * 1024


def ensure_dir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as e:
        if e.errno != errno.EEXIST:
            raise


def human(n):
    for u in ['B','KB','MB','GB','TB']:
        if n < 1024:
            return f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}PB"


def carve_one(f, abs_soi, eoi, outpath, carve_chunk=CARVE_CHUNK, max_carve_size=None, progress_cb=None):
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
                break
            out.write(chunk)
            total_written += len(chunk)
            if progress_cb:
                try:
                    progress_cb(total_written)
                except Exception:
                    pass
            to_search = prev_tail + chunk
            idx = to_search.find(eoi)
            if idx != -1:
                pos_in_chunk = idx - len(prev_tail)
                keep_in_chunk = pos_in_chunk + eoi_len
                bytes_to_keep = (total_written - len(chunk)) + keep_in_chunk
                out.truncate(bytes_to_keep)
                f.seek(abs_soi + bytes_to_keep)
                return abs_soi + bytes_to_keep, bytes_to_keep
            if eoi_len > 1:
                prev_tail = (to_search[-(eoi_len - 1):]) if len(to_search) >= (eoi_len - 1) else to_search
            else:
                prev_tail = b''
            if max_carve_size is not None and total_written >= max_carve_size:
                return abs_soi + total_written, total_written
    return f.tell(), total_written


def scan_and_carve(image_path, outdir, max_files=1000, min_size=1, chunk_size=DEFAULT_CHUNK, progress_queue=None, stop_event=None):
    ensure_dir(outdir)
    max_sig = max(len(v[0]) for v in SIGNATURES.values())
    total_carved = 0
    try:
        file_size = os.path.getsize(image_path)
    except Exception:
        file_size = None
    try:
        with open(image_path, "rb", buffering=0) as f:
            buf = b''
            while True:
                if stop_event and stop_event.is_set():
                    if progress_queue:
                        progress_queue.put({'type': 'error', 'msg': 'Cancelled by user'})
                    return total_carved
                data = f.read(chunk_size)
                if not data:
                    break
                buf += data
                curr_pos = f.tell()
                base_offset = curr_pos - len(buf)
                if progress_queue:
                    progress_queue.put({'type': 'progress', 'scanned': curr_pos, 'size': file_size})
                search_pos = 0
                while True:
                    found_any = None
                    found_abs = None
                    found_rel = None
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
                    if abs_soi < 0:
                        search_pos = rel_soi + len(soi)
                        continue
                    outname = os.path.join(outdir, f"carved_{abs_soi}_{sig_name}.{ext}")
                    base, extn = os.path.splitext(outname)
                    counter = 1
                    while os.path.exists(outname):
                        outname = f"{base}.{counter}{extn}"
                        counter += 1
                    if progress_queue:
                        progress_queue.put({'type': 'found', 'offset': abs_soi, 'sig': sig_name, 'outpath': outname})
                    def _carve_progress(written_bytes):
                        if progress_queue:
                            progress_queue.put({'type': 'carve_progress', 'file': outname, 'written': written_bytes})
                    try:
                        carve_end_offset, bytes_written = carve_one(f, abs_soi, eoi, outname, carve_chunk=CARVE_CHUNK, max_carve_size=None, progress_cb=_carve_progress)
                    except Exception as e:
                        if progress_queue:
                            progress_queue.put({'type': 'error', 'msg': f'Carve failed: {e}'})
                        f.seek(curr_pos)
                        search_pos = rel_soi + len(soi)
                        continue
                    if bytes_written >= min_size:
                        total_carved += 1
                        if progress_queue:
                            progress_queue.put({'type': 'carved', 'file': outname, 'bytes': bytes_written, 'end_offset': carve_end_offset})
                    else:
                        try:
                            os.remove(outname)
                        except Exception:
                            pass
                        if progress_queue:
                            progress_queue.put({'type': 'discarded', 'file': outname, 'bytes': bytes_written})
                    f.seek(curr_pos)
                    search_pos = rel_soi + len(soi)
                    if total_carved >= max_files:
                        if progress_queue:
                            progress_queue.put({'type': 'done', 'total': total_carved})
                        return total_carved
                if len(buf) > max_sig:
                    buf = buf[-max_sig:]
    except Exception as e:
        if progress_queue:
            progress_queue.put({'type': 'error', 'msg': f'Scan failed: {e}'})
        return total_carved
    if progress_queue:
        progress_queue.put({'type': 'done', 'total': total_carved})
    return total_carved

# ----------------------- Secure delete helpers (from user's code) ------------------
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def derive_key_from_file_head(file_path, head_read=4096):
    with open(file_path, "rb") as f:
        head = f.read(head_read)
    head_hash = hashlib.sha256(head).digest()
    salt = secrets.token_bytes(32)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"secure-delete-key-derive", backend=default_backend())
    key = hkdf.derive(head_hash)
    return key, salt, head_hash


def safe_flush_and_fsync(f):
    f.flush()
    os.fsync(f.fileno())


def stream_encrypt_to_file(src_path, dest_path, key, chunk_size=1024*1024):
    nonce = secrets.token_bytes(16)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
    encryptor = cipher.encryptor()
    with open(src_path, "rb") as fin, open(dest_path, "wb") as fout:
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            fout.write(ct)
        try:
            last = encryptor.finalize()
            if last:
                fout.write(last)
        except Exception:
            pass
        safe_flush_and_fsync(fout)
    return nonce


def overwrite_file_with_pattern(path, pattern_func, passes=1, chunk_size=1024*1024):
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
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    if not os.path.isfile(path):
        raise ValueError("Path must be a regular file.")
    key, salt, head_hash = derive_key_from_file_head(path)
    dirn = os.path.dirname(path) or "."
    fd, temp_cipher_path = tempfile.mkstemp(prefix=".sdenc_", dir=dirn)
    os.close(fd)
    try:
        nonce = stream_encrypt_to_file(path, temp_cipher_path, key, chunk_size=chunk_size)
    except Exception as e:
        try:
            os.remove(temp_cipher_path)
        except Exception:
            pass
        raise
    try:
        if isinstance(key, bytearray):
            for i in range(len(key)):
                key[i] = 0
        else:
            key = b'\x00' * len(key)
    except Exception:
        pass
    patterns = [random_pattern, ff_pattern, zero_pattern]
    for i in range(passes):
        pattern_func = patterns[i % len(patterns)]
        overwrite_file_with_pattern(path, pattern_func, passes=1, chunk_size=chunk_size)
    try:
        dirname = os.path.dirname(path)
        randname = ".sdw_" + secrets.token_hex(12)
        randpath = os.path.join(dirname, randname)
        try:
            os.replace(path, randpath)
            target_to_remove = randpath
        except Exception:
            target_to_remove = path
    except Exception:
        target_to_remove = path
    try:
        if os.path.exists(target_to_remove):
            os.remove(target_to_remove)
    except Exception:
        pass
    try:
        for i in range(max(1, passes)):
            overwrite_file_with_pattern(temp_cipher_path, random_pattern, passes=1, chunk_size=chunk_size)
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
        pass
    return True

# ---------------------------- GUI Application ---------------------------------

class SecureRecoverApp:
    def __init__(self, master):
        self.master = master
        master.title("Secure Delete & Recovery Tool")
        master.geometry("1000x720")
        self.progress_q = queue.Queue()
        self.stop_event = threading.Event()
        self.worker_thread = None
        # frames
        self.frames = {}
        self.recovered_files = []
        self.thumbs = []
        self._build_ui()
        self.show_frame('home')
        self.master.after(200, self._poll_progress_queue)

    def _build_ui(self):
        # HOME frame
        home = tk.Frame(self.master)
        tk.Label(home, text="Welcome", font=("Arial", 18)).pack(pady=12)
        tk.Label(home, text="Choose an action:").pack(pady=6)
        btn_del = tk.Button(home, text="Secure Delete", width=24, height=2, command=lambda: self.show_frame('delete'))
        btn_rec = tk.Button(home, text="Recovery Tool", width=24, height=2, command=lambda: self.show_frame('recovery'))
        btn_del.pack(pady=8)
        btn_rec.pack(pady=8)
        self.frames['home'] = home

        # DELETE frame
        delete = tk.Frame(self.master)
        tk.Label(delete, text="Secure Delete", font=("Arial", 16)).grid(row=0, column=0, columnspan=3, pady=8)
        self.sd_path_var = tk.StringVar()
        tk.Entry(delete, textvariable=self.sd_path_var, width=60).grid(row=1, column=0, columnspan=2, padx=8)
        tk.Button(delete, text="Browse", command=self._sd_browse).grid(row=1, column=2, padx=6)
        self.btn_sd_delete = tk.Button(delete, text="Securely Delete", command=self._sd_do_delete, bg='red', fg='white')
        self.btn_sd_delete.grid(row=2, column=0, pady=10)
        tk.Button(delete, text="Back", command=lambda: self.show_frame('home')).grid(row=2, column=2, sticky='e')
        self.sd_status_var = tk.StringVar(value="Idle")
        tk.Label(delete, textvariable=self.sd_status_var).grid(row=3, column=0, columnspan=3, sticky='w', padx=8)
        self.frames['delete'] = delete

        # RECOVERY frame (reuses much of previous UI) - single-window layout
        rec = tk.Frame(self.master)
        top_frame = tk.Frame(rec)
        top_frame.pack(fill='x', padx=8, pady=6)
        self.image_var = tk.StringVar()
        tk.Label(top_frame, text="Drive image:").grid(row=0, column=0, sticky='w')
        tk.Entry(top_frame, textvariable=self.image_var, width=50).grid(row=0, column=1, padx=6)
        tk.Button(top_frame, text="Browse", command=self._rec_browse_image).grid(row=0, column=2, padx=6)
        self.outdir_var = tk.StringVar()
        tk.Label(top_frame, text="Output dir:").grid(row=1, column=0, sticky='w')
        tk.Entry(top_frame, textvariable=self.outdir_var, width=50).grid(row=1, column=1, padx=6)
        tk.Button(top_frame, text="Browse", command=self._rec_browse_outdir).grid(row=1, column=2, padx=6)
        btn_frame = tk.Frame(rec)
        btn_frame.pack(fill='x', padx=8)
        self.btn_validate = tk.Button(btn_frame, text="Validate Image", command=self.validate_image)
        self.btn_validate.pack(side='left', padx=6, pady=6)
        self.btn_start = tk.Button(btn_frame, text="Start Recovery", command=self.start_recovery, state='disabled')
        self.btn_start.pack(side='left', padx=6)
        self.btn_cancel = tk.Button(btn_frame, text="Cancel", command=self.cancel_recovery, state='disabled')
        self.btn_cancel.pack(side='left', padx=6)
        tk.Button(btn_frame, text="Back", command=lambda: self.show_frame('home')).pack(side='right')
        prog_frame = tk.Frame(rec)
        prog_frame.pack(fill='x', padx=8, pady=4)
        tk.Label(prog_frame, text="Scan progress:").pack(anchor='w')
        self.scan_progress = ttk.Progressbar(prog_frame, orient='horizontal', length=800, mode='determinate')
        self.scan_progress.pack(fill='x')
        self.status_var = tk.StringVar(value="Idle")
        tk.Label(prog_frame, textvariable=self.status_var).pack(anchor='w')
        main_pane = tk.PanedWindow(rec, orient='horizontal')
        main_pane.pack(fill='both', expand=True, padx=8, pady=8)
        # left: recovered file list
        left_frame = tk.Frame(main_pane)
        tk.Label(left_frame, text="Recovered files:").pack(anchor='w')
        self.file_listbox = tk.Listbox(left_frame, width=40)
        self.file_listbox.pack(fill='both', expand=True, side='left')
        self.file_listbox.bind('<<ListboxSelect>>', self.on_file_select)
        scrollbar = tk.Scrollbar(left_frame, orient='vertical', command=self.file_listbox.yview)
        scrollbar.pack(side='right', fill='y')
        self.file_listbox.config(yscrollcommand=scrollbar.set)
        # right: preview + thumbnails (stacked)
        right_frame = tk.Frame(main_pane)
        tk.Label(right_frame, text="Preview / Thumbnails:").pack(anchor='w')
        self.preview_canvas = tk.Canvas(right_frame, width=560, height=360, bg='black')
        self.preview_canvas.pack(padx=6, pady=6)
        # thumbnail scroller below preview
        thumb_container = tk.Frame(right_frame)
        thumb_container.pack(fill='x', expand=False)
        self.thumb_canvas = tk.Canvas(thumb_container, height=140, bg='white')
        self.thumb_canvas.pack(side='left', fill='x', expand=True)
        self.thumb_scroll = tk.Scrollbar(thumb_container, orient='horizontal', command=self.thumb_canvas.xview)
        self.thumb_scroll.pack(side='bottom', fill='x')
        self.thumb_canvas.config(xscrollcommand=self.thumb_scroll.set)
        self.thumb_frame = tk.Frame(self.thumb_canvas)
        self.thumb_canvas.create_window((0,0), window=self.thumb_frame, anchor='nw')
        self.thumb_frame.bind('<Configure>', lambda e: self.thumb_canvas.configure(scrollregion=self.thumb_canvas.bbox('all')))
        main_pane.add(left_frame)
        main_pane.add(right_frame)
        self.frames['recovery'] = rec

    def show_frame(self, name):
        # hide all
        for f in self.frames.values():
            f.pack_forget()
        # show requested
        frame = self.frames.get(name)
        if frame:
            frame.pack(fill='both', expand=True)

    # ---------- Secure Delete page helpers ----------
    def _sd_browse(self):
        p = filedialog.askopenfilename(title='Select file to securely delete')
        if p:
            self.sd_path_var.set(p)

    def _sd_do_delete(self):
        path = self.sd_path_var.get()
        if not path:
            messagebox.showerror('Error', 'Pick a file first')
            return
        if not os.path.isfile(path):
            messagebox.showerror('Error', 'Not a regular file')
            return
        if not messagebox.askyesno('Confirm', f'Securely delete {path}?'):
            return
        self.sd_status_var.set('Deleting...')
        self.btn_sd_delete.config(state='disabled')
        def _job():
            try:
                secure_delete(path, passes=3, chunk_size=4*1024*1024)
                self.sd_status_var.set('Delete complete')
            except Exception as e:
                self.sd_status_var.set(f'Error: {e}')
                messagebox.showerror('Error', str(e))
            finally:
                self.btn_sd_delete.config(state='normal')
        threading.Thread(target=_job, daemon=True).start()

    # ---------- Recovery page helpers ----------
    def _rec_browse_image(self):
        p = filedialog.askopenfilename(title='Select Drive Image', filetypes=[('Raw Images','*.001 *.img *.bin'), ('All Files','*.*')])
        if p:
            self.image_var.set(p)
            self.validate_image()

    def _rec_browse_outdir(self):
        p = filedialog.askdirectory(title='Select output folder for recovered files')
        if p:
            self.outdir_var.set(p)

    def validate_image(self):
        image_path = self.image_var.get()
        if not image_path:
            messagebox.showerror('Error','Please select an image')
            return
        valid, msg = inspect_image(image_path)
        if not valid:
            messagebox.showerror('Invalid Image', msg)
            self.btn_start.config(state='disabled')
            self.status_var.set('Validation failed')
        else:
            messagebox.showinfo('Validation Success', msg)
            self.status_var.set('Validation OK')
            self.btn_start.config(state='normal')

    def start_recovery(self):
        image_path = self.image_var.get()
        outdir = self.outdir_var.get() or os.path.join(os.getcwd(), 'recovered')
        ensure_dir(outdir)
        if not image_path or not os.path.exists(image_path):
            messagebox.showerror('Error','Invalid image path')
            return
        self.scan_progress.config(mode='determinate')
        self.scan_progress['value'] = 0
        try:
            self.scan_progress['maximum'] = os.path.getsize(image_path)
        except Exception:
            self.scan_progress['maximum'] = 1
        self.status_var.set('Starting recovery...')
        self.btn_start.config(state='disabled')
        self.btn_validate.config(state='disabled')
        self.btn_cancel.config(state='normal')
        self.stop_event.clear()
        # clear previous
        self.file_listbox.delete(0, 'end')
        self.recovered_files.clear()
        self.thumbs.clear()
        for w in self.thumb_frame.winfo_children():
            w.destroy()
        # worker
        self.worker_thread = threading.Thread(target=self._worker_scan, args=(image_path, outdir), daemon=True)
        self.worker_thread.start()

    def cancel_recovery(self):
        if messagebox.askyesno('Cancel','Cancel the ongoing recovery?'):
            self.stop_event.set()
            self.status_var.set('Cancelling...')
            self.btn_cancel.config(state='disabled')

    def _worker_scan(self, image_path, outdir):
        try:
            scan_and_carve(image_path, outdir, max_files=1000, min_size=1, chunk_size=DEFAULT_CHUNK, progress_queue=self.progress_q, stop_event=self.stop_event)
        except Exception as e:
            self.progress_q.put({'type':'error','msg':f'Worker exception: {e}'})

    def _poll_progress_queue(self):
        try:
            while True:
                msg = self.progress_q.get_nowait()
                self._handle_progress_msg(msg)
        except queue.Empty:
            pass
        finally:
            self.master.after(200, self._poll_progress_queue)

    def _handle_progress_msg(self, msg):
        t = msg.get('type')
        if t == 'progress':
            scanned = msg.get('scanned',0)
            total = msg.get('size')
            if total and total>0:
                self.scan_progress.config(mode='determinate')
                self.scan_progress['maximum'] = total
                self.scan_progress['value'] = min(scanned, total)
                self.status_var.set(f"Scanning: {human(scanned)} / {human(total)}")
            else:
                self.scan_progress.config(mode='indeterminate')
                try:
                    self.scan_progress.start(10)
                except Exception:
                    pass
                self.status_var.set(f"Scanning: {human(scanned)}")
        elif t == 'found':
            sig = msg.get('sig')
            off = msg.get('offset')
            self.status_var.set(f"Found {sig.upper()} at {off}, carving...")
        elif t == 'carve_progress':
            fname = msg.get('file')
            written = msg.get('written',0)
            self.status_var.set(f"Carving {os.path.basename(fname)}: {human(written)}")
        elif t == 'carved':
            fname = msg.get('file')
            bytesw = msg.get('bytes')
            self.status_var.set(f"Carved {os.path.basename(fname)} ({human(bytesw)})")
            self._add_recovered_file(fname)
        elif t == 'discarded':
            fname = msg.get('file')
            self.status_var.set(f"Discarded {os.path.basename(fname)} (too small)")
        elif t == 'done':
            total = msg.get('total',0)
            self.status_var.set(f"Recovery complete: {total} files recovered")
            try:
                self.scan_progress.stop()
            except Exception:
                pass
            self.scan_progress['value'] = self.scan_progress['maximum']
            self.btn_validate.config(state='normal')
            self.btn_start.config(state='normal')
            self.btn_cancel.config(state='disabled')
        elif t == 'error':
            self.status_var.set(f"Error: {msg.get('msg')}")
            messagebox.showerror('Error', msg.get('msg'))
            try:
                self.scan_progress.stop()
            except Exception:
                pass
            self.btn_validate.config(state='normal')
            self.btn_start.config(state='normal')
            self.btn_cancel.config(state='disabled')

    def _add_recovered_file(self, path):
        if not os.path.exists(path):
            return
        self.recovered_files.append(path)
        self.file_listbox.insert('end', os.path.basename(path))
        # thumbnail
        try:
            if os.path.splitext(path)[1].lower() in ('.jpg','.jpeg','.png','.gif'):
                img = Image.open(path)
                img.thumbnail((120,120))
                tkimg = ImageTk.PhotoImage(img)
            else:
                img = Image.new('RGB',(120,120),color='gray')
                tkimg = ImageTk.PhotoImage(img)
        except Exception:
            img = Image.new('RGB',(120,120),color='gray')
            tkimg = ImageTk.PhotoImage(img)
        frm = tk.Frame(self.thumb_frame)
        lbl = tk.Label(frm, image=tkimg, text=os.path.basename(path), compound='top')
        lbl.image = tkimg
        lbl.pack()
        frm.pack(side='left', padx=6, pady=6)
        self.thumbs.append(tkimg)

    def on_file_select(self, event):
        sel = event.widget.curselection()
        if not sel:
            return
        idx = sel[0]
        path = self.recovered_files[idx]
        # draw preview inside preview_canvas (resize preserving aspect)
        self.preview_canvas.delete('all')
        try:
            if path.lower().endswith(('.jpg','.jpeg','.png','.gif')):
                img = Image.open(path)
                # fit into canvas
                cw = int(self.preview_canvas['width'])
                ch = int(self.preview_canvas['height'])
                img.thumbnail((cw-10, ch-10))
                tkimg = ImageTk.PhotoImage(img)
                # keep reference by attaching to canvas
                self.preview_canvas.image = tkimg
                self.preview_canvas.create_image(cw//2, ch//2, image=tkimg)
            else:
                self.preview_canvas.create_text(10,10, anchor='nw', text=f"Preview not available for {os.path.basename(path)}", fill='white')
        except Exception as e:
            self.preview_canvas.create_text(10,10, anchor='nw', text=f"Failed to open: {e}", fill='white')


if __name__ == '__main__':
    root = tk.Tk()
    app = SecureRecoverApp(root)
    root.mainloop()
