"""
ShardsCrypt — encrypt a file with a password, then erasure-code it into
k-of-m fragments you can scatter across different storage locations.

Features:
- Two-tier header: public metadata (index, k, m, file_id, salt, nonce) is safe
  and contains NO plaintext filename and NO plaintext hash fingerprint.
- Encrypted inner metadata: original filename and size are protected inside AES-256-GCM.
- Streaming chunked processing (1MB blocks): zero RAM spikes for gigabyte-sized files.
- Password-free Repair: repair and auto-detect work seamlessly from public metadata.
- Native OS folder dialog + direct disk output.
- Diceware CSPRNG password generation from 7,776-wordlist (~103 bits entropy).
"""

import os
import sys
import io
import json
import struct
import zipfile
import secrets
import tempfile
import uuid

# Graceful dependency check for beginners running directly before pip install
_missing_deps = []
for _mod in ("flask", "cryptography", "zfec"):
    try:
        __import__(_mod)
    except ImportError:
        _missing_deps.append(_mod)

if _missing_deps:
    print("\n" + "=" * 65)
    print(" [!] Missing required dependencies: " + ", ".join(_missing_deps))
    print(" Run this command first to install them:")
    print("     pip install -r requirements.txt")
    print(" Or double-click 'run.bat' on Windows.")
    print("=" * 65 + "\n")
    sys.exit(1)

import zfec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, request, render_template, send_file, flash, redirect, url_for, jsonify
from werkzeug.utils import secure_filename

import crypto_utils
import erasure_utils

app = Flask(__name__)

# Use a stable secret key stored in an env var or a file so flash messages survive server restarts
_secret_key_file = os.path.join(os.path.dirname(__file__), ".secret_key")
if os.environ.get("ShardsCrypt_SECRET_KEY"):
    app.secret_key = os.environ["ShardsCrypt_SECRET_KEY"].encode()
elif os.path.exists(_secret_key_file):
    with open(_secret_key_file, "rb") as _f:
        app.secret_key = _f.read()
else:
    app.secret_key = os.urandom(32)
    with open(_secret_key_file, "wb") as _f:
        _f.write(app.secret_key)

app.config["MAX_CONTENT_LENGTH"] = None

MAGIC = b"ShardsCrypt2\n"
LEGACY_MAGIC = b"SHARDVAULT2\n"


def pack_public_header(index: int, k: int, m: int, file_id: str, salt: bytes, base_nonce: bytes) -> bytes:
    """Public header contains only non-sensitive structural metadata needed for repair & key derivation."""
    hdr = {
        "index": index,
        "k": k,
        "m": m,
        "file_id": file_id,
        "salt": salt.hex(),
        "base_nonce": base_nonce.hex(),
    }
    hdr_bytes = json.dumps(hdr).encode("utf-8")
    return MAGIC + struct.pack(">I", len(hdr_bytes)) + hdr_bytes


def unpack_public_header(stream):
    """Parses and validates the public header from an open binary stream."""
    # Read the shorter legacy prefix first so 12-byte SHARDVAULT2 headers don't over-read.
    prefix = stream.read(len(LEGACY_MAGIC))
    if prefix != LEGACY_MAGIC:
        extra = stream.read(len(MAGIC) - len(LEGACY_MAGIC))
        if prefix + extra != MAGIC:
            raise ValueError("Not a valid ShardsCrypt (version 2) fragment file.")
    len_bytes = stream.read(4)
    if len(len_bytes) < 4:
        raise ValueError("Truncated fragment header.")
    hdr_len = struct.unpack(">I", len_bytes)[0]
    hdr_bytes = stream.read(hdr_len)
    if len(hdr_bytes) < hdr_len:
        raise ValueError("Truncated fragment header payload.")
    hdr = json.loads(hdr_bytes.decode("utf-8"))
    hdr["salt"] = bytes.fromhex(hdr["salt"])
    hdr["base_nonce"] = bytes.fromhex(hdr["base_nonce"])
    return hdr


def _load_wordlist():
    path = os.path.join(os.path.dirname(__file__), "wordlist.txt")
    words = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    words.append(parts[1])
    return words

_WORDLIST = _load_wordlist()


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/select-folder", methods=["POST"])
def select_folder():
    """Opens a native OS folder dialog via tkinter and returns the chosen absolute path."""
    chosen_path = ""
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        chosen_path = filedialog.askdirectory(parent=root, title="Select Destination Folder for Shards")
        root.destroy()
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

    return jsonify({"success": True, "path": chosen_path or ""})


@app.route("/generate-passphrase", methods=["POST"])
def generate_passphrase():
    """Generates an 8-word cryptographically secure passphrase using CSPRNG and wordlist.txt."""
    if not _WORDLIST:
        return jsonify({"success": False, "error": "wordlist.txt not found on server"}), 404

    passphrase = "-".join(secrets.choice(_WORDLIST) for _ in range(8))
    return jsonify({
        "success": True,
        "passphrase": passphrase,
        "words": 8,
        "entropy_bits": 103.4
    })


@app.route("/encode", methods=["POST"])
def encode():
    file = request.files.get("file")
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")
    k = int(request.form.get("k", 12))
    parity = int(request.form.get("parity", 4))
    dest_folder = request.form.get("dest_folder", "").strip()
    m = k + parity

    if not file or file.filename == "":
        flash("Choose a file first.")
        return redirect(url_for("index"))
    if not password:
        flash("A password is required.")
        return redirect(url_for("index"))
    if password != confirm:
        flash("Passwords don't match.")
        return redirect(url_for("index"))
    if k < 1 or parity < 0 or m > 250:
        flash("Invalid shard configuration (k >= 1, parity >= 0, k+parity <= 250).")
        return redirect(url_for("index"))

    if parity == 0:
        flash(
            "Warning: parity=0 means zero redundancy — losing even one fragment "
            "makes the file unrecoverable. Consider setting parity ≥ 1."
        )

    orig_name = secure_filename(file.filename) or "file.bin"
    file_id = uuid.uuid4().hex[:16]
    salt = os.urandom(16)
    base_nonce = os.urandom(8)

    key = crypto_utils.derive_key(password, salt)
    aesgcm = AESGCM(key)
    encoder = zfec.Encoder(k, m)

    # Temporary directory for chunked output files (never holds entire file in memory at once)
    temp_dir = tempfile.mkdtemp(prefix="sv_encode_")
    shard_paths = [os.path.join(temp_dir, f"{file_id}.shard{i:02d}of{m:02d}") for i in range(m)]
    shard_fps = [open(p, "wb") for p in shard_paths]

    try:
        # 1. Write public headers to each shard
        for i in range(m):
            shard_fps[i].write(pack_public_header(i, k, m, file_id, salt, base_nonce))

        # 2. Build inner encrypted metadata header (keeps filename and size secret)
        # Find file length if possible or stream directly
        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)

        inner_meta = json.dumps({"name": orig_name, "size": file_size}).encode("utf-8")
        prefix = struct.pack(">I", len(inner_meta)) + inner_meta

        # Stream reading: send prefix first, then stream file data in chunks
        chunk_size = erasure_utils.CHUNK_SIZE
        counter = 0

        # Feed prefix + initial file bytes
        buffered = prefix
        while True:
            needed = chunk_size - len(buffered)
            if needed > 0:
                more = file.read(needed)
                if more:
                    buffered += more
            if not buffered:
                break

            frags = erasure_utils.encode_chunk(buffered, aesgcm, base_nonce, counter, encoder, k, m)
            for i in range(m):
                shard_fps[i].write(frags[i])

            counter += 1
            buffered = b""

        for fp in shard_fps:
            fp.close()

        # If direct local destination folder was provided: move/write files directly there
        if dest_folder:
            try:
                os.makedirs(dest_folder, exist_ok=True)
                for i, p in enumerate(shard_paths):
                    target_name = f"{file_id}.shard{i:02d}of{m:02d}"
                    target_path = os.path.join(dest_folder, target_name)
                    # Copy or move
                    with open(p, "rb") as src, open(target_path, "wb") as dst:
                        while True:
                            b = src.read(1024 * 1024)
                            if not b:
                                break
                            dst.write(b)
                flash(f"Success! {m} shard files written directly to: {dest_folder} (Filename & metadata encrypted).")
                return redirect(url_for("index"))
            except Exception as e:
                flash(f"Failed writing directly to destination folder '{dest_folder}': {e}. Falling back to zip download.")

        # Default fallback: stream shards into a zip file
        zip_temp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
        zip_path = zip_temp.name
        zip_temp.close()

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for i, p in enumerate(shard_paths):
                zf.write(p, arcname=f"{file_id}.shard{i:02d}of{m:02d}")

        def generate_and_cleanup():
            with open(zip_path, "rb") as f_zip:
                while True:
                    data = f_zip.read(1024 * 1024)
                    if not data:
                        break
                    yield data
            try:
                os.remove(zip_path)
            except Exception:
                pass

        return send_file(
            zip_path,
            as_attachment=True,
            download_name=f"{file_id}.shards.zip",
            mimetype="application/zip",
        )

    finally:
        # Clean up temporary shard files
        for p in shard_paths:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
        if os.path.exists(temp_dir):
            try:
                os.rmdir(temp_dir)
            except Exception:
                pass


@app.route("/decode", methods=["POST"])
def decode():
    files = request.files.getlist("fragments")
    password = request.form.get("password", "")

    if not files or files[0].filename == "":
        flash("Choose your fragment files first.")
        return redirect(url_for("index"))
    if not password:
        flash("Enter the password you encrypted with.")
        return redirect(url_for("index"))

    # Save incoming shards to disk buffers for streaming decode
    temp_dir = tempfile.mkdtemp(prefix="sv_decode_")
    saved_shards = []
    headers = []

    try:
        for idx, f in enumerate(files):
            p = os.path.join(temp_dir, f"in_{idx}.shard")
            f.save(p)
            fp = open(p, "rb")
            try:
                hdr = unpack_public_header(fp)
                headers.append(hdr)
                saved_shards.append((hdr["index"], fp, p))
            except Exception as e:
                fp.close()
                flash(f"Skipped '{f.filename}': {e}")

        if not saved_shards:
            flash("No valid ShardsCrypt fragment files found.")
            return redirect(url_for("index"))

        ref = headers[0]
        k, m = ref["k"], ref["m"]
        file_id = ref["file_id"]

        for h in headers:
            if h["k"] != k or h["m"] != m or h["file_id"] != file_id:
                flash("Uploaded fragments don't all belong to the same encoded file. Aborting.")
                return redirect(url_for("index"))

        # Deduplicate by index
        unique_shards = {}
        for shard_idx, fp, p in saved_shards:
            if shard_idx not in unique_shards:
                unique_shards[shard_idx] = fp
            else:
                fp.close()

        if len(unique_shards) < k:
            flash(f"Need at least {k} distinct fragments, only got {len(unique_shards)}.")
            return redirect(url_for("index"))

        sorted_indexes = sorted(unique_shards.keys())[:k]
        active_streams = [unique_shards[i] for i in sorted_indexes]

        # Derive key and prepare AEAD decoder
        try:
            key = crypto_utils.derive_key(password, ref["salt"])
            aesgcm = AESGCM(key)
        except Exception as e:
            flash(f"Key derivation failed: {e}")
            return redirect(url_for("index"))

        decoder = zfec.Decoder(k, m)

        # Output decrypted stream into a temporary file
        out_temp = tempfile.NamedTemporaryFile(delete=False)
        out_path = out_temp.name
        out_temp.close()

        counter = 0
        inner_meta = None
        buffered_stream = io.BytesIO()

        with open(out_path, "wb") as f_out:
            while True:
                try:
                    plain_chunk = erasure_utils.decode_chunk(
                        active_streams, sorted_indexes, decoder, aesgcm, ref["base_nonce"], counter
                    )
                except Exception as exc:
                    flash(f"Decryption / authentication failed — wrong password or corrupted fragment: {exc}")
                    return redirect(url_for("index"))

                if plain_chunk is None:
                    break

                # The beginning of the decrypted stream contains [4-byte meta len][JSON inner metadata]
                if inner_meta is None:
                    buffered_stream.write(plain_chunk)
                    buffered_bytes = buffered_stream.getvalue()
                    if len(buffered_bytes) >= 4:
                        meta_len = struct.unpack(">I", buffered_bytes[:4])[0]
                        if len(buffered_bytes) >= 4 + meta_len:
                            meta_json = buffered_bytes[4:4 + meta_len].decode("utf-8")
                            inner_meta = json.loads(meta_json)
                            # Write remaining payload to output
                            f_out.write(buffered_bytes[4 + meta_len:])
                            buffered_stream = None
                else:
                    f_out.write(plain_chunk)

                counter += 1

        if not inner_meta:
            flash("Failed reading decrypted file metadata.")
            return redirect(url_for("index"))

        orig_filename = inner_meta.get("name", "reconstructed.bin")

        return send_file(
            out_path,
            as_attachment=True,
            download_name=orig_filename,
        )

    finally:
        for _, fp, _ in saved_shards:
            try:
                fp.close()
            except Exception:
                pass
        for root, dirs, files_in_dir in os.walk(temp_dir, topdown=False):
            for file_name in files_in_dir:
                try:
                    os.remove(os.path.join(root, file_name))
                except Exception:
                    pass
        if os.path.exists(temp_dir):
            try:
                os.rmdir(temp_dir)
            except Exception:
                pass


def _do_repair(files, missing, auto_detect: bool):
    """
    Password-free streaming repair for k-of-m chunked shards.
    """
    temp_dir = tempfile.mkdtemp(prefix="sv_repair_")
    saved_shards = []
    headers = []

    try:
        for idx, f in enumerate(files):
            p = os.path.join(temp_dir, f"in_{idx}.shard")
            f.save(p)
            fp = open(p, "rb")
            try:
                hdr = unpack_public_header(fp)
                headers.append(hdr)
                saved_shards.append((hdr["index"], fp, p))
            except Exception as e:
                fp.close()
                flash(f"Skipped '{f.filename}': {e}")

        if not saved_shards:
            flash("No valid ShardsCrypt fragment files found.")
            return redirect(url_for("index"))

        ref = headers[0]
        k, m = ref["k"], ref["m"]
        file_id = ref["file_id"]

        for h in headers:
            if h["k"] != k or h["m"] != m or h["file_id"] != file_id:
                flash("Uploaded fragments don't all belong to the same encoded file. Aborting.")
                return redirect(url_for("index"))

        unique_shards = {}
        for shard_idx, fp, p in saved_shards:
            if shard_idx not in unique_shards:
                unique_shards[shard_idx] = fp
            else:
                fp.close()

        if len(unique_shards) < k:
            flash(f"Need at least {k} distinct existing fragments to repair, only got {len(unique_shards)}.")
            return redirect(url_for("index"))

        if auto_detect:
            present = set(unique_shards.keys())
            missing = sorted(set(range(m)) - present)
            if not missing:
                flash("Auto-detect found no missing fragments — all shards are present.")
                return redirect(url_for("index"))

        invalid = [i for i in missing if i < 0 or i >= m]
        if invalid:
            flash(f"Fragment index {invalid} are out of range for this shard set (0–{m - 1}).")
            return redirect(url_for("index"))

        overlap = sorted(set(missing) & set(unique_shards.keys()))
        if overlap:
            flash(f"Fragment index {overlap} appear in both uploaded and missing list.")
            return redirect(url_for("index"))

        sorted_present = sorted(unique_shards.keys())[:k]
        active_streams = [unique_shards[i] for i in sorted_present]

        decoder = zfec.Decoder(k, m)
        encoder = zfec.Encoder(k, m)

        # Create output files for repaired shards
        repaired_paths = {}
        repaired_fps = {}
        for idx in missing:
            rp = os.path.join(temp_dir, f"repaired_{idx}.shard")
            rfp = open(rp, "wb")
            # Write public header for repaired shard
            rfp.write(pack_public_header(idx, k, m, file_id, ref["salt"], ref["base_nonce"]))
            repaired_paths[idx] = rp
            repaired_fps[idx] = rfp

        # Stream chunks through repair
        while True:
            rep_chunk = erasure_utils.repair_chunk(active_streams, sorted_present, missing, decoder, encoder)
            if rep_chunk is None:
                break
            for idx in missing:
                repaired_fps[idx].write(rep_chunk[idx])

        for rfp in repaired_fps.values():
            rfp.close()

        # Package repaired shards into zip
        mem_zip = io.BytesIO()
        with zipfile.ZipFile(mem_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            for idx, rp in repaired_paths.items():
                shard_name = f"{file_id}.shard{idx:02d}of{m:02d}"
                zf.write(rp, arcname=shard_name)
        mem_zip.seek(0)

        return send_file(
            mem_zip,
            as_attachment=True,
            download_name=f"{file_id}.repaired_shards.zip",
            mimetype="application/zip",
        )

    finally:
        for _, fp, _ in saved_shards:
            try:
                fp.close()
            except Exception:
                pass
        for root, dirs, files_in_dir in os.walk(temp_dir, topdown=False):
            for file_name in files_in_dir:
                try:
                    os.remove(os.path.join(root, file_name))
                except Exception:
                    pass
        if os.path.exists(temp_dir):
            try:
                os.rmdir(temp_dir)
            except Exception:
                pass


@app.route("/repair", methods=["POST"])
def repair():
    files = request.files.getlist("fragments")
    auto_detect = request.form.get("auto_detect", "0") == "1"

    if not files or files[0].filename == "":
        flash("Choose your remaining fragment files first.")
        return redirect(url_for("index"))

    if auto_detect:
        return _do_repair(files, missing=None, auto_detect=True)

    missing_raw = request.form.get("missing_indexes", "")
    try:
        missing = sorted(set(int(x.strip()) for x in missing_raw.split(",") if x.strip() != ""))
    except ValueError:
        flash("Missing-fragment numbers must be a comma-separated list, e.g. 3,7")
        return redirect(url_for("index"))

    if not missing:
        flash("List which fragment number(s) you lost, e.g. 3,7")
        return redirect(url_for("index"))

    return _do_repair(files, missing=missing, auto_detect=False)


if __name__ == "__main__":
    import webbrowser
    import threading

    def _open_browser():
        try:
            webbrowser.open("http://127.0.0.1:5000")
        except Exception:
            pass

    threading.Timer(1.2, _open_browser).start()

    print("\n" + "=" * 65)
    print("  ShardsCrypt is running locally at: http://127.0.0.1:5000")
    print("  Opening your browser automatically... (Press Ctrl+C to stop)")
    print("=" * 65 + "\n")

    app.run(host="127.0.0.1", port=5000, debug=False)
