# ShardsCrypt

Encrypt a file with a password (AES-256-GCM), then erasure-code it into
`k + parity` fragment files. Any `k` of them — in any combination, including
only parity ones — reconstruct the exact original file. Lose up to `parity`
fragments and you lose nothing.

Runs entirely as a local, 100% offline web application. Nothing is uploaded
anywhere by this tool — what you do with the fragment files afterward (where
you store them) is completely up to you.

---

## Quick Start

### 1-Click Launch (Windows)
Double-click **`run.bat`** (or run `.\run.bat` in PowerShell / CMD). It automatically configures the virtual environment, installs packages, and opens ShardsCrypt in your browser.

---

### Manual Setup (Windows, macOS, Linux)

```bash
# 1. Create a virtual environment
python -m venv venv

# 2. Activate it
source venv/bin/activate       # On Windows: .\venv\Scripts\activate

# 3. Install dependencies & run
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser (ShardsCrypt will also open it automatically).

<details>
<summary><b>Troubleshooting & Platform Notes</b></summary>

- **Windows Python Support:** Python 3.10–3.13 is recommended. Pre-built binary wheels for `zfec` are available for these versions. If your default Python is 3.14+, `zfec` will require Visual C++ Build Tools (or simply run `run.bat` / specify `py -3.12 -m venv venv`).
- **PowerShell Script Execution Policy:** If activating `venv` is blocked on Windows, you can bypass it for the current session via `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, or simply run directly without activating: `.\venv\Scripts\python app.py`.
- **Linux Users:** Modern Linux distributions (Ubuntu 23+, Debian 12+) require a virtual environment (`venv`) for pip installations by default (PEP 668).
</details>

---

## How It Works

1. **Protect a file** — Upload a file (or pick one), choose `k` (fragments needed) and `parity` (fragments you can afford to lose). Set a password or click **🎲 Generate Secure Passphrase** to generate an 8-word Diceware passphrase (~103 bits entropy). Choose an optional destination folder to write shards straight to disk, or download as a `.zip`.
2. **Store fragments anywhere you like** — Split them across USB sticks, Google Drive, Mega, AWS, or cold storage. That's the entire premise: no single cloud provider or device holds anything readable or complete.
3. **Recover a file** — Upload any `k` of the fragments plus your password. ShardsCrypt authenticates and reconstructs the original file byte-for-byte.
4. **Repair lost fragments (Zero-Knowledge Self-Healing)** — If you lost fragments but still have at least `k`, ShardsCrypt automatically detects which shards are missing and regenerates them **without needing your password** (erasure coding alone can heal shards without decryption).

---

## Architectural & Security Highlights

- **AES-256-GCM (AEAD):** Galois/Counter Mode authenticates every 1 MB chunk with a 128-bit GHASH tag. Any file corruption, bit-flip, or tampering causes decryption to fail immediately.
- **scrypt Key Derivation:** Memory-hard ($N=32768, r=8, p=1$, ~32 MB RAM per guess). Dramatically slows down GPU and ASIC brute-force attacks compared to standard PBKDF2.
- **1 MB Chunked Streaming Pipeline:** Multi-gigabyte files are streamed block-by-block. Memory consumption remains flat (~tens of megabytes) regardless of file size.
- **Two-Tier Metadata Privacy (`SHARDSCRYPT2`):**
  - **Public Header:** Contains only non-sensitive structural tags (`index`, `k`, `m`, random `file_id`, `salt`, `base_nonce`) allowing password-free auto-repair.
  - **Encrypted Payload:** The original filename and exact file size are sealed inside the AES-GCM ciphertext.
  - **Anti-Fingerprinting:** Plaintext SHA-256 hashes are **completely removed**, preventing adversaries from confirming file contents using hash databases.
- **Integrated CSPRNG Diceware Generator:** Uses the 7,776-word EFF wordlist via Python's kernel `secrets` module to generate 8-word passphrases with ~103.4 bits of true entropy.
- **Native OS Folder Picker & Direct Disk Output:** Uses native OS folder dialogs (`tkinter`/Win32) so Python can stream shards directly to local/external drives without browser download extraction friction.
- **zfec Erasure Coding:** Mature, widely used Cauchy Reed-Solomon coding over $\text{GF}(2^8)$ (the same engine used by Tahoe-LAFS).

---

## Honest Limitations

- **No password recovery, anywhere, by design.** If you forget the password, the file is permanently gone. There is no backdoor, no master key, and no reset mechanism.
- **Local personal tool:** Bound to `127.0.0.1` on purpose. Do not expose it to the public internet (`0.0.0.0`) without adding real TLS/HTTPS, user authentication, and a production WSGI server (like Waitress or Gunicorn).
- **Losing more than `parity` fragments = permanent data loss.** If $parity = 4$, you can lose any 4 fragments and still recover everything; lose a 5th and the file cannot be reconstructed.

---

## Acknowledgments & Legal Notice

- **Electronic Frontier Foundation (EFF):** Includes the unmodified [EFF Large Wordlist](https://www.eff.org/dice) by the [Electronic Frontier Foundation](https://www.eff.org/), licensed under the [Creative Commons Attribution 3.0 United States (CC-BY 3.0 US)](https://creativecommons.org/licenses/by/3.0/us/) License. ShardsCrypt is not sponsored, certified, or endorsed by the EFF.
- **zfec & Tahoe-LAFS:** Forward error correction powered by [zfec](https://github.com/tahoe-lafs/zfec) (GPLv2+ / TGPPL) by Zooko Wilcox-O'Hearn and Tahoe-LAFS.
- **pyca/cryptography:** Authenticated AES-256-GCM and scrypt key derivation by [pyca/cryptography](https://github.com/pyca/cryptography) (Apache 2.0 / BSD).
- **Legal & Anti-Hosting Disclaimer:** ShardsCrypt is strictly an offline personal cryptographic utility. It does not host, index, or distribute any user content. Users are solely responsible for compliance with applicable local laws and regulations. Distributed "AS IS" without warranty of any kind under open-source public research exemptions (U.S. EAR § 742.15(b) & EU 2021/821).
