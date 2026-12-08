<p align="center"><img src="assets/logo_256.png" width="96" alt="Shield PassVault logo"></p>

# Shield PassVault

A secure, offline desktop password manager written in Python (Tkinter GUI).
All saved passwords are encrypted with **AES-256-GCM** under a key derived from a
single master password using **scrypt**. The master password itself is never stored.

![Main screen](docs/screenshots/main.png)

## Features

| Feature | Details |
|---|---|
| Master password vault | One master password unlocks everything; strength-checked at setup |
| Strong encryption | AES-256-GCM (authenticated encryption) + scrypt key derivation (N=2^15, r=8, p=1) |
| Tamper detection | Any change to the vault file is detected and refused |
| Password manager | Add, edit, delete, search items (name, username, website, password, notes) |
| Clean three-pane layout | Light blue-and-white theme: filters on the left, item list in the middle, item details on the right |
| Item details | Copy username/password, show/hide password, open the website, strength and "reused" labels |
| Built-in authenticator | Stores each site's 2FA key and shows the current 6- or 8-digit code with a countdown; Copy code clears the clipboard after 20 s |
| Favorites and filters | Star items; filter by All items, Favorites, Authenticator, Weak passwords, Reused passwords |
| Keyboard shortcuts | Ctrl+F search, Ctrl+N new item, Ctrl+L lock, ↑/↓ move through items, Delete removes the selected item |
| Password generator | Cryptographically secure (`secrets` module), configurable length and character sets |
| Strength meter | Live strength bar with entropy estimate and improvement tips |
| Reports | Summary tiles and lists of weak and reused passwords; click to jump to the item |
| Reuse warning | Warns before saving a password already used on another site |
| Brute-force protection | After 3 wrong attempts unlock is blocked, delay doubles each time (5s, 10s, 20s…); the lockout survives restarting the app |
| Auto-lock | Vault locks after 5 minutes of inactivity; key and data are cleared from memory |
| Clipboard protection | Copied passwords are wiped from the clipboard after 20 seconds |
| Safe saving | Atomic writes (no corrupted vault on crash), file permissions set to owner-only |
| Change master password | Re-encrypts the vault with a new salt and key; if saving fails, the old password keeps working |
| Encrypted export / import | Back up all entries to a `.spvault` file with its own password, and import it on any computer; duplicates are skipped |

## How the security works

```
 Master password ──► scrypt(password, random 16-byte salt) ──► 256-bit key
                                                                   │
 Vault entries (JSON) ──► AES-256-GCM(key, random 12-byte nonce) ──┴──► vault.json
```

1. **Key derivation (scrypt).** The password is turned into a 256-bit key with scrypt, a
   deliberately slow and memory-hard function (~32 MB of RAM per guess). This makes
   brute-forcing the master password very expensive, even with GPUs. A random salt
   means two users with the same password get different keys.
2. **Encryption (AES-256-GCM).** The whole list of entries is encrypted as one blob.
   GCM also produces an authentication tag, so a wrong password or a modified file makes
   decryption fail rather than return garbage. That is how the master password is checked:
   no password hash is stored anywhere.
3. **Nonces.** A new random nonce is used on every save, because reusing a nonce with
   the same key breaks GCM.
4. **What is on disk.** `vault.json` contains only the salt, KDF settings, nonce and
   ciphertext. Site names, usernames and passwords are all encrypted (see
   `test_file_contains_no_plaintext`).

Example vault file:

```json
{
  "version": 1,
  "kdf_name": "scrypt",
  "kdf": {"n": 32768, "r": 8, "p": 1},
  "cipher": "AES-256-GCM",
  "salt": "q3J8...==",
  "nonce": "Xh2k...",
  "ciphertext": "9fQe...=="
}
```

## Built-in authenticator (TOTP)

Items can hold the two-factor key a website gives you when you turn on 2FA. Paste it into
**Authenticator key (TOTP)** in the New/Edit item window, either as the Base32 key (spaces,
lowercase and missing `=` padding are fine) or as the `otpauth://totp/...` link behind the QR
code. The item's details then show the current code, a countdown ring that turns red for
the last 5 seconds, and **Copy code**. Items with a key get a **2FA** badge and their own
**Authenticator** filter.

### How TOTP works

The website and the app share one secret key. Every 30 seconds, both sides turn the key
and the current time into the same short code, so the code proves you hold the key
without ever sending it:

```
 counter = floor(current Unix time / 30)
 HMAC-SHA1(shared secret, counter as 8 bytes) ──► 20-byte hash
 dynamic truncation: 4 bytes from an offset given by the hash's last byte
 code = that number mod 10^6  ──►  6 digits, e.g. 287 082
```

This is RFC 6238 (TOTP) built on RFC 4226 (HOTP), written with Python's `hmac`, `hashlib`
and `struct` modules only. SHA-256 and SHA-512 keys, 8-digit codes and other periods work
when the `otpauth://` link asks for them. Counter-based (HOTP) keys are refused.

Keys are stored only inside the encrypted vault and encrypted backups, never in plain text.
Keeping 2FA codes in the same vault as the passwords is convenient, but it means anyone who
unlocks the vault has both factors. For your most important accounts (email, bank),
consider a separate authenticator app.

## Encrypted backup (export / import)

In **Settings → Encrypted backup**:

- **Export backup…** writes every entry to a `.spvault` file. You choose a separate
  password for it (it must pass the same strength check as the master password). The file
  is encrypted exactly like the vault: scrypt with its own random salt, then AES-256-GCM.
  It contains no plaintext.
- **Import backup…** asks for the backup's password and adds its entries to the open vault.
  Entries that are already in the vault (same site, username, password, URL and notes)
  are skipped, so importing the same backup twice is safe. Imported entries are
  re-encrypted under your vault's own master password.

A backup file is marked as a backup and uses different authenticated data from the vault,
so a vault file cannot be imported as a backup or the other way round. Backups whose key
derivation settings would use an unreasonable amount of memory are refused.

## Installation and running

Requires **Python 3.9+** with Tkinter (included with the python.org installer on Windows and macOS).

```bash
pip install -r requirements.txt
python app.py
```

On Linux, if Tkinter is missing: `sudo apt install python3-tk`.

The vault is stored in `~/.shield_passvault/vault.json` (on Windows:
`C:\Users\<you>\.shield_passvault\vault.json`). Set the `SHIELD_VAULT_DIR`
environment variable to store it somewhere else.

> ⚠ There is no password recovery. If you forget the master password, the data
> cannot be decrypted. That is how it is supposed to work.

## Running the tests

```bash
python -m unittest -v
```

43 tests cover encryption round-trips, wrong-password rejection, tamper detection,
no plaintext on disk, nonce freshness, editing/deleting/searching, master password change
(including a failed save), locking, the weak/reused report, the password generator, the
strength checker, the login lockout (including surviving a restart), encrypted
export/import (round-trip, wrong password, tampering, duplicate skipping), favorites, and
the authenticator: every RFC 6238 Appendix B test vector for SHA-1, SHA-256 and SHA-512,
key and link parsing, rejection of invalid keys, and keys staying encrypted on disk and in
backups.

## Project structure

```
ShieldPassVault/
├── app.py            # Tkinter GUI: unlock, vault, generator, reports, settings, backup
├── vault_core.py     # Security core: scrypt, AES-GCM, vault storage, backup, TOTP, generator, strength checker
├── test_vault.py     # Unit tests for the security core
├── requirements.txt
├── assets/           # logo images (window icon, unlock screen, header)
└── docs/screenshots/
```

The security logic (`vault_core.py`) is completely separate from the GUI (`app.py`),
so it can be tested and reviewed on its own.

## Screenshots

| Authenticator | Unlock |
|---|---|
| ![Authenticator](docs/screenshots/authenticator.png) | ![Unlock](docs/screenshots/unlock.png) |
| **Create vault** | **Edit item** |
| ![Create vault](docs/screenshots/setup.png) | ![Edit item](docs/screenshots/item_dialog.png) |
| **Password generator** | **Reports** |
| ![Generator](docs/screenshots/generator.png) | ![Reports](docs/screenshots/reports.png) |
| **Settings** | |
| ![Settings](docs/screenshots/settings.png) | |

## Limitations and possible improvements

- Python cannot reliably wipe strings from memory, so decrypted data may remain in RAM
  until garbage collected. Production managers use lower-level languages for this.
- The login lockout (stored in `login_guard.json` next to the vault) only slows down
  guessing through the app. Someone with a copy of `vault.json` can skip it; against
  them, the slow scrypt key derivation is what protects the vault.
- Single-user, single-device: no sync or cloud backup.
- Vaults and backups saved by this version can't be opened by older versions of the app,
  because older versions don't know the new item fields (favorites, authenticator keys).
  Newer versions open older vaults without any problem.
- Possible extensions: a second factor for unlocking the vault itself, breach check
  against the Have I Been Pwned k-anonymity API, browser autofill.
