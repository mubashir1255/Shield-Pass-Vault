# 🛡 Shield PassVault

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
| Password manager | Add, edit, delete, search entries (site, username, URL, password, notes) |
| Password generator | Cryptographically secure (`secrets` module), configurable length and character sets |
| Strength meter | Live strength bar with entropy estimate and improvement tips |
| Security check | Reports weak and reused passwords across the vault |
| Reuse warning | Warns before saving a password already used on another site |
| Brute-force protection | After 3 wrong attempts unlock is blocked, delay doubles each time (5s, 10s, 20s…); the lockout survives restarting the app |
| Auto-lock | Vault locks after 5 minutes of inactivity; key and data are cleared from memory |
| Clipboard protection | Copied passwords are wiped from the clipboard after 20 seconds |
| Safe saving | Atomic writes (no corrupted vault on crash), file permissions set to owner-only |
| Change master password | Re-encrypts the vault with a new salt and key; if saving fails, the old password keeps working |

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

18 tests cover encryption round-trips, wrong-password rejection, tamper detection,
no plaintext on disk, nonce freshness, editing/deleting/searching, master password change
(including a failed save), locking, the weak/reused report, the password generator, the
strength checker and the login lockout (including surviving a restart).

## Project structure

```
ShieldPassVault/
├── app.py            # Tkinter GUI: login, vault, generator, security check, settings
├── vault_core.py     # Security core: scrypt, AES-GCM, vault storage, generator, strength checker
├── test_vault.py     # Unit tests for the security core
├── requirements.txt
└── docs/screenshots/
```

The security logic (`vault_core.py`) is completely separate from the GUI (`app.py`),
so it can be tested and reviewed on its own.

## Screenshots

| Setup | Add entry |
|---|---|
| ![Setup](docs/screenshots/setup_filled.png) | ![Add entry](docs/screenshots/add_dialog.png) |
| **Password generator** | **Security check** |
| ![Generator](docs/screenshots/generator.png) | ![Security check](docs/screenshots/security_check.png) |

## Limitations and possible improvements

- Python cannot reliably wipe strings from memory, so decrypted data may remain in RAM
  until garbage collected. Production managers use lower-level languages for this.
- The login lockout (stored in `login_guard.json` next to the vault) only slows down
  guessing through the app. Someone with a copy of `vault.json` can skip it; against
  them, the slow scrypt key derivation is what protects the vault.
- Single-user, single-device: no sync or cloud backup.
- Possible extensions: encrypted export/import, two-factor unlock (TOTP), breach check
  against the Have I Been Pwned k-anonymity API, browser autofill.
