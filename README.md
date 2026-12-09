<p align="center"><img src="assets/logo_256.png" width="96" alt="Shield PassVault logo"></p>

<h1 align="center">Shield PassVault</h1>

<p align="center">
A secure, offline desktop password manager with a built-in authenticator, written in Python.<br>
Version 1.1.1 · MIT License · Made by <a href="https://github.com/mubashir1255">Mubashir Fayyaz</a>
</p>

Shield PassVault keeps your passwords, payment cards, identities, secure notes and two-factor
(2FA) keys in one encrypted file on your own computer. Everything is encrypted with **AES-256-GCM** under a key derived from a single
master password using **scrypt**. The master password itself is never stored, and nothing is
ever sent over the network.

![Vault screen: filters on the left, item list in the middle, item details with a live 2FA code on the right](docs/screenshots/main.png)

## Contents

- [Install on Windows](#install-on-windows)
- [Install on Linux](#install-on-linux)
- [Quick start](#quick-start)
- [Features](#features)
- [Using the app](#using-the-app)
- [How the security works](#how-the-security-works)
- [Built-in authenticator (TOTP)](#built-in-authenticator-totp)
- [Encrypted backup (export / import)](#encrypted-backup-export--import)
- [Where your data is stored](#where-your-data-is-stored)
- [Running the tests](#running-the-tests)
- [Project structure](#project-structure)
- [Screenshots](#screenshots)
- [Limitations and possible improvements](#limitations-and-possible-improvements)
- [License](#license)

## Install on Windows

Download `ShieldPassVault-1.1.1-windows-x64.exe` from the
[Releases page](https://github.com/mubashir1255/ShieldPassVault/releases) and double-click
it. It is a single program file: nothing is installed and Python is not needed.

The `.exe` is not code-signed, so the first time Windows may show "Windows protected your
PC". Click **More info**, then **Run anyway**. To check the download, compare
`Get-FileHash ShieldPassVault-1.1.1-windows-x64.exe` in PowerShell with the `.sha256` file
next to it on the Releases page.

Your vault is kept in `C:\Users\<you>\.shield_passvault\`.

The `.exe` is built by GitHub Actions ([workflow](.github/workflows/windows-build.yml)):
it runs the tests on Windows, builds with PyInstaller, and attaches the file to each
release when the release is published.

## Install on Linux

Version 1.1.1 is packaged for 64-bit Linux in two forms. Neither needs Python installed.

| File | What it is |
|---|---|
| `shield-passvault_1.1.1_amd64.deb` | Installable package for Ubuntu, Debian and Linux Mint: adds Shield PassVault to the app menu and a `shield-passvault` command |
| `ShieldPassVault-1.1.1-linux-x86_64` | Portable single program file: run it from anywhere, nothing is installed |

Install the package:

```bash
sudo apt install ./shield-passvault_1.1.1_amd64.deb
```

Then open **Shield PassVault** from the app menu, or run `shield-passvault`. To remove it:
`sudo apt remove shield-passvault`. Removing the app does not delete your vault in
`~/.shield_passvault/`.

Run the portable file instead:

```bash
chmod +x ShieldPassVault-1.1.1-linux-x86_64
./ShieldPassVault-1.1.1-linux-x86_64
```

### Flatpak (any Linux distribution)

`ShieldPassVault-1.1.1-x86_64.flatpak` on the [releases page](https://github.com/mubashir1255/ShieldPassVault/releases/latest)
works on any distribution with Flatpak (Zorin, Mint, Fedora, Pop!_OS, Debian…). Open it with
your Software app, or run:

```bash
flatpak install --user ShieldPassVault-1.1.1-x86_64.flatpak
flatpak run io.github.mubashir1255.ShieldPassVault
```

It runs in a sandbox with **no network access**, and can only see its own vault folder
plus your Documents and Downloads (for backups, imports and QR code pictures). The
runtime it needs is downloaded from Flathub automatically the first time.

### Building the Linux release yourself

The build uses [PyInstaller](https://pyinstaller.org) and `dpkg-deb`:

```bash
python3 -m venv .venv
.venv/bin/pip install pyinstaller -r requirements.txt
PYTHON=.venv/bin/python packaging/linux/build.sh dist
```

Both files appear in `dist/`. The package requires glibc 2.39 or newer (Ubuntu 24.04 or
later) when built on Ubuntu 24.04; build on an older system to support older ones.

### Building the Flatpak yourself

`packaging/flatpak/io.github.mubashir1255.ShieldPassVault.yml` builds a sandboxed Flatpak
(no network access) with the freedesktop 26.08 runtime. With `flatpak` installed:

```bash
flatpak install --user flathub org.flatpak.Builder
flatpak run org.flatpak.Builder --user --install --force-clean \
    build-dir packaging/flatpak/io.github.mubashir1255.ShieldPassVault.yml
flatpak run io.github.mubashir1255.ShieldPassVault
```

The Flatpak keeps its vault in `~/.var/app/io.github.mubashir1255.ShieldPassVault/.shield_passvault/`
and can open and save backups and imports in your Documents and Downloads folders.

## Quick start

Requires **Python 3.9+** with Tkinter (included with the python.org installer on Windows
and macOS).

```bash
git clone https://github.com/mubashir1255/ShieldPassVault.git
cd ShieldPassVault
pip install -r requirements.txt
python app.py
```

On Linux, if Tkinter is missing: `sudo apt install python3-tk`.

The only required package is [`cryptography`](https://cryptography.io) (version 41 or
newer). [Pillow](https://python-pillow.org) and [zxing-cpp](https://github.com/zxing-cpp/zxing-cpp)
are optional: they are only used to scan authenticator QR codes from images. The Windows and
Linux releases include all three.

> ⚠ **There is no password recovery.** If you forget the master password, the data cannot
> be decrypted. That is how it is supposed to work.

## Features

**Vault**

| Feature | Details |
|---|---|
| One master password | Unlocks everything; must be at least 8 characters and pass a strength check at setup |
| Four item types | **Logins** (username, password, website, 2FA key), **Cards** (cardholder, number, brand, expiry, security code), **Identities** (name, contact details, address, ID/passport/license numbers) and **Secure notes** |
| Folders | Sort items into folders; create, rename and delete them from the sidebar (right-click a folder) or the item window |
| Trash | Deleted items go to the trash, where you can restore them; they are removed for good after 30 days, or when you empty the trash |
| Custom fields | Add your own fields to any item: text, hidden (masked like a password) or yes/no |
| Password history | Each login keeps its last 5 passwords with the date they were changed, so an old one can be recovered |
| Three-pane layout | Vault filters, item types and folders on the left, a searchable item list in the middle, the selected item's details on the right |
| Item details | Copy any value, show or hide secrets (password, card number, security code, hidden fields), open the website, strength and "reused" labels |
| Filters | All items, Favorites, Authenticator, each item type, each folder and the trash, each with a live count |
| Clone | Make a copy of an item to start a similar one |
| Keyboard shortcuts | Ctrl+F search, Ctrl+N new item, Ctrl+L lock, Ctrl+C copy password (or card number), Ctrl+U copy username, Ctrl+T copy 2FA code, ↑/↓ move through items, Delete moves the selected item to the trash |

**Security**

| Feature | Details |
|---|---|
| Strong encryption | AES-256-GCM (authenticated encryption) with scrypt key derivation (N=2^15, r=8, p=1) |
| Tamper detection | Any change to the vault file is detected and the file is refused |
| Brute-force protection | After 3 wrong attempts unlock is blocked for 5 s, then 10 s, 20 s… up to 5 minutes; the lockout survives restarting the app |
| Auto-lock | The vault locks after a time without activity that you choose (1 minute to 4 hours, default 5 minutes), and optionally when the window is minimised; the key and decrypted items are dropped from memory |
| Clipboard protection | Copied passwords and codes are wiped from the clipboard after a time you choose (default 20 seconds) |
| Tamper-proof settings | These settings are stored inside the encrypted vault, so they cannot be changed without the master password |
| Safe saving | Atomic writes (no corrupted vault after a crash) and owner-only file permissions |
| Safe links | Only http and https websites can be opened from the app |

**Tools**

| Feature | Details |
|---|---|
| Built-in authenticator | Stores each site's 2FA key and shows the current 6- or 8-digit code with a countdown; keys can be pasted or scanned from a picture of the QR code |
| Password generator | Cryptographically secure (`secrets` module), 8–64 characters, choice of character sets |
| Passphrase generator | 3–12 random words from the EFF list of 7,776 words, e.g. `Jelly-Degraded-Devouring5-Backer-Tiara` (about 13 bits per word), with a separator, capitals and a number |
| Username generator | Random words (`lumpy.walrus42`), a plus-addressed email (`you+k3x9q2ab@gmail.com`) or a catch-all address at your own domain |
| Import from other apps | Bitwarden (JSON or CSV), Chrome, Edge, Firefox, LastPass, and any CSV file with named columns (1Password, KeePassXC…); offers to delete the plain-text export afterwards |
| Strength meter | Live strength bar with an entropy estimate and a tip for improvement |
| Reuse warning | Warns before saving a password already used for another item |
| Reports | Summary tiles and lists of weak and reused passwords; click one to jump to the item |
| Change master password | Re-encrypts the vault with a new salt and key; if saving fails, the old password keeps working |
| Encrypted export / import | Back up all items to a `.spvault` file with its own password and import it on any computer; duplicates are skipped |

## Using the app

1. **Create your vault.** On first start, choose a master password. The strength meter
   shows how strong it is; it has to reach at least "Fair".
2. **Add items.** Click **+ New** and choose **Login**, **Card**, **Identity** or
   **Secure note** (Ctrl+N makes a login). For a login, fill in the name and password, or
   click **Generate strong password**. Tick **Favorite** to star it.
3. **Already use another password manager?** Export your items from it, then use
   **Settings → Import from another app**.
4. **Organise.** Pick a folder in the item window, or type a new name to make one. The
   **+** next to **Folders** in the sidebar also makes one; right-click a folder to rename
   or delete it. Use **Add a field** for extra details such as a PIN.
5. **Add a 2FA key (optional).** When a website shows you a QR code for two-factor login,
   it usually also offers a text key ("can't scan the code?"). Paste that key, or the
   `otpauth://` link, into **Authenticator key (TOTP)**. The item then shows the current code.
6. **Copy what you need.** Select an item and use **Copy** next to the username or
   password, or **Copy code** for the 2FA code. The clipboard is cleared after 20 seconds.
7. **Check your passwords.** The **Reports** page shows which passwords are weak or reused;
   click a tile to list them.
8. **Delete safely.** **Delete** moves an item to the **Trash**. Select it there to
   **Restore** it or **Delete forever**.
9. **Back up.** In **Settings**, use **Export backup…** and keep the file and its password
   somewhere safe.

Click **Lock** (or press Ctrl+L) when you step away; the vault also locks itself after
5 minutes without activity. Change that time, the clipboard time and locking on minimise
under **Settings → Vault timeout**.

## How the security works

```
 Master password ──► scrypt(password, random 16-byte salt) ──► 256-bit key
                                                                   │
 Vault items (JSON) ──► AES-256-GCM(key, random 12-byte nonce) ────┴──► vault.json
```

1. **Key derivation (scrypt).** The password is turned into a 256-bit key with scrypt, a
   deliberately slow and memory-hard function (about 32 MB of RAM per guess). This makes
   brute-forcing the master password very expensive, even with GPUs. A random salt means
   two users with the same password get different keys.
2. **Encryption (AES-256-GCM).** All items are encrypted together as one block. GCM also
   produces an authentication tag, so a wrong password or a modified file makes
   decryption fail rather than return garbage. That is how the master password is
   checked: no password hash is stored anywhere.
3. **Nonces.** A new random nonce is used on every save, because reusing a nonce with the
   same key breaks GCM.
4. **What is on disk.** `vault.json` contains only the salt, the scrypt settings, the
   nonce and the ciphertext. Names, usernames, passwords, notes and 2FA keys are all
   encrypted (see `test_file_contains_no_plaintext`).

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

### What is an authenticator key?

Many websites can ask for a second proof when you log in, besides your password: a 6-digit
code that changes every 30 seconds (two-step verification, or 2FA). Normally an app like
Google Authenticator makes these codes. Shield PassVault can make them too.

When you turn on 2FA with an "authenticator app" on a website, the site gives you a
**secret key**. It is shown as a QR code, and under it as text if you click something like
**"Can't scan it?"** or **"Enter a setup key"**. It looks like this:

```
JBSW Y3DP EHPK 3PXP
```

That text is the authenticator key. To use it:

1. Open the login item in Shield PassVault, click **Edit**, and paste the key into
   **Authenticator key (TOTP)**. Save. Or, instead of copying the text key, take a
   screenshot of the QR code and click **Scan QR code → From clipboard (screenshot)** or
   **From image file…**; the key, and the site and account name if the item has none yet,
   are filled in for you.
2. The item's details now show a code that changes every 30 seconds.
3. The website asks for a code to finish turning on 2FA: click **Copy code** and paste it
   there.
4. From now on, the site asks for a code each time you log in. Open the item and copy the
   current code.

The **What is this?** link next to the field in the app explains the same steps. Keep the
key secret, like a password: anyone who has it can make your codes. If the site has no
2FA, leave the field empty.

### Adding a key

Items can hold the two-factor key a website gives you when you turn on 2FA. Paste it into
**Authenticator key (TOTP)** in the New/Edit item window, either as the Base32 key (spaces,
lowercase and missing `=` padding are fine) or as the `otpauth://totp/...` link behind the
QR code. The item's details then show the current code, a countdown ring that turns red
for the last 5 seconds, and **Copy code**. Items with a key get a **2FA** badge in the list
and appear under the **Authenticator** filter.

![A 2FA code counting down: the ring turns red for the last 5 seconds, then a new code appears and is copied](docs/screenshots/2fa_demo.gif)

*The code changes every 30 seconds. The ring turns red in the last 5 seconds, then the
new code appears; **Copy code** puts it on the clipboard, which is cleared again
afterwards.*

| Scan the QR code instead of typing the key | Every item with a 2FA key in one list |
|---|---|
| ![Scanning a QR code fills in the key and the account](docs/screenshots/qr_scan.png) | ![Authenticator filter with the current code in the item details](docs/screenshots/authenticator.png) |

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

## Importing from another password manager

In **Settings → Import from another app**, choose the export file from your old app:

| App | How to export | File |
|---|---|---|
| Bitwarden | Tools → Export vault → **JSON** (not "JSON (Encrypted)"), or CSV | `.json` / `.csv` |
| Chrome, Edge, Brave | Settings → Passwords (Password Manager) → Export passwords | `.csv` |
| Firefox | about:logins → ⋯ → Export logins | `.csv` |
| LastPass | Account options → Advanced → Export | `.csv` |
| 1Password, KeePassXC, others | Export as CSV with a header row | `.csv` |

The format is detected automatically. You see how many items were found, and any
problems, before anything is imported. Bitwarden JSON brings cards, identities, secure
notes, folders, favorites and custom fields too; the CSV formats bring logins (and
LastPass secure notes). Items already in the vault are skipped, including logins with the
same website, username and password saved under a different name.

> The export file holds all your passwords in plain text. After importing, the app offers
> to delete it; if you keep it, store it somewhere safe or delete it yourself.

## Encrypted backup (export / import)

In **Settings → Encrypted backup**:

- **Export backup…** writes every item (not the trash) to a `.spvault` file, with its
  type, folder, custom fields and password history. You choose a separate
  password for it (it must pass the same strength check as the master password). The file
  is encrypted exactly like the vault: scrypt with its own random salt, then AES-256-GCM.
  It contains no plaintext.
- **Import backup…** asks for the backup's password and adds its items to the open vault.
  Items that are already in the vault (identical in every field) are skipped, folders the
  items use are created, so importing the same backup twice is safe. Imported items are
  re-encrypted under your vault's own master password.

A backup file is marked as a backup and uses different authenticated data from the vault,
so a vault file cannot be imported as a backup or the other way round. Backups whose key
derivation settings would use an unreasonable amount of memory are refused.

## Where your data is stored

The app keeps its files in `~/.shield_passvault/` (on Windows:
`C:\Users\<you>\.shield_passvault\`). Set the `SHIELD_VAULT_DIR` environment variable to
use another folder.

| File | Contents |
|---|---|
| `vault.json` | Your encrypted vault (permissions: owner only) |
| `login_guard.json` | The failed-unlock count and lockout time; no passwords (permissions: owner only) |
| `*.spvault` | Encrypted backups, saved wherever you choose when exporting |

`vault.json` and `*.spvault` are listed in `.gitignore`, so they can't be committed by
accident.

## Running the tests

```bash
python -m unittest -v
```

71 tests cover the security core directly, without opening a window:

| Group | Tests | What they check |
|---|---|---|
| Vault | 17 | Save and reopen, wrong password refused, no plaintext on disk, tampering detected, fresh nonce on every save, edit/delete/search, master password change (including a failed save), favorites, 2FA keys stored encrypted, older vaults still open, locking, the weak/reused report |
| Backup | 12 | Export and import, no plaintext in the backup, wrong password and tampering refused, vault files not accepted as backups, duplicates skipped, favorites and 2FA keys kept, invalid 2FA keys in a backup refused |
| Item types | 6 | Cards (brand detected, stored encrypted), identities and secure notes, rules for which fields each type has, only logins in the password report, custom fields, password history |
| Folders and trash | 6 | Create, rename and delete folders (items keep existing), folder names in any letter case, trash and restore, delete forever and empty trash, items older than 30 days removed, trash not in reports or backups, backups keep types, folders, fields and history |
| Generators and settings | 5 | Passphrases (word count, capitals, number, word list), usernames of each kind, settings stored encrypted and validated, settings not carried in backups |
| Import from other apps | 8 | Bitwarden JSON (all item types, folders, fields, spaces in passwords kept) and CSV, Chrome, Firefox, LastPass and generic CSV, encrypted Bitwarden exports and bad files refused, invalid 2FA keys dropped with a warning, the same login under another name skipped |
| QR codes | 3 | Reading `otpauth://` QR codes (also inverted), wrong QR contents and Google Authenticator export codes refused, images without a QR code; skipped if Pillow and zxing-cpp are not installed |
| Authenticator | 7 | Every RFC 6238 Appendix B test vector for SHA-1, SHA-256 and SHA-512; Base32 keys with spaces, lowercase or missing padding; `otpauth://` links; invalid keys and HOTP links refused; countdown |
| Generator and strength | 4 | Length and character sets, options, randomness, strength scores |
| Login lockout | 3 | Lockout after 3 failures, survives a restart, a damaged lockout file is ignored |

## Project structure

```
ShieldPassVault/
├── app.py            # Tkinter GUI: unlock, vault, generator, reports, settings, backup
├── vault_core.py     # Security core: scrypt, AES-GCM, vault storage, backup, TOTP, generators, strength checker
├── importers.py      # Reading exports from Bitwarden, Chrome, Firefox, LastPass and other apps
├── qr_reader.py      # Reading authenticator QR codes from images (optional Pillow + zxing-cpp)
├── test_vault.py     # Unit tests for the security core
├── requirements.txt
├── assets/           # Logo images and the EFF word list for passphrases
├── packaging/         # Icon generator; Linux build script, app-menu entry, icons, store metadata
├── .github/workflows/  # Windows .exe build on GitHub Actions
├── docs/screenshots/
└── LICENSE           # MIT
```

The security logic (`vault_core.py`) is completely separate from the GUI (`app.py`),
so it can be tested and reviewed on its own.

## Screenshots

| Unlock | Create vault |
|---|---|
| ![Unlock](docs/screenshots/unlock.png) | ![Create vault](docs/screenshots/setup.png) |
| **Card** | **Identity** |
| ![Card](docs/screenshots/card.png) | ![Identity](docs/screenshots/identity.png) |
| **Trash** | **Edit item** |
| ![Trash](docs/screenshots/trash.png) | ![Edit item](docs/screenshots/item_dialog.png) |
| **Passphrase generator** | **Scan a 2FA QR code** |
| ![Passphrase generator](docs/screenshots/passphrase.png) | ![QR scan](docs/screenshots/qr_scan.png) |
| **Password generator** | **Reports** |
| ![Generator](docs/screenshots/generator.png) | ![Reports](docs/screenshots/reports.png) |
| **Settings** | |
| ![Settings](docs/screenshots/settings.png) | |

## Limitations and possible improvements

- Python cannot reliably wipe strings from memory, so decrypted data may remain in RAM
  until garbage collected. Production managers use lower-level languages for this.
- The login lockout only slows down guessing through the app. Someone with a copy of
  `vault.json` can skip it; against them, the slow scrypt key derivation is what protects
  the vault.
- Single-user, single-device: no sync or cloud backup.
- Vaults and backups saved by this version can't be opened by older versions of the app,
  because older versions don't know the newer item fields (item types, folders, custom
  fields). Newer versions open older vaults without any problem.
- Possible extensions: a second factor for unlocking the vault itself, a breach check
  against the Have I Been Pwned k-anonymity API, a dark theme, encrypted file attachments,
  browser autofill.

## Author

Shield PassVault is designed and built by **Mubashir Fayyaz**
([@mubashir1255](https://github.com/mubashir1255)), Cybersecurity.

## License

Shield PassVault is released under the [MIT License](LICENSE).

The passphrase word list (`assets/eff_large_wordlist.txt`) is the
[EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation,
used under the [Creative Commons Attribution 3.0 License](https://creativecommons.org/licenses/by/3.0/us/).
