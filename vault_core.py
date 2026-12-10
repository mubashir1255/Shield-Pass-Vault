"""
Shield PassVault - security core.

Everything security related lives here, separate from the GUI, so it can be
tested on its own.

How the vault is protected
--------------------------
1. Key derivation: the master password is never stored. A 256-bit key is
   derived from it with scrypt (memory-hard, slows down brute force) using a
   random 16-byte salt that is saved next to the vault.
2. Encryption: the whole vault (a JSON list of entries) is encrypted with
   AES-256-GCM. GCM is authenticated encryption: if the password is wrong or
   the file was tampered with, decryption fails instead of returning garbage.
   That authentication tag is also how we check the master password.
3. A fresh random 12-byte nonce is used on every save (never reuse a nonce
   with the same key in GCM).
4. Saves are atomic (write temp file, then rename) so a crash cannot leave a
   half-written vault.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import secrets
import string
import struct
import tempfile
import time
import uuid
from dataclasses import dataclass, field, asdict
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT_VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256-bit AES key

# scrypt cost parameters: N=2^15, r=8, p=1 uses ~32 MB RAM per guess.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1

MIN_MASTER_LENGTH = 8

BACKUP_TYPE = "shieldpassvault-backup"
BACKUP_EXTENSION = ".spvault"


class VaultError(Exception):
    """Base error for vault problems."""


class WrongPasswordError(VaultError):
    """Master password is wrong, or the vault file was modified."""


# --------------------------------------------------------------------------
# Crypto helpers
# --------------------------------------------------------------------------

def derive_key(password: str, salt: bytes, n: int = SCRYPT_N,
               r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """Turn the master password into a 256-bit key with scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p)
    return kdf.derive(password.encode("utf-8"))


def _validated_kdf_params(params: object) -> dict[str, int]:
    """Validate untrusted scrypt settings before they can consume resources.

    Version 1 vaults and backups use N=2**15, r=8, p=1. A small bounded
    range permits compatible future cost tuning while limiting memory to
    64 MiB and keeping CPU work bounded.
    """
    if not isinstance(params, dict):
        raise VaultError("File has invalid key derivation settings")
    n, r, p = (params.get("n"), params.get("r"), params.get("p"))
    if any(type(value) is not int for value in (n, r, p)):
        raise VaultError("File has invalid key derivation settings")
    if (n < 2 ** 14 or n > 2 ** 16 or n & (n - 1)
            or r < 1 or r > 8 or p < 1 or p > 2):
        raise VaultError("File has unsupported key derivation settings")
    return {"n": n, "r": r, "p": p}


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt. Returns (nonce, ciphertext+tag)."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM decrypt. Raises WrongPasswordError if authentication fails."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise WrongPasswordError("Wrong master password or vault was tampered with") from exc


def _atomic_write_json(path: str, doc: dict, indent: int | None = None) -> None:
    """Write JSON to a temp file, fsync it, then rename it over `path`, so a
    crash never leaves a half-written file. The file is owner-only."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".vault-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=indent)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    try:
        os.chmod(path, 0o600)  # owner read/write only (no-op on Windows)
    except OSError:
        pass


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# --------------------------------------------------------------------------
# Password generator and strength checker
# --------------------------------------------------------------------------

AMBIGUOUS = set("Il1O0o")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"


def generate_password(length: int = 16, upper: bool = True, lower: bool = True,
                      digits: bool = True, symbols: bool = True,
                      avoid_ambiguous: bool = False) -> str:
    """Generate a random password using the OS's secure RNG (secrets module).

    Guarantees at least one character from every selected group.
    """
    groups = []
    if upper:
        groups.append(string.ascii_uppercase)
    if lower:
        groups.append(string.ascii_lowercase)
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append(SYMBOLS)
    if not groups:
        raise ValueError("Select at least one character type")
    if avoid_ambiguous:
        groups = ["".join(c for c in g if c not in AMBIGUOUS) for g in groups]
    if length < len(groups):
        raise ValueError(f"Length must be at least {len(groups)}")

    alphabet = "".join(groups)
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    # Fisher-Yates shuffle with the secure RNG so the guaranteed characters
    # are not always at the start.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets",
                             "eff_large_wordlist.txt")
_WORDS: list[str] = []


def wordlist() -> list[str]:
    """The EFF large word list: 7776 easy-to-type words (12.9 bits each)."""
    if not _WORDS:
        try:
            with open(WORDLIST_PATH, encoding="utf-8") as fh:
                words = [w.strip() for w in fh if w.strip()]
        except OSError as exc:
            raise VaultError(f"The word list is missing: {exc}") from exc
        if len(set(words)) < 7000:
            raise VaultError("The word list is damaged")
        _WORDS.extend(words)
    return _WORDS


def generate_passphrase(words: int = 5, separator: str = "-", capitalize: bool = True,
                        include_number: bool = True) -> str:
    """Random words from the EFF list, e.g. Gravity-Unshaved-Cubicle7-Rosy-Snore.

    Each word adds about 12.9 bits; 5 words is about 64 bits, 6 is about 77."""
    if not 3 <= words <= 20:
        raise ValueError("Use 3 to 20 words")
    if len(separator) > 3:
        raise ValueError("The separator can be at most 3 characters")
    pool = wordlist()
    chosen = [secrets.choice(pool) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    if include_number:
        i = secrets.randbelow(words)
        chosen[i] += str(secrets.randbelow(10))
    return separator.join(chosen)


def passphrase_entropy(words: int, include_number: bool = True) -> float:
    bits = words * math.log2(len(wordlist()))
    if include_number:
        bits += math.log2(10 * words)  # which word gets the digit, and the digit
    return round(bits, 1)


USERNAME_KINDS = ("word", "plus", "catchall")


def generate_username(kind: str = "word", email: str = "", domain: str = "",
                      include_number: bool = True) -> str:
    """Make a username.

    word:     a random word, e.g. "lumpy.walrus42"
    plus:     a plus-addressed email, e.g. ali+k3x9q2@gmail.com (needs `email`)
    catchall: a random address at your own domain (needs `domain`)
    """
    tag = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    if kind == "word":
        pool = wordlist()
        name = f"{secrets.choice(pool)}.{secrets.choice(pool)}".replace("-", "")
        return name + (str(secrets.randbelow(100)).zfill(2) if include_number else "")
    if kind == "plus":
        email = email.strip()
        local, at, host = email.partition("@")
        if not local or not at or "." not in host or " " in email:
            raise ValueError("Enter your email address, like name@gmail.com")
        return f"{local.split('+')[0]}+{tag}@{host}"
    if kind == "catchall":
        domain = domain.strip().lstrip("@")
        if "." not in domain or " " in domain or "@" in domain:
            raise ValueError("Enter your domain, like example.com")
        return f"{tag}@{domain}"
    raise ValueError(f"Unknown username type: {kind}")


COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "password1", "111111", "123123", "admin", "letmein", "welcome",
    "iloveyou", "monkey", "dragon", "football", "baseball", "master",
    "sunshine", "princess", "qwerty123", "1q2w3e4r", "pakistan", "000000",
}


@dataclass
class Strength:
    score: int          # 0 (very weak) .. 4 (very strong)
    label: str
    entropy_bits: float
    feedback: list[str]


def check_strength(password: str) -> Strength:
    """Estimate password strength from length, character variety and patterns."""
    feedback: list[str] = []
    if not password:
        return Strength(0, "Empty", 0.0, ["Enter a password"])

    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    entropy = len(password) * math.log2(pool) if pool else 0.0

    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return Strength(0, "Very weak", entropy, ["This is a very common password"])

    # Penalise repeated characters and simple sequences.
    if len(set(password)) <= len(password) // 3:
        entropy *= 0.5
        feedback.append("Too many repeated characters")
    seqs = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl"]
    if any(s[i:i + 4] in lowered for s in seqs for i in range(len(s) - 3)):
        entropy -= 10
        feedback.append("Avoid sequences like 'abcd' or '1234'")

    if len(password) < 12:
        feedback.append("Use at least 12 characters")
    if not any(c.isupper() for c in password):
        feedback.append("Add uppercase letters")
    if not any(c.isdigit() for c in password):
        feedback.append("Add numbers")
    if not any(not c.isalnum() for c in password):
        feedback.append("Add symbols")

    entropy = max(entropy, 0.0)
    if entropy < 28:
        score, label = 0, "Very weak"
    elif entropy < 36:
        score, label = 1, "Weak"
    elif entropy < 60:
        score, label = 2, "Fair"
    elif entropy < 80:
        score, label = 3, "Strong"
    else:
        score, label = 4, "Very strong"
    return Strength(score, label, round(entropy, 1), feedback)


# --------------------------------------------------------------------------
# Authenticator codes (TOTP, RFC 6238 on top of HOTP, RFC 4226)
# --------------------------------------------------------------------------

TOTP_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
TOTP_DIGITS = (6, 8)
TOTP_MIN_PERIOD, TOTP_MAX_PERIOD = 1, 300
TOTP_MIN_SECRET_BYTES = 8


@dataclass(frozen=True)
class TotpConfig:
    """A parsed authenticator key: the shared secret and how codes are made."""
    secret: bytes
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30
    issuer: str = ""
    account: str = ""

    def uri(self) -> str:
        """The key as a normalised otpauth:// URI (the form stored in the vault)."""
        if self.issuer and self.account:
            label = f"{self.issuer}:{self.account}"
        else:
            label = self.account or self.issuer
        params = {"secret": base64.b32encode(self.secret).decode("ascii").rstrip("=")}
        if self.issuer:
            params["issuer"] = self.issuer
        params.update(algorithm=self.algorithm, digits=self.digits, period=self.period)
        return f"otpauth://totp/{quote(label, safe='@:')}?{urlencode(params, quote_via=quote)}"


def _decode_base32(text: str) -> bytes:
    cleaned = "".join(text.split()).upper().rstrip("=")
    if not cleaned:
        raise VaultError("The authenticator key is empty")
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        secret = base64.b32decode(cleaned)
    except (binascii.Error, ValueError) as exc:
        raise VaultError("The authenticator key is not valid Base32 "
                         "(letters A-Z and digits 2-7)") from exc
    if len(secret) < TOTP_MIN_SECRET_BYTES:
        raise VaultError("The authenticator key is too short")
    return secret


def _query_int(query: dict, name: str, default: int) -> int:
    values = query.get(name)
    if not values:
        return default
    try:
        return int(values[0])
    except ValueError as exc:
        raise VaultError(f"The authenticator link has an invalid {name}") from exc


def parse_totp(text: str) -> TotpConfig:
    """Parse a Base32 secret or an otpauth://totp/... link.

    Raises VaultError with a readable message for anything else.
    """
    text = text.strip()
    if not text.lower().startswith("otpauth:"):
        if "://" in text:
            raise VaultError("Enter a Base32 key or an otpauth:// link")
        return TotpConfig(_decode_base32(text))

    parts = urlsplit(text)
    kind = parts.netloc.lower()
    if kind == "hotp":
        raise VaultError("Counter-based (HOTP) keys are not supported, only time-based (TOTP)")
    if kind != "totp":
        raise VaultError("The authenticator link must start with otpauth://totp/")
    query = parse_qs(parts.query)
    secret_values = query.get("secret")
    if not secret_values or not secret_values[0].strip():
        raise VaultError("The authenticator link has no secret")
    secret = _decode_base32(secret_values[0])

    algorithm = query.get("algorithm", ["SHA1"])[0].upper()
    if algorithm not in TOTP_ALGORITHMS:
        raise VaultError("The authenticator algorithm must be SHA1, SHA256 or SHA512")
    digits = _query_int(query, "digits", 6)
    if digits not in TOTP_DIGITS:
        raise VaultError("Authenticator codes must have 6 or 8 digits")
    period = _query_int(query, "period", 30)
    if not TOTP_MIN_PERIOD <= period <= TOTP_MAX_PERIOD:
        raise VaultError(f"The code period must be {TOTP_MIN_PERIOD}-{TOTP_MAX_PERIOD} seconds")

    label = unquote(parts.path.lstrip("/"))
    issuer = query.get("issuer", [""])[0].strip()
    account = label
    if ":" in label:
        label_issuer, account = label.split(":", 1)
        issuer = issuer or label_issuer.strip()
    return TotpConfig(secret, algorithm, digits, period, issuer, account.strip())


def hotp(secret: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """RFC 4226: HMAC the 8-byte counter, then dynamic truncation to `digits` digits."""
    mac = hmac.new(secret, struct.pack(">Q", counter), TOTP_ALGORITHMS[algorithm]).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def totp_code(secret_config, at_time: float | None = None) -> str:
    """RFC 6238: the HOTP code for the current time step.

    `secret_config` is a TotpConfig, a Base32 key or an otpauth:// link.
    """
    cfg = secret_config if isinstance(secret_config, TotpConfig) else parse_totp(secret_config)
    now = time.time() if at_time is None else at_time
    return hotp(cfg.secret, int(now // cfg.period), cfg.digits, cfg.algorithm)


def seconds_remaining(period: int = 30, at_time: float | None = None) -> int:
    """Whole seconds until the current code expires (period .. 1)."""
    now = time.time() if at_time is None else at_time
    return math.ceil(period - now % period)


# --------------------------------------------------------------------------
# Vault
# --------------------------------------------------------------------------

ITEM_TYPES = ("login", "card", "identity", "note")
ITEM_TYPE_LABELS = {"login": "Login", "card": "Card", "identity": "Identity",
                    "note": "Secure note"}
CARD_FIELDS = ("cardholder", "brand", "number", "exp_month", "exp_year", "code")
IDENTITY_FIELDS = ("title", "first_name", "middle_name", "last_name", "username",
                   "company", "email", "phone", "address1", "address2", "city", "state",
                   "postal_code", "country", "ssn", "passport", "license")
FIELD_TYPES = ("text", "hidden", "boolean")
PASSWORD_HISTORY_SIZE = 5     # how many old passwords a login keeps
TRASH_DAYS = 30               # items in the trash are removed after this
MAX_FOLDER_NAME = 60

# Preferences kept inside the encrypted vault (so they cannot be changed
# without the master password). 0 means "never".
DEFAULT_SETTINGS = {"auto_lock_minutes": 5, "clipboard_seconds": 20,
                    "lock_on_minimize": False}
AUTO_LOCK_CHOICES = (1, 2, 5, 15, 30, 60, 240, 0)
CLIPBOARD_CHOICES = (10, 20, 30, 60, 120, 0)


def _clean_settings(value) -> dict:
    out = dict(DEFAULT_SETTINGS)
    if not isinstance(value, dict):
        return out
    if value.get("auto_lock_minutes") in AUTO_LOCK_CHOICES:
        out["auto_lock_minutes"] = value["auto_lock_minutes"]
    if value.get("clipboard_seconds") in CLIPBOARD_CHOICES:
        out["clipboard_seconds"] = value["clipboard_seconds"]
    if isinstance(value.get("lock_on_minimize"), bool):
        out["lock_on_minimize"] = value["lock_on_minimize"]
    return out


@dataclass
class Entry:
    site: str                    # the item's name (called "site" for older vaults)
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    favorite: bool = False
    totp: str = ""  # normalised otpauth://totp link, or "" for none
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)
    type: str = "login"          # one of ITEM_TYPES
    folder: str = ""             # folder name, "" for no folder
    card: dict = field(default_factory=dict)       # CARD_FIELDS, for type "card"
    identity: dict = field(default_factory=dict)   # IDENTITY_FIELDS, for type "identity"
    fields: list = field(default_factory=list)     # [{"name", "value", "type"}]
    password_history: list = field(default_factory=list)  # [{"password", "changed"}], newest first
    deleted: float = 0.0         # time it was moved to the trash, 0 if not

    @property
    def in_trash(self) -> bool:
        return self.deleted > 0


def card_brand(number: str) -> str:
    """Guess the card network from the number's first digits."""
    n = "".join(c for c in number if c.isdigit())
    if n.startswith("4"):
        return "Visa"
    if n[:2] in ("34", "37"):
        return "American Express"
    if n[:2] in ("51", "52", "53", "54", "55") or (len(n) >= 4 and 2221 <= int(n[:4]) <= 2720):
        return "Mastercard"
    if n.startswith("6011") or n.startswith("65"):
        return "Discover"
    if n[:4].isdigit() and len(n) >= 4 and 3528 <= int(n[:4]) <= 3589:
        return "JCB"
    if n.startswith("62"):
        return "UnionPay"
    return ""


def _clean_strings(value, keys: tuple, what: str) -> dict:
    """Check a dict of text fields and return it with exactly `keys`."""
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise VaultError(f"{what} details are invalid")
    unknown = set(value) - set(keys)
    if unknown:
        raise VaultError(f"Unknown {what.lower()} field: {sorted(unknown)[0]}")
    out = {}
    for k in keys:
        v = value.get(k, "")
        if not isinstance(v, str):
            raise VaultError(f"{what} field {k} must be text")
        out[k] = v.strip()
    return out


def _clean_fields(value) -> list:
    """Check custom fields: a list of {name, value, type}."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise VaultError("Custom fields are invalid")
    out = []
    for f in value:
        if not isinstance(f, dict) or set(f) - {"name", "value", "type"}:
            raise VaultError("Custom fields are invalid")
        name, val, kind = f.get("name", ""), f.get("value", ""), f.get("type", "text")
        if not all(isinstance(x, str) for x in (name, val, kind)):
            raise VaultError("Custom fields must be text")
        if kind not in FIELD_TYPES:
            raise VaultError(f"Unknown custom field type: {kind}")
        if not name.strip():
            raise VaultError("Every custom field needs a name")
        if kind == "boolean":
            val = "true" if val.strip().lower() in ("true", "1", "yes") else "false"
        out.append({"name": name.strip(), "value": val, "type": kind})
    return out


def _clean_history(value) -> list:
    if not isinstance(value, list):
        raise VaultError("Password history is invalid")
    out = []
    for h in value:
        if not isinstance(h, dict) or not isinstance(h.get("password"), str) \
                or not isinstance(h.get("changed"), (int, float)) \
                or isinstance(h.get("changed"), bool):
            raise VaultError("Password history is invalid")
        out.append({"password": h["password"], "changed": float(h["changed"])})
    return out[:PASSWORD_HISTORY_SIZE]


def _clean_folder(name) -> str:
    if not isinstance(name, str):
        raise VaultError("Folder name must be text")
    name = " ".join(name.split())
    if len(name) > MAX_FOLDER_NAME:
        raise VaultError(f"Folder names can be at most {MAX_FOLDER_NAME} characters")
    return name


def _check_entry(e: Entry) -> Entry:
    """Validate and normalise every field of an entry read from a file."""
    if not all(isinstance(getattr(e, f), str) for f in
               ("site", "username", "password", "url", "notes", "id", "totp", "type", "folder")):
        raise TypeError("bad field type")
    if not isinstance(e.favorite, bool):
        raise TypeError("bad field type")
    for f in ("created", "updated", "deleted"):
        v = getattr(e, f)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise TypeError("bad field type")
        setattr(e, f, float(v))
    if e.type not in ITEM_TYPES:
        raise VaultError(f"Unknown item type: {e.type}")
    e.totp = _normalise_totp(e.totp)
    e.folder = _clean_folder(e.folder)
    e.card = _clean_strings(e.card, CARD_FIELDS, "Card") if e.type == "card" else {}
    e.identity = (_clean_strings(e.identity, IDENTITY_FIELDS, "Identity")
                  if e.type == "identity" else {})
    e.fields = _clean_fields(e.fields)
    e.password_history = _clean_history(e.password_history)
    return e


def _entries_from_plaintext(plaintext: bytes) -> tuple[list[Entry], list[str], dict]:
    """Decode a vault/backup payload: a list of entries (version 1.0) or
    {"entries": [...], "folders": [...], "settings": {...}} (1.1 and later)."""
    data = json.loads(plaintext.decode("utf-8"))
    if isinstance(data, list):
        items, folders, settings = data, [], {}
    elif isinstance(data, dict):
        items, folders = data.get("entries", []), data.get("folders", [])
        settings = data.get("settings", {})
    else:
        raise TypeError("bad vault contents")
    if not isinstance(items, list) or not isinstance(folders, list):
        raise TypeError("bad vault contents")
    return [Entry(**item) for item in items], folders, _clean_settings(settings)


class Vault:
    """An unlocked vault. Holds the derived key in memory while unlocked."""

    AAD = b"ShieldPassVault-v1"  # bound to the ciphertext, authenticated by GCM

    def __init__(self, path: str, key: bytes, salt: bytes, kdf_params: dict,
                 entries: list[Entry], folders: list[str] | None = None,
                 settings: dict | None = None):
        self.path = path
        self._key: bytes | None = key
        self._salt = salt
        self._kdf = kdf_params
        self.entries = entries          # every item, including those in the trash
        self.settings = _clean_settings(settings)
        self.folders: list[str] = []
        for name in list(folders or []) + [e.folder for e in entries]:
            if name and name not in self.folders:
                self.folders.append(name)
        self._sort_folders()

    # ---- creating / opening ---------------------------------------------

    @staticmethod
    def exists(path: str) -> bool:
        return os.path.isfile(path)

    @classmethod
    def create(cls, path: str, master_password: str) -> "Vault":
        if len(master_password) < MIN_MASTER_LENGTH:
            raise VaultError(f"Master password must be at least {MIN_MASTER_LENGTH} characters")
        if os.path.exists(path):
            raise VaultError("A vault already exists at this location")
        salt = os.urandom(SALT_SIZE)
        params = {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
        vault = cls(path, derive_key(master_password, salt, **params), salt, params, [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path: str, master_password: str) -> "Vault":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                raise VaultError("Vault file is missing or corrupted: expected a JSON object")
            salt = _b64d(data["salt"])
            params = _validated_kdf_params(data.get("kdf"))
            nonce = _b64d(data["nonce"])
            ciphertext = _b64d(data["ciphertext"])
        except VaultError:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise VaultError(f"Vault file is missing or corrupted: {exc}") from exc
        if data.get("version") != VAULT_VERSION:
            raise VaultError("Unsupported vault version")

        key = derive_key(master_password, salt, **params)
        plaintext = decrypt(key, nonce, ciphertext, cls.AAD)
        try:
            entries, folders, settings = _entries_from_plaintext(plaintext)
            folders = [_clean_folder(f) for f in folders]
        except (ValueError, TypeError, VaultError) as exc:
            raise VaultError(f"Vault contents are invalid: {exc}") from exc
        vault = cls(path, key, salt, params, entries, folders, settings)
        if vault.purge_trash():
            vault.save()
        return vault

    # ---- saving ---------------------------------------------------------

    def save(self) -> None:
        self._require_unlocked()
        self._write(self._key, self._salt)

    def _payload(self, entries: list[Entry], settings: bool = True) -> bytes:
        doc = {"entries": [asdict(e) for e in entries], "folders": self.folders}
        if settings:
            doc["settings"] = self.settings
        return json.dumps(doc).encode("utf-8")

    def update_settings(self, **changes) -> None:
        self._require_unlocked()
        for k, v in changes.items():
            if k not in DEFAULT_SETTINGS:
                raise VaultError(f"Unknown setting: {k}")
        new = dict(self.settings, **changes)
        if _clean_settings(new) != new:
            raise VaultError("Invalid setting value")
        self.settings = new
        self.save()

    def _write(self, key: bytes, salt: bytes) -> None:
        """Encrypt the entries with the given key and atomically replace the file."""
        nonce, ciphertext = encrypt(key, self._payload(self.entries), self.AAD)
        doc = {
            "version": VAULT_VERSION,
            "kdf_name": "scrypt",
            "kdf": self._kdf,
            "cipher": "AES-256-GCM",
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }
        _atomic_write_json(self.path, doc, indent=2)

    # ---- entries --------------------------------------------------------

    def active(self) -> list[Entry]:
        """Items that are not in the trash."""
        return [e for e in self.entries if not e.deleted]

    def trash(self) -> list[Entry]:
        return [e for e in self.entries if e.deleted]

    def add(self, site: str, username: str = "", password: str = "", url: str = "",
            notes: str = "", favorite: bool = False, totp: str = "", type: str = "login",
            folder: str = "", card: dict | None = None, identity: dict | None = None,
            fields: list | None = None) -> Entry:
        self._require_unlocked()
        if type not in ITEM_TYPES:
            raise VaultError(f"Unknown item type: {type}")
        entry = Entry(site="", type=type)
        self._apply(entry, dict(site=site, username=username, password=password, url=url,
                                notes=notes, favorite=favorite, totp=totp, folder=folder,
                                card=card, identity=identity, fields=fields))
        self.entries.append(entry)
        self.save()
        return entry

    EDITABLE = ("site", "username", "password", "url", "notes", "favorite", "totp",
                "folder", "card", "identity", "fields")

    def update(self, entry_id: str, **changes) -> Entry:
        self._require_unlocked()
        entry = self.get(entry_id)
        old_password = entry.password
        self._apply(entry, changes)
        if entry.type == "login" and old_password and entry.password != old_password:
            entry.password_history.insert(0, {"password": old_password, "changed": time.time()})
            del entry.password_history[PASSWORD_HISTORY_SIZE:]
        entry.updated = time.time()
        self.save()
        return entry

    def _apply(self, entry: Entry, changes: dict) -> None:
        """Validate every change first, then apply them all (or none)."""
        cleaned = {}
        for k, v in changes.items():
            if k not in self.EDITABLE:
                raise VaultError(f"Unknown field: {k}")
            if k == "favorite":
                v = bool(v)
            elif k == "totp":
                v = _normalise_totp(v)
            elif k in ("site", "username", "url"):
                v = v.strip()
            elif k == "folder":
                v = _clean_folder(v)
            elif k == "card":
                v = _clean_strings(v, CARD_FIELDS, "Card")
                if not v["brand"]:
                    v["brand"] = card_brand(v["number"])
            elif k == "identity":
                v = _clean_strings(v, IDENTITY_FIELDS, "Identity")
            elif k == "fields":
                v = _clean_fields(v)
            cleaned[k] = v
        site = cleaned.get("site", entry.site)
        if not site:
            raise VaultError("Name is required")
        if entry.type == "login":
            if not cleaned.get("password", entry.password):
                raise VaultError("Password is required")
        else:
            # Only logins have these; other types keep their data in card/identity/notes.
            for k in ("username", "password", "url", "totp"):
                if cleaned.get(k):
                    raise VaultError(f"A {ITEM_TYPE_LABELS[entry.type].lower()} has no {k}")
        if entry.type != "card" and any(cleaned.get("card", {}).values()):
            raise VaultError("Only cards have card details")
        if entry.type != "identity" and any(cleaned.get("identity", {}).values()):
            raise VaultError("Only identities have identity details")
        for k, v in cleaned.items():
            if k == "card" and entry.type != "card":
                v = {}
            if k == "identity" and entry.type != "identity":
                v = {}
            setattr(entry, k, v)
        if entry.folder:
            # "work" goes into an existing "Work" folder rather than making a second one.
            entry.folder = self._find_folder(entry.folder) or entry.folder
            if entry.folder not in self.folders:
                self.folders.append(entry.folder)
                self._sort_folders()

    def get(self, entry_id: str) -> Entry:
        for e in self.entries:
            if e.id == entry_id:
                return e
        raise VaultError("Entry not found")

    def search(self, query: str, in_trash: bool = False) -> list[Entry]:
        q = query.strip().lower()
        pool = self.trash() if in_trash else self.active()
        items = sorted(pool, key=lambda e: e.site.lower())
        if not q:
            return items
        return [e for e in items if q in search_text(e)]

    # ---- trash ------------------------------------------------------------

    def delete(self, entry_id: str) -> None:
        """Move an item to the trash. It can be restored for TRASH_DAYS days."""
        self._require_unlocked()
        entry = self.get(entry_id)
        if not entry.deleted:
            entry.deleted = time.time()
            self.save()

    def restore(self, entry_id: str) -> None:
        self._require_unlocked()
        entry = self.get(entry_id)
        if entry.deleted:
            entry.deleted = 0.0
            self.save()

    def delete_forever(self, entry_id: str) -> None:
        self._require_unlocked()
        self.entries.remove(self.get(entry_id))
        self.save()

    def empty_trash(self) -> int:
        self._require_unlocked()
        count = len(self.trash())
        if count:
            self.entries = self.active()
            self.save()
        return count

    def purge_trash(self, now: float | None = None) -> int:
        """Forget items that have been in the trash for over TRASH_DAYS days.
        Returns how many were removed (the caller saves)."""
        cutoff = (time.time() if now is None else now) - TRASH_DAYS * 86400
        keep = [e for e in self.entries if not (e.deleted and e.deleted < cutoff)]
        removed = len(self.entries) - len(keep)
        self.entries = keep
        return removed

    # ---- folders ----------------------------------------------------------

    def _sort_folders(self) -> None:
        self.folders.sort(key=str.lower)

    def _find_folder(self, name: str) -> str | None:
        return next((f for f in self.folders if f.lower() == name.lower()), None)

    def add_folder(self, name: str) -> str:
        self._require_unlocked()
        name = _clean_folder(name)
        if not name:
            raise VaultError("Folder name is required")
        if self._find_folder(name):
            raise VaultError(f"A folder named '{name}' already exists")
        self.folders.append(name)
        self._sort_folders()
        self.save()
        return name

    def rename_folder(self, old: str, new: str) -> str:
        self._require_unlocked()
        if old not in self.folders:
            raise VaultError("Folder not found")
        new = _clean_folder(new)
        if not new:
            raise VaultError("Folder name is required")
        clash = self._find_folder(new)
        if clash and clash != old:
            raise VaultError(f"A folder named '{new}' already exists")
        self.folders[self.folders.index(old)] = new
        for e in self.entries:
            if e.folder == old:
                e.folder = new
        self._sort_folders()
        self.save()
        return new

    def delete_folder(self, name: str) -> None:
        """Remove a folder. Its items stay, with no folder."""
        self._require_unlocked()
        if name not in self.folders:
            raise VaultError("Folder not found")
        self.folders.remove(name)
        for e in self.entries:
            if e.folder == name:
                e.folder = ""
        self.save()

    # ---- encrypted backup ----------------------------------------------

    def export_backup(self, path: str, password: str) -> None:
        """Write all items (not the trash) to an encrypted backup file
        protected by `password`.

        The backup uses its own random salt and key, so it can be moved to
        another computer and imported into any vault.
        """
        self._require_unlocked()
        if len(password) < MIN_MASTER_LENGTH:
            raise VaultError(f"Backup password must be at least {MIN_MASTER_LENGTH} characters")
        salt = os.urandom(SALT_SIZE)
        params = {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
        key = derive_key(password, salt, **params)
        nonce, ciphertext = encrypt(key, self._payload(self.active(), settings=False), BACKUP_AAD)
        doc = {
            "type": BACKUP_TYPE,
            "version": VAULT_VERSION,
            "kdf_name": "scrypt",
            "kdf": params,
            "cipher": "AES-256-GCM",
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }
        _atomic_write_json(path, doc, indent=2)

    def import_entries(self, entries: list[Entry],
                       match_logins: bool = False) -> tuple[int, int]:
        """Merge entries into the vault. Items identical to one already in the
        vault (outside the trash) are skipped. With match_logins (used for
        imports from other apps, which name items differently, e.g.
        "github.com" for "GitHub"), logins with the same website, username and
        password as one already there are skipped too. Folders the items use
        are created. Returns (added, skipped)."""
        self._require_unlocked()
        key_of = _login_key if match_logins else (lambda _e: None)
        seen = {_entry_fingerprint(e) for e in self.active()}
        seen |= {k for k in map(key_of, self.active()) if k}
        ids = {e.id for e in self.entries}
        added = skipped = 0
        for entry in entries:
            fp, key = _entry_fingerprint(entry), key_of(entry)
            if fp in seen or (key and key in seen):
                skipped += 1
                continue
            if entry.id in ids:
                entry.id = uuid.uuid4().hex
            entry.deleted = 0.0
            if entry.folder:
                entry.folder = self._find_folder(entry.folder) or entry.folder
                if entry.folder not in self.folders:
                    self.folders.append(entry.folder)
            self.entries.append(entry)
            seen.add(fp)
            if key:
                seen.add(key)
            ids.add(entry.id)
            added += 1
        if added:
            self._sort_folders()
            self.save()
        return added, skipped

    # ---- security reports ----------------------------------------------

    def health_report(self) -> dict:
        """Find weak and reused passwords among logins outside the trash."""
        logins = [e for e in self.active() if e.type == "login" and e.password]
        weak = [e for e in logins if check_strength(e.password).score <= 1]
        by_pw: dict[str, list[Entry]] = {}
        for e in logins:
            by_pw.setdefault(e.password, []).append(e)
        reused = [group for group in by_pw.values() if len(group) > 1]
        return {"total": len(self.active()), "weak": weak, "reused": reused}

    # ---- master password / locking -------------------------------------

    def change_master_password(self, old: str, new: str) -> None:
        self._require_unlocked()
        if not secrets.compare_digest(derive_key(old, self._salt, **self._kdf), self._key):
            raise WrongPasswordError("Current master password is wrong")
        if len(new) < MIN_MASTER_LENGTH:
            raise VaultError(f"Master password must be at least {MIN_MASTER_LENGTH} characters")
        new_salt = os.urandom(SALT_SIZE)  # new salt -> completely new key
        new_key = derive_key(new, new_salt, **self._kdf)
        # Write the file first and only switch keys once that succeeded, so a
        # failed save leaves the open vault still matching the file on disk.
        self._write(new_key, new_salt)
        self._salt, self._key = new_salt, new_key

    def lock(self) -> None:
        """Forget the key and the decrypted entries."""
        self._key = None
        self.entries = []
        self.folders = []
        self.settings = dict(DEFAULT_SETTINGS)

    @property
    def locked(self) -> bool:
        return self._key is None

    def _require_unlocked(self) -> None:
        if self._key is None:
            raise VaultError("Vault is locked")


def search_text(e: Entry) -> str:
    """Everything search looks at for an item, lower-cased. Secrets
    (passwords, card numbers and codes, hidden fields) are not included."""
    parts = [e.site, e.username, e.url, e.folder]
    if e.type == "card":
        parts += [e.card.get("cardholder", ""), e.card.get("brand", "")]
    elif e.type == "identity":
        parts += [e.identity.get(k, "") for k in
                  ("first_name", "last_name", "email", "company", "username", "phone")]
    parts += [f["name"] for f in e.fields]
    parts += [f["value"] for f in e.fields if f["type"] == "text"]
    return "\n".join(parts).lower()


BACKUP_AAD = b"ShieldPassVault-backup-v1"  # differs from the vault's AAD


def _normalise_totp(text: str) -> str:
    """Validate an authenticator key and return it as an otpauth link ("" for none)."""
    if not text or not text.strip():
        return ""
    return parse_totp(text).uri()


def _login_key(e: Entry) -> tuple | None:
    """A login's website host, username and password, or None if it has no website."""
    if e.type != "login" or not e.url.strip() or not e.password:
        return None
    url = e.url.strip()
    try:
        host = (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return None
    if host.startswith("www."):
        host = host[4:]
    return ("login", host, e.username.strip().lower(), e.password) if host else None


def _entry_fingerprint(e: Entry) -> tuple:
    return (e.type, e.site.strip().lower(), e.username.strip().lower(), e.password,
            e.url.strip(), e.notes, e.totp,
            json.dumps(e.card, sort_keys=True), json.dumps(e.identity, sort_keys=True),
            json.dumps(e.fields, sort_keys=True))


def read_backup(path: str, password: str) -> list[Entry]:
    """Decrypt a backup made by Vault.export_backup and return its entries
    (folder names are kept on each entry).

    Raises WrongPasswordError for a wrong password or a modified file, and
    VaultError if the file is not a Shield PassVault backup.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or data.get("type") != BACKUP_TYPE:
            raise VaultError("This is not a Shield PassVault backup file")
        if data.get("version") != VAULT_VERSION:
            raise VaultError("Unsupported backup version")
        if not isinstance(data, dict):
            raise VaultError("Backup file is missing or corrupted: expected a JSON object")
        salt = _b64d(data["salt"])
        params = _validated_kdf_params(data.get("kdf"))
        nonce = _b64d(data["nonce"])
        ciphertext = _b64d(data["ciphertext"])
    except VaultError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise VaultError(f"Backup file is missing or corrupted: {exc}") from exc

    key = derive_key(password, salt, **params)
    plaintext = decrypt(key, nonce, ciphertext, BACKUP_AAD)
    try:
        entries, _folders, _settings = _entries_from_plaintext(plaintext)
        for e in entries:
            _check_entry(e)
    except (ValueError, TypeError, VaultError) as exc:
        raise VaultError(f"Backup contents are invalid: {exc}") from exc
    return entries


class LoginGuard:
    """Slows down password guessing in the app: after 3 failed attempts the
    unlock is blocked for a delay that doubles each time (5s, 10s, 20s...).

    If `state_path` is given, the failure count and lockout time are saved
    there, so closing and reopening the app does not reset the lockout. This
    only slows down guessing through the app; protection against offline
    attacks on a copied vault file comes from scrypt."""

    FREE_ATTEMPTS = 3
    BASE_DELAY = 5
    MAX_DELAY = 300

    def __init__(self, state_path: str | None = None):
        self.state_path = state_path
        self.failures = 0
        self.locked_until = 0.0
        self._load()

    def _load(self) -> None:
        if not self.state_path:
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            failures = int(data["failures"])
            locked_until = float(data["locked_until"])
        except (OSError, ValueError, KeyError, TypeError):
            return  # missing or unreadable: start fresh
        self.failures = max(0, failures)
        # Never trust a lockout further ahead than the maximum delay.
        self.locked_until = min(locked_until, time.time() + self.MAX_DELAY)

    def _save(self) -> None:
        if not self.state_path:
            return
        try:
            _atomic_write_json(self.state_path, {"failures": self.failures,
                                                 "locked_until": self.locked_until})
        except OSError:
            pass  # the in-memory lockout still applies

    def seconds_left(self) -> int:
        return max(0, math.ceil(self.locked_until - time.time()))

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.FREE_ATTEMPTS:
            delay = self.BASE_DELAY * 2 ** (self.failures - self.FREE_ATTEMPTS)
            self.locked_until = time.time() + min(delay, self.MAX_DELAY)
        self._save()

    def record_success(self) -> None:
        self.failures = 0
        self.locked_until = 0.0
        self._save()
