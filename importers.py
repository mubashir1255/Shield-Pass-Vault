"""
Shield PassVault - importing from other password managers.

Reads the unencrypted export files other apps make and turns them into
vault entries:

- Bitwarden: .json (unencrypted) and .csv
- Chrome, Edge, Brave, Opera and other Chromium browsers: .csv
- Firefox: .csv
- LastPass: .csv
- Anything else with a header row naming its columns (1Password, KeePassXC,
  Proton Pass, Dashlane...): columns are matched by name, e.g. "title",
  "url", "username", "password", "notes", "totp".

These export files hold every password in plain text, so the app reminds
the user to delete the file after importing.
"""

from __future__ import annotations

import csv
import io
import json
import os
from urllib.parse import urlsplit

from vault_core import Entry, VaultError, _check_entry, card_brand, parse_totp

MAX_IMPORT_BYTES = 50 * 1024 * 1024


class ImportResult:
    def __init__(self, source: str, entries: list[Entry], warnings: list[str]):
        self.source = source        # e.g. "Bitwarden (JSON)"
        self.entries = entries
        self.warnings = warnings    # problems that did not stop the import


def read_import_file(path: str) -> ImportResult:
    """Detect the file's format and read its items. Raises VaultError."""
    try:
        if os.path.getsize(path) > MAX_IMPORT_BYTES:
            raise VaultError("The file is too large to be a password export")
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise VaultError(f"Could not read the file: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    if not text.strip():
        raise VaultError("The file is empty")
    if text.lstrip().startswith("{"):
        return _bitwarden_json(text)
    return _csv(text)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _s(value) -> str:
    """Any value as clean text ("" for missing)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _raw(value) -> str:
    """Text exactly as stored, for passwords, notes and field values (spaces kept)."""
    return "" if value is None else str(value)


def _name_from_url(url: str) -> str:
    try:
        host = urlsplit(url if "://" in url else "https://" + url).hostname or ""
    except ValueError:
        host = ""
    return host[4:] if host.startswith("www.") else host


class _Builder:
    """Collects entries, fixing up values and noting what was dropped."""

    def __init__(self, source: str):
        self.source = source
        self.entries: list[Entry] = []
        self.warnings: list[str] = []

    def add(self, entry: Entry) -> None:
        if not entry.site:
            entry.site = _name_from_url(entry.url) or entry.username or "Imported item"
        if entry.totp:
            try:
                parse_totp(entry.totp)
            except VaultError as exc:
                self.warnings.append(f"{entry.site}: authenticator key skipped ({exc})")
                entry.totp = ""
        for f in entry.fields:
            f["name"] = f.get("name") or "Field"
        if entry.type == "card" and not entry.card.get("brand"):
            entry.card["brand"] = card_brand(entry.card.get("number", ""))
        try:
            _check_entry(entry)
        except (TypeError, VaultError) as exc:
            self.warnings.append(f"{entry.site}: skipped ({exc})")
            return
        self.entries.append(entry)

    def result(self) -> ImportResult:
        if not self.entries:
            raise VaultError(f"No items were found in this {self.source} file")
        return ImportResult(self.source, self.entries, self.warnings)


# --------------------------------------------------------------------------
# Bitwarden JSON
# --------------------------------------------------------------------------

_BW_TYPES = {1: "login", 2: "note", 3: "card", 4: "identity"}
_BW_FIELD_TYPES = {0: "text", 1: "hidden", 2: "boolean"}
_BW_CARD = {"cardholderName": "cardholder", "brand": "brand", "number": "number",
            "expMonth": "exp_month", "expYear": "exp_year", "code": "code"}
_BW_IDENTITY = {"title": "title", "firstName": "first_name", "middleName": "middle_name",
                "lastName": "last_name", "username": "username", "company": "company",
                "email": "email", "phone": "phone", "address1": "address1",
                "address2": "address2", "city": "city", "state": "state",
                "postalCode": "postal_code", "country": "country", "ssn": "ssn",
                "passportNumber": "passport", "licenseNumber": "license"}


def _bitwarden_json(text: str) -> ImportResult:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise VaultError(f"The JSON file could not be read: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise VaultError("This JSON file is not a Bitwarden export")
    if data.get("encrypted"):
        raise VaultError("This Bitwarden export is encrypted. In Bitwarden, export again "
                         "and choose the file format \"JSON\" (not \"JSON (Encrypted)\").")
    raw_folders = data.get("folders") or []
    if not isinstance(raw_folders, list):
        raise VaultError("The Bitwarden export has invalid folder data")
    folders = {f.get("id"): _s(f.get("name")) for f in raw_folders
               if isinstance(f, dict) and isinstance(f.get("id"), (str, int))}
    b = _Builder("Bitwarden (JSON)")
    for item in data["items"]:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        kind = _BW_TYPES.get(item_type) if type(item_type) is int else None
        name = _s(item.get("name"))
        if kind is None:
            b.warnings.append(f"{name or 'An item'}: skipped (type not supported)")
            continue
        raw_fields = item.get("fields") or []
        if not isinstance(raw_fields, list):
            b.warnings.append(f"{name or 'An item'}: skipped (invalid custom fields)")
            continue
        e = Entry(site=name, type=kind, notes=_raw(item.get("notes")),
                  favorite=bool(item.get("favorite")),
                  folder=folders.get(item.get("folderId"), "")
                  if isinstance(item.get("folderId"), (str, int)) else "")
        for f in raw_fields:
            if (isinstance(f, dict) and type(f.get("type")) is int
                    and f.get("type") in _BW_FIELD_TYPES):
                e.fields.append({"name": _s(f.get("name")), "value": _raw(f.get("value")),
                                 "type": _BW_FIELD_TYPES[f["type"]]})
        if kind == "login":
            login = item.get("login") or {}
            if not isinstance(login, dict):
                b.warnings.append(f"{name or 'An item'}: skipped (invalid login data)")
                continue
            raw_uris = login.get("uris") or []
            if not isinstance(raw_uris, list):
                b.warnings.append(f"{name or 'An item'}: skipped (invalid website list)")
                continue
            e.username = _s(login.get("username"))
            e.password = _raw(login.get("password"))
            e.totp = _s(login.get("totp"))
            uris = [_s(u.get("uri")) for u in raw_uris if isinstance(u, dict)]
            uris = [u for u in uris if u]
            e.url = uris[0] if uris else ""
            for extra in uris[1:]:
                e.fields.append({"name": "Website", "value": extra, "type": "text"})
        elif kind == "card":
            card = item.get("card") or {}
            if not isinstance(card, dict):
                b.warnings.append(f"{name or 'An item'}: skipped (invalid card data)")
                continue
            e.card = {ours: _s(card.get(theirs)) for theirs, ours in _BW_CARD.items()}
            if e.card["exp_month"].isdigit():
                e.card["exp_month"] = e.card["exp_month"].zfill(2)
        elif kind == "identity":
            ident = item.get("identity") or {}
            if not isinstance(ident, dict):
                b.warnings.append(f"{name or 'An item'}: skipped (invalid identity data)")
                continue
            e.identity = {ours: _s(ident.get(theirs)) for theirs, ours in _BW_IDENTITY.items()}
            if _s(ident.get("address3")):
                e.identity["address2"] = ", ".join(
                    x for x in (e.identity["address2"], _s(ident["address3"])) if x)
        b.add(e)
    return b.result()


# --------------------------------------------------------------------------
# CSV files
# --------------------------------------------------------------------------

# Column names used by different apps for the same thing (lower case).
_COLUMNS = {
    "name": ("name", "title", "account", "item name", "site", "website name"),
    "url": ("login_uri", "url", "uri", "website", "web site", "login url", "origin_url",
            "urls", "address"),
    "username": ("login_username", "username", "user name", "login", "user", "email",
                 "login name", "email address", "user_name"),
    "password": ("login_password", "password", "pass"),
    "notes": ("notes", "note", "extra", "comments", "comment"),
    "totp": ("login_totp", "totp", "otpauth", "otp", "one-time password", "2fa", "otp_secret",
             "one time password"),
    "folder": ("folder", "group", "grouping", "category", "vault", "collection"),
    "favorite": ("favorite", "fav", "favourite", "starred"),
}


def _csv(text: str) -> ImportResult:
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error as exc:
        raise VaultError(f"The CSV file could not be read: {exc}") from exc
    rows = [r for r in rows if any(cell.strip() for cell in r)]
    if len(rows) < 2:
        raise VaultError("The CSV file has no items (it needs a header row and at least "
                         "one item)")
    header = [h.strip().lower() for h in rows[0]]
    records = [dict(zip(header, r)) for r in rows[1:]]

    if "login_password" in header and "type" in header:
        return _bitwarden_csv(records)
    if "httprealm" in header or "formactionorigin" in header:
        source = "Firefox"
    elif "grouping" in header and "extra" in header:
        source = "LastPass"
    elif header[:4] == ["name", "url", "username", "password"]:
        source = "Chrome / Edge"
    else:
        source = "CSV"

    cols = {}
    for key, names in _COLUMNS.items():
        cols[key] = next((n for n in names if n in header), None)
    if not cols["password"]:
        raise VaultError("No password column was found. The first row of the CSV file "
                         "must name the columns, such as name, url, username, password.")

    def get(rec, key):
        return _s(rec.get(cols[key])) if cols[key] else ""

    def raw(rec, key):
        return _raw(rec.get(cols[key])) if cols[key] else ""

    b = _Builder(f"{source} (CSV)")
    for rec in records:
        url = get(rec, "url")
        name = get(rec, "name")
        folder = get(rec, "folder").replace("\\", "/").strip("/")
        if source == "LastPass" and url == "http://sn":  # LastPass secure note
            b.add(Entry(site=name, type="note", notes=raw(rec, "notes"), folder=folder,
                        favorite=get(rec, "favorite") == "1"))
            continue
        b.add(Entry(site=name, username=get(rec, "username"), password=raw(rec, "password"),
                    url=url, notes=raw(rec, "notes"), totp=get(rec, "totp"),
                    folder=folder[:60],
                    favorite=get(rec, "favorite").lower() in ("1", "true", "yes")))
    return b.result()


def _bitwarden_csv(records: list[dict]) -> ImportResult:
    b = _Builder("Bitwarden (CSV)")
    for rec in records:
        kind = {"login": "login", "note": "note"}.get(_s(rec.get("type")).lower())
        name = _s(rec.get("name"))
        if kind is None:
            b.warnings.append(f"{name or 'An item'}: skipped (only logins and notes are in "
                              "Bitwarden CSV exports; use the JSON export for cards and "
                              "identities)")
            continue
        fields = []
        for line in _s(rec.get("fields")).splitlines():
            fname, sep, value = line.partition(": ")
            if sep:
                fields.append({"name": fname.strip(), "value": value, "type": "text"})
        e = Entry(site=name, type=kind, notes=_raw(rec.get("notes")),
                  favorite=_s(rec.get("favorite")) == "1", folder=_s(rec.get("folder")),
                  fields=fields)
        if kind == "login":
            uris = [u.strip() for u in _s(rec.get("login_uri")).split(",") if u.strip()]
            e.url = uris[0] if uris else ""
            e.username = _s(rec.get("login_username"))
            e.password = _raw(rec.get("login_password"))
            e.totp = _s(rec.get("login_totp"))
        b.add(e)
    return b.result()

