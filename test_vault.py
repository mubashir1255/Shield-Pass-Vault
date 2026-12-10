"""Tests for the Shield PassVault security core. Run: python -m unittest -v"""

import base64
import json
import os
import tempfile
import unittest
from unittest import mock

from vault_core import (Vault, VaultError, WrongPasswordError, LoginGuard,
                        generate_password, check_strength, read_backup, SYMBOLS,
                        parse_totp, totp_code, seconds_remaining, generate_passphrase,
                        passphrase_entropy, generate_username, wordlist)
from importers import read_import_file
import qr_reader

MASTER = "Correct-Horse-42!"


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")

    def tearDown(self):
        self.dir.cleanup()

    def test_create_add_reopen(self):
        v = Vault.create(self.path, MASTER)
        v.add("GitHub", "ali", "s3cret!Pass")
        v2 = Vault.open(self.path, MASTER)
        self.assertEqual(len(v2.entries), 1)
        self.assertEqual(v2.entries[0].password, "s3cret!Pass")

    def test_unsafe_vault_kdf_rejected_before_derivation(self):
        Vault.create(self.path, MASTER)
        doc = read_json(self.path)
        doc["kdf"]["n"] = 2 ** 30
        write_json(self.path, doc)
        with mock.patch("vault_core.derive_key") as derive:
            with self.assertRaisesRegex(VaultError, "key derivation"):
                Vault.open(self.path, MASTER)
            derive.assert_not_called()

    def test_wrong_password_rejected(self):
        Vault.create(self.path, MASTER)
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, "wrong-password")

    def test_file_contains_no_plaintext(self):
        v = Vault.create(self.path, MASTER)
        v.add("MyBank", "user@example.com", "VerySecretPassword123")
        with open(self.path, encoding="utf-8") as fh:
            raw = fh.read()
        for s in ("MyBank", "user@example.com", "VerySecretPassword123", MASTER):
            self.assertNotIn(s, raw)

    def test_tampering_detected(self):
        v = Vault.create(self.path, MASTER)
        v.add("Site", "u", "p@ssw0rd")
        data = read_json(self.path)
        ct = bytearray(base64.b64decode(data["ciphertext"]))
        ct[0] ^= 1
        data["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        write_json(self.path, data)
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, MASTER)

    def test_new_nonce_every_save(self):
        v = Vault.create(self.path, MASTER)
        n1 = read_json(self.path)["nonce"]
        v.save()
        n2 = read_json(self.path)["nonce"]
        self.assertNotEqual(n1, n2)

    def test_short_master_rejected(self):
        with self.assertRaises(VaultError):
            Vault.create(self.path, "short")

    def test_update_delete_search(self):
        v = Vault.create(self.path, MASTER)
        a = v.add("GitHub", "ali", "pw1-Abc!")
        v.add("Gmail", "ali@gmail.com", "pw2-Abc!")
        v.update(a.id, password="newPW-123!")
        self.assertEqual(Vault.open(self.path, MASTER).get(a.id).password, "newPW-123!")
        self.assertEqual([e.site for e in v.search("gm")], ["Gmail"])
        v.delete(a.id)  # moves it to the trash
        self.assertEqual(len(Vault.open(self.path, MASTER).active()), 1)

    def test_change_master_password(self):
        v = Vault.create(self.path, MASTER)
        v.add("X", "u", "pw-Abc123!")
        with self.assertRaises(WrongPasswordError):
            v.change_master_password("nope", "AnotherGood1!")
        v.change_master_password(MASTER, "AnotherGood1!")
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, MASTER)
        self.assertEqual(len(Vault.open(self.path, "AnotherGood1!").entries), 1)

    def test_failed_master_change_keeps_old_password(self):
        v = Vault.create(self.path, MASTER)
        v.add("X", "u", "pw-Abc123!")
        with mock.patch("vault_core.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                v.change_master_password(MASTER, "AnotherGood1!")
        # The file was not changed, and the open vault must still match it.
        v.add("Y", "u", "pw-Def456!")
        self.assertEqual(len(Vault.open(self.path, MASTER).entries), 2)

    def test_favorite_saved_and_toggled(self):
        v = Vault.create(self.path, MASTER)
        e = v.add("GitHub", "ali", "s3cret!Pass", favorite=True)
        self.assertTrue(Vault.open(self.path, MASTER).get(e.id).favorite)
        v.update(e.id, favorite=False)
        self.assertFalse(Vault.open(self.path, MASTER).get(e.id).favorite)

    def test_old_entries_without_favorite_still_open(self):
        v = Vault.create(self.path, MASTER)
        e = v.add("GitHub", "ali", "s3cret!Pass")
        # Simulate a vault written before favorites existed.
        from vault_core import Entry
        from dataclasses import asdict
        old = asdict(e); del old["favorite"]
        self.assertFalse(Entry(**old).favorite)

    def test_totp_saved_normalised_and_encrypted(self):
        v = Vault.create(self.path, MASTER)
        e = v.add("GitHub", "ali", "s3cret!Pass", totp="jbsw y3dp ehpk 3pxp")
        self.assertTrue(e.totp.startswith("otpauth://totp/"))
        reopened = Vault.open(self.path, MASTER).get(e.id)
        self.assertEqual(parse_totp(reopened.totp).secret, base64.b32decode("JBSWY3DPEHPK3PXP"))
        with open(self.path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("JBSWY3DPEHPK3PXP", raw)
        self.assertNotIn("otpauth", raw)

    def test_totp_update_and_clear(self):
        v = Vault.create(self.path, MASTER)
        e = v.add("GitHub", "ali", "s3cret!Pass")
        self.assertEqual(e.totp, "")
        v.update(e.id, totp="otpauth://totp/GitHub:ali?secret=JBSWY3DPEHPK3PXP&digits=8")
        self.assertEqual(parse_totp(Vault.open(self.path, MASTER).get(e.id).totp).digits, 8)
        v.update(e.id, totp="  ")
        self.assertEqual(Vault.open(self.path, MASTER).get(e.id).totp, "")

    def test_invalid_totp_rejected_on_save(self):
        v = Vault.create(self.path, MASTER)
        with self.assertRaises(VaultError):
            v.add("GitHub", "ali", "s3cret!Pass", totp="not a key!")
        e = v.add("GitHub", "ali", "s3cret!Pass")
        with self.assertRaises(VaultError):
            v.update(e.id, totp="otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual(Vault.open(self.path, MASTER).get(e.id).totp, "")

    def test_old_entries_without_totp_still_open(self):
        v = Vault.create(self.path, MASTER)
        v.add("GitHub", "ali", "s3cret!Pass")
        # Rewrite the vault as an older version would have: no totp field.
        from vault_core import encrypt, _b64e
        doc = read_json(self.path)
        items = [{k: val for k, val in vars(e).items() if k not in ("totp", "favorite")}
                 for e in v.entries]
        nonce, ct = encrypt(v._key, json.dumps(items).encode(), Vault.AAD)
        doc["nonce"], doc["ciphertext"] = _b64e(nonce), _b64e(ct)
        write_json(self.path, doc)
        e = Vault.open(self.path, MASTER).entries[0]
        self.assertEqual((e.totp, e.favorite), ("", False))

    def test_lock_clears_data(self):
        v = Vault.create(self.path, MASTER)
        v.add("X", "u", "pw-Abc123!")
        v.lock()
        self.assertTrue(v.locked)
        self.assertEqual(v.entries, [])
        with self.assertRaises(VaultError):
            v.add("Y", "u", "p")

    def test_health_report(self):
        v = Vault.create(self.path, MASTER)
        v.add("A", "u", "password")
        v.add("B", "u", "Same-Pass-123!x")
        v.add("C", "u", "Same-Pass-123!x")
        r = v.health_report()
        self.assertEqual([e.site for e in r["weak"]], ["A"])
        self.assertEqual(len(r["reused"]), 1)


BACKUP_PW = "Backup-Pass-77?"


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")
        self.backup = os.path.join(self.dir.name, "backup.spvault")
        self.vault = Vault.create(self.path, MASTER)
        self.vault.add("GitHub", "ali", "s3cret!Pass", "https://github.com", "work")
        self.vault.add("Email", "ali@example.com", "Mail-Pass-9!")

    def tearDown(self):
        self.dir.cleanup()

    def test_export_read_roundtrip(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        entries = read_backup(self.backup, BACKUP_PW)
        self.assertEqual(sorted(e.site for e in entries), ["Email", "GitHub"])
        gh = next(e for e in entries if e.site == "GitHub")
        self.assertEqual((gh.username, gh.password, gh.url, gh.notes),
                         ("ali", "s3cret!Pass", "https://github.com", "work"))

    def test_backup_contains_no_plaintext(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        with open(self.backup, encoding="utf-8") as fh:
            raw = fh.read()
        for secret in ("GitHub", "ali", "s3cret!Pass", "Mail-Pass-9!"):
            self.assertNotIn(secret, raw)

    def test_backup_wrong_password_and_tampering(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        with self.assertRaises(WrongPasswordError):
            read_backup(self.backup, MASTER)
        data = read_json(self.backup)
        ct = bytearray(base64.b64decode(data["ciphertext"]))
        ct[0] ^= 1
        data["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        write_json(self.backup, data)
        with self.assertRaises(WrongPasswordError):
            read_backup(self.backup, BACKUP_PW)

    def test_short_backup_password_rejected(self):
        with self.assertRaises(VaultError):
            self.vault.export_backup(self.backup, "short")
        self.assertFalse(os.path.exists(self.backup))

    def test_unsafe_backup_kdf_rejected_before_derivation(self):
        v = Vault.create(self.path, MASTER)
        backup = os.path.join(self.dir.name, "backup.spvault")
        v.export_backup(backup, "Backup-Pass-42!")
        doc = read_json(backup)
        doc["kdf"]["n"] = 2 ** 30
        write_json(backup, doc)
        with mock.patch("vault_core.derive_key") as derive:
            with self.assertRaisesRegex(VaultError, "key derivation"):
                read_backup(backup, "Backup-Pass-42!")
            derive.assert_not_called()

    def test_vault_file_is_not_a_backup(self):
        with self.assertRaises(VaultError):
            read_backup(self.path, MASTER)

    def test_garbage_file_rejected(self):
        with open(self.backup, "w") as fh:
            fh.write("hello")
        with self.assertRaises(VaultError):
            read_backup(self.backup, BACKUP_PW)

    def test_import_merges_and_skips_duplicates(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        other_path = os.path.join(self.dir.name, "other.json")
        other = Vault.create(other_path, "Other-Master-1!")
        other.add("GitHub", "ali", "s3cret!Pass", "https://github.com", "work")  # duplicate
        other.add("Bank", "ali", "Bank-Pass-3$")
        added, skipped = other.import_entries(read_backup(self.backup, BACKUP_PW))
        self.assertEqual((added, skipped), (1, 1))
        self.assertEqual(sorted(e.site for e in other.entries), ["Bank", "Email", "GitHub"])
        # Imported entries are saved to disk under the other vault's own key.
        reopened = Vault.open(other_path, "Other-Master-1!")
        self.assertEqual(len(reopened.entries), 3)
        # Importing the same backup again adds nothing.
        self.assertEqual(other.import_entries(read_backup(self.backup, BACKUP_PW)), (0, 2))

    def test_backup_keeps_favorites(self):
        self.vault.update(self.vault.entries[0].id, favorite=True)
        self.vault.export_backup(self.backup, BACKUP_PW)
        favs = [e.site for e in read_backup(self.backup, BACKUP_PW) if e.favorite]
        self.assertEqual(favs, [self.vault.entries[0].site])

    def test_backup_keeps_totp_and_hides_secret(self):
        self.vault.update(self.vault.entries[0].id, totp="JBSWY3DPEHPK3PXP")
        self.vault.export_backup(self.backup, BACKUP_PW)
        with open(self.backup, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("JBSWY3DPEHPK3PXP", raw)
        self.assertNotIn("otpauth", raw)
        other = Vault.create(os.path.join(self.dir.name, "o.json"), "Other-Master-1!")
        other.import_entries(read_backup(self.backup, BACKUP_PW))
        imported = Vault.open(other.path, "Other-Master-1!")
        keys = [parse_totp(e.totp).secret for e in imported.entries if e.totp]
        self.assertEqual(keys, [base64.b32decode("JBSWY3DPEHPK3PXP")])

    def test_import_treats_different_totp_as_different_item(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        self.vault.update(self.vault.entries[0].id, totp="JBSWY3DPEHPK3PXP")
        added, skipped = self.vault.import_entries(read_backup(self.backup, BACKUP_PW))
        self.assertEqual((added, skipped), (1, 1))

    def test_backup_with_invalid_totp_rejected(self):
        from vault_core import encrypt, derive_key, _b64e, BACKUP_AAD
        self.vault.export_backup(self.backup, BACKUP_PW)
        doc = read_json(self.backup)
        key = derive_key(BACKUP_PW, base64.b64decode(doc["salt"]))
        items = [dict(vars(e), totp="otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP")
                 for e in self.vault.entries]
        nonce, ct = encrypt(key, json.dumps(items).encode(), BACKUP_AAD)
        doc["nonce"], doc["ciphertext"] = _b64e(nonce), _b64e(ct)
        write_json(self.backup, doc)
        with self.assertRaises(VaultError):
            read_backup(self.backup, BACKUP_PW)

    def test_import_into_same_vault_gives_unique_ids(self):
        self.vault.export_backup(self.backup, BACKUP_PW)
        entries = read_backup(self.backup, BACKUP_PW)
        entries[0].password = "Changed-Pass-1!"  # same id, different content
        added, _ = self.vault.import_entries(entries)
        self.assertEqual(added, 1)
        ids = [e.id for e in self.vault.entries]
        self.assertEqual(len(ids), len(set(ids)))


class GeneratorAndStrengthTests(unittest.TestCase):
    def test_generator_length_and_groups(self):
        for _ in range(50):
            p = generate_password(16)
            self.assertEqual(len(p), 16)
            self.assertTrue(any(c.isupper() for c in p))
            self.assertTrue(any(c.islower() for c in p))
            self.assertTrue(any(c.isdigit() for c in p))
            self.assertTrue(any(c in SYMBOLS for c in p))

    def test_generator_options(self):
        p = generate_password(20, upper=False, symbols=False, avoid_ambiguous=True)
        self.assertTrue(p.isalnum() and p == p.lower())
        self.assertFalse(set(p) & set("Il1O0o"))
        with self.assertRaises(ValueError):
            generate_password(10, False, False, False, False)

    def test_generator_is_random(self):
        self.assertEqual(len({generate_password(16) for _ in range(100)}), 100)

    def test_strength(self):
        self.assertEqual(check_strength("password").score, 0)
        self.assertLessEqual(check_strength("abc12345").score, 1)
        self.assertGreaterEqual(check_strength("T7#kq!Vz2@Lm9$Wp").score, 3)


def b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii")


# RFC 6238 Appendix B: the seed for each algorithm and the expected 8-digit codes.
RFC_SEEDS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890" * 6 + b"1234",
}
RFC_VECTORS = [  # (time, SHA1, SHA256, SHA512)
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


class TotpTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, *codes in RFC_VECTORS:
            for alg, expected in zip(("SHA1", "SHA256", "SHA512"), codes):
                uri = (f"otpauth://totp/Test?secret={b32(RFC_SEEDS[alg])}"
                       f"&algorithm={alg}&digits=8&period=30")
                with self.subTest(alg=alg, t=t):
                    self.assertEqual(totp_code(parse_totp(uri), at_time=t), expected)

    def test_six_digit_default(self):
        # The SHA1 vector's last 6 digits, with default settings.
        cfg = parse_totp(b32(RFC_SEEDS["SHA1"]))
        self.assertEqual((cfg.algorithm, cfg.digits, cfg.period), ("SHA1", 6, 30))
        self.assertEqual(totp_code(cfg, at_time=59), "287082")
        self.assertEqual(totp_code(b32(RFC_SEEDS["SHA1"]), at_time=59), "287082")

    def test_base32_spaces_lowercase_missing_padding(self):
        secret = b32(b"hello-totp-key!!")  # 16 bytes -> 26 chars + "=" padding
        self.assertTrue(secret.endswith("="))
        messy = " ".join(secret.rstrip("=").lower()[i:i + 4]
                         for i in range(0, len(secret.rstrip("=")), 4))
        self.assertEqual(parse_totp(messy).secret, b"hello-totp-key!!")

    def test_otpauth_uri(self):
        uri = ("otpauth://totp/Example%20Co:ali%40example.com?secret=JBSWY3DPEHPK3PXP"
               "&issuer=Example%20Co&algorithm=sha256&digits=8&period=60")
        cfg = parse_totp(uri)
        self.assertEqual(cfg.secret, base64.b32decode("JBSWY3DPEHPK3PXP"))
        self.assertEqual((cfg.issuer, cfg.account), ("Example Co", "ali@example.com"))
        self.assertEqual((cfg.algorithm, cfg.digits, cfg.period), ("SHA256", 8, 60))
        # The normalised URI parses back to the same settings.
        self.assertEqual(parse_totp(cfg.uri()), cfg)

    def test_issuer_taken_from_label(self):
        cfg = parse_totp("otpauth://totp/GitHub:ali?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual((cfg.issuer, cfg.account), ("GitHub", "ali"))

    def test_invalid_input_rejected(self):
        bad = [
            "", "   ", "not base32 !!", "JBSWY3DPEHPK3PX1",    # '1' is not Base32
            "ABC",                                              # too short
            "otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/X", "otpauth://totp/X?secret=",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=7",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=abc",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=100000",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "https://example.com/?secret=JBSWY3DPEHPK3PXP",
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(VaultError):
                    parse_totp(text)

    def test_seconds_remaining(self):
        self.assertEqual(seconds_remaining(30, at_time=0), 30)
        self.assertEqual(seconds_remaining(30, at_time=59), 1)
        self.assertEqual(seconds_remaining(30, at_time=60.5), 30)
        self.assertEqual(seconds_remaining(60, at_time=61), 59)


class ItemTypeTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")
        self.v = Vault.create(self.path, MASTER)

    def tearDown(self):
        self.dir.cleanup()

    def test_card_saved_encrypted_with_brand(self):
        e = self.v.add("My Visa", type="card",
                       card={"cardholder": "Ali Khan", "number": "4111 1111 1111 1111",
                             "exp_month": "04", "exp_year": "2029", "code": "123"})
        got = Vault.open(self.path, MASTER).get(e.id)
        self.assertEqual((got.type, got.card["brand"], got.card["code"]), ("card", "Visa", "123"))
        with open(self.path, encoding="utf-8") as fh:
            raw = fh.read()
        for secret in ("4111", "Ali Khan", "My Visa"):
            self.assertNotIn(secret, raw)

    def test_identity_and_note(self):
        i = self.v.add("Me", type="identity", identity={"first_name": "Ali", "email": "a@x.pk"})
        n = self.v.add("Wi-Fi", type="note", notes="router pw: abc")
        reopened = Vault.open(self.path, MASTER)
        self.assertEqual(reopened.get(i.id).identity["first_name"], "Ali")
        self.assertEqual(reopened.get(i.id).identity["country"], "")
        self.assertEqual(reopened.get(n.id).notes, "router pw: abc")
        self.assertEqual([e.site for e in reopened.search("a@x")], ["Me"])

    def test_type_rules(self):
        with self.assertRaises(VaultError):
            self.v.add("X", type="spaceship")
        with self.assertRaises(VaultError):
            self.v.add("Card", password="nope", type="card")
        with self.assertRaises(VaultError):
            self.v.add("Note", type="note", card={"number": "4111"})
        with self.assertRaises(VaultError):
            self.v.add("Login without password")
        with self.assertRaises(VaultError):
            self.v.add("Card", type="card", card={"pin": "1234"})
        self.assertEqual(self.v.entries, [])

    def test_only_logins_in_health_report(self):
        self.v.add("Card", type="card", card={"number": "4111"})
        self.v.add("A", "u", "password")
        r = self.v.health_report()
        self.assertEqual([e.site for e in r["weak"]], ["A"])
        self.assertEqual(r["total"], 2)

    def test_custom_fields(self):
        e = self.v.add("Bank", "ali", "Bank-Pass-3$", fields=[
            {"name": "PIN", "value": "4321", "type": "hidden"},
            {"name": "Branch", "value": "Lahore", "type": "text"},
            {"name": "2FA on", "value": "yes", "type": "boolean"}])
        got = Vault.open(self.path, MASTER).get(e.id).fields
        self.assertEqual([f["value"] for f in got], ["4321", "Lahore", "true"])
        self.assertEqual([x.site for x in self.v.search("lahore")], ["Bank"])
        self.assertEqual(self.v.search("4321"), [])  # hidden values are not searched
        with self.assertRaises(VaultError):
            self.v.update(e.id, fields=[{"name": "", "value": "x", "type": "text"}])
        with self.assertRaises(VaultError):
            self.v.update(e.id, fields=[{"name": "a", "value": "x", "type": "secret"}])
        self.assertEqual(len(self.v.get(e.id).fields), 3)

    def test_password_history(self):
        e = self.v.add("Site", "u", "First-Pass-1!")
        self.v.update(e.id, notes="no password change")
        self.assertEqual(e.password_history, [])
        for i in range(2, 9):
            self.v.update(e.id, password=f"Pass-number-{i}!")
        hist = Vault.open(self.path, MASTER).get(e.id).password_history
        self.assertEqual(len(hist), 5)
        self.assertEqual(hist[0]["password"], "Pass-number-7!")
        self.assertEqual(hist[-1]["password"], "Pass-number-3!")


class FolderAndTrashTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")
        self.v = Vault.create(self.path, MASTER)

    def tearDown(self):
        self.dir.cleanup()

    def test_folders(self):
        self.v.add_folder("Work")
        self.v.add_folder("  Banking  ")
        with self.assertRaises(VaultError):
            self.v.add_folder("work")
        e = self.v.add("GitHub", "ali", "s3cret!Pass", folder="Work")
        self.assertEqual(Vault.open(self.path, MASTER).folders, ["Banking", "Work"])
        self.v.rename_folder("Work", "Job")
        self.assertEqual(Vault.open(self.path, MASTER).get(e.id).folder, "Job")
        self.assertEqual([x.site for x in self.v.search("job")], ["GitHub"])
        self.v.delete_folder("Job")
        reopened = Vault.open(self.path, MASTER)
        self.assertEqual((reopened.folders, reopened.get(e.id).folder), (["Banking"], ""))

    def test_new_folder_name_on_item_creates_folder(self):
        self.v.add("X", "u", "pw-Abc123!", folder="Personal")
        self.assertEqual(self.v.folders, ["Personal"])

    def test_trash_restore_and_forever(self):
        a = self.v.add("A", "u", "pw-Abc123!")
        b = self.v.add("B", "u", "pw-Def456!")
        self.v.delete(a.id)
        self.assertEqual([e.site for e in self.v.search("")], ["B"])
        self.assertEqual([e.site for e in self.v.search("", in_trash=True)], ["A"])
        self.v.restore(a.id)
        self.assertEqual(len(Vault.open(self.path, MASTER).active()), 2)
        self.v.delete(b.id)
        self.v.delete_forever(b.id)
        with self.assertRaises(VaultError):
            Vault.open(self.path, MASTER).get(b.id)
        self.v.delete(a.id)
        self.assertEqual(self.v.empty_trash(), 1)
        self.assertEqual(Vault.open(self.path, MASTER).entries, [])

    def test_old_trash_purged_on_open(self):
        a = self.v.add("A", "u", "pw-Abc123!")
        b = self.v.add("B", "u", "pw-Def456!")
        self.v.delete(a.id)
        self.v.delete(b.id)
        a.deleted -= 31 * 86400  # trashed 31 days ago
        self.v.save()
        reopened = Vault.open(self.path, MASTER)
        self.assertEqual([e.site for e in reopened.entries], ["B"])

    def test_trashed_items_not_in_reports_or_backups(self):
        a = self.v.add("A", "u", "password")
        self.v.add("B", "u", "Good-Pass-123!")
        self.v.delete(a.id)
        self.assertEqual(self.v.health_report()["weak"], [])
        backup = os.path.join(self.dir.name, "b.spvault")
        self.v.export_backup(backup, BACKUP_PW)
        self.assertEqual([e.site for e in read_backup(backup, BACKUP_PW)], ["B"])

    def test_backup_keeps_types_folders_fields_history(self):
        e = self.v.add("GitHub", "ali", "Old-Pass-1!", folder="Work",
                       fields=[{"name": "PIN", "value": "11", "type": "hidden"}])
        self.v.update(e.id, password="New-Pass-2!")
        self.v.add("Visa", type="card", card={"number": "4111111111111111"}, folder="Money")
        backup = os.path.join(self.dir.name, "b.spvault")
        self.v.export_backup(backup, BACKUP_PW)
        other = Vault.create(os.path.join(self.dir.name, "o.json"), "Other-Master-1!")
        other.add_folder("work")  # same folder, different case: reused
        self.assertEqual(other.import_entries(read_backup(backup, BACKUP_PW)), (2, 0))
        reopened = Vault.open(other.path, "Other-Master-1!")
        self.assertEqual(reopened.folders, ["Money", "work"])
        gh = next(x for x in reopened.entries if x.site == "GitHub")
        self.assertEqual((gh.folder, gh.fields[0]["value"], gh.password_history[0]["password"]),
                         ("work", "11", "Old-Pass-1!"))
        card = next(x for x in reopened.entries if x.type == "card")
        self.assertEqual(card.card["brand"], "Visa")


class PassphraseAndUsernameTests(unittest.TestCase):
    def test_wordlist(self):
        self.assertEqual(len(set(wordlist())), 7776)

    def test_passphrase(self):
        p = generate_passphrase(5, "-", capitalize=True, include_number=True)
        words = p.split("-")
        self.assertEqual(len(words), 5)
        self.assertTrue(all(w[0].isupper() for w in words))
        self.assertEqual(sum(ch.isdigit() for ch in p), 1)
        plain = generate_passphrase(4, " ", capitalize=False, include_number=False)
        self.assertTrue(all(w in wordlist() for w in plain.split(" ")))
        self.assertNotEqual(generate_passphrase(), generate_passphrase())
        self.assertGreater(passphrase_entropy(5), 64)
        with self.assertRaises(ValueError):
            generate_passphrase(2)

    def test_usernames(self):
        self.assertRegex(generate_username("word"), r"^[a-z]+\.[a-z]+\d\d$")
        self.assertRegex(generate_username("plus", email="ali+old@gmail.com"),
                         r"^ali\+[a-z0-9]{8}@gmail\.com$")
        self.assertRegex(generate_username("catchall", domain="@example.com"),
                         r"^[a-z0-9]{8}@example\.com$")
        for kind, kw in (("plus", {"email": "not-an-email"}), ("catchall", {"domain": "x"}),
                         ("nope", {})):
            with self.assertRaises(ValueError):
                generate_username(kind, **kw)


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")

    def tearDown(self):
        self.dir.cleanup()

    def test_settings_saved_encrypted_and_validated(self):
        v = Vault.create(self.path, MASTER)
        self.assertEqual(v.settings["auto_lock_minutes"], 5)
        v.update_settings(auto_lock_minutes=0, clipboard_seconds=60, lock_on_minimize=True)
        self.assertEqual(Vault.open(self.path, MASTER).settings,
                         {"auto_lock_minutes": 0, "clipboard_seconds": 60,
                          "lock_on_minimize": True})
        self.assertNotIn("auto_lock", read_json(self.path).__repr__())
        for bad in ({"auto_lock_minutes": 7}, {"clipboard_seconds": "20"}, {"colour": 1}):
            with self.assertRaises(VaultError):
                v.update_settings(**bad)
        self.assertEqual(v.settings["clipboard_seconds"], 60)

    def test_backup_does_not_carry_settings(self):
        v = Vault.create(self.path, MASTER)
        v.update_settings(auto_lock_minutes=0)
        v.add("A", "u", "pw-Abc123!")
        backup = os.path.join(self.dir.name, "b.spvault")
        v.export_backup(backup, BACKUP_PW)
        self.assertEqual(len(read_backup(backup, BACKUP_PW)), 1)
        other = Vault.create(os.path.join(self.dir.name, "o.json"), "Other-Master-1!")
        other.import_entries(read_backup(backup, BACKUP_PW))
        self.assertEqual(other.settings["auto_lock_minutes"], 5)


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return path

    def test_bitwarden_json(self):
        doc = {"encrypted": False,
               "folders": [{"id": "f1", "name": "Work"}],
               "items": [
                   {"type": 1, "name": "GitHub", "folderId": "f1", "favorite": True,
                    "notes": " keep spaces ",
                    "fields": [{"name": "PIN", "value": "11", "type": 1}],
                    "login": {"username": "ali", "password": " pw with spaces ",
                              "totp": "JBSWY3DPEHPK3PXP",
                              "uris": [{"uri": "https://github.com"}, {"uri": "https://gist.github.com"}]}},
                   {"type": 2, "name": "Note", "notes": "secret note"},
                   {"type": 3, "name": "Visa", "card": {"cardholderName": "Ali", "number": "4111111111111111",
                                                        "expMonth": "4", "expYear": "2029", "code": "123"}},
                   {"type": 4, "name": "Me", "identity": {"firstName": "Ali", "passportNumber": "AB123"}},
                   {"type": 5, "name": "Passkey thing"}]}
        r = read_import_file(self.write("bw.json", json.dumps(doc)))
        self.assertEqual(r.source, "Bitwarden (JSON)")
        self.assertEqual([e.type for e in r.entries], ["login", "note", "card", "identity"])
        gh, _, card, me = r.entries
        self.assertEqual((gh.folder, gh.favorite, gh.password, gh.notes, gh.url),
                         ("Work", True, " pw with spaces ", " keep spaces ", "https://github.com"))
        self.assertEqual([f["value"] for f in gh.fields], ["11", "https://gist.github.com"])
        self.assertTrue(gh.totp.startswith("otpauth://"))
        self.assertEqual((card.card["exp_month"], card.card["brand"]), ("04", "Visa"))
        self.assertEqual(me.identity["passport"], "AB123")
        self.assertEqual(len(r.warnings), 1)

    def test_malformed_bitwarden_nested_data_is_handled_cleanly(self):
        malformed_items = (
            {"items": [{"type": 1, "name": "Login", "login": "not-an-object"}]},
            {"items": [{"type": 1, "name": "Login",
                        "login": {"uris": "not-a-list"}}]},
            {"items": [{"type": 3, "name": "Card", "card": ["not-an-object"]}]},
            {"items": [{"type": 4, "name": "Identity", "identity": "not-an-object"}]},
            {"items": [{"type": 1, "name": "Login", "fields": "not-a-list",
                        "login": {}}]},
        )
        for index, doc in enumerate(malformed_items):
            with self.subTest(index=index):
                result = read_import_file(self.write("malformed.json", json.dumps(doc)))
                self.assertEqual(result.entries, [])
                self.assertTrue(result.warnings)

        with self.assertRaisesRegex(VaultError, "folder data"):
            read_import_file(self.write("malformed.json",
                                        json.dumps({"folders": "not-a-list", "items": []})))

    def test_encrypted_bitwarden_refused(self):
        with self.assertRaisesRegex(VaultError, "encrypted"):
            read_import_file(self.write("bw.json", json.dumps({"encrypted": True, "items": []})))

    def test_bitwarden_csv(self):
        text = ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,"
                "login_password,login_totp\n"
                "Social,1,login,Twitter,,\"Recovery: abc\",0,https://x.com,ali,Tw-Pass-1!,\n"
                ",,note,Wifi,password is on the router,,0,,,,\n")
        r = read_import_file(self.write("bw.csv", text))
        self.assertEqual(r.source, "Bitwarden (CSV)")
        tw, wifi = r.entries
        self.assertEqual((tw.folder, tw.favorite, tw.fields[0]["name"], tw.password),
                         ("Social", True, "Recovery", "Tw-Pass-1!"))
        self.assertEqual((wifi.type, wifi.notes), ("note", "password is on the router"))

    def test_chrome_firefox_lastpass_and_generic(self):
        cases = {
            "chrome.csv": ("name,url,username,password,note\n"
                           "github.com,https://github.com/login,ali,Gh-Pass-1!,\n", "Chrome / Edge (CSV)"),
            "firefox.csv": ('"url","username","password","httpRealm","formActionOrigin","guid"\n'
                            '"https://www.reddit.com","ali","Rd-Pass-1!",,"",""\n', "Firefox (CSV)"),
            "lastpass.csv": ("url,username,password,totp,extra,name,grouping,fav\n"
                             "https://bank.com,ali,Bk-Pass-1!,,,Bank,Money\\Main,1\n"
                             "http://sn,,,,Locker 42,Locker,,0\n", "LastPass (CSV)"),
            "keepass.csv": ('"Group","Title","Username","Password","URL","Notes","TOTP"\n'
                            '"Root/Work","Jira","ali","Jr-Pass-1!","https://jira.example.com","",""\n',
                            "CSV (CSV)"),
        }
        got = {}
        for name, (text, source) in cases.items():
            r = read_import_file(self.write(name, text))
            self.assertEqual(r.source, source)
            got[name] = r.entries
        self.assertEqual(got["chrome.csv"][0].site, "github.com")
        self.assertEqual(got["firefox.csv"][0].site, "reddit.com")  # named from the URL
        bank, locker = got["lastpass.csv"]
        self.assertEqual((bank.folder, bank.favorite, locker.type, locker.notes),
                         ("Money/Main", True, "note", "Locker 42"))
        self.assertEqual((got["keepass.csv"][0].site, got["keepass.csv"][0].folder), ("Jira", "Root/Work"))

    def test_bad_files(self):
        for name, text in (("a.csv", ""), ("b.csv", "name,url\nx,y\n"),
                           ("c.json", '{"hello": 1}'), ("d.csv", "name,password\n")):
            with self.assertRaises(VaultError, msg=name):
                read_import_file(self.write(name, text))

    def test_invalid_totp_dropped_with_warning(self):
        r = read_import_file(self.write("x.csv", "name,password,totp\nA,pw-Abc123!,not a key!\n"))
        self.assertEqual((r.entries[0].totp, len(r.warnings)), ("", 1))

    def test_same_login_under_another_name_is_skipped(self):
        v = Vault.create(os.path.join(self.dir.name, "v.json"), MASTER)
        v.add("GitHub", "Ali", "Gh-Pass-1!", "https://github.com")
        r = read_import_file(self.write("c.csv", "name,url,username,password\n"
                                        "github.com,https://www.github.com/login,ali,Gh-Pass-1!\n"
                                        "github.com,https://github.com,ali,Other-Pass-2!\n"))
        self.assertEqual(v.import_entries(r.entries, match_logins=True), (1, 1))

    def test_imported_items_go_into_vault(self):
        r = read_import_file(self.write("c.csv", "name,url,username,password\nA,a.com,u,Pw-Abc-1!\n"))
        v = Vault.create(os.path.join(self.dir.name, "v.json"), MASTER)
        self.assertEqual(v.import_entries(r.entries), (1, 0))
        self.assertEqual(Vault.open(v.path, MASTER).entries[0].url, "a.com")


@unittest.skipUnless(qr_reader.QR_AVAILABLE, "pillow and zxing-cpp are not installed")
class QrTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def qr_file(self, text, name="qr.png", invert=False):
        import zxingcpp
        from PIL import Image, ImageOps
        img = memoryview(zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
                         .to_image(scale=5))
        pic = ImageOps.expand(Image.frombytes("L", (img.shape[1], img.shape[0]), img.tobytes()),
                              30, fill=255)
        if invert:
            pic = ImageOps.invert(pic)
        path = os.path.join(self.dir.name, name)
        pic.convert("RGB").save(path)
        return path

    def test_reads_otpauth_qr(self):
        cfg = qr_reader.totp_from_image_file(
            self.qr_file("otpauth://totp/GitHub:ali?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"))
        self.assertEqual((cfg.issuer, cfg.account), ("GitHub", "ali"))
        self.assertEqual(cfg.secret, base64.b32decode("JBSWY3DPEHPK3PXP"))
        inverted = qr_reader.totp_from_image_file(self.qr_file(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP", "inv.png", invert=True))
        self.assertEqual(inverted.account, "X")

    def test_wrong_qr_contents(self):
        for text, msg in (("https://example.com", "not an authenticator"),
                          ("otpauth-migration://offline?data=abc", "Google Authenticator"),
                          ("otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP", "HOTP")):
            with self.assertRaisesRegex(VaultError, msg):
                qr_reader.totp_from_image_file(self.qr_file(text))

    def test_no_qr_or_not_an_image(self):
        from PIL import Image
        blank = os.path.join(self.dir.name, "blank.png")
        Image.new("RGB", (200, 200), "white").save(blank)
        with self.assertRaisesRegex(VaultError, "No QR code"):
            qr_reader.totp_from_image_file(blank)
        with self.assertRaises(VaultError):
            qr_reader.totp_from_image_file(__file__)


class LoginGuardTests(unittest.TestCase):
    def test_lockout_after_three_failures(self):
        g = LoginGuard()
        g.record_failure(); g.record_failure()
        self.assertEqual(g.seconds_left(), 0)
        g.record_failure()
        self.assertGreater(g.seconds_left(), 0)
        g.record_success()
        self.assertEqual(g.seconds_left(), 0)

    def test_lockout_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "login_guard.json")
            g = LoginGuard(state)
            for _ in range(3):
                g.record_failure()
            self.assertGreater(LoginGuard(state).seconds_left(), 0)
            self.assertEqual(LoginGuard(state).failures, 3)
            g.record_success()
            self.assertEqual(LoginGuard(state).seconds_left(), 0)
            self.assertEqual(LoginGuard(state).failures, 0)

    def test_corrupt_guard_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "login_guard.json")
            with open(state, "w") as fh:
                fh.write("not json")
            self.assertEqual(LoginGuard(state).failures, 0)


if __name__ == "__main__":
    unittest.main()
