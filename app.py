"""
Shield PassVault - desktop password manager (Tkinter GUI).

Run:  python app.py
"""

from __future__ import annotations

import os
import sys
import time
import tkinter as tk
from datetime import date
from tkinter import ttk, messagebox, filedialog

from vault_core import (Vault, VaultError, WrongPasswordError, LoginGuard,
                        generate_password, check_strength, read_backup,
                        MIN_MASTER_LENGTH, BACKUP_EXTENSION)

APP_NAME = "Shield PassVault"
DATA_DIR = os.environ.get("SHIELD_VAULT_DIR",
                          os.path.join(os.path.expanduser("~"), ".shield_passvault"))
VAULT_PATH = os.path.join(DATA_DIR, "vault.json")
GUARD_PATH = os.path.join(DATA_DIR, "login_guard.json")

AUTO_LOCK_SECONDS = 5 * 60      # lock after 5 minutes without activity
CLIPBOARD_CLEAR_SECONDS = 20    # wipe copied passwords from clipboard

# Colours
BG = "#0f172a"
PANEL = "#1e293b"
FIELD = "#0b1220"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
ACCENT = "#22c55e"
DANGER = "#ef4444"
STRENGTH_COLOURS = ["#ef4444", "#f97316", "#eab308", "#22c55e", "#16a34a"]


# --------------------------------------------------------------------------
# Small reusable widgets
# --------------------------------------------------------------------------

class PasswordField(ttk.Frame):
    """Password entry with a show/hide toggle and optional strength meter."""

    def __init__(self, master, show_strength=False, width=32):
        super().__init__(master, style="Panel.TFrame")
        self.var = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.var, show="•", width=width)
        self.entry.grid(row=0, column=0, sticky="ew")
        self._visible = False
        self.toggle = ttk.Button(self, text="Show", width=6, command=self._toggle)
        self.toggle.grid(row=0, column=1, padx=(6, 0))
        self.columnconfigure(0, weight=1)

        self.meter = None
        if show_strength:
            self.meter = tk.Canvas(self, height=6, bg=FIELD, highlightthickness=0)
            self.meter.grid(row=1, column=0, sticky="ew", pady=(6, 0))
            self.meter_label = ttk.Label(self, text="", style="Muted.TLabel")
            self.meter_label.grid(row=2, column=0, columnspan=2, sticky="w")
            self.var.trace_add("write", lambda *_: self._update_meter())
            self.meter.bind("<Configure>", lambda _e: self._update_meter())

    def _toggle(self):
        self._visible = not self._visible
        self.entry.configure(show="" if self._visible else "•")
        self.toggle.configure(text="Hide" if self._visible else "Show")

    def _update_meter(self):
        s = check_strength(self.var.get())
        w = self.meter.winfo_width()
        self.meter.delete("all")
        if self.var.get():
            fill = w * (s.score + 1) / 5
            self.meter.create_rectangle(0, 0, fill, 6, fill=STRENGTH_COLOURS[s.score], width=0)
            tip = f" - {s.feedback[0]}" if s.feedback else ""
            self.meter_label.configure(text=f"{s.label} (~{s.entropy_bits:.0f} bits){tip}")
        else:
            self.meter_label.configure(text="")

    def get(self) -> str:
        return self.var.get()

    def set(self, value: str):
        self.var.set(value)

    def focus(self):
        self.entry.focus_set()


# --------------------------------------------------------------------------
# Main application
# --------------------------------------------------------------------------

class ShieldPassVaultApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("900x580")
        self.minsize(760, 500)
        self.configure(bg=BG)
        self._setup_style()

        self.vault: Vault | None = None
        os.makedirs(DATA_DIR, exist_ok=True)
        self.guard = LoginGuard(GUARD_PATH)
        self.last_activity = time.time()
        self._clipboard_job = None
        self._clipboard_value = None

        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(event, self._touch, add="+")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(1000, self._auto_lock_tick)

        self.container = ttk.Frame(self, style="Bg.TFrame")
        self.container.pack(fill="both", expand=True)
        self.show_login()

    # ---- styling --------------------------------------------------------

    def _setup_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=BG, foreground=TEXT, fieldbackground=FIELD,
                     font=("Segoe UI", 10))
        st.configure("Bg.TFrame", background=BG)
        st.configure("Panel.TFrame", background=PANEL)
        st.configure("TLabel", background=PANEL, foreground=TEXT)
        st.configure("Bg.TLabel", background=BG, foreground=TEXT)
        st.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
        st.configure("MutedBg.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
        st.configure("Title.TLabel", background=PANEL, foreground=TEXT, font=("Segoe UI", 18, "bold"))
        st.configure("Header.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 14, "bold"))
        st.configure("Error.TLabel", background=PANEL, foreground=DANGER)
        st.configure("TEntry", fieldbackground=FIELD, foreground=TEXT, insertcolor=TEXT,
                     bordercolor="#334155", lightcolor="#334155", darkcolor="#334155", padding=6)
        st.configure("TButton", background="#334155", foreground=TEXT, borderwidth=0, padding=(10, 6))
        st.map("TButton", background=[("active", "#475569"), ("disabled", "#1e293b")],
               foreground=[("disabled", "#64748b")])
        st.configure("Accent.TButton", background=ACCENT, foreground="#052e16",
                     font=("Segoe UI", 10, "bold"))
        st.map("Accent.TButton", background=[("active", "#16a34a")])
        st.configure("Danger.TButton", background="#7f1d1d", foreground="#fee2e2")
        st.map("Danger.TButton", background=[("active", DANGER)])
        st.configure("TCheckbutton", background=PANEL, foreground=TEXT)
        st.map("TCheckbutton", background=[("active", PANEL)])
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 6))
        st.map("TNotebook.Tab", background=[("selected", "#334155")],
               foreground=[("selected", TEXT)])
        st.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=TEXT,
                     rowheight=28, borderwidth=0)
        st.configure("Treeview.Heading", background=PANEL, foreground=MUTED,
                     font=("Segoe UI", 9, "bold"))
        st.map("Treeview", background=[("selected", "#1d4ed8")])
        st.configure("Horizontal.TScale", background=ACCENT, troughcolor=FIELD,
                     bordercolor=PANEL, lightcolor=ACCENT, darkcolor=ACCENT)
        st.configure("TCheckbutton", indicatorbackground=FIELD, indicatorforeground=ACCENT)
        st.map("TCheckbutton", indicatorbackground=[("selected", FIELD)])

    def _clear(self):
        for w in self.container.winfo_children():
            w.destroy()

    # ---- login / setup screen ------------------------------------------

    def show_login(self, message: str = ""):
        self._clear()
        first_run = not Vault.exists(VAULT_PATH)

        card = ttk.Frame(self.container, style="Panel.TFrame", padding=32)
        card.place(relx=0.5, rely=0.5, anchor="center")

        ttk.Label(card, text="🛡  " + APP_NAME, style="Title.TLabel").pack(anchor="w")
        sub = ("Create a master password to set up your vault." if first_run
               else "Enter your master password to unlock.")
        ttk.Label(card, text=sub, style="Muted.TLabel").pack(anchor="w", pady=(4, 18))

        ttk.Label(card, text="Master password").pack(anchor="w")
        pw = PasswordField(card, show_strength=first_run)
        pw.pack(fill="x", pady=(4, 10))

        confirm = None
        if first_run:
            ttk.Label(card, text="Confirm master password").pack(anchor="w")
            confirm = PasswordField(card)
            confirm.pack(fill="x", pady=(4, 10))
            ttk.Label(card, text="There is no way to recover this password if you forget it.",
                      style="Muted.TLabel").pack(anchor="w")

        error = ttk.Label(card, text=message, style="Error.TLabel", wraplength=340)
        error.pack(anchor="w", pady=(8, 8))

        def submit(_event=None):
            error.configure(text="")
            wait = self.guard.seconds_left()
            if wait:
                error.configure(text=f"Too many failed attempts. Try again in {wait}s.")
                return
            password = pw.get()
            try:
                if first_run:
                    if password != confirm.get():
                        raise VaultError("Passwords do not match")
                    if check_strength(password).score < 2:
                        raise VaultError("Master password is too weak. Make it longer "
                                         "and mix letters, numbers and symbols.")
                    os.makedirs(DATA_DIR, exist_ok=True)
                    self.vault = Vault.create(VAULT_PATH, password)
                else:
                    self.config(cursor="watch")
                    self.update_idletasks()
                    self.vault = Vault.open(VAULT_PATH, password)
            except WrongPasswordError:
                self.guard.record_failure()
                wait = self.guard.seconds_left()
                msg = "Wrong master password."
                if wait:
                    msg += f" Locked for {wait}s."
                error.configure(text=msg)
                pw.set("")
                return
            except VaultError as exc:
                error.configure(text=str(exc))
                return
            finally:
                self.config(cursor="")
            self.guard.record_success()
            self.show_main()

        ttk.Button(card, text="Create vault" if first_run else "Unlock",
                   style="Accent.TButton", command=submit).pack(fill="x")
        ttk.Label(card, text=f"Vault file: {VAULT_PATH}", style="Muted.TLabel",
                  wraplength=340).pack(anchor="w", pady=(14, 0))
        pw.entry.bind("<Return>", submit)
        if confirm:
            confirm.entry.bind("<Return>", submit)
        pw.focus()

    # ---- main screen ---------------------------------------------------

    def show_main(self):
        self._clear()
        top = ttk.Frame(self.container, style="Bg.TFrame", padding=(16, 12))
        top.pack(fill="x")
        ttk.Label(top, text="🛡  " + APP_NAME, style="Header.TLabel").pack(side="left")
        ttk.Button(top, text="Lock", style="Danger.TButton", command=self.lock).pack(side="right")
        self.status = ttk.Label(top, text="", style="MutedBg.TLabel")
        self.status.pack(side="right", padx=12)

        nb = ttk.Notebook(self.container)
        nb.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        nb.add(self._build_vault_tab(nb), text="Passwords")
        nb.add(self._build_generator_tab(nb), text="Generator")
        nb.add(self._build_health_tab(nb), text="Security check")
        nb.add(self._build_settings_tab(nb), text="Settings")
        nb.bind("<<NotebookTabChanged>>", lambda _e: self._refresh_health())

    # ---- passwords tab --------------------------------------------------

    def _build_vault_tab(self, parent):
        tab = ttk.Frame(parent, style="Panel.TFrame", padding=12)

        bar = ttk.Frame(tab, style="Panel.TFrame")
        bar.pack(fill="x", pady=(0, 10))
        ttk.Label(bar, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_list())
        ttk.Entry(bar, textvariable=self.search_var, width=30).pack(side="left", padx=8)
        ttk.Button(bar, text="+ Add", style="Accent.TButton",
                   command=lambda: self.open_entry_dialog()).pack(side="right")

        cols = ("site", "username", "url", "updated")
        self.tree = ttk.Treeview(tab, columns=cols, show="headings", selectmode="browse")
        for col, title, width in (("site", "Site / App", 200), ("username", "Username / Email", 220),
                                  ("url", "Website", 220), ("updated", "Last changed", 130)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self.edit_selected())
        self.tree.bind("<Delete>", lambda _e: self.delete_selected())

        actions = ttk.Frame(tab, style="Panel.TFrame")
        actions.pack(fill="x", pady=(10, 0))
        ttk.Button(actions, text="Copy password", command=self.copy_password).pack(side="left")
        ttk.Button(actions, text="Copy username", command=self.copy_username).pack(side="left", padx=6)
        ttk.Button(actions, text="Edit", command=self.edit_selected).pack(side="left")
        ttk.Button(actions, text="Delete", style="Danger.TButton",
                   command=self.delete_selected).pack(side="right")

        self.refresh_list()
        return tab

    def refresh_list(self):
        if not self.vault or self.vault.locked:
            return
        self.tree.delete(*self.tree.get_children())
        for e in self.vault.search(self.search_var.get()):
            changed = time.strftime("%Y-%m-%d %H:%M", time.localtime(e.updated))
            self.tree.insert("", "end", iid=e.id, values=(e.site, e.username, e.url, changed))
        self.set_status(f"{len(self.vault.entries)} saved password(s)")

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Select an entry first.", parent=self)
            return None
        return self.vault.get(sel[0])

    def copy_password(self):
        e = self._selected()
        if e:
            self._copy(e.password, secret=True)

    def copy_username(self):
        e = self._selected()
        if e:
            self._copy(e.username)

    def edit_selected(self):
        e = self._selected()
        if e:
            self.open_entry_dialog(e)

    def delete_selected(self):
        e = self._selected()
        if e and messagebox.askyesno(APP_NAME, f"Delete the entry for '{e.site}'?\n"
                                     "This cannot be undone.", parent=self):
            self.vault.delete(e.id)
            self.refresh_list()

    def open_entry_dialog(self, entry=None):
        dlg = tk.Toplevel(self)
        dlg.title("Edit entry" if entry else "Add entry")
        dlg.configure(bg=PANEL)
        dlg.transient(self)
        dlg.resizable(False, False)
        body = ttk.Frame(dlg, style="Panel.TFrame", padding=20)
        body.pack(fill="both", expand=True)

        fields = {}
        for row, (key, label) in enumerate((("site", "Site / App *"),
                                            ("username", "Username / Email"),
                                            ("url", "Website URL"))):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", pady=4)
            var = tk.StringVar(value=getattr(entry, key) if entry else "")
            ttk.Entry(body, textvariable=var, width=38).grid(row=row, column=1, sticky="ew", pady=4)
            fields[key] = var

        ttk.Label(body, text="Password *").grid(row=3, column=0, sticky="nw", pady=4)
        pw = PasswordField(body, show_strength=True)
        pw.grid(row=3, column=1, sticky="ew", pady=4)
        if entry:
            pw.set(entry.password)
        ttk.Button(body, text="Generate strong password",
                   command=lambda: pw.set(generate_password(16))).grid(row=4, column=1, sticky="w")

        ttk.Label(body, text="Notes").grid(row=5, column=0, sticky="nw", pady=4)
        notes = tk.Text(body, width=38, height=4, bg=FIELD, fg=TEXT, insertbackground=TEXT,
                        relief="flat", font=("Segoe UI", 10))
        notes.grid(row=5, column=1, sticky="ew", pady=4)
        if entry:
            notes.insert("1.0", entry.notes)

        err = ttk.Label(body, text="", style="Error.TLabel")
        err.grid(row=6, column=0, columnspan=2, sticky="w")

        def save():
            data = {k: v.get() for k, v in fields.items()}
            data["password"] = pw.get()
            data["notes"] = notes.get("1.0", "end-1c")
            reused = [e.site for e in self.vault.entries
                      if e.password == data["password"] and (not entry or e.id != entry.id)]
            if reused and not messagebox.askyesno(
                    APP_NAME, "This password is already used for: " + ", ".join(reused) +
                    "\nReusing passwords is risky. Save anyway?", parent=dlg):
                return
            try:
                if entry:
                    self.vault.update(entry.id, **data)
                else:
                    self.vault.add(**data)
            except VaultError as exc:
                err.configure(text=str(exc))
                return
            dlg.destroy()
            self.refresh_list()

        btns = ttk.Frame(body, style="Panel.TFrame")
        btns.grid(row=7, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="right")
        ttk.Button(btns, text="Save", style="Accent.TButton", command=save).pack(side="right", padx=6)
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        dlg.grab_set()
        dlg.focus_set()

    # ---- generator tab --------------------------------------------------

    def _build_generator_tab(self, parent):
        tab = ttk.Frame(parent, style="Panel.TFrame", padding=20)
        self.gen_var = tk.StringVar()
        out = ttk.Entry(tab, textvariable=self.gen_var, font=("Consolas", 14), width=44)
        out.pack(fill="x")
        self.gen_strength = ttk.Label(tab, text="", style="Muted.TLabel")
        self.gen_strength.pack(anchor="w", pady=(6, 14))

        length = tk.IntVar(value=16)
        row = ttk.Frame(tab, style="Panel.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="Length").pack(side="left")
        len_label = ttk.Label(row, text="16", width=4)
        ttk.Scale(row, from_=8, to=64, orient="horizontal", variable=length,
                  command=lambda v: (length.set(int(float(v))), len_label.configure(text=str(length.get())),
                                     generate())).pack(side="left", fill="x", expand=True, padx=10)
        len_label.pack(side="left")

        opts = {}
        for key, label in (("upper", "Uppercase (A-Z)"), ("lower", "Lowercase (a-z)"),
                           ("digits", "Numbers (0-9)"), ("symbols", "Symbols (!@#...)"),
                           ("avoid_ambiguous", "Avoid look-alike characters (I, l, 1, O, 0)")):
            opts[key] = tk.BooleanVar(value=key != "avoid_ambiguous")
            ttk.Checkbutton(tab, text=label, variable=opts[key],
                            command=lambda: generate()).pack(anchor="w", pady=2)

        def generate():
            try:
                pw = generate_password(length.get(), **{k: v.get() for k, v in opts.items()})
            except ValueError as exc:
                self.gen_var.set("")
                self.gen_strength.configure(text=str(exc))
                return
            self.gen_var.set(pw)
            s = check_strength(pw)
            self.gen_strength.configure(text=f"Strength: {s.label} (~{s.entropy_bits:.0f} bits)")

        btns = ttk.Frame(tab, style="Panel.TFrame")
        btns.pack(fill="x", pady=(16, 0))
        ttk.Button(btns, text="Generate", style="Accent.TButton", command=generate).pack(side="left")
        ttk.Button(btns, text="Copy", command=lambda: self._copy(self.gen_var.get(), secret=True)
                   ).pack(side="left", padx=6)
        generate()
        return tab

    # ---- security check tab --------------------------------------------

    def _build_health_tab(self, parent):
        tab = ttk.Frame(parent, style="Panel.TFrame", padding=20)
        self.health_text = tk.Text(tab, bg=FIELD, fg=TEXT, relief="flat", wrap="word",
                                   font=("Segoe UI", 10), padx=12, pady=12)
        self.health_text.pack(fill="both", expand=True)
        self.health_text.tag_configure("h", font=("Segoe UI", 12, "bold"))
        self.health_text.tag_configure("bad", foreground="#f87171")
        self.health_text.tag_configure("good", foreground="#4ade80")
        return tab

    def _refresh_health(self):
        if not self.vault or self.vault.locked:
            return
        r = self.vault.health_report()
        t = self.health_text
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", f"Vault security report ({r['total']} entries)\n\n", "h")
        if not r["total"]:
            t.insert("end", "No passwords saved yet.\n")
        else:
            t.insert("end", f"Weak passwords: {len(r['weak'])}\n", "bad" if r["weak"] else "good")
            for e in r["weak"]:
                t.insert("end", f"   • {e.site} ({e.username}) - "
                                f"{check_strength(e.password).label}\n")
            t.insert("end", f"\nReused passwords: {len(r['reused'])} group(s)\n",
                     "bad" if r["reused"] else "good")
            for group in r["reused"]:
                t.insert("end", "   • Same password on: " + ", ".join(e.site for e in group) + "\n")
            if not r["weak"] and not r["reused"]:
                t.insert("end", "\nAll passwords look strong and unique. 👍\n", "good")
            else:
                t.insert("end", "\nTip: use the Generator tab to replace these with strong, "
                                "unique passwords.\n")
        t.configure(state="disabled")

    # ---- settings tab ---------------------------------------------------

    def _build_settings_tab(self, parent):
        outer = ttk.Frame(parent, style="Panel.TFrame", padding=20)
        outer.columnconfigure(0, weight=1, uniform="settings")
        outer.columnconfigure(1, weight=1, uniform="settings")
        tab = ttk.Frame(outer, style="Panel.TFrame")
        tab.grid(row=0, column=0, sticky="nsew", padx=(0, 20))
        ttk.Label(tab, text="Change master password", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Current master password").pack(anchor="w", pady=(10, 2))
        old = PasswordField(tab)
        old.pack(anchor="w", fill="x")
        ttk.Label(tab, text="New master password").pack(anchor="w", pady=(10, 2))
        new = PasswordField(tab, show_strength=True)
        new.pack(anchor="w", fill="x")
        ttk.Label(tab, text="Confirm new master password").pack(anchor="w", pady=(10, 2))
        conf = PasswordField(tab)
        conf.pack(anchor="w", fill="x")
        msg = ttk.Label(tab, text="", style="Error.TLabel")
        msg.pack(anchor="w", pady=6)

        def change():
            if new.get() != conf.get():
                msg.configure(text="New passwords do not match", style="Error.TLabel")
                return
            if check_strength(new.get()).score < 2:
                msg.configure(text="New master password is too weak", style="Error.TLabel")
                return
            try:
                self.vault.change_master_password(old.get(), new.get())
            except VaultError as exc:
                msg.configure(text=str(exc), style="Error.TLabel")
                return
            for f in (old, new, conf):
                f.set("")
            msg.configure(text="Master password changed. Vault re-encrypted.", style="TLabel")

        ttk.Button(tab, text="Change master password", style="Accent.TButton",
                   command=change).pack(anchor="w")

        backup = ttk.Frame(outer, style="Panel.TFrame")
        backup.grid(row=0, column=1, sticky="nsew")
        ttk.Label(backup, text="Encrypted backup", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(backup, text=("Export all entries to a file protected by its own password, "
                                "for example to move them to another computer. Importing "
                                "adds a backup's entries to this vault and skips any that "
                                "are already in it."),
                  style="Muted.TLabel", wraplength=360, justify="left").pack(anchor="w", pady=(10, 10))
        backup_btns = ttk.Frame(backup, style="Panel.TFrame")
        backup_btns.pack(anchor="w")
        ttk.Button(backup_btns, text="Export backup...", command=self.export_backup).pack(side="left")
        ttk.Button(backup_btns, text="Import backup...", command=self.import_backup).pack(
            side="left", padx=6)

        ttk.Label(outer, text=(f"\nSecurity: AES-256-GCM encryption, scrypt key derivation "
                             f"(N=2^15, r=8, p=1), auto-lock after {AUTO_LOCK_SECONDS // 60} min, "
                             f"clipboard cleared after {CLIPBOARD_CLEAR_SECONDS}s.\n"
                             f"Vault file: {VAULT_PATH}"),
                  style="Muted.TLabel", wraplength=800, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(16, 0))
        return outer

    # ---- encrypted backup -----------------------------------------------

    _BACKUP_FILETYPES = [("Shield PassVault backup", f"*{BACKUP_EXTENSION}"), ("All files", "*")]

    def export_backup(self):
        path = filedialog.asksaveasfilename(
            parent=self, title="Export encrypted backup",
            defaultextension=BACKUP_EXTENSION, filetypes=self._BACKUP_FILETYPES,
            initialfile=f"shieldpassvault-backup-{date.today().isoformat()}{BACKUP_EXTENSION}")
        if not path:
            return

        def do_export(password, confirm, err, dlg):
            if password != confirm:
                err.configure(text="Passwords do not match")
                return
            if check_strength(password).score < 2:
                err.configure(text="Backup password is too weak")
                return
            try:
                self._busy(lambda: self.vault.export_backup(path, password))
            except (VaultError, OSError) as exc:
                err.configure(text=str(exc))
                return
            dlg.destroy()
            self.set_status(f"Exported {len(self.vault.entries)} entries to {path}")
            messagebox.showinfo(APP_NAME, f"Backup saved to:\n{path}\n\n"
                                "Keep the backup password safe: without it the backup "
                                "cannot be opened.", parent=self)

        self._backup_password_dialog("Export backup", "Choose a password for this backup",
                                     confirm=True, on_ok=do_export)

    def import_backup(self):
        path = filedialog.askopenfilename(parent=self, title="Import encrypted backup",
                                          filetypes=self._BACKUP_FILETYPES)
        if not path:
            return

        def do_import(password, _confirm, err, dlg):
            try:
                entries = self._busy(lambda: read_backup(path, password))
                added, skipped = self.vault.import_entries(entries)
            except WrongPasswordError:
                err.configure(text="Wrong backup password, or the file was modified.")
                return
            except (VaultError, OSError) as exc:
                err.configure(text=str(exc))
                return
            dlg.destroy()
            self.refresh_list()
            self._refresh_health()
            msg = f"Imported {added} entr{'y' if added == 1 else 'ies'}"
            if skipped:
                msg += f", skipped {skipped} already in the vault"
            self.set_status(msg)
            messagebox.showinfo(APP_NAME, msg + ".", parent=self)

        self._backup_password_dialog("Import backup", "Password of this backup",
                                     confirm=False, on_ok=do_import)

    def _backup_password_dialog(self, title, prompt, confirm, on_ok):
        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.configure(bg=PANEL)
        dlg.transient(self)
        dlg.resizable(False, False)
        body = ttk.Frame(dlg, style="Panel.TFrame", padding=20)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=prompt).pack(anchor="w", pady=(0, 2))
        pw = PasswordField(body, show_strength=confirm)
        pw.pack(anchor="w", fill="x")
        conf = None
        if confirm:
            ttk.Label(body, text="Confirm password").pack(anchor="w", pady=(10, 2))
            conf = PasswordField(body)
            conf.pack(anchor="w", fill="x")
        err = ttk.Label(body, text="", style="Error.TLabel", wraplength=340)
        err.pack(anchor="w", pady=6)

        def ok(_event=None):
            err.configure(text="")
            on_ok(pw.get(), conf.get() if conf else None, err, dlg)

        btns = ttk.Frame(body, style="Panel.TFrame")
        btns.pack(anchor="e")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="right")
        ttk.Button(btns, text="OK", style="Accent.TButton", command=ok).pack(side="right", padx=6)
        dlg.bind("<Return>", ok)
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        dlg.grab_set()
        pw.focus()

    def _busy(self, func):
        """Run a slow call (scrypt) with a busy cursor."""
        self.config(cursor="watch")
        self.update_idletasks()
        try:
            return func()
        finally:
            self.config(cursor="")

    # ---- clipboard, status, locking -----------------------------------

    def _copy(self, value: str, secret: bool = False):
        if not value:
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        if secret:
            self._clipboard_value = value
            if self._clipboard_job:
                self.after_cancel(self._clipboard_job)
            self._clipboard_job = self.after(CLIPBOARD_CLEAR_SECONDS * 1000, self._wipe_clipboard)
            self.set_status(f"Password copied - clipboard clears in {CLIPBOARD_CLEAR_SECONDS}s")
        else:
            self.set_status("Copied")

    def _wipe_clipboard(self):
        self._clipboard_job = None
        try:
            # Only wipe if the clipboard still holds what we put there.
            if self.clipboard_get() == self._clipboard_value:
                self.clipboard_clear()
                self.clipboard_append("")
        except tk.TclError:
            pass
        self._clipboard_value = None
        self.set_status("Clipboard cleared")

    def set_status(self, text: str):
        if getattr(self, "status", None) and self.status.winfo_exists():
            self.status.configure(text=text)

    def _touch(self, _event=None):
        self.last_activity = time.time()

    def _auto_lock_tick(self):
        if self.vault and not self.vault.locked and \
                time.time() - self.last_activity > AUTO_LOCK_SECONDS:
            self.lock("Locked automatically after inactivity.")
        self.after(1000, self._auto_lock_tick)

    def lock(self, message: str = ""):
        for w in self.winfo_children():
            if isinstance(w, tk.Toplevel):
                w.destroy()
        if self._clipboard_job:
            self.after_cancel(self._clipboard_job)
            self._wipe_clipboard()
        if self.vault:
            self.vault.lock()
        self.vault = None
        self.status = None
        self.show_login(message)

    def _on_close(self):
        if self._clipboard_job:
            self._wipe_clipboard()
        if self.vault:
            self.vault.lock()
        self.destroy()


def main():
    try:
        app = ShieldPassVaultApp()
    except tk.TclError as exc:
        print(f"Could not start the GUI: {exc}", file=sys.stderr)
        sys.exit(1)
    app.mainloop()


if __name__ == "__main__":
    main()
