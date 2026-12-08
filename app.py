"""
Shield PassVault - desktop password manager (Tkinter GUI).

Run:  python app.py
"""

from __future__ import annotations

import os
import sys
import time
import tkinter as tk
import webbrowser
import zlib
from datetime import date
from tkinter import ttk, messagebox, filedialog
from tkinter import font as tkfont
from urllib.parse import urlparse

from vault_core import (Vault, VaultError, WrongPasswordError, LoginGuard,
                        generate_password, check_strength, read_backup,
                        parse_totp, totp_code, seconds_remaining,
                        MIN_MASTER_LENGTH, BACKUP_EXTENSION)

APP_NAME = "Shield PassVault"
APP_VERSION = "1.0.0"
DATA_DIR = os.environ.get("SHIELD_VAULT_DIR",
                          os.path.join(os.path.expanduser("~"), ".shield_passvault"))
VAULT_PATH = os.path.join(DATA_DIR, "vault.json")
GUARD_PATH = os.path.join(DATA_DIR, "login_guard.json")
ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")

AUTO_LOCK_SECONDS = 5 * 60      # lock after 5 minutes without activity
CLIPBOARD_CLEAR_SECONDS = 20    # wipe copied passwords from clipboard

# Colours: light theme with a blue primary colour.
PRIMARY = "#175DDC"
PRIMARY_DARK = "#1252A3"
PRIMARY_LIGHT = "#DBE5F6"
BG = "#F3F6F9"
CARD = "#FFFFFF"
BORDER = "#CED4DC"
DIVIDER = "#E6EAEF"
HOVER = "#F0F4FA"
TEXT = "#1B2029"
MUTED = "#5A6D91"
DANGER = "#C83522"
DANGER_LIGHT = "#FBEAEA"
SUCCESS = "#017E45"
SUCCESS_LIGHT = "#E3F4EB"
WARNING = "#8B6609"
WARNING_LIGHT = "#FDF5E0"
STRENGTH_COLOURS = [DANGER, "#D35400", "#B08800", SUCCESS, "#015F35"]
AVATAR_COLOURS = ["#175DDC", "#7A2ED6", "#C2185B", "#017E45", "#B35900", "#00838F", "#5A6D91"]

# Fonts are picked at startup from what is installed (see _pick_fonts).
UI_FONT = "TkDefaultFont"
MONO_FONT = "TkFixedFont"


def font(size=10, weight="normal"):
    return (UI_FONT, size, weight)


def mono(size=11):
    return (MONO_FONT, size)


def _pick_fonts(root):
    global UI_FONT, MONO_FONT
    families = set(tkfont.families(root))
    for name in ("Segoe UI", "Inter", "SF Pro Text", "Helvetica Neue", "Ubuntu",
                 "Cantarell", "Noto Sans", "DejaVu Sans"):
        if name in families:
            UI_FONT = name
            break
    for name in ("Consolas", "JetBrains Mono", "SF Mono", "Menlo", "Ubuntu Mono",
                 "DejaVu Sans Mono", "Courier New"):
        if name in families:
            MONO_FONT = name
            break


def display_path(path: str) -> str:
    """Show paths inside the home folder as ~/..."""
    home = os.path.expanduser("~")
    if path == home or path.startswith(home + os.sep):
        return "~" + path[len(home):]
    return path


def format_time(ts: float) -> str:
    return time.strftime("%b %d, %Y %H:%M", time.localtime(ts))


def safe_web_url(url: str) -> str | None:
    """Return an http(s) URL to open in the browser, or None for anything else
    (so a stored 'file://' or 'javascript:' URL can never be launched)."""
    url = url.strip()
    if not url:
        return None
    if "://" not in url:
        url = "https://" + url
    parts = urlparse(url)
    try:
        parts.port  # raises ValueError for things like "javascript:alert(1)"
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return url


def draw_shield(canvas, x, y, size, fill, hole):
    """Draw the app's shield-with-keyhole logo with its top-left corner at x, y."""
    pts = [(0.5, 0.0), (0.95, 0.16), (0.93, 0.52), (0.5, 1.0), (0.07, 0.52), (0.05, 0.16)]
    canvas.create_polygon([c for px, py in pts for c in (x + px * size, y + py * size)],
                          fill=fill, outline=fill, smooth=True, splinesteps=24)
    r = size * 0.11
    cx, cy = x + size * 0.5, y + size * 0.4
    canvas.create_oval(cx - r, cy - r, cx + r, cy + r, fill=hole, outline=hole)
    canvas.create_polygon(cx - r * 0.55, cy, cx + r * 0.55, cy, cx + r * 0.9, cy + size * 0.27,
                          cx - r * 0.9, cy + size * 0.27, fill=hole, outline=hole)


def card(parent, padding=20):
    """A white panel with a thin border."""
    return tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER,
                    highlightcolor=BORDER, padx=padding, pady=padding)


def auto_wrap(label, margin=0):
    """Make a label's text wrap to the width it is given."""
    label.bind("<Configure>", lambda e: label.configure(wraplength=max(e.width - margin, 50)))
    return label


# --------------------------------------------------------------------------
# Small reusable widgets
# --------------------------------------------------------------------------

class PasswordField(ttk.Frame):
    """Password entry with a show/hide toggle and optional strength meter."""

    def __init__(self, master, show_strength=False, width=32):
        super().__init__(master, style="Card.TFrame")
        self.var = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.var, show="•", width=width)
        self.entry.grid(row=0, column=0, sticky="ew")
        self._visible = False
        self.toggle = ttk.Button(self, text="Show", width=6, style="Small.TButton",
                                 command=self._toggle)
        self.toggle.grid(row=0, column=1, padx=(6, 0), sticky="ns")
        self.columnconfigure(0, weight=1)

        self.meter = None
        if show_strength:
            self.meter = tk.Canvas(self, height=5, bg=DIVIDER, highlightthickness=0)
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
            self.meter.create_rectangle(0, 0, fill, 5, fill=STRENGTH_COLOURS[s.score], width=0)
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


class ScrollFrame(tk.Frame):
    """A vertically scrollable frame; put children in `.inner`."""

    def __init__(self, master, bg=CARD):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, takefocus=1)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self._set_bar)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner.bind("<Configure>", lambda _e: self.canvas.configure(
            scrollregion=(0, 0, self.inner.winfo_reqwidth(), self.inner.winfo_reqheight())))
        self.canvas.bind("<Configure>",
                         lambda e: self.canvas.itemconfigure(self._win, width=e.width))
        self.bind_wheel(self.canvas)

    def _set_bar(self, first, last):
        """Only show the scrollbar when there is something to scroll."""
        if float(first) <= 0 and float(last) >= 1:
            self.bar.pack_forget()
        elif not self.bar.winfo_ismapped():
            self.bar.pack(side="right", fill="y", before=self.canvas)
        self.bar.set(first, last)

    def bind_wheel(self, widget):
        widget.bind("<MouseWheel>", self._wheel, add="+")
        widget.bind("<Button-4>", self._wheel, add="+")
        widget.bind("<Button-5>", self._wheel, add="+")
        for child in widget.winfo_children():
            self.bind_wheel(child)

    def _wheel(self, event):
        if self.inner.winfo_reqheight() <= self.canvas.winfo_height():
            return
        up = event.num == 4 or getattr(event, "delta", 0) > 0
        self.canvas.yview_scroll(-1 if up else 1, "units")

    def scroll_to_top(self):
        self.canvas.yview_moveto(0)

    def see(self, widget):
        """Scroll so that a child of `.inner` is visible."""
        self.update_idletasks()
        total = max(self.inner.winfo_reqheight(), 1)
        top, height = widget.winfo_y(), widget.winfo_height()
        view_top = self.canvas.canvasy(0)
        view_h = self.canvas.winfo_height()
        if top < view_top:
            self.canvas.yview_moveto(top / total)
        elif top + height > view_top + view_h:
            self.canvas.yview_moveto((top + height - view_h) / total)


def avatar(parent, text, bg, size=34):
    c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0)
    letter = (text.strip()[:1] or "?").upper()
    colour = AVATAR_COLOURS[zlib.crc32(text.lower().encode()) % len(AVATAR_COLOURS)]
    c.create_oval(1, 1, size - 1, size - 1, fill=colour, outline=colour)
    c.create_text(size / 2, size / 2, text=letter, fill="white", font=font(int(size * 0.4), "bold"))
    return c


def chip(parent, text, fg, bg):
    return tk.Label(parent, text=text, fg=fg, bg=bg, font=font(8, "bold"), padx=8, pady=2)


# --------------------------------------------------------------------------
# Main application
# --------------------------------------------------------------------------

FILTERS = (("all", "All items"), ("favorites", "Favorites"), ("totp", "Authenticator"),
           ("weak", "Weak passwords"), ("reused", "Reused passwords"))

TOTP_WARN_SECONDS = 5  # countdown turns red for the last few seconds


def group_code(code: str) -> str:
    """Show a code in two halves: 123 456 or 1234 5678."""
    half = len(code) // 2
    return f"{code[:half]} {code[half:]}"


class ShieldPassVaultApp(tk.Tk):
    def __init__(self):
        super().__init__(className="ShieldPassVault")
        _pick_fonts(self)
        self.title(APP_NAME)
        self._images = self._load_images()
        if "logo_256" in self._images:
            self.iconphoto(True, self._images["logo_256"], self._images["logo_64"])
        self.geometry("1100x680")
        self.minsize(960, 600)
        self.configure(bg=BG)
        self._setup_style()

        self.vault: Vault | None = None
        os.makedirs(DATA_DIR, exist_ok=True)
        self.guard = LoginGuard(GUARD_PATH)
        self.last_activity = time.time()
        self._clipboard_job = None
        self._clipboard_value = None
        self._toast = None
        self._toast_job = None
        self.page = None
        self.filter = "all"
        self.selected_id: str | None = None
        self._password_visible = False
        self._totp_job = None
        self._totp_view = None

        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(event, self._touch, add="+")
        self.bind("<Control-f>", lambda _e: self._shortcut(self._focus_search))
        self.bind("<Control-n>", lambda _e: self._shortcut(self.open_entry_dialog))
        self.bind("<Control-l>", lambda _e: self._shortcut(self.lock))
        self.bind("<Up>", lambda e: self._move_selection(-1, e))
        self.bind("<Down>", lambda e: self._move_selection(1, e))
        self.bind("<Delete>", self._delete_key)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(1000, self._auto_lock_tick)

        self.container = tk.Frame(self, bg=BG)
        self.container.pack(fill="both", expand=True)
        self.show_login()

    # ---- styling --------------------------------------------------------

    def _setup_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=CARD, foreground=TEXT, fieldbackground=CARD,
                     font=font(10), bordercolor=BORDER, focuscolor=PRIMARY)
        st.configure("Bg.TFrame", background=BG)
        st.configure("Card.TFrame", background=CARD)
        st.configure("TLabel", background=CARD, foreground=TEXT)
        st.configure("Bg.TLabel", background=BG, foreground=TEXT)
        st.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=font(9))
        st.configure("MutedBg.TLabel", background=BG, foreground=MUTED, font=font(9))
        st.configure("H1.TLabel", background=BG, foreground=TEXT, font=font(18, "bold"))
        st.configure("CardTitle.TLabel", background=CARD, foreground=TEXT, font=font(13, "bold"))
        st.configure("Caption.TLabel", background=CARD, foreground=MUTED, font=font(9, "bold"))
        st.configure("Value.TLabel", background=CARD, foreground=TEXT, font=font(11))
        st.configure("Mono.TLabel", background=CARD, foreground=TEXT, font=mono(12))
        st.configure("Error.TLabel", background=CARD, foreground=DANGER)
        st.configure("Success.TLabel", background=CARD, foreground=SUCCESS)

        st.configure("TEntry", fieldbackground=CARD, foreground=TEXT, insertcolor=TEXT,
                     bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD, padding=7)
        st.map("TEntry", bordercolor=[("focus", PRIMARY)], lightcolor=[("focus", PRIMARY)])

        # Secondary (default) button: white with a blue label and grey border.
        st.configure("TButton", background=CARD, foreground=PRIMARY, bordercolor=BORDER,
                     lightcolor=CARD, darkcolor=CARD, padding=(14, 7), font=font(10, "bold"),
                     focuscolor=CARD)
        st.map("TButton", background=[("active", HOVER), ("disabled", BG)],
               foreground=[("disabled", MUTED)],
               lightcolor=[("active", HOVER)], darkcolor=[("active", HOVER)])
        st.configure("Small.TButton", padding=(8, 4), font=font(9, "bold"))
        st.configure("Primary.TButton", background=PRIMARY, foreground="white",
                     bordercolor=PRIMARY, lightcolor=PRIMARY, darkcolor=PRIMARY, focuscolor=PRIMARY)
        st.map("Primary.TButton",
               background=[("active", PRIMARY_DARK)], bordercolor=[("active", PRIMARY_DARK)],
               lightcolor=[("active", PRIMARY_DARK)], darkcolor=[("active", PRIMARY_DARK)])
        st.configure("Danger.TButton", background=CARD, foreground=DANGER, bordercolor=BORDER)
        st.map("Danger.TButton", background=[("active", DANGER_LIGHT)],
               lightcolor=[("active", DANGER_LIGHT)], darkcolor=[("active", DANGER_LIGHT)])
        st.configure("Header.TButton", background=PRIMARY_DARK, foreground="white",
                     bordercolor=PRIMARY_DARK, lightcolor=PRIMARY_DARK, darkcolor=PRIMARY_DARK,
                     focuscolor=PRIMARY_DARK, padding=(16, 4), font=font(9, "bold"))
        st.map("Header.TButton", background=[("active", "#0E3F80")],
               lightcolor=[("active", "#0E3F80")], darkcolor=[("active", "#0E3F80")])

        st.configure("TCheckbutton", background=CARD, foreground=TEXT, focuscolor=CARD)
        st.map("TCheckbutton", background=[("active", CARD)])
        self._check_off, self._check_on = self._checkbox_images()
        st.element_create("Box.indicator", "image", self._check_off,
                          ("selected", self._check_on), width=26, sticky="w")
        st.layout("TCheckbutton", [("Checkbutton.padding", {"sticky": "nswe", "children": [
            ("Box.indicator", {"side": "left", "sticky": ""}),
            ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
                ("Checkbutton.label", {"sticky": "nswe"})]})]})])
        st.configure("Horizontal.TScale", background=PRIMARY, troughcolor=DIVIDER,
                     bordercolor=BORDER, lightcolor=PRIMARY, darkcolor=PRIMARY)
        st.configure("Vertical.TScrollbar", background=DIVIDER, troughcolor=CARD,
                     bordercolor=CARD, arrowcolor=MUTED, lightcolor=DIVIDER, darkcolor=DIVIDER)

    def _checkbox_images(self, size=16):
        """Draw an unchecked box and a blue checked box as images."""
        off = tk.PhotoImage(width=size, height=size)
        on = tk.PhotoImage(width=size, height=size)
        last = size - 1
        for y in range(size):
            for x in range(size):
                if (x in (0, last)) and (y in (0, last)):
                    continue  # rounded corners stay transparent
                edge = x in (0, last) or y in (0, last)
                off.put(BORDER if edge else CARD, (x, y))
                on.put(PRIMARY, (x, y))
        # Tick: short stroke down to (6, 11), long stroke up to (12, 4).
        tick = [(3 + i, 8 + i) for i in range(4)] + [(6 + i, 11 - i * 7 // 6) for i in range(7)]
        for x, y in tick:
            for dx, dy in ((0, 0), (0, -1), (1, 0)):
                on.put("white", (x + dx, y + dy))
        return off, on

    def _load_images(self):
        """Load the logo PNGs from assets/. Missing files fall back to a drawn shield."""
        images = {}
        for name in ("logo_256", "logo_64", "logo_white_32", "logo_faded_48"):
            try:
                images[name] = tk.PhotoImage(file=os.path.join(ASSETS_DIR, f"{name}.png"))
            except tk.TclError:
                pass
        return images

    def _logo(self, parent, name, bg, size, fill, hole):
        """The logo as a label, or a drawn shield if its image could not be loaded."""
        if name in self._images:
            return tk.Label(parent, image=self._images[name], bg=bg, bd=0)
        c = tk.Canvas(parent, width=size + 2, height=size + 6, bg=bg, highlightthickness=0)
        draw_shield(c, 1, 1, size, fill, hole)
        return c

    def _clear(self):
        self._hide_toast()
        for w in self.container.winfo_children():
            w.destroy()

    # ---- login / setup screen ------------------------------------------

    def show_login(self, message: str = ""):
        self._clear()
        self.page = None
        first_run = not Vault.exists(VAULT_PATH)

        wrap = tk.Frame(self.container, bg=BG)
        wrap.place(relx=0.5, rely=0.47, anchor="center")

        self._logo(wrap, "logo_64", BG, 54, PRIMARY, BG).pack()
        ttk.Label(wrap, text=APP_NAME, style="H1.TLabel").pack(pady=(10, 2))
        sub = ("Create a master password to set up your vault." if first_run
               else "Your vault is locked. Verify your master password to continue.")
        ttk.Label(wrap, text=sub, style="MutedBg.TLabel").pack(pady=(0, 18))

        box = card(wrap, padding=28)
        box.pack()
        ttk.Label(box, text="Master password", style="Caption.TLabel").pack(anchor="w")
        pw = PasswordField(box, show_strength=first_run, width=36)
        pw.pack(fill="x", pady=(4, 12))

        confirm = None
        if first_run:
            ttk.Label(box, text="Confirm master password", style="Caption.TLabel").pack(anchor="w")
            confirm = PasswordField(box, width=36)
            confirm.pack(fill="x", pady=(4, 8))
            ttk.Label(box, text="There is no way to recover this password if you forget it.",
                      style="Muted.TLabel").pack(anchor="w")

        error = ttk.Label(box, text=message, style="Error.TLabel", wraplength=360)
        error.pack(anchor="w", pady=(6, 8))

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
                    self.vault = self._busy(lambda: Vault.open(VAULT_PATH, password))
            except WrongPasswordError:
                self.guard.record_failure()
                wait = self.guard.seconds_left()
                msg = "Invalid master password."
                if wait:
                    msg += f" Locked for {wait}s."
                error.configure(text=msg)
                pw.set("")
                return
            except VaultError as exc:
                error.configure(text=str(exc))
                return
            self.guard.record_success()
            self.show_main()

        ttk.Button(box, text="Create vault" if first_run else "Unlock",
                   style="Primary.TButton", command=submit).pack(fill="x")
        ttk.Label(wrap, text=f"Vault file: {display_path(VAULT_PATH)}", style="MutedBg.TLabel").pack(pady=(14, 0))
        pw.entry.bind("<Return>", submit)
        if confirm:
            confirm.entry.bind("<Return>", submit)
        pw.focus()

    # ---- main screen ---------------------------------------------------

    def show_main(self):
        self._clear()
        self.filter = "all"
        self.selected_id = None

        header = tk.Frame(self.container, bg=PRIMARY, height=56)
        header.pack(fill="x")
        header.pack_propagate(False)
        self._logo(header, "logo_white_32", PRIMARY, 28, "white", PRIMARY).pack(
            side="left", padx=(20, 8))
        tk.Label(header, text=APP_NAME, bg=PRIMARY, fg="white",
                 font=font(13, "bold")).pack(side="left", padx=(0, 28))

        self.nav = {}
        for key, label in (("vault", "Vault"), ("generator", "Generator"),
                           ("reports", "Reports"), ("settings", "Settings")):
            item = tk.Label(header, text=label, bg=PRIMARY, fg="white", font=font(10, "bold"),
                            padx=16, cursor="hand2")
            item.pack(side="left", fill="y")
            item.bind("<Button-1>", lambda _e, k=key: self.show_page(k))
            item.bind("<Enter>", lambda _e, w=item, k=key: w.configure(
                bg=PRIMARY_DARK) if self.page != k else None)
            item.bind("<Leave>", lambda _e, w=item, k=key: w.configure(
                bg=PRIMARY) if self.page != k else None)
            self.nav[key] = item

        ttk.Button(header, text="Lock", style="Header.TButton",
                   command=self.lock).pack(side="right", padx=20)

        self.body = tk.Frame(self.container, bg=BG)
        self.body.pack(fill="both", expand=True)
        self.pages = {
            "vault": self._build_vault_page(self.body),
            "generator": self._build_generator_page(self.body),
            "reports": self._build_reports_page(self.body),
            "settings": self._build_settings_page(self.body),
        }
        self.show_page("vault")

    def show_page(self, key):
        for name, frame in self.pages.items():
            frame.pack_forget()
            self.nav[name].configure(bg=PRIMARY)
        self.pages[key].pack(fill="both", expand=True)
        self.nav[key].configure(bg=PRIMARY_DARK)
        self.page = key
        if key != "vault":
            self._cancel_totp()
        if key == "vault":
            self.refresh_list()
        elif key == "reports":
            self._refresh_reports()

    # ---- vault page -----------------------------------------------------

    def _build_vault_page(self, parent):
        page = tk.Frame(parent, bg=BG, padx=20, pady=20)
        page.columnconfigure(1, weight=1)
        page.rowconfigure(0, weight=1)

        # Left: filters
        side = card(page, padding=0)
        side.grid(row=0, column=0, sticky="nsw", padx=(0, 16))
        tk.Label(side, text="FILTERS", bg=CARD, fg=MUTED, font=font(8, "bold"),
                 anchor="w", padx=16, pady=12).pack(fill="x")
        self.filter_rows = {}
        for key, label in FILTERS:
            row = tk.Frame(side, bg=CARD, cursor="hand2", width=200, height=36)
            row.pack(fill="x")
            row.pack_propagate(False)
            name = tk.Label(row, text=label, bg=CARD, fg=TEXT, font=font(10), anchor="w", padx=16)
            name.pack(side="left", fill="y")
            count = tk.Label(row, text="0", bg=CARD, fg=MUTED, font=font(9), padx=16)
            count.pack(side="right", fill="y")
            for w in (row, name, count):
                w.bind("<Button-1>", lambda _e, k=key: self.set_filter(k))
            self.filter_rows[key] = (row, name, count)

        # Middle: search + list
        middle = card(page, padding=0)
        middle.grid(row=0, column=1, sticky="nsew")
        bar = tk.Frame(middle, bg=CARD, padx=14, pady=12)
        bar.pack(fill="x")
        self.list_title = tk.Label(bar, text="All items", bg=CARD, fg=TEXT, font=font(13, "bold"))
        self.list_title.pack(side="left")
        ttk.Button(bar, text="+ New item", style="Primary.TButton",
                   command=lambda: self.open_entry_dialog()).pack(side="right")
        search_row = tk.Frame(middle, bg=CARD, padx=14)
        search_row.pack(fill="x", pady=(0, 10))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_list())
        self.search_entry = ttk.Entry(search_row, textvariable=self.search_var)
        self.search_entry.pack(fill="x")
        self._placeholder(self.search_entry, self.search_var, "Search vault  (Ctrl+F)")
        tk.Frame(middle, bg=DIVIDER, height=1).pack(fill="x")
        self.list = ScrollFrame(middle)
        self.list.pack(fill="both", expand=True)
        self.row_widgets = {}

        # Right: item details
        self.detail = card(page, padding=22)
        self.detail.grid(row=0, column=2, sticky="nse", padx=(16, 0))
        self.detail.configure(width=360)
        self.detail.grid_propagate(False)
        self.detail.pack_propagate(False)
        return page

    def _placeholder(self, entry, var, text):
        """Grey hint text shown in an empty entry that does not have focus."""
        hint = tk.Label(entry, text=text, bg=CARD, fg=MUTED, font=font(10), cursor="xterm")

        def update(*_):
            try:
                focused = self.focus_get() is entry
            except (KeyError, tk.TclError):
                focused = False
            if var.get() or focused:
                hint.place_forget()
            else:
                hint.place(x=8, rely=0.5, anchor="w")
        hint.bind("<Button-1>", lambda _e: entry.focus_set())
        entry.bind("<FocusIn>", update, add="+")
        entry.bind("<FocusOut>", update, add="+")
        var.trace_add("write", update)
        self.after_idle(update)

    def set_filter(self, key):
        self.filter = key
        self.selected_id = None
        self.list.scroll_to_top()
        self.refresh_list()

    def _filtered_entries(self):
        report = self.vault.health_report()
        weak = {e.id for e in report["weak"]}
        reused = {e.id for group in report["reused"] for e in group}
        counts = {"all": len(self.vault.entries),
                  "favorites": sum(e.favorite for e in self.vault.entries),
                  "totp": sum(bool(e.totp) for e in self.vault.entries),
                  "weak": len(weak), "reused": len(reused)}
        keep = {"all": lambda e: True, "favorites": lambda e: e.favorite,
                "totp": lambda e: bool(e.totp),
                "weak": lambda e: e.id in weak, "reused": lambda e: e.id in reused}[self.filter]
        return [e for e in self.vault.search(self.search_var.get()) if keep(e)], counts

    def refresh_list(self):
        if not self.vault or self.vault.locked or self.page not in (None, "vault"):
            return
        entries, counts = self._filtered_entries()

        for key, (row, name, count) in self.filter_rows.items():
            active = key == self.filter
            bg = PRIMARY_LIGHT if active else CARD
            for w in (row, name, count):
                w.configure(bg=bg)
            name.configure(fg=PRIMARY if active else TEXT,
                           font=font(10, "bold" if active else "normal"))
            count.configure(text=str(counts[key]))
        self.list_title.configure(text=dict(FILTERS)[self.filter])

        if self.selected_id not in {e.id for e in entries}:
            self.selected_id = None
        for w in self.list.inner.winfo_children():
            w.destroy()
        self.row_widgets = {}
        if not entries:
            msg = ("There are no items to list." if not self.search_var.get()
                   else "No items match your search.")
            tk.Label(self.list.inner, text=msg, bg=CARD, fg=MUTED, font=font(10),
                     pady=40).pack(fill="x")
        for e in entries:
            self._build_row(e)
        self.list.bind_wheel(self.list.inner)
        self._render_detail()

    def _build_row(self, e):
        selected = e.id == self.selected_id
        bg = PRIMARY_LIGHT if selected else CARD
        row = tk.Frame(self.list.inner, bg=bg, padx=14, pady=9, cursor="hand2")
        row.pack(fill="x")
        avatar(row, e.site, bg).pack(side="left", padx=(0, 12))
        text = tk.Frame(row, bg=bg)
        text.pack(side="left", fill="x", expand=True)
        title = tk.Label(text, text=e.site, bg=bg, fg=PRIMARY if selected else TEXT,
                         font=font(10, "bold"), anchor="w")
        title.pack(fill="x")
        sub = tk.Label(text, text=e.username or "—", bg=bg, fg=MUTED, font=font(9), anchor="w")
        sub.pack(fill="x")
        parts = [row, text, title, sub]
        if e.favorite:
            star = tk.Label(row, text="★", bg=bg, fg="#E0A800", font=font(12))
            star.pack(side="right")
            parts.append(star)
        badge = None
        if e.totp:
            # Solid blue so it reads on white, hover and selected rows alike.
            badge = chip(row, "2FA", "white", PRIMARY)
            badge.pack(side="right", padx=(0, 8))
        tk.Frame(self.list.inner, bg=DIVIDER, height=1).pack(fill="x")

        def paint(colour):
            for w in parts:
                w.configure(bg=colour)
            for w in row.winfo_children():
                if isinstance(w, tk.Canvas):
                    w.configure(bg=colour)
        for w in parts + ([badge] if badge else []):
            w.bind("<Button-1>", lambda _e, i=e.id: self.select(i))
            w.bind("<Double-1>", lambda _e, i=e.id: self.open_entry_dialog(self.vault.get(i)))
            w.bind("<Enter>", lambda _e, i=e.id: paint(HOVER) if i != self.selected_id else None)
            w.bind("<Leave>", lambda _e, i=e.id: paint(CARD) if i != self.selected_id else None)
        self.row_widgets[e.id] = (row, paint, title)

    def select(self, entry_id):
        old = self.selected_id
        self.selected_id = entry_id
        self._password_visible = False
        if old in self.row_widgets:
            row, paint, title = self.row_widgets[old]
            paint(CARD)
            title.configure(fg=TEXT)
        if entry_id in self.row_widgets:
            row, paint, title = self.row_widgets[entry_id]
            paint(PRIMARY_LIGHT)
            title.configure(fg=PRIMARY)
            self.list.see(row)
        self.list.canvas.focus_set()
        self._render_detail()

    def _move_selection(self, step, event):
        if self.page != "vault" or not self.row_widgets or isinstance(event.widget, tk.Text):
            return
        ids = list(self.row_widgets)
        if self.selected_id in ids:
            i = max(0, min(len(ids) - 1, ids.index(self.selected_id) + step))
        else:
            i = 0
        self.select(ids[i])
        return "break"

    def _delete_key(self, event):
        if self.page == "vault" and self.selected_id and \
                not isinstance(event.widget, (ttk.Entry, tk.Entry, tk.Text)):
            self.delete_selected()

    def _render_detail(self):
        self._cancel_totp()
        d = self.detail
        for w in d.winfo_children():
            w.destroy()
        e = self.vault.get(self.selected_id) if self.selected_id else None
        if e is None:
            empty = tk.Frame(d, bg=CARD)
            empty.place(relx=0.5, rely=0.45, anchor="center")
            self._logo(empty, "logo_faded_48", CARD, 44, PRIMARY_LIGHT, CARD).pack()
            ttk.Label(empty, text="Select an item to view it", style="Muted.TLabel").pack(pady=8)
            return

        footer = tk.Frame(d, bg=CARD)
        footer.pack(side="bottom", fill="x")
        ttk.Label(footer, text=f"Updated: {format_time(e.updated)}\n"
                               f"Created: {format_time(e.created)}",
                  style="Muted.TLabel", justify="left").pack(anchor="w", pady=(0, 12))
        btns = tk.Frame(footer, bg=CARD)
        btns.pack(fill="x")
        ttk.Button(btns, text="Edit", style="Primary.TButton",
                   command=self.edit_selected).pack(side="left")
        ttk.Button(btns, text="Delete", style="Danger.TButton",
                   command=self.delete_selected).pack(side="right")

        # Everything above the buttons scrolls if it is taller than the panel.
        scroll = ScrollFrame(d)
        scroll.pack(fill="both", expand=True, pady=(0, 12))
        body = scroll.inner

        top = tk.Frame(body, bg=CARD)
        top.pack(fill="x")
        avatar(top, e.site, CARD, size=44).pack(side="left", padx=(0, 12))
        head = tk.Frame(top, bg=CARD)
        head.pack(side="left", fill="x", expand=True)
        ttk.Label(head, text=e.site, style="CardTitle.TLabel", wraplength=230).pack(anchor="w")
        ttk.Label(head, text="Login", style="Muted.TLabel").pack(anchor="w")
        star = tk.Label(top, text="★" if e.favorite else "☆", bg=CARD, cursor="hand2",
                        fg="#E0A800" if e.favorite else MUTED, font=font(18))
        star.pack(side="right")
        star.bind("<Button-1>", lambda _e: self.toggle_favorite())

        tk.Frame(body, bg=DIVIDER, height=1).pack(fill="x", pady=16)

        def field(caption, value, buttons=(), style="Value.TLabel"):
            box = tk.Frame(body, bg=CARD)
            box.pack(fill="x", pady=(0, 14))
            head = tk.Frame(box, bg=CARD)
            head.pack(fill="x")
            ttk.Label(head, text=caption, style="Caption.TLabel").pack(side="left", anchor="s")
            for text, cmd in reversed(buttons):
                ttk.Button(head, text=text, style="Small.TButton",
                           command=cmd).pack(side="right", padx=(4, 0))
            ttk.Label(box, text=value, style=style, wraplength=300,
                      justify="left").pack(anchor="w", pady=(4, 0))
            return box

        if e.username:
            field("USERNAME", e.username, [("Copy", self.copy_username)])
        shown = e.password if self._password_visible else "•" * min(len(e.password), 16)
        pw_box = field("PASSWORD", shown,
                       [("Hide" if self._password_visible else "Show", self._toggle_password),
                        ("Copy", self.copy_password)], style="Mono.TLabel")
        chips = tk.Frame(pw_box, bg=CARD)
        chips.pack(anchor="w", pady=(6, 0))
        s = check_strength(e.password)
        light = [DANGER_LIGHT, DANGER_LIGHT, WARNING_LIGHT, SUCCESS_LIGHT, SUCCESS_LIGHT][s.score]
        chip(chips, s.label, STRENGTH_COLOURS[s.score], light).pack(side="left")
        others = [o.site for o in self.vault.entries if o.password == e.password and o.id != e.id]
        if others:
            chip(chips, f"Reused on {len(others)} other item{'s' if len(others) > 1 else ''}",
                 DANGER, DANGER_LIGHT).pack(side="left", padx=6)
        if e.totp:
            self._render_totp(body, e)
        if e.url:
            buttons = [("Copy", lambda: self._copy(e.url))]
            if safe_web_url(e.url):
                buttons.insert(0, ("Open", lambda: webbrowser.open(safe_web_url(e.url))))
            field("WEBSITE", e.url, buttons)
        if e.notes:
            field("NOTES", e.notes)
        scroll.bind_wheel(body)

    def _render_totp(self, parent, e):
        """The current authenticator code with a countdown ring, refreshed every second."""
        try:
            cfg = parse_totp(e.totp)
        except VaultError:
            cfg = None
        box = tk.Frame(parent, bg=CARD)
        box.pack(fill="x", pady=(0, 14))
        head = tk.Frame(box, bg=CARD)
        head.pack(fill="x")
        ttk.Label(head, text="AUTHENTICATOR CODE", style="Caption.TLabel").pack(side="left",
                                                                            anchor="s")
        if cfg is None:
            ttk.Label(box, text="The saved key is not valid. Edit the item to fix it.",
                      style="Error.TLabel").pack(anchor="w", pady=(4, 0))
            return
        ttk.Button(head, text="Copy code", style="Small.TButton",
                   command=lambda: self._copy(totp_code(cfg), secret=True, what="Code")
                   ).pack(side="right")
        line = tk.Frame(box, bg=CARD)
        line.pack(fill="x", pady=(4, 0))
        code = tk.Label(line, text="", bg=CARD, fg=PRIMARY, font=(MONO_FONT, 22, "bold"))
        code.pack(side="left")
        ring = tk.Canvas(line, width=34, height=34, bg=CARD, highlightthickness=0)
        ring.pack(side="left", padx=(14, 0))
        self._totp_view = (cfg, code, ring)
        self._tick_totp()

    def _tick_totp(self):
        if self._totp_job:  # never run two refresh timers at once
            self.after_cancel(self._totp_job)
        self._totp_job = None
        if not self._totp_view or not self.vault or self.vault.locked:
            return
        cfg, code, ring = self._totp_view
        if not code.winfo_exists():
            self._totp_view = None
            return
        now = time.time()
        left = seconds_remaining(cfg.period, now)
        code.configure(text=group_code(totp_code(cfg, now)))
        colour = DANGER if left <= TOTP_WARN_SECONDS else PRIMARY
        ring.delete("all")
        ring.create_oval(3, 3, 31, 31, outline=DIVIDER, width=3)
        ring.create_arc(3, 3, 31, 31, start=90, extent=-359.9 * left / cfg.period,
                        style="arc", outline=colour, width=3)
        ring.create_text(17, 17, text=str(left), fill=colour, font=font(9, "bold"))
        # Wake just after the next whole second so the code changes on time.
        self._totp_job = self.after(1000 - int(now * 1000) % 1000 + 10, self._tick_totp)

    def _cancel_totp(self):
        if self._totp_job:
            self.after_cancel(self._totp_job)
            self._totp_job = None
        self._totp_view = None

    def _toggle_password(self):
        self._password_visible = not self._password_visible
        self._render_detail()

    def _selected(self):
        if not self.selected_id:
            messagebox.showinfo(APP_NAME, "Select an item first.", parent=self)
            return None
        return self.vault.get(self.selected_id)

    def copy_password(self):
        e = self._selected()
        if e:
            self._copy(e.password, secret=True)

    def copy_username(self):
        e = self._selected()
        if e:
            self._copy(e.username)

    def toggle_favorite(self):
        e = self._selected()
        if e:
            self.vault.update(e.id, favorite=not e.favorite)
            self.refresh_list()
            self.set_status("Added to favorites" if e.favorite else "Removed from favorites")

    def edit_selected(self):
        e = self._selected()
        if e:
            self.open_entry_dialog(e)

    def delete_selected(self):
        e = self._selected()
        if e and messagebox.askyesno(APP_NAME, f"Delete the item '{e.site}'?\n"
                                     "This cannot be undone.", parent=self):
            self.vault.delete(e.id)
            self.selected_id = None
            self.refresh_list()
            self.set_status("Item deleted")

    def _focus_search(self):
        self.show_page("vault")
        self.search_entry.focus_set()

    def _shortcut(self, action):
        if self.vault and not self.vault.locked and self.page:
            action()
        return "break"

    def open_entry_dialog(self, entry=None):
        dlg = tk.Toplevel(self)
        dlg.title("Edit item" if entry else "New item")
        dlg.configure(bg=CARD)
        dlg.transient(self)
        dlg.resizable(False, False)
        body = ttk.Frame(dlg, style="Card.TFrame", padding=24)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        ttk.Label(body, text="Edit item" if entry else "New item",
                  style="CardTitle.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 12))

        fields = {}
        row = 1
        for key, label in (("site", "NAME *"), ("username", "USERNAME / EMAIL"),
                           ("url", "WEBSITE")):
            ttk.Label(body, text=label, style="Caption.TLabel").grid(row=row, column=0, sticky="w")
            var = tk.StringVar(value=getattr(entry, key) if entry else "")
            ttk.Entry(body, textvariable=var, width=46).grid(row=row + 1, column=0, sticky="ew",
                                                             pady=(2, 10))
            fields[key] = var
            row += 2

        ttk.Label(body, text="PASSWORD *", style="Caption.TLabel").grid(row=row, column=0, sticky="w")
        pw = PasswordField(body, show_strength=True)
        pw.grid(row=row + 1, column=0, sticky="ew", pady=(2, 4))
        if entry:
            pw.set(entry.password)
        ttk.Button(body, text="Generate strong password", style="Small.TButton",
                   command=lambda: pw.set(generate_password(16))).grid(row=row + 2, column=0,
                                                                         sticky="w", pady=(0, 10))
        row += 3

        ttk.Label(body, text="AUTHENTICATOR KEY (TOTP)", style="Caption.TLabel").grid(
            row=row, column=0, sticky="w")
        totp = PasswordField(body)
        totp.grid(row=row + 1, column=0, sticky="ew", pady=(2, 2))
        if entry:
            totp.set(entry.totp)
        ttk.Label(body, text="Base32 key or otpauth:// link from the site's 2FA setup. "
                             "Leave empty if the site has none.",
                  style="Muted.TLabel", wraplength=420).grid(row=row + 2, column=0, sticky="w", pady=(0, 10))
        row += 3

        ttk.Label(body, text="NOTES", style="Caption.TLabel").grid(row=row, column=0, sticky="w")
        notes = tk.Text(body, width=46, height=4, bg=CARD, fg=TEXT, insertbackground=TEXT,
                        relief="flat", highlightthickness=1, highlightbackground=BORDER,
                        highlightcolor=PRIMARY, font=font(10), padx=6, pady=6)
        notes.grid(row=row + 1, column=0, sticky="ew", pady=(2, 10))
        if entry:
            notes.insert("1.0", entry.notes)
        favorite = tk.BooleanVar(value=entry.favorite if entry else False)
        ttk.Checkbutton(body, text="Favorite", variable=favorite).grid(row=row + 2, column=0,
                                                                       sticky="w")
        err = ttk.Label(body, text="", style="Error.TLabel", wraplength=420)
        err.grid(row=row + 3, column=0, sticky="w", pady=(6, 0))

        def save():
            data = {k: v.get() for k, v in fields.items()}
            data["password"] = pw.get()
            data["notes"] = notes.get("1.0", "end-1c")
            data["favorite"] = favorite.get()
            data["totp"] = totp.get()
            if data["totp"].strip():
                try:
                    parse_totp(data["totp"])
                except VaultError as exc:
                    err.configure(text=f"Authenticator key: {exc}")
                    totp.focus()
                    return
            reused = [e.site for e in self.vault.entries
                      if e.password == data["password"] and (not entry or e.id != entry.id)]
            if reused and not messagebox.askyesno(
                    APP_NAME, "This password is already used for: " + ", ".join(reused) +
                    "\nReusing passwords is risky. Save anyway?", parent=dlg):
                return
            try:
                if entry:
                    self.vault.update(entry.id, **data)
                    saved = entry
                else:
                    saved = self.vault.add(**data)
            except VaultError as exc:
                err.configure(text=str(exc))
                return
            dlg.destroy()
            if not entry:
                # Make sure the new item is visible in the list.
                self.filter = "all"
                self.search_var.set("")
            self.selected_id = saved.id
            self.show_page("vault")
            if saved.id in self.row_widgets:
                self.list.see(self.row_widgets[saved.id][0])
            self.set_status("Item saved")

        btns = ttk.Frame(body, style="Card.TFrame")
        btns.grid(row=row + 4, column=0, sticky="ew", pady=(14, 0))
        ttk.Button(btns, text="Save", style="Primary.TButton", command=save).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="left", padx=8)
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        dlg.grab_set()
        dlg.focus_set()

    # ---- generator page -------------------------------------------------

    def _build_generator_page(self, parent):
        page = tk.Frame(parent, bg=BG, padx=20, pady=20)
        ttk.Label(page, text="Generator", style="H1.TLabel").pack(anchor="w", pady=(0, 14))
        box = card(page, padding=24)
        box.pack(fill="x")

        out_box = tk.Frame(box, bg=BG, highlightthickness=1, highlightbackground=BORDER,
                           padx=16, pady=14)
        out_box.pack(fill="x")
        self.gen_var = tk.StringVar()
        tk.Label(out_box, textvariable=self.gen_var, bg=BG, fg=TEXT, font=mono(16),
                 anchor="w").pack(side="left", fill="x", expand=True)
        ttk.Button(out_box, text="Copy", style="Primary.TButton",
                   command=lambda: self._copy(self.gen_var.get(), secret=True)).pack(side="right")
        ttk.Button(out_box, text="Regenerate",
                   command=lambda: generate()).pack(side="right", padx=8)

        meter = tk.Canvas(box, height=5, bg=DIVIDER, highlightthickness=0)
        meter.pack(fill="x", pady=(12, 0))
        self.gen_strength = ttk.Label(box, text="", style="Muted.TLabel")
        self.gen_strength.pack(anchor="w", pady=(4, 18))

        ttk.Label(box, text="OPTIONS", style="Caption.TLabel").pack(anchor="w", pady=(0, 6))
        length = tk.IntVar(value=16)
        row = ttk.Frame(box, style="Card.TFrame")
        row.pack(fill="x", pady=(0, 8))
        ttk.Label(row, text="Length").pack(side="left")
        len_label = ttk.Label(row, text="16", width=4, font=font(10, "bold"))
        ttk.Scale(row, from_=8, to=64, orient="horizontal", variable=length,
                  command=lambda v: (length.set(int(float(v))),
                                     len_label.configure(text=str(length.get())),
                                     generate())).pack(side="left", fill="x", expand=True, padx=12)
        len_label.pack(side="left")

        opts = {}
        grid = ttk.Frame(box, style="Card.TFrame")
        grid.pack(fill="x")
        for i, (key, label) in enumerate((("upper", "A-Z  uppercase"), ("lower", "a-z  lowercase"),
                                          ("digits", "0-9  numbers"), ("symbols", "!@#$%^&*  symbols"),
                                          ("avoid_ambiguous",
                                           "Avoid look-alike characters (I, l, 1, O, 0)"))):
            opts[key] = tk.BooleanVar(value=key != "avoid_ambiguous")
            ttk.Checkbutton(grid, text=label, variable=opts[key],
                            command=lambda: generate()).grid(row=i // 2, column=i % 2,
                                                             sticky="w", pady=3, padx=(0, 40))

        def generate():
            try:
                pw = generate_password(length.get(), **{k: v.get() for k, v in opts.items()})
            except ValueError as exc:
                self.gen_var.set("")
                self.gen_strength.configure(text=str(exc))
                meter.delete("all")
                return
            self.gen_var.set(pw)
            draw_meter()

        def draw_meter():
            meter.delete("all")
            pw = self.gen_var.get()
            if not pw:
                return
            s = check_strength(pw)
            meter.create_rectangle(0, 0, meter.winfo_width() * (s.score + 1) / 5, 5,
                                   fill=STRENGTH_COLOURS[s.score], width=0)
            self.gen_strength.configure(text=f"{s.label} (~{s.entropy_bits:.0f} bits)")

        meter.bind("<Configure>", lambda _e: draw_meter())
        generate()
        return page

    # ---- reports page ---------------------------------------------------

    def _build_reports_page(self, parent):
        page = tk.Frame(parent, bg=BG, padx=20, pady=20)
        ttk.Label(page, text="Reports", style="H1.TLabel").pack(anchor="w")
        ttk.Label(page, text="Find weak and reused passwords in your vault. Click a tile to see "
                             "the items.", style="MutedBg.TLabel").pack(anchor="w", pady=(2, 14))
        self.tiles = tk.Frame(page, bg=BG)
        self.tiles.pack(fill="x")
        self.report_box = card(page, padding=20)
        self.report_box.pack(fill="both", expand=True, pady=(16, 0))
        return page

    def _refresh_reports(self):
        if not self.vault or self.vault.locked:
            return
        r = self.vault.health_report()
        reused_items = sum(len(g) for g in r["reused"])
        for w in self.tiles.winfo_children():
            w.destroy()
        for i, (value, label, colour, target) in enumerate((
                (r["total"], "Total items", PRIMARY, "all"),
                (len(r["weak"]), "Weak passwords", DANGER if r["weak"] else SUCCESS, "weak"),
                (reused_items, "Reused passwords", DANGER if r["reused"] else SUCCESS, "reused"),
                (sum(e.favorite for e in self.vault.entries), "Favorites", "#B08800",
                 "favorites"))):
            tile = card(self.tiles, padding=18)
            tile.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 12, 0))
            self.tiles.columnconfigure(i, weight=1, uniform="tiles")
            num = tk.Label(tile, text=str(value), bg=CARD, fg=colour, font=font(24, "bold"))
            num.pack(anchor="w")
            lab = tk.Label(tile, text=label, bg=CARD, fg=MUTED, font=font(10))
            lab.pack(anchor="w")
            for w in (tile, num, lab):
                w.configure(cursor="hand2")
                w.bind("<Button-1>", lambda _e, t=target: self._open_filter(t))

        box = self.report_box
        for w in box.winfo_children():
            w.destroy()
        if not r["total"]:
            ttk.Label(box, text="No items saved yet.", style="Muted.TLabel").pack(anchor="w")
            return
        if not r["weak"] and not r["reused"]:
            ttk.Label(box, text="All passwords look strong and unique.",
                      style="Success.TLabel", font=font(12, "bold")).pack(anchor="w")
            return
        scroll = ScrollFrame(box)
        scroll.pack(fill="both", expand=True)
        inner = scroll.inner

        def section(title, rows):
            ttk.Label(inner, text=title, style="CardTitle.TLabel").pack(anchor="w", pady=(0, 6))
            for e, detail in rows:
                line = tk.Frame(inner, bg=CARD, pady=6, cursor="hand2")
                line.pack(fill="x")
                avatar(line, e.site, CARD, size=26).pack(side="left", padx=(0, 10))
                tk.Label(line, text=e.site, bg=CARD, fg=TEXT, font=font(10, "bold")).pack(side="left")
                tk.Label(line, text=f"  {e.username}", bg=CARD, fg=MUTED,
                         font=font(9)).pack(side="left")
                tk.Label(line, text=detail, bg=CARD, fg=DANGER, font=font(9, "bold")).pack(side="right")
                for w in [line] + line.winfo_children():
                    w.bind("<Button-1>", lambda _e, i=e.id: self._open_item(i))
                tk.Frame(inner, bg=DIVIDER, height=1).pack(fill="x")
            tk.Frame(inner, bg=CARD, height=16).pack(fill="x")

        if r["weak"]:
            section("Weak passwords", [(e, check_strength(e.password).label) for e in r["weak"]])
        if r["reused"]:
            section("Reused passwords", [(e, f"Used {len(g)} times")
                                         for g in r["reused"] for e in g])
        scroll.bind_wheel(inner)

    def _open_filter(self, key):
        self.filter = key
        self.selected_id = None
        self.search_var.set("")
        self.show_page("vault")

    def _open_item(self, entry_id):
        self._open_filter("all")
        self.select(entry_id)

    # ---- settings page --------------------------------------------------

    def _build_settings_page(self, parent):
        page = tk.Frame(parent, bg=BG, padx=20, pady=20)
        ttk.Label(page, text="Settings", style="H1.TLabel").grid(row=0, column=0, columnspan=2,
                                                                 sticky="w", pady=(0, 14))
        page.columnconfigure(0, weight=1, uniform="settings")
        page.columnconfigure(1, weight=1, uniform="settings")

        tab = card(page, padding=22)
        tab.grid(row=1, column=0, sticky="nsew", padx=(0, 16))
        ttk.Label(tab, text="Change master password", style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(tab, text="CURRENT MASTER PASSWORD", style="Caption.TLabel").pack(
            anchor="w", pady=(14, 2))
        old = PasswordField(tab)
        old.pack(anchor="w", fill="x")
        ttk.Label(tab, text="NEW MASTER PASSWORD", style="Caption.TLabel").pack(
            anchor="w", pady=(12, 2))
        new = PasswordField(tab, show_strength=True)
        new.pack(anchor="w", fill="x")
        ttk.Label(tab, text="CONFIRM NEW MASTER PASSWORD", style="Caption.TLabel").pack(
            anchor="w", pady=(12, 2))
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
                self._busy(lambda: self.vault.change_master_password(old.get(), new.get()))
            except VaultError as exc:
                msg.configure(text=str(exc), style="Error.TLabel")
                return
            for f in (old, new, conf):
                f.set("")
            msg.configure(text="Master password changed. Vault re-encrypted.",
                          style="Success.TLabel")

        ttk.Button(tab, text="Change master password", style="Primary.TButton",
                   command=change).pack(anchor="w")

        right = tk.Frame(page, bg=BG)
        right.grid(row=1, column=1, sticky="nsew")
        backup = card(right, padding=22)
        backup.pack(fill="x")
        ttk.Label(backup, text="Encrypted backup", style="CardTitle.TLabel").pack(anchor="w")
        auto_wrap(ttk.Label(backup, text=("Export all items to a file protected by its own password, "
                                "for example to move them to another computer. Importing "
                                "adds a backup's items to this vault and skips any that "
                                "are already in it."),
                  style="Muted.TLabel", justify="left")).pack(anchor="w", fill="x", pady=(10, 14))
        backup_btns = ttk.Frame(backup, style="Card.TFrame")
        backup_btns.pack(anchor="w")
        ttk.Button(backup_btns, text="Export backup...", command=self.export_backup).pack(side="left")
        ttk.Button(backup_btns, text="Import backup...", command=self.import_backup).pack(
            side="left", padx=8)

        about = card(right, padding=22)
        about.pack(fill="x", pady=(16, 0))
        ttk.Label(about, text="Security", style="CardTitle.TLabel").pack(anchor="w")
        auto_wrap(ttk.Label(about, text=(f"AES-256-GCM encryption, scrypt key derivation "
                               f"(N=2^15, r=8, p=1).\nAuto-lock after {AUTO_LOCK_SECONDS // 60} "
                               f"minutes, clipboard cleared after {CLIPBOARD_CLEAR_SECONDS}s.\n"
                               f"Shortcuts: Ctrl+F search, Ctrl+N new item, Ctrl+L lock.\n\n"
                               f"Version {APP_VERSION}\n"
                               f"Vault file: {display_path(VAULT_PATH)}"),
                  style="Muted.TLabel", justify="left")).pack(anchor="w", fill="x", pady=(10, 0))
        return page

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
            self.set_status(f"Exported {len(self.vault.entries)} items")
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
        dlg.configure(bg=CARD)
        dlg.transient(self)
        dlg.resizable(False, False)
        body = ttk.Frame(dlg, style="Card.TFrame", padding=24)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=title, style="CardTitle.TLabel").pack(anchor="w", pady=(0, 10))
        ttk.Label(body, text=prompt.upper(), style="Caption.TLabel").pack(anchor="w", pady=(0, 2))
        pw = PasswordField(body, show_strength=confirm)
        pw.pack(anchor="w", fill="x")
        conf = None
        if confirm:
            ttk.Label(body, text="CONFIRM PASSWORD", style="Caption.TLabel").pack(
                anchor="w", pady=(10, 2))
            conf = PasswordField(body)
            conf.pack(anchor="w", fill="x")
        err = ttk.Label(body, text="", style="Error.TLabel", wraplength=340)
        err.pack(anchor="w", pady=6)

        def ok(_event=None):
            err.configure(text="")
            on_ok(pw.get(), conf.get() if conf else None, err, dlg)

        btns = ttk.Frame(body, style="Card.TFrame")
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="OK", style="Primary.TButton", command=ok).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="left", padx=8)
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

    # ---- clipboard, toasts, locking -------------------------------------

    def _copy(self, value: str, secret: bool = False, what: str = "Password"):
        if not value:
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        if secret:
            self._clipboard_value = value
            if self._clipboard_job:
                self.after_cancel(self._clipboard_job)
            self._clipboard_job = self.after(CLIPBOARD_CLEAR_SECONDS * 1000, self._wipe_clipboard)
            self.set_status(f"{what} copied. Clipboard clears in {CLIPBOARD_CLEAR_SECONDS}s")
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
        """Show a short message in the bottom-right corner."""
        if not self.page:
            return
        self._hide_toast()
        self._toast = tk.Label(self.container, text=text, bg=TEXT, fg="white",
                               font=font(10), padx=16, pady=10)
        self._toast.place(relx=1.0, rely=1.0, x=-20, y=-20, anchor="se")
        self._toast_job = self.after(2800, self._hide_toast)

    def _hide_toast(self):
        if self._toast_job:
            self.after_cancel(self._toast_job)
            self._toast_job = None
        if self._toast is not None:
            try:
                self._toast.destroy()
            except tk.TclError:
                pass
            self._toast = None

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
        self._cancel_totp()
        if self.vault:
            self.vault.lock()
        self.vault = None
        self.selected_id = None
        self.show_login(message)

    def _on_close(self):
        self._cancel_totp()
        if self._clipboard_job:
            self._wipe_clipboard()
        if self.vault:
            self.vault.lock()
        self.destroy()


def main():
    if "--version" in sys.argv[1:]:
        print(f"{APP_NAME} {APP_VERSION}")
        return
    try:
        app = ShieldPassVaultApp()
    except tk.TclError as exc:
        print(f"Could not start the GUI: {exc}", file=sys.stderr)
        sys.exit(1)
    app.mainloop()


if __name__ == "__main__":
    main()
