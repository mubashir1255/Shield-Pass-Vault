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
                        generate_passphrase, passphrase_entropy, generate_username,
                        parse_totp, totp_code, seconds_remaining,
                        ITEM_TYPES, ITEM_TYPE_LABELS, TRASH_DAYS,
                        MIN_MASTER_LENGTH, BACKUP_EXTENSION)
from importers import read_import_file
import qr_reader

APP_NAME = "Shield PassVault"
APP_VERSION = "1.1.1"
# Donation page shown in Settings as "Support this project". Empty: no link.
DONATE_URL = ""
DATA_DIR = os.environ.get("SHIELD_VAULT_DIR",
                          os.path.join(os.path.expanduser("~"), ".shield_passvault"))
VAULT_PATH = os.path.join(DATA_DIR, "vault.json")
GUARD_PATH = os.path.join(DATA_DIR, "login_guard.json")
ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")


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

FILTER_LABELS = {"all": "All items", "favorites": "Favorites", "totp": "Authenticator",
                 "weak": "Weak passwords", "reused": "Reused passwords", "trash": "Trash"}
TYPE_PLURALS = {"login": "Logins", "card": "Cards", "identity": "Identities",
                "note": "Secure notes"}
NO_FOLDER = "No folder"
CARD_BRANDS = ("", "Visa", "Mastercard", "American Express", "Discover", "JCB", "UnionPay",
               "Other")

TOTP_HELP = (
    "An authenticator key lets Shield PassVault make the same 6-digit login codes "
    "that apps like Google Authenticator or Microsoft Authenticator make.\n\n"
    "How to add one:\n"
    "1. On the website, open the security settings and turn on two-step "
    "verification (2FA). Choose \"authenticator app\".\n"
    "2. The site shows a QR code. Click the link under it, such as \"Can't scan it?\" "
    "or \"Enter a setup key\", to see the key as text, for example "
    "JBSW Y3DP EHPK 3PXP.\n"
    "3. Paste that key here (or an otpauth:// link) and save the item.\n"
    "4. The site asks for a code to finish: copy it from this item's details.\n\n"
    "From then on the site asks for a code when you log in, and the code changes "
    "every 30 seconds.\n\n"
    "The key is a secret like a password: it is stored encrypted, and anyone who has "
    "it can make your codes. Leave the field empty if the site has no 2FA.")


def strength_from_bits(bits: float) -> tuple[int, str]:
    """Score and label for an entropy estimate (same scale as check_strength)."""
    for limit, score, label in ((28, 0, "Very weak"), (36, 1, "Weak"), (60, 2, "Fair"),
                                (80, 3, "Strong")):
        if bits < limit:
            return score, label
    return 4, "Very strong"


def filter_title(key: str) -> str:
    if key.startswith("type:"):
        return TYPE_PLURALS[key[5:]]
    if key == "folder:":
        return NO_FOLDER
    if key.startswith("folder:"):
        return key[7:]
    return FILTER_LABELS[key]


def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def item_subtitle(e) -> str:
    """The grey second line of an item in the list."""
    if e.type == "card":
        digits = "".join(ch for ch in e.card.get("number", "") if ch.isdigit())
        brand = e.card.get("brand") or "Card"
        return f"{brand}, *{digits[-4:]}" if digits else brand
    if e.type == "identity":
        i = e.identity
        name = " ".join(x for x in (i.get("first_name"), i.get("last_name")) if x)
        return name or i.get("email") or "—"
    if e.type == "note":
        first = e.notes.strip().splitlines()[0] if e.notes.strip() else ""
        return shorten(first, 40) or "—"
    return e.username or "—"


def item_icon(parent, e, bg, size=34):
    """A login shows its first letter; other types show a small drawn icon."""
    if e.type == "login":
        return avatar(parent, e.site, bg, size)
    c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0)
    c.create_oval(1, 1, size - 1, size - 1, fill=PRIMARY_LIGHT, outline=PRIMARY_LIGHT)
    k = size / 34  # the shapes are drawn for 34 px and scaled

    def pts(*xy):
        return [v * k for v in xy]
    w = max(1.5, 2 * k)
    if e.type == "card":
        c.create_rectangle(*pts(9, 11, 25, 23), outline=PRIMARY, width=w)
        c.create_line(*pts(9, 15, 25, 15), fill=PRIMARY, width=w)
    elif e.type == "identity":
        c.create_oval(*pts(13, 8, 21, 16), outline=PRIMARY, width=w)
        c.create_arc(*pts(9, 18, 25, 32), start=0, extent=180, style="arc",
                     outline=PRIMARY, width=w)
    else:
        c.create_rectangle(*pts(11, 8, 23, 26), outline=PRIMARY, width=w)
        for y in (13, 17, 21):
            c.create_line(*pts(14, y, 20, y), fill=PRIMARY, width=max(1, 1.5 * k))
    return c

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
        self._revealed: set[str] = set()   # hidden fields shown in the details
        self._detail_scroll = None
        self._totp_job = None
        self._totp_view = None

        for event in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(event, self._touch, add="+")
        self.bind("<Control-f>", lambda _e: self._shortcut(self._focus_search))
        self.bind("<Control-n>", lambda _e: self._shortcut(lambda: self.open_entry_dialog()))
        self.bind("<Control-l>", lambda _e: self._shortcut(self.lock))
        self.bind("<Up>", lambda e: self._move_selection(-1, e))
        self.bind("<Down>", lambda e: self._move_selection(1, e))
        self.bind("<Delete>", self._delete_key)
        self.bind("<Control-c>", lambda e: self._copy_shortcut("password", e))
        self.bind("<Control-u>", lambda e: self._copy_shortcut("username", e))
        self.bind("<Control-t>", lambda e: self._copy_shortcut("code", e))
        self.bind("<Unmap>", self._on_unmap)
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
        st.configure("Small.TButton", padding=(10, 4), font=font(9, "bold"), width=-6)
        st.configure("Primary.TButton", background=PRIMARY, foreground="white",
                     bordercolor=PRIMARY, lightcolor=PRIMARY, darkcolor=PRIMARY, focuscolor=PRIMARY)
        st.map("Primary.TButton",
               background=[("active", PRIMARY_DARK)], bordercolor=[("active", PRIMARY_DARK)],
               lightcolor=[("active", PRIMARY_DARK)], darkcolor=[("active", PRIMARY_DARK)])
        st.configure("SmallDanger.TButton", foreground=DANGER, padding=(10, 4), font=font(9, "bold"),
                     width=-6)
        st.map("SmallDanger.TButton", background=[("active", DANGER_LIGHT)],
               lightcolor=[("active", DANGER_LIGHT)], darkcolor=[("active", DANGER_LIGHT)])
        st.configure("Link.TButton", background=CARD, foreground=PRIMARY, bordercolor=CARD,
                     lightcolor=CARD, darkcolor=CARD, padding=0, font=font(9, "underline"))
        st.map("Link.TButton", background=[("active", CARD)], lightcolor=[("active", CARD)],
               darkcolor=[("active", CARD)], foreground=[("active", PRIMARY_DARK)])
        st.configure("Section.TLabel", background=CARD, foreground=TEXT, font=font(11, "bold"))
        st.configure("TCombobox", fieldbackground=CARD, background=CARD, foreground=TEXT,
                     bordercolor=BORDER, arrowcolor=MUTED, lightcolor=CARD, darkcolor=CARD,
                     padding=6, selectbackground=CARD, selectforeground=TEXT)
        st.map("TCombobox", fieldbackground=[("readonly", CARD)],
               bordercolor=[("focus", PRIMARY)], lightcolor=[("focus", PRIMARY)],
               selectbackground=[("readonly", CARD)], selectforeground=[("readonly", TEXT)])
        self.option_add("*TCombobox*Listbox.font", font(10))
        self.option_add("*TCombobox*Listbox.selectBackground", PRIMARY_LIGHT)
        self.option_add("*TCombobox*Listbox.selectForeground", PRIMARY)
        st.configure("Danger.TButton", background=CARD, foreground=DANGER, bordercolor=BORDER)
        st.map("Danger.TButton", background=[("active", DANGER_LIGHT)],
               lightcolor=[("active", DANGER_LIGHT)], darkcolor=[("active", DANGER_LIGHT)])
        st.configure("Header.TButton", background=PRIMARY_DARK, foreground="white",
                     bordercolor=PRIMARY_DARK, lightcolor=PRIMARY_DARK, darkcolor=PRIMARY_DARK,
                     focuscolor=PRIMARY_DARK, padding=(16, 4), font=font(9, "bold"))
        st.map("Header.TButton", background=[("active", "#0E3F80")],
               lightcolor=[("active", "#0E3F80")], darkcolor=[("active", "#0E3F80")])

        st.configure("TRadiobutton", background=CARD, foreground=TEXT, focuscolor=CARD,
                     indicatorbackground=CARD, indicatorforeground=PRIMARY, bordercolor=BORDER)
        st.map("TRadiobutton", background=[("active", CARD)],
               indicatorbackground=[("selected", CARD), ("pressed", PRIMARY_LIGHT)])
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

        # Left: filters, item types, folders and the trash (scrolls if long)
        side = card(page, padding=0)
        side.grid(row=0, column=0, sticky="nsw", padx=(0, 16))
        side.configure(width=210)
        side.pack_propagate(False)
        self.side = ScrollFrame(side)
        self.side.pack(fill="both", expand=True, pady=(0, 6))

        # Middle: search + list
        middle = card(page, padding=0)
        middle.grid(row=0, column=1, sticky="nsew")
        bar = tk.Frame(middle, bg=CARD, padx=14, pady=12)
        bar.pack(fill="x")
        self.list_title = tk.Label(bar, text="All items", bg=CARD, fg=TEXT, font=font(13, "bold"))
        self.list_title.pack(side="left")
        self.new_button = ttk.Button(bar, text="+ New  ▾", style="Primary.TButton",
                                     command=self._new_menu)
        self.new_button.pack(side="right")
        self.list_actions = tk.Frame(bar, bg=CARD)
        self.list_actions.pack(side="left", padx=(12, 0))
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

    def _menu(self):
        return tk.Menu(self, tearoff=0, bg=CARD, fg=TEXT, activebackground=PRIMARY_LIGHT,
                       activeforeground=PRIMARY, font=font(10), relief="flat", bd=1)

    def _new_menu(self):
        menu = self._menu()
        for kind in ITEM_TYPES:
            menu.add_command(label=ITEM_TYPE_LABELS[kind],
                             command=lambda k=kind: self.open_entry_dialog(item_type=k))
        menu.add_separator()
        menu.add_command(label="Folder", command=self.new_folder)
        btn = self.new_button
        menu.tk_popup(btn.winfo_rootx(), btn.winfo_rooty() + btn.winfo_height())

    def _placeholder(self, entry, var, text):
        """Grey hint text shown in an empty entry that does not have focus."""
        hint = tk.Label(entry, text=text, bg=CARD, fg=MUTED, font=font(10), cursor="xterm")

        def update(*_):
            if not hint.winfo_exists():
                return  # its dialog was closed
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
        v = self.vault
        active = v.active()
        report = v.health_report()
        weak = {e.id for e in report["weak"]}
        reused = {e.id for group in report["reused"] for e in group}
        counts = {"all": len(active), "favorites": sum(e.favorite for e in active),
                  "totp": sum(bool(e.totp) for e in active),
                  "weak": len(weak), "reused": len(reused),
                  "trash": len(v.entries) - len(active),
                  "folder:": sum(not e.folder for e in active)}
        for kind in ITEM_TYPES:
            counts["type:" + kind] = sum(e.type == kind for e in active)
        for name in v.folders:
            counts["folder:" + name] = sum(e.folder == name for e in active)
        if self.filter not in counts:  # e.g. a folder that was renamed or deleted
            self.filter = "all"
        f = self.filter
        if f in ("all", "trash"):
            keep = lambda e: True
        elif f == "favorites":
            keep = lambda e: e.favorite
        elif f == "totp":
            keep = lambda e: bool(e.totp)
        elif f == "weak":
            keep = lambda e: e.id in weak
        elif f == "reused":
            keep = lambda e: e.id in reused
        elif f.startswith("type:"):
            keep = lambda e: e.type == f[5:]
        else:
            keep = lambda e: e.folder == f[7:]
        items = v.search(self.search_var.get(), in_trash=f == "trash")
        return [e for e in items if keep(e)], counts

    def _render_sidebar(self, counts):
        inner = self.side.inner
        for w in inner.winfo_children():
            w.destroy()

        def heading(text, add=None):
            row = tk.Frame(inner, bg=CARD)
            row.pack(fill="x", pady=(6, 0))
            tk.Label(row, text=text, bg=CARD, fg=MUTED, font=font(8, "bold"), anchor="w",
                     padx=16, pady=8).pack(side="left")
            if add:
                plus = tk.Label(row, text="+", bg=CARD, fg=PRIMARY, font=font(13, "bold"),
                                padx=14, cursor="hand2")
                plus.pack(side="right")
                plus.bind("<Button-1>", lambda _e: add())

        def item(key, label):
            active = key == self.filter
            bg = PRIMARY_LIGHT if active else CARD
            row = tk.Frame(inner, bg=bg, cursor="hand2", height=32)
            row.pack(fill="x")
            row.pack_propagate(False)
            name = tk.Label(row, text=shorten(label, 20), bg=bg, fg=PRIMARY if active else TEXT,
                            font=font(10, "bold" if active else "normal"), anchor="w", padx=16)
            name.pack(side="left", fill="y")
            count = tk.Label(row, text=str(counts.get(key, 0)), bg=bg, fg=MUTED, font=font(9),
                             padx=14)
            count.pack(side="right", fill="y")
            parts = (row, name, count)

            def paint(colour):
                for p in parts:
                    p.configure(bg=colour)
            for w in parts:
                w.bind("<Button-1>", lambda _e, k=key: self.set_filter(k))
                if not active:
                    w.bind("<Enter>", lambda _e: paint(HOVER))
                    w.bind("<Leave>", lambda _e: paint(CARD))
                if key.startswith("folder:") and key != "folder:":
                    w.bind("<Button-3>", lambda ev, n=key[7:]: self._folder_menu(ev, n))

        heading("VAULT")
        for key in ("all", "favorites", "totp"):
            item(key, FILTER_LABELS[key])
        heading("TYPES")
        for kind in ITEM_TYPES:
            item("type:" + kind, TYPE_PLURALS[kind])
        heading("FOLDERS", add=self.new_folder)
        for name in self.vault.folders:
            item("folder:" + name, name)
        item("folder:", NO_FOLDER)
        tk.Frame(inner, bg=DIVIDER, height=1).pack(fill="x", pady=6)
        item("trash", "Trash")
        self.side.bind_wheel(inner)

    def _render_list_actions(self):
        box = self.list_actions
        for w in box.winfo_children():
            w.destroy()
        f = self.filter
        if f.startswith("folder:") and f != "folder:":
            name = f[7:]
            ttk.Button(box, text="Rename", style="Small.TButton",
                       command=lambda: self.rename_folder(name)).pack(side="left")
            ttk.Button(box, text="Delete folder", style="SmallDanger.TButton",
                       command=lambda: self.delete_folder(name)).pack(side="left", padx=(6, 0))
        elif f == "trash" and self.vault.trash():
            ttk.Button(box, text="Empty trash", style="SmallDanger.TButton",
                       command=self.empty_trash).pack(side="left")

    def refresh_list(self):
        if not self.vault or self.vault.locked or self.page not in (None, "vault"):
            return
        entries, counts = self._filtered_entries()
        self._render_sidebar(counts)
        self.list_title.configure(text=shorten(filter_title(self.filter), 22))
        self._render_list_actions()

        if self.selected_id not in {e.id for e in entries}:
            self.selected_id = None
        for w in self.list.inner.winfo_children():
            w.destroy()
        self.row_widgets = {}
        if not entries:
            if self.search_var.get():
                msg = "No items match your search."
            elif self.filter == "trash":
                msg = f"The trash is empty.\nDeleted items stay here for {TRASH_DAYS} days."
            else:
                msg = "There are no items to list."
            tk.Label(self.list.inner, text=msg, bg=CARD, fg=MUTED, font=font(10),
                     pady=40, justify="center").pack(fill="x")
        for e in entries:
            self._build_row(e)
        self.list.bind_wheel(self.list.inner)
        self._render_detail()

    def _build_row(self, e):
        selected = e.id == self.selected_id
        bg = PRIMARY_LIGHT if selected else CARD
        row = tk.Frame(self.list.inner, bg=bg, padx=14, pady=9, cursor="hand2")
        row.pack(fill="x")
        item_icon(row, e, bg).pack(side="left", padx=(0, 12))
        text = tk.Frame(row, bg=bg)
        text.pack(side="left", fill="x", expand=True)
        title = tk.Label(text, text=e.site, bg=bg, fg=PRIMARY if selected else TEXT,
                         font=font(10, "bold"), anchor="w")
        title.pack(fill="x")
        sub = tk.Label(text, text=item_subtitle(e), bg=bg, fg=MUTED, font=font(9), anchor="w")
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
        self._revealed = set()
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

    # ---- item details ---------------------------------------------------

    def _render_detail(self):
        self._cancel_totp()
        d = self.detail
        for w in d.winfo_children():
            w.destroy()
        self._detail_scroll = None
        e = self.vault.get(self.selected_id) if self.selected_id else None
        if e is None:
            empty = tk.Frame(d, bg=CARD)
            empty.place(relx=0.5, rely=0.45, anchor="center")
            self._logo(empty, "logo_faded_48", CARD, 44, PRIMARY_LIGHT, CARD).pack()
            ttk.Label(empty, text="Select an item to view it", style="Muted.TLabel").pack(pady=8)
            return

        footer = tk.Frame(d, bg=CARD)
        footer.pack(side="bottom", fill="x")
        dates = f"Updated: {format_time(e.updated)}\nCreated: {format_time(e.created)}"
        if e.deleted:
            dates += f"\nDeleted: {format_time(e.deleted)}"
        ttk.Label(footer, text=dates, style="Muted.TLabel", justify="left").pack(
            anchor="w", pady=(0, 12))
        btns = tk.Frame(footer, bg=CARD)
        btns.pack(fill="x")
        if e.deleted:
            ttk.Button(btns, text="Restore", style="Primary.TButton",
                       command=self.restore_selected).pack(side="left")
            ttk.Button(btns, text="Delete forever", style="Danger.TButton",
                       command=self.delete_selected).pack(side="right")
        else:
            ttk.Button(btns, text="Edit", style="Primary.TButton", width=7,
                       command=self.edit_selected).pack(side="left")
            ttk.Button(btns, text="Clone", width=7,
                       command=self.clone_selected).pack(side="left", padx=(8, 0))
            ttk.Button(btns, text="Delete", style="Danger.TButton", width=7,
                       command=self.delete_selected).pack(side="right")

        # Everything above the buttons scrolls if it is taller than the panel.
        scroll = ScrollFrame(d)
        scroll.pack(fill="both", expand=True, pady=(0, 12))
        self._detail_scroll = scroll
        body = scroll.inner

        top = tk.Frame(body, bg=CARD)
        top.pack(fill="x")
        item_icon(top, e, CARD, size=44).pack(side="left", padx=(0, 12))
        head = tk.Frame(top, bg=CARD)
        head.pack(side="left", fill="x", expand=True)
        ttk.Label(head, text=e.site, style="CardTitle.TLabel", wraplength=220).pack(anchor="w")
        kind = ITEM_TYPE_LABELS[e.type] + (f"  ·  {e.folder}" if e.folder else "")
        ttk.Label(head, text=kind, style="Muted.TLabel", wraplength=220).pack(anchor="w")
        if not e.deleted:
            star = tk.Label(top, text="★" if e.favorite else "☆", bg=CARD, cursor="hand2",
                            fg="#E0A800" if e.favorite else MUTED, font=font(18))
            star.pack(side="right")
            star.bind("<Button-1>", lambda _e: self.toggle_favorite())
        else:
            days = max(0, TRASH_DAYS - int((time.time() - e.deleted) // 86400))
            tk.Label(body, text=f"In the trash. Deleted for good in {days} "
                                f"day{'' if days == 1 else 's'} unless you restore it.",
                     bg=WARNING_LIGHT, fg=WARNING, font=font(9, "bold"), padx=10, pady=8,
                     anchor="w", justify="left", wraplength=290).pack(fill="x", pady=(12, 0))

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

        def copy_field(caption, value, what="Copied"):
            if value:
                field(caption, value, [("Copy", lambda: self._copy(value))])

        def secret_field(key, caption, value, what):
            """A hidden value with Show/Hide and Copy buttons."""
            if not value:
                return None
            shown = key in self._revealed
            return field(caption, value if shown else "•" * min(len(value), 16),
                         [("Hide" if shown else "Show", lambda: self._toggle_reveal(key)),
                          ("Copy", lambda: self._copy(value, secret=True, what=what))],
                         style="Mono.TLabel")

        if e.type == "login":
            copy_field("USERNAME", e.username)
            pw_box = secret_field("password", "PASSWORD", e.password, "Password")
            if pw_box:
                chips = tk.Frame(pw_box, bg=CARD)
                chips.pack(anchor="w", pady=(6, 0))
                s = check_strength(e.password)
                light = [DANGER_LIGHT, DANGER_LIGHT, WARNING_LIGHT, SUCCESS_LIGHT,
                         SUCCESS_LIGHT][s.score]
                chip(chips, s.label, STRENGTH_COLOURS[s.score], light).pack(side="left")
                others = [o.site for o in self.vault.active() if o.type == "login"
                          and o.password == e.password and o.id != e.id]
                if others:
                    chip(chips, f"Reused on {len(others)} other item"
                                f"{'s' if len(others) > 1 else ''}",
                         DANGER, DANGER_LIGHT).pack(side="left", padx=6)
            if e.totp:
                self._render_totp(body, e)
            if e.url:
                buttons = [("Copy", lambda: self._copy(e.url))]
                if safe_web_url(e.url):
                    buttons.insert(0, ("Open", lambda: webbrowser.open(safe_web_url(e.url))))
                field("WEBSITE", e.url, buttons)
            if e.password_history:
                n = len(e.password_history)
                field("PASSWORD HISTORY", f"{n} earlier password{'s' if n != 1 else ''}",
                      [("View", lambda: self.show_password_history(e))])
        elif e.type == "card":
            c = e.card
            copy_field("CARDHOLDER NAME", c.get("cardholder", ""))
            if c.get("brand"):
                field("BRAND", c["brand"])
            secret_field("card.number", "NUMBER", c.get("number", ""), "Card number")
            exp = " / ".join(x for x in (c.get("exp_month", ""), c.get("exp_year", "")) if x)
            copy_field("EXPIRATION", exp)
            secret_field("card.code", "SECURITY CODE", c.get("code", ""), "Security code")
        elif e.type == "identity":
            i = e.identity
            copy_field("NAME", " ".join(x for x in (i.get("title"), i.get("first_name"),
                                                    i.get("middle_name"), i.get("last_name"))
                                        if x))
            for key, caption in (("username", "USERNAME"), ("company", "COMPANY"),
                                 ("email", "EMAIL"), ("phone", "PHONE")):
                copy_field(caption, i.get(key, ""))
            city = " ".join(x for x in (i.get("city", "") + ("," if i.get("city") and
                                        (i.get("state") or i.get("postal_code")) else ""),
                                        i.get("state", ""), i.get("postal_code", "")) if x)
            copy_field("ADDRESS", "\n".join(x for x in (i.get("address1"), i.get("address2"),
                                                        city, i.get("country")) if x))
            for key, caption in (("ssn", "NATIONAL ID / SSN"), ("passport", "PASSPORT NUMBER"),
                                 ("license", "LICENSE NUMBER")):
                secret_field("identity." + key, caption, i.get(key, ""), caption.capitalize())

        if e.notes:
            field("NOTE" if e.type == "note" else "NOTES", e.notes)

        if e.fields:
            tk.Frame(body, bg=DIVIDER, height=1).pack(fill="x", pady=(2, 14))
            for n, f in enumerate(e.fields):
                if f["type"] == "hidden":
                    secret_field(f"field.{n}", f["name"], f["value"], f["name"])
                elif f["type"] == "boolean":
                    field(f["name"], "Yes" if f["value"] == "true" else "No")
                elif f["value"]:
                    copy_field(f["name"], f["value"])
                else:
                    field(f["name"], "—")
        scroll.bind_wheel(body)

    def _toggle_reveal(self, key):
        """Show or hide one hidden value, keeping the details scrolled where they were."""
        pos = self._detail_scroll.canvas.yview()[0] if self._detail_scroll else 0
        self._revealed ^= {key}
        self._render_detail()
        if self._detail_scroll:
            self.update_idletasks()
            self._detail_scroll.canvas.yview_moveto(pos)

    def show_password_history(self, e):
        dlg, body = self._dialog("Password history")
        ttk.Label(body, text=f"Earlier passwords of '{shorten(e.site, 40)}', newest first.",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 10))
        for h in e.password_history:
            row = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=DIVIDER,
                           padx=12, pady=8)
            row.pack(fill="x", pady=(0, 8))
            text = tk.Frame(row, bg=CARD)
            text.pack(side="left", fill="x", expand=True)
            value = tk.Label(text, text="•" * 12, bg=CARD, fg=TEXT, font=mono(11), anchor="w",
                             wraplength=260, justify="left")
            value.pack(fill="x")
            tk.Label(text, text=f"Changed {format_time(h['changed'])}", bg=CARD, fg=MUTED,
                     font=font(9), anchor="w").pack(fill="x")
            pw = h["password"]
            ttk.Button(row, text="Copy", style="Small.TButton",
                       command=lambda p=pw: self._copy(p, secret=True)).pack(side="right")
            show = ttk.Button(row, text="Show", style="Small.TButton")
            show.pack(side="right", padx=(0, 4))

            def toggle(label=value, button=show, p=pw):
                hidden = button.cget("text") == "Show"
                label.configure(text=p if hidden else "•" * 12)
                button.configure(text="Hide" if hidden else "Show")
            show.configure(command=toggle)
        ttk.Button(body, text="Close", command=dlg.destroy).pack(anchor="w", pady=(6, 0))
        dlg.grab_set()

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

    # ---- item actions ---------------------------------------------------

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

    def clone_selected(self):
        e = self._selected()
        if e and not e.deleted:
            self.open_entry_dialog(e, clone=True)

    def _copy_shortcut(self, what, event):
        """Ctrl+C / Ctrl+U / Ctrl+T: copy from the selected item. Text fields keep
        their normal Ctrl+C."""
        if isinstance(event.widget, (tk.Entry, ttk.Entry, tk.Text)) or self.page != "vault" \
                or not self.vault or self.vault.locked or not self.selected_id:
            return None
        e = self.vault.get(self.selected_id)
        if what == "password":
            value = {"login": e.password, "card": e.card.get("number", "")}.get(e.type, "")
            label = "Card number" if e.type == "card" else "Password"
            if value:
                self._copy(value, secret=True, what=label)
            else:
                self.set_status("This item has no password")
        elif what == "username":
            value = {"login": e.username, "card": e.card.get("cardholder", ""),
                     "identity": e.identity.get("username") or e.identity.get("email", "")
                     }.get(e.type, "")
            if value:
                self._copy(value)
            else:
                self.set_status("This item has no username")
        else:
            try:
                self._copy(totp_code(parse_totp(e.totp)), secret=True, what="Code")
            except VaultError:
                self.set_status("This item has no authenticator key")
        return "break"

    def delete_selected(self):
        """Move the selected item to the trash, or delete it for good if it is there."""
        e = self._selected()
        if not e:
            return
        if e.deleted:
            if not messagebox.askyesno(APP_NAME, f"Delete '{e.site}' forever?\n"
                                       "This cannot be undone.", parent=self):
                return
            self.vault.delete_forever(e.id)
            status = "Item deleted forever"
        else:
            if not messagebox.askyesno(APP_NAME, f"Move '{e.site}' to the trash?\nYou can "
                                       f"restore it from the trash for {TRASH_DAYS} days.",
                                       parent=self):
                return
            self.vault.delete(e.id)
            status = "Item moved to the trash"
        self.selected_id = None
        self.refresh_list()
        self.set_status(status)

    def restore_selected(self):
        e = self._selected()
        if e:
            self.vault.restore(e.id)
            self.selected_id = None
            self.refresh_list()
            self.set_status(f"'{shorten(e.site, 30)}' restored")

    def empty_trash(self):
        n = len(self.vault.trash())
        if n and messagebox.askyesno(
                APP_NAME, f"Delete the {n} item{'s' if n != 1 else ''} in the trash forever?\n"
                          "This cannot be undone.", parent=self):
            self.vault.empty_trash()
            self.selected_id = None
            self.refresh_list()
            self.set_status("Trash emptied")

    # ---- folders --------------------------------------------------------

    def new_folder(self):
        def create(name):
            name = self.vault.add_folder(name)
            if self.page == "vault":
                self.set_filter("folder:" + name)
            self.set_status(f"Folder '{shorten(name, 30)}' created")
        self._ask_text("New folder", "FOLDER NAME", "", create)

    def rename_folder(self, name):
        def rename(new):
            new = self.vault.rename_folder(name, new)
            if self.filter == "folder:" + name:
                self.filter = "folder:" + new
            self.refresh_list()
            self.set_status("Folder renamed")
        self._ask_text("Rename folder", "FOLDER NAME", name, rename)

    def delete_folder(self, name):
        n = sum(e.folder == name for e in self.vault.entries)
        msg = f"Delete the folder '{name}'?"
        if n:
            msg += (f"\nIts {n} item{'s' if n != 1 else ''} will not be deleted; "
                    f"{'they' if n != 1 else 'it'} will have no folder.")
        if messagebox.askyesno(APP_NAME, msg, parent=self):
            self.vault.delete_folder(name)
            if self.filter == "folder:" + name:
                self.filter = "all"
            self.refresh_list()
            self.set_status("Folder deleted")

    def _folder_menu(self, event, name):
        menu = self._menu()
        menu.add_command(label="Rename folder", command=lambda: self.rename_folder(name))
        menu.add_command(label="Delete folder", command=lambda: self.delete_folder(name))
        menu.tk_popup(event.x_root, event.y_root)

    # ---- small dialogs --------------------------------------------------

    def _dialog(self, title):
        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.configure(bg=CARD)
        dlg.transient(self)
        dlg.resizable(False, False)
        body = ttk.Frame(dlg, style="Card.TFrame", padding=24)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=title, style="CardTitle.TLabel").pack(anchor="w", pady=(0, 10))
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        return dlg, body

    def _ask_text(self, title, caption, initial, on_ok):
        """Ask for one line of text; on_ok(text) may raise VaultError to show an error."""
        dlg, body = self._dialog(title)
        ttk.Label(body, text=caption, style="Caption.TLabel").pack(anchor="w")
        var = tk.StringVar(value=initial)
        entry = ttk.Entry(body, textvariable=var, width=38)
        entry.pack(fill="x", pady=(2, 0))
        err = ttk.Label(body, text="", style="Error.TLabel", wraplength=320)
        err.pack(anchor="w", pady=6)

        def ok(_event=None):
            try:
                on_ok(var.get())
            except VaultError as exc:
                err.configure(text=str(exc))
                return
            dlg.destroy()

        btns = ttk.Frame(body, style="Card.TFrame")
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="Save", style="Primary.TButton", command=ok).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="left", padx=8)
        dlg.bind("<Return>", ok)
        dlg.grab_set()
        entry.focus_set()
        entry.select_range(0, "end")
        return dlg

    def _focus_search(self):
        self.show_page("vault")
        self.search_entry.focus_set()

    def _shortcut(self, action):
        if self.vault and not self.vault.locked and self.page:
            action()
        return "break"

    # ---- add / edit dialog ----------------------------------------------

    def open_entry_dialog(self, entry=None, item_type=None, clone=False):
        """New item (entry None), edit `entry`, or a new copy of it (clone=True)."""
        if entry is not None and entry.deleted:
            return  # items in the trash are restored before they are edited
        src = entry          # where the form's starting values come from
        if clone:
            entry = None     # saving makes a new item
        if src is not None:
            kind = src.type
        elif item_type:
            kind = item_type
        else:
            kind = self.filter[5:] if self.filter.startswith("type:") else "login"
        label = ITEM_TYPE_LABELS[kind].lower()
        title = f"Edit {label}" if entry else (f"Clone {label}" if clone else f"New {label}")

        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.configure(bg=CARD)
        dlg.transient(self)
        dlg.geometry(f"560x{min(720, self.winfo_screenheight() - 120)}")
        dlg.minsize(560, 380)
        dlg.resizable(False, True)
        header = tk.Frame(dlg, bg=CARD, padx=24, pady=16)
        header.pack(fill="x")
        ttk.Label(header, text=title, style="CardTitle.TLabel").pack(anchor="w")
        tk.Frame(dlg, bg=DIVIDER, height=1).pack(fill="x")
        footer = tk.Frame(dlg, bg=CARD, padx=24, pady=14)
        footer.pack(side="bottom", fill="x")
        tk.Frame(dlg, bg=DIVIDER, height=1).pack(side="bottom", fill="x")
        scroll = ScrollFrame(dlg)
        scroll.pack(fill="both", expand=True)
        body = tk.Frame(scroll.inner, bg=CARD, padx=24, pady=16)
        body.pack(fill="both", expand=True)

        def section(text):
            ttk.Label(body, text=text, style="Section.TLabel").pack(anchor="w", pady=(10, 10))

        def columns():
            row = tk.Frame(body, bg=CARD)
            row.pack(fill="x")
            cols = []
            for i in range(2):
                row.columnconfigure(i, weight=1, uniform="cols")
                col = tk.Frame(row, bg=CARD)
                col.grid(row=0, column=i, sticky="new", padx=(0 if i == 0 else 12, 0))
                cols.append(col)
            return cols

        def caption(parent, text):
            ttk.Label(parent, text=text, style="Caption.TLabel").pack(anchor="w")

        def text_input(parent, cap, value=""):
            box = tk.Frame(parent, bg=CARD)
            box.pack(fill="x", pady=(0, 10))
            caption(box, cap)
            var = tk.StringVar(value=value)
            ttk.Entry(box, textvariable=var).pack(fill="x", pady=(2, 0))
            return var

        def secret_input(parent, cap, value="", strength=False):
            box = tk.Frame(parent, bg=CARD)
            box.pack(fill="x", pady=(0, 10))
            caption(box, cap)
            f = PasswordField(box, show_strength=strength, width=20)
            f.pack(fill="x", pady=(2, 0))
            f.set(value)
            return f

        def choice(parent, cap, values, value="", readonly=False):
            box = tk.Frame(parent, bg=CARD)
            box.pack(fill="x", pady=(0, 10))
            caption(box, cap)
            var = tk.StringVar(value=value)
            ttk.Combobox(box, textvariable=var, values=list(values),
                         state="readonly" if readonly else "normal").pack(fill="x", pady=(2, 0))
            return var

        def hint(parent, text):
            ttk.Label(parent, text=text, style="Muted.TLabel", justify="left",
                      wraplength=470).pack(anchor="w", fill="x", pady=(0, 10))

        # -- name and folder
        section("Item details")
        name = text_input(body, "NAME *", (src.site + (" - Clone" if clone else "")) if src else "")
        if src:
            start_folder = src.folder
        elif self.filter.startswith("folder:"):
            start_folder = self.filter[7:]
        else:
            start_folder = ""
        folder = choice(body, "FOLDER", [NO_FOLDER] + self.vault.folders,
                        start_folder or NO_FOLDER)
        hint(body, "Pick a folder, or type a new name to make a folder.")

        # -- the fields of this type
        inputs = {}
        if kind == "login":
            section("Login")
            inputs["username"] = text_input(body, "USERNAME / EMAIL",
                                            src.username if src else "")
            pw = secret_input(body, "PASSWORD *", src.password if src else "", strength=True)
            gen = tk.Frame(body, bg=CARD)
            gen.pack(anchor="w", pady=(0, 10))
            ttk.Button(gen, text="Generate password", style="Small.TButton",
                       command=lambda: pw.set(generate_password(16))).pack(side="left")
            ttk.Button(gen, text="Generate passphrase", style="Small.TButton",
                       command=lambda: pw.set(generate_passphrase(5))).pack(side="left",
                                                                           padx=(6, 0))
            ttk.Button(gen, text="Generate username", style="Small.TButton",
                       command=lambda: inputs["username"].set(generate_username("word"))
                       ).pack(side="left", padx=(6, 0))
            totp_head = tk.Frame(body, bg=CARD)
            totp_head.pack(fill="x")
            caption(totp_head, "AUTHENTICATOR KEY (TOTP)")
            ttk.Button(totp_head, text="What is this?", style="Link.TButton",
                       command=lambda: self.explain_totp(dlg)).place(relx=1.0, rely=0.5,
                                                                     anchor="e")
            totp = PasswordField(body, width=20)
            totp.pack(fill="x", pady=(2, 2))
            totp.set(src.totp if src else "")
            scan_row = tk.Frame(body, bg=CARD)
            scan_row.pack(fill="x", pady=(4, 4))
            scan_btn = ttk.Button(scan_row, text="Scan QR code  ▾", style="Small.TButton")
            scan_btn.pack(side="left")
            scan_note = ttk.Label(scan_row, text="", style="Success.TLabel")
            scan_note.pack(side="left", padx=(10, 0))

            def scan(read):
                scan_note.configure(text="")
                try:
                    cfg = self._busy(read)
                except VaultError as exc:
                    messagebox.showerror("Scan QR code", str(exc), parent=dlg)
                    return
                totp.set(cfg.uri())
                if not name.get().strip() and cfg.issuer:
                    name.set(cfg.issuer)
                if not inputs["username"].get().strip() and cfg.account:
                    inputs["username"].set(cfg.account)
                scan_note.configure(text="Key read from the QR code")

            def scan_file():
                path = filedialog.askopenfilename(
                    parent=dlg, title="Picture of the QR code",
                    filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.gif *.webp"),
                               ("All files", "*")])
                if path:
                    scan(lambda: qr_reader.totp_from_image_file(path))

            def scan_menu():
                menu = self._menu()
                menu.add_command(label="From image file...", command=scan_file)
                menu.add_command(label="From clipboard (screenshot)",
                                 command=lambda: scan(qr_reader.totp_from_clipboard))
                menu.tk_popup(scan_btn.winfo_rootx(),
                              scan_btn.winfo_rooty() + scan_btn.winfo_height())
            scan_btn.configure(command=scan_menu)
            hint(body, "The setup key a site shows when you turn on two-step verification "
                       "with an authenticator app: paste it, or scan its QR code from a "
                       "screenshot. Leave empty if the site has none.")
            inputs["url"] = text_input(body, "WEBSITE", src.url if src else "")
        elif kind == "card":
            c = src.card if src else {}
            section("Card")
            inputs["cardholder"] = text_input(body, "CARDHOLDER NAME", c.get("cardholder", ""))
            number = secret_input(body, "NUMBER", c.get("number", ""))
            left, right = columns()
            inputs["brand"] = choice(left, "BRAND", CARD_BRANDS, c.get("brand", ""))
            inputs["exp_month"] = choice(right, "EXPIRATION MONTH",
                                         [""] + [f"{m:02d}" for m in range(1, 13)],
                                         c.get("exp_month", ""), readonly=True)
            left, right = columns()
            inputs["exp_year"] = text_input(left, "EXPIRATION YEAR", c.get("exp_year", ""))
            code = secret_input(right, "SECURITY CODE (CVV)", c.get("code", ""))
            hint(body, "Leave the brand empty to detect it from the number.")
        elif kind == "identity":
            i = src.identity if src else {}
            section("Personal details")
            left, right = columns()
            inputs["title"] = choice(left, "TITLE", ("", "Mr", "Mrs", "Ms", "Mx", "Dr"),
                                     i.get("title", ""))
            inputs["first_name"] = text_input(right, "FIRST NAME", i.get("first_name", ""))
            left, right = columns()
            inputs["middle_name"] = text_input(left, "MIDDLE NAME", i.get("middle_name", ""))
            inputs["last_name"] = text_input(right, "LAST NAME", i.get("last_name", ""))
            left, right = columns()
            inputs["username"] = text_input(left, "USERNAME", i.get("username", ""))
            inputs["company"] = text_input(right, "COMPANY", i.get("company", ""))
            section("Contact")
            left, right = columns()
            inputs["email"] = text_input(left, "EMAIL", i.get("email", ""))
            inputs["phone"] = text_input(right, "PHONE", i.get("phone", ""))
            section("Address")
            inputs["address1"] = text_input(body, "ADDRESS 1", i.get("address1", ""))
            inputs["address2"] = text_input(body, "ADDRESS 2", i.get("address2", ""))
            left, right = columns()
            inputs["city"] = text_input(left, "CITY / TOWN", i.get("city", ""))
            inputs["state"] = text_input(right, "STATE / PROVINCE", i.get("state", ""))
            left, right = columns()
            inputs["postal_code"] = text_input(left, "POSTAL CODE", i.get("postal_code", ""))
            inputs["country"] = text_input(right, "COUNTRY", i.get("country", ""))
            section("Documents")
            secrets_in = {"ssn": secret_input(body, "NATIONAL ID / SSN", i.get("ssn", ""))}
            left, right = columns()
            secrets_in["passport"] = secret_input(left, "PASSPORT NUMBER", i.get("passport", ""))
            secrets_in["license"] = secret_input(right, "LICENSE NUMBER", i.get("license", ""))

        # -- notes
        section("Note" if kind == "note" else "Notes")
        notes = tk.Text(body, height=8 if kind == "note" else 4, bg=CARD, fg=TEXT,
                        insertbackground=TEXT, relief="flat", highlightthickness=1,
                        highlightbackground=BORDER, highlightcolor=PRIMARY, font=font(10),
                        padx=6, pady=6, wrap="word", width=10)
        notes.pack(fill="x", pady=(0, 10))
        if src:
            notes.insert("1.0", src.notes)

        # -- custom fields
        section("Custom fields")
        fields_box = tk.Frame(body, bg=CARD)
        fields_box.pack(fill="x")
        field_rows = []

        def add_field(kind_, name_="", value=""):
            row = tk.Frame(fields_box, bg=CARD)
            row.pack(fill="x", pady=(0, 8))
            row.columnconfigure(0, weight=2, uniform="field")
            row.columnconfigure(1, weight=3, uniform="field")
            name_var = tk.StringVar(value=name_)
            name_entry = ttk.Entry(row, textvariable=name_var, width=8)
            name_entry.grid(row=0, column=0, sticky="ew")
            self._placeholder(name_entry, name_var, "Field name")
            if kind_ == "boolean":
                flag = tk.BooleanVar(value=value == "true")
                widget = ttk.Checkbutton(row, text="Yes", variable=flag)
                get = lambda: "true" if flag.get() else "false"
            elif kind_ == "hidden":
                widget = PasswordField(row, width=8)
                widget.set(value)
                get = widget.get
            else:
                val = tk.StringVar(value=value)
                widget = ttk.Entry(row, textvariable=val, width=8)
                get = val.get
            widget.grid(row=0, column=1, sticky="ew", padx=(8, 0))
            record = {"type": kind_, "name": name_var, "get": get}

            def remove():
                field_rows.remove(record)
                row.destroy()
            ttk.Button(row, text="✕", width=2, style="SmallDanger.TButton",
                       command=remove).grid(row=0, column=2, padx=(6, 0))
            field_rows.append(record)
            scroll.bind_wheel(row)
            return name_entry

        for f in (src.fields if src else []):
            add_field(f["type"], f["name"], f["value"])
        adders = tk.Frame(body, bg=CARD)
        adders.pack(fill="x", pady=(0, 10))
        ttk.Label(adders, text="Add a field:", style="Muted.TLabel").pack(side="left")
        for text, kind_ in (("Text", "text"), ("Hidden", "hidden"), ("Yes / No", "boolean")):
            ttk.Button(adders, text=text, style="Small.TButton",
                       command=lambda k=kind_: add_field(k).focus_set()).pack(side="left",
                                                                              padx=(6, 0))
        hint(body, "Extra details you want to keep with this item, such as a PIN or a "
                   "security question. Hidden fields are masked like passwords.")

        favorite = tk.BooleanVar(value=src.favorite if src else False)
        ttk.Checkbutton(body, text="Favorite", variable=favorite).pack(anchor="w")

        err = ttk.Label(footer, text="", style="Error.TLabel", wraplength=500)
        err.pack(anchor="w")

        def fail(message):
            err.configure(text=message, padding=(0, 0, 0, 8))

        def save():
            err.configure(text="", padding=0)
            folder_name = folder.get().strip()
            data = {"site": name.get(),
                    "folder": "" if folder_name == NO_FOLDER else folder_name,
                    "notes": notes.get("1.0", "end-1c"),
                    "favorite": favorite.get(),
                    "fields": [{"name": r["name"].get(), "value": r["get"](),
                                "type": r["type"]} for r in field_rows]}
            if kind == "login":
                data.update(username=inputs["username"].get(), password=pw.get(),
                            url=inputs["url"].get(), totp=totp.get())
                if data["totp"].strip():
                    try:
                        parse_totp(data["totp"])
                    except VaultError as exc:
                        fail(f"Authenticator key: {exc}")
                        totp.focus()
                        return
            elif kind == "card":
                details = {k: v.get().strip() for k, v in inputs.items()}
                details.update(number=number.get().strip(), code=code.get().strip())
                if any(ch not in "0123456789 -" for ch in details["number"]):
                    fail("The card number can only contain digits.")
                    return
                year = details["exp_year"]
                if year and not (year.isdigit() and len(year) in (2, 4)):
                    fail("The expiration year must be 2 or 4 digits, like 2029.")
                    return
                data["card"] = details
            elif kind == "identity":
                details = {k: v.get() for k, v in inputs.items()}
                details.update({k: f.get() for k, f in secrets_in.items()})
                data["identity"] = details

            if kind == "login":
                reused = [e.site for e in self.vault.active() if e.type == "login"
                          and e.password == data["password"]
                          and (not entry or e.id != entry.id)]
                if reused and not messagebox.askyesno(
                        APP_NAME, "This password is already used for: " + ", ".join(reused) +
                        "\nReusing passwords is risky. Save anyway?", parent=dlg):
                    return
            try:
                if entry:
                    self.vault.update(entry.id, **data)
                    saved = entry
                else:
                    saved = self.vault.add(type=kind, **data)
            except VaultError as exc:
                fail(str(exc))
                return
            dlg.destroy()
            if self.page == "vault" and saved not in self._filtered_entries()[0]:
                # Make sure the new item is visible in the list.
                self.filter = "all"
                self.search_var.set("")
            self.selected_id = saved.id
            self.show_page("vault")
            if saved.id in self.row_widgets:
                self.list.see(self.row_widgets[saved.id][0])
            self.set_status("Item saved")

        btns = tk.Frame(footer, bg=CARD)
        btns.pack(fill="x")
        ttk.Button(btns, text="Save", style="Primary.TButton", command=save).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="left", padx=8)
        scroll.bind_wheel(body)
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        dlg.grab_set()
        dlg.focus_set()

    def explain_totp(self, parent=None):
        messagebox.showinfo("What is an authenticator key?", TOTP_HELP, parent=parent or self)

    # ---- generator page -------------------------------------------------

    def _build_generator_page(self, parent):
        page = tk.Frame(parent, bg=BG, padx=20, pady=20)
        ttk.Label(page, text="Generator", style="H1.TLabel").pack(anchor="w", pady=(0, 14))
        box = card(page, padding=24)
        box.pack(fill="x")

        mode = tk.StringVar(value="password")
        tabs = tk.Frame(box, bg=CARD)
        tabs.pack(anchor="w", pady=(0, 16))
        tab_labels = {}
        for key, label in (("password", "Password"), ("passphrase", "Passphrase"),
                           ("username", "Username")):
            t = tk.Label(tabs, text=label, font=font(10, "bold"), padx=18, pady=7,
                         cursor="hand2", highlightthickness=1, highlightbackground=BORDER)
            t.pack(side="left")
            t.bind("<Button-1>", lambda _e, k=key: set_mode(k))
            tab_labels[key] = t

        out_box = tk.Frame(box, bg=BG, highlightthickness=1, highlightbackground=BORDER,
                           padx=16, pady=14)
        out_box.pack(fill="x")
        self.gen_var = tk.StringVar()
        tk.Label(out_box, textvariable=self.gen_var, bg=BG, fg=TEXT, font=mono(15),
                 anchor="w").pack(side="left", fill="x", expand=True)
        ttk.Button(out_box, text="Copy", style="Primary.TButton",
                   command=lambda: self._copy(self.gen_var.get(),
                                              secret=mode.get() != "username",
                                              what=mode.get().capitalize())).pack(side="right")
        ttk.Button(out_box, text="Regenerate",
                   command=lambda: generate()).pack(side="right", padx=8)

        meter = tk.Canvas(box, height=5, bg=DIVIDER, highlightthickness=0)
        meter.pack(fill="x", pady=(12, 0))
        self.gen_strength = ttk.Label(box, text="", style="Muted.TLabel")
        self.gen_strength.pack(anchor="w", pady=(4, 18))
        ttk.Label(box, text="OPTIONS", style="Caption.TLabel").pack(anchor="w", pady=(0, 6))
        options = tk.Frame(box, bg=CARD)
        options.pack(fill="x")

        def slider(parent, label, var, lo, hi):
            row = ttk.Frame(parent, style="Card.TFrame")
            row.pack(fill="x", pady=(0, 8))
            ttk.Label(row, text=label, width=8).pack(side="left")
            value = ttk.Label(row, text=str(var.get()), width=4, font=font(10, "bold"))
            ttk.Scale(row, from_=lo, to=hi, orient="horizontal", variable=var,
                      command=lambda v: (var.set(int(float(v))),
                                         value.configure(text=str(var.get())),
                                         generate())).pack(side="left", fill="x", expand=True,
                                                           padx=12)
            value.pack(side="left")

        # Password options
        panels = {"password": tk.Frame(options, bg=CARD), "passphrase": tk.Frame(options, bg=CARD),
                  "username": tk.Frame(options, bg=CARD)}
        length = tk.IntVar(value=16)
        slider(panels["password"], "Length", length, 8, 64)
        opts = {}
        grid = ttk.Frame(panels["password"], style="Card.TFrame")
        grid.pack(fill="x")
        for i, (key, label) in enumerate((("upper", "A-Z  uppercase"), ("lower", "a-z  lowercase"),
                                          ("digits", "0-9  numbers"), ("symbols", "!@#$%^&*  symbols"),
                                          ("avoid_ambiguous",
                                           "Avoid look-alike characters (I, l, 1, O, 0)"))):
            opts[key] = tk.BooleanVar(value=key != "avoid_ambiguous")
            ttk.Checkbutton(grid, text=label, variable=opts[key],
                            command=lambda: generate()).grid(row=i // 2, column=i % 2,
                                                             sticky="w", pady=3, padx=(0, 40))

        # Passphrase options
        words = tk.IntVar(value=5)
        slider(panels["passphrase"], "Words", words, 3, 12)
        prow = tk.Frame(panels["passphrase"], bg=CARD)
        prow.pack(fill="x")
        ttk.Label(prow, text="Separator").pack(side="left")
        separator = tk.StringVar(value="-")
        ttk.Entry(prow, textvariable=separator, width=4).pack(side="left", padx=(12, 30))
        separator.trace_add("write", lambda *_: generate())
        capitalize = tk.BooleanVar(value=True)
        number = tk.BooleanVar(value=True)
        ttk.Checkbutton(prow, text="Capitalize", variable=capitalize,
                        command=lambda: generate()).pack(side="left", padx=(0, 30))
        ttk.Checkbutton(prow, text="Include a number", variable=number,
                        command=lambda: generate()).pack(side="left")
        auto_wrap(ttk.Label(panels["passphrase"], style="Muted.TLabel", justify="left",
                            text="Random words from the EFF word list of 7,776 words. Easier "
                                 "to type and remember than a password, and just as strong: "
                                 "each word adds about 13 bits.")).pack(fill="x", pady=(10, 0))

        # Username options
        kind = tk.StringVar(value="word")
        email = tk.StringVar()
        domain = tk.StringVar()
        u_number = tk.BooleanVar(value=True)
        upanel = panels["username"]
        for value, label, extra in (
                ("word", "Random words, like lumpy.walrus42", None),
                ("plus", "Plus-addressed email, like name+k3x9q2ab@gmail.com", email),
                ("catchall", "Catch-all email at your own domain, like k3x9q2ab@example.com",
                 domain)):
            ttk.Radiobutton(upanel, text=label, value=value, variable=kind,
                            command=lambda: generate()).pack(anchor="w", pady=3)
            if extra is not None:
                row = tk.Frame(upanel, bg=CARD)
                row.pack(fill="x", padx=(26, 0), pady=(0, 6))
                ttk.Label(row, text="Your email" if extra is email else "Your domain",
                          style="Muted.TLabel", width=12).pack(side="left")
                ttk.Entry(row, textvariable=extra, width=34).pack(side="left")
                extra.trace_add("write", lambda *_: generate())
        ttk.Checkbutton(upanel, text="Add a number to random words", variable=u_number,
                        command=lambda: generate()).pack(anchor="w", pady=(6, 0))

        def generate():
            m = mode.get()
            try:
                if m == "password":
                    value = generate_password(length.get(),
                                              **{k: v.get() for k, v in opts.items()})
                elif m == "passphrase":
                    value = generate_passphrase(words.get(), separator.get(), capitalize.get(),
                                                number.get())
                else:
                    value = generate_username(kind.get(), email=email.get(),
                                              domain=domain.get(), include_number=u_number.get())
            except (ValueError, VaultError) as exc:
                self.gen_var.set("")
                self.gen_strength.configure(text=str(exc))
                meter.delete("all")
                return
            self.gen_var.set(value)
            draw_meter()

        def draw_meter():
            meter.delete("all")
            value = self.gen_var.get()
            m = mode.get()
            if not value or m == "username":
                self.gen_strength.configure(text="")
                return
            if m == "passphrase":
                bits = passphrase_entropy(words.get(), number.get())
                score, label = strength_from_bits(bits)
            else:
                s = check_strength(value)
                score, label, bits = s.score, s.label, s.entropy_bits
            meter.create_rectangle(0, 0, meter.winfo_width() * (score + 1) / 5, 5,
                                   fill=STRENGTH_COLOURS[score], width=0)
            self.gen_strength.configure(text=f"{label} (~{bits:.0f} bits)")

        def set_mode(key):
            mode.set(key)
            for k, t in tab_labels.items():
                active = k == key
                t.configure(bg=PRIMARY if active else CARD, fg="white" if active else PRIMARY,
                            highlightbackground=PRIMARY if active else BORDER)
            for k, p in panels.items():
                p.pack_forget()
            panels[key].pack(fill="x")
            generate()

        meter.bind("<Configure>", lambda _e: draw_meter())
        set_mode("password")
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
                (sum(e.favorite for e in self.vault.active()), "Favorites", "#B08800",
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
        outer = ScrollFrame(parent, bg=BG)  # scrolls on small screens
        page = tk.Frame(outer.inner, bg=BG, padx=20, pady=20)
        page.pack(fill="both", expand=True)
        ttk.Label(page, text="Settings", style="H1.TLabel").grid(row=0, column=0, columnspan=2,
                                                                 sticky="w", pady=(0, 14))
        page.columnconfigure(0, weight=1, uniform="settings")
        page.columnconfigure(1, weight=1, uniform="settings")

        left = tk.Frame(page, bg=BG)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 16))
        self._build_timeout_card(left).pack(fill="x")
        tab = card(left, padding=22)
        tab.pack(fill="x", pady=(16, 0))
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

        other = card(right, padding=22)
        other.pack(fill="x", pady=(16, 0))
        ttk.Label(other, text="Import from another app", style="CardTitle.TLabel").pack(anchor="w")
        auto_wrap(ttk.Label(other, text=(
            "Bring in your items from Bitwarden (JSON or CSV), Chrome, Edge, Firefox, "
            "LastPass, or any CSV file whose first row names the columns (1Password, "
            "KeePassXC and others). Export from that app first. The export file holds your "
            "passwords in plain text, so delete it afterwards."),
            style="Muted.TLabel", justify="left")).pack(anchor="w", fill="x", pady=(10, 14))
        ttk.Button(other, text="Import from file...", command=self.import_other).pack(anchor="w")

        about = card(right, padding=22)
        about.pack(fill="x", pady=(16, 0))
        ttk.Label(about, text="Security", style="CardTitle.TLabel").pack(anchor="w")
        auto_wrap(ttk.Label(about, text=(f"AES-256-GCM encryption, scrypt key derivation "
                               f"(N=2^15, r=8, p=1).\n"
                               f"Deleted items stay in the trash for {TRASH_DAYS} days.\n\n"
                               f"Shortcuts: Ctrl+F search, Ctrl+N new item, Ctrl+L lock, "
                               f"Ctrl+C copy password, Ctrl+U copy username, Ctrl+T copy "
                               f"2FA code.\n\n"
                               f"Version {APP_VERSION}, made by Mubashir Fayyaz\n"
                               f"Vault file: {display_path(VAULT_PATH)}"),
                  style="Muted.TLabel", justify="left")).pack(anchor="w", fill="x", pady=(10, 0))
        if DONATE_URL:
            support = card(right, padding=22)
            support.pack(fill="x", pady=(16, 0))
            ttk.Label(support, text="Support this project", style="CardTitle.TLabel").pack(
                anchor="w")
            auto_wrap(ttk.Label(support, style="Muted.TLabel", justify="left", text=(
                "Shield PassVault is free and always will be. If it is useful to you, you "
                "can support its development. This opens the page in your browser; the "
                "app itself never connects to the internet."))).pack(anchor="w", fill="x", pady=(10, 14))
            ttk.Button(support, text="♥  Support this project", style="Primary.TButton",
                       command=lambda: webbrowser.open(DONATE_URL)).pack(anchor="w")
        outer.bind_wheel(page)
        return outer

    AUTO_LOCK_LABELS = {1: "1 minute", 2: "2 minutes", 5: "5 minutes", 15: "15 minutes",
                        30: "30 minutes", 60: "1 hour", 240: "4 hours", 0: "Never"}
    CLIPBOARD_LABELS = {10: "10 seconds", 20: "20 seconds", 30: "30 seconds", 60: "1 minute",
                        120: "2 minutes", 0: "Never"}

    def _build_timeout_card(self, parent):
        box = card(parent, padding=22)
        ttk.Label(box, text="Vault timeout", style="CardTitle.TLabel").pack(anchor="w")
        settings = self.vault.settings
        choices = []
        for key, caption, labels in (
                ("auto_lock_minutes", "LOCK THE VAULT AFTER NO ACTIVITY FOR",
                 self.AUTO_LOCK_LABELS),
                ("clipboard_seconds", "CLEAR COPIED PASSWORDS AND CODES AFTER",
                 self.CLIPBOARD_LABELS)):
            ttk.Label(box, text=caption, style="Caption.TLabel").pack(anchor="w", pady=(14, 2))
            var = tk.StringVar(value=labels[settings[key]])
            combo = ttk.Combobox(box, textvariable=var, values=list(labels.values()),
                                 state="readonly")
            combo.pack(fill="x")
            choices.append((key, var, labels))
            combo.bind("<<ComboboxSelected>>", lambda _e: save())
        minimize = tk.BooleanVar(value=settings["lock_on_minimize"])
        ttk.Checkbutton(box, text="Lock when the window is minimised", variable=minimize,
                        command=lambda: save()).pack(anchor="w", pady=(14, 0))
        note = ttk.Label(box, text="", style="Muted.TLabel")
        note.pack(anchor="w", pady=(8, 0))

        def save():
            changes = {key: next(k for k, v in labels.items() if v == var.get())
                       for key, var, labels in choices}
            changes["lock_on_minimize"] = minimize.get()
            try:
                self.vault.update_settings(**changes)
            except (VaultError, OSError) as exc:
                note.configure(text=str(exc), style="Error.TLabel")
                return
            warn = changes["auto_lock_minutes"] == 0 or changes["clipboard_seconds"] == 0
            note.configure(text=("Saved. \"Never\" is less safe: lock the vault yourself."
                                 if warn else "Saved."),
                           style="Muted.TLabel")
            self.set_status("Settings saved")
        return box

    # ---- import from other apps -----------------------------------------

    def import_other(self):
        path = filedialog.askopenfilename(
            parent=self, title="Import from another password manager",
            filetypes=[("Password exports", "*.csv *.json"), ("CSV files", "*.csv"),
                       ("JSON files", "*.json"), ("All files", "*")])
        if not path:
            return
        try:
            result = self._busy(lambda: read_import_file(path))
        except VaultError as exc:
            messagebox.showerror(APP_NAME, str(exc), parent=self)
            return
        n = len(result.entries)
        msg = f"Found {n} item{'s' if n != 1 else ''} in this {result.source} export."
        if result.warnings:
            shown = result.warnings[:8]
            msg += (f"\n\n{len(result.warnings)} problem{'s' if len(result.warnings) != 1 else ''}"
                    ":\n• " + "\n• ".join(shown) + ("\n• …" if len(result.warnings) > 8 else ""))
        if not messagebox.askyesno(APP_NAME, msg + "\n\nImport these items?", parent=self):
            return
        try:
            added, skipped = self.vault.import_entries(result.entries, match_logins=True)
        except (VaultError, OSError) as exc:
            messagebox.showerror(APP_NAME, str(exc), parent=self)
            return
        done = f"Imported {added} item{'s' if added != 1 else ''}"
        if skipped:
            done += f", skipped {skipped} already in the vault"
        self.set_status(done)
        if messagebox.askyesno(APP_NAME, done + ".\n\nThe export file holds your passwords in "
                               "plain text. Delete it now?\n\n" + path, parent=self):
            try:
                os.remove(path)
                self.set_status(done + ". Export file deleted")
            except OSError as exc:
                messagebox.showerror(APP_NAME, f"Could not delete the file: {exc}", parent=self)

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
            self.set_status(f"Exported {len(self.vault.active())} items")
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
            seconds = self.vault.settings["clipboard_seconds"] if self.vault else 20
            if seconds:
                self._clipboard_job = self.after(seconds * 1000, self._wipe_clipboard)
                self.set_status(f"{what} copied. Clipboard clears in {seconds}s")
            else:
                self._clipboard_value = None
                self.set_status(f"{what} copied")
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

    def _on_unmap(self, event):
        """Lock when the window is minimised, if the user asked for that."""
        if event.widget is self and self.vault and not self.vault.locked and \
                self.vault.settings["lock_on_minimize"]:
            self.after(50, lambda: self.state() == "iconic" and self.vault and self.lock(
                "Locked because the window was minimised."))

    def _auto_lock_tick(self):
        if self.vault and not self.vault.locked and self.vault.settings["lock_on_minimize"] \
                and self.state() == "iconic":
            self.lock("Locked because the window was minimised.")
        if self.vault and not self.vault.locked and \
                self.vault.settings["auto_lock_minutes"] and \
                time.time() - self.last_activity > self.vault.settings["auto_lock_minutes"] * 60:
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
    if "--self-test" in sys.argv[1:]:
        # Used by the release builds: fails unless every bundled part loads.
        from vault_core import wordlist
        ok = qr_reader.QR_AVAILABLE and len(wordlist()) == 7776 and \
            os.path.isfile(os.path.join(ASSETS_DIR, "logo_256.png"))
        print("self-test", "ok" if ok else "FAILED", f"(qr={qr_reader.QR_AVAILABLE})")
        sys.exit(0 if ok else 1)
    try:
        app = ShieldPassVaultApp()
    except tk.TclError as exc:
        print(f"Could not start the GUI: {exc}", file=sys.stderr)
        sys.exit(1)
    app.mainloop()


if __name__ == "__main__":
    main()
