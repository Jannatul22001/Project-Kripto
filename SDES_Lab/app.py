"""
app.py - GUI S-DES Lab (Tkinter)
Jalankan:  python app.py
Hanya memakai library standar Python (tkinter, base64, secrets, time, contextlib).
Algoritma kriptografi seluruhnya ada di sdes_core.py (ditulis sendiri).
"""
import base64
import secrets
import time
import tkinter as tk
from contextlib import contextmanager
from tkinter import ttk, messagebox, simpledialog

import sdes_core as core

# ---------------------------------------------------------------- tema
BG = "#0b1220"
PANEL = "#16213a"
PANEL2 = "#1f2d4d"
FG = "#e6edf7"
MUTED = "#8fa3c4"
ACC = "#14b8a6"
ACC2 = "#38bdf8"
WARN = "#f59e0b"
OK = "#22c55e"
ERR = "#ef4444"
PINK = "#f472b6"

MONO = ("Consolas", 10)
MONO_B = ("Consolas", 10, "bold")
UI = ("Segoe UI", 10)
UI_B = ("Segoe UI", 10, "bold")
SMALL = ("Segoe UI", 9)

MODE_LABELS = {"ECB": "ECB", "CBC": "CBC", "Tidak tahu (coba ECB dan CBC)": "AUTO"}


# ---------------------------------------------------------------- util
def bits_spaced(s):
    return " ".join(s[i:i + 8] for i in range(0, len(s), 8))


def parse_data(raw, fmt):
    """Ubah isi kotak input menjadi bytes sesuai format yang dipilih."""
    raw = raw.rstrip("\n")
    if not raw.strip():
        raise ValueError("Data masih kosong.")
    if fmt == "Teks (UTF-8)":
        return raw.encode("utf-8")
    s = "".join(raw.split())
    if fmt == "Hex":
        if s.lower().startswith("0x"):
            s = s[2:]
        try:
            return bytes.fromhex(s)
        except ValueError:
            raise ValueError("Format Hex tidak valid (jumlah digit harus genap, hanya 0-9 a-f).")
    if fmt == "Biner":
        if not all(c in "01" for c in s) or len(s) % 8:
            raise ValueError("Biner harus berisi 0/1 dan panjangnya kelipatan 8 bit.")
        return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))
    if fmt == "Base64":
        try:
            return base64.b64decode(s, validate=True)
        except Exception:
            raise ValueError("Base64 tidak valid.")
    raise ValueError("Format tidak dikenal.")


@contextmanager
def unlocked(widget):
    """Buka kunci Text read-only sementara agar program bisa menulis."""
    widget.configure(state="normal")
    try:
        yield widget
    finally:
        widget.configure(state="disabled")


def make_readonly_text(parent, **kw):
    """Text hanya-baca: bisa dipilih/di-scroll, tidak bisa diketik."""
    w = tk.Text(parent, relief="flat", **kw)
    w.configure(state="disabled")
    w.bind("<Button-1>", lambda e: w.focus_set())
    return w


def set_readonly(widget, text):
    with unlocked(widget):
        widget.delete("1.0", "end")
        widget.insert("1.0", text)


def _wheel_steps(e):
    """Jumlah baris scroll dari event roda mouse (Windows/macOS: delta, Linux: Button-4/5)."""
    if getattr(e, "num", None) == 4:
        return -1
    if getattr(e, "num", None) == 5:
        return 1
    d = int(e.delta)
    if d == 0:
        return 0
    return -int(d / 120) or (-1 if d > 0 else 1)


def wheel_priority(text):
    """Roda mouse menggulung kotak Text ini lebih dulu. Halaman/tab hanya ikut
    bergulir kalau isi kotak muat seluruhnya atau sudah mentok di ujung."""
    def on_wheel(e):
        n = _wheel_steps(e)
        lo, hi = text.yview()
        if (lo <= 0.0 and hi >= 1.0) or (n < 0 and lo <= 0.0) or (n > 0 and hi >= 1.0):
            return None            # biarkan halaman yang bergulir
        text.yview_scroll(n, "units")
        return "break"
    for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        text.bind(seq, on_wheel)


def scrolled_text(parent, readonly=False, bg=PANEL, **kw):
    """Text dengan scrollbar standar yang hanya tampil saat isi melebihi kotak.
    Mengembalikan (frame_pembungkus, text); tempatkan frame_pembungkus dengan pack/grid."""
    holder = tk.Frame(parent, bg=bg)
    txt = tk.Text(holder, relief="flat", **kw)
    sb = ttk.Scrollbar(holder, orient="vertical", command=txt.yview)
    shown = [False]

    def on_scroll(lo, hi):
        sb.set(lo, hi)
        need = not (float(lo) <= 0.0 and float(hi) >= 1.0)
        if need and not shown[0]:
            sb.pack(side="right", fill="y", before=txt)
            shown[0] = True
        elif not need and shown[0]:
            sb.pack_forget()
            shown[0] = False

    txt.configure(yscrollcommand=on_scroll)
    txt.pack(side="left", fill="both", expand=True)
    wheel_priority(txt)
    if readonly:
        txt.configure(state="disabled")
        txt.bind("<Button-1>", lambda e: txt.focus_set())
    return holder, txt


class ScrollFrame(tk.Frame):
    """Frame yang bisa di-scroll vertikal (untuk tab yang isinya panjang)."""

    def __init__(self, parent, bg):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.sb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.inner.bind("<Configure>", self._on_inner)
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.bind("<Configure>", self._on_canvas)
        self.canvas.configure(yscrollcommand=self.sb.set)
        self._sb_shown = False
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)
        self.inner.bind("<Enter>", self._bind_wheel)

    def _on_inner(self, _=None):
        self._fit()
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        self._update_scrollbar()

    def _on_canvas(self, e):
        self._fit(e.width, e.height)
        self._update_scrollbar()

    def _fit(self, w=None, h=None):
        """Isi selebar area dan setinggi area (kalau isi lebih pendek, kartu ber-expand mengisi sisa)."""
        w = w or self.canvas.winfo_width()
        h = h or self.canvas.winfo_height()
        self.canvas.itemconfigure(self.win, width=w, height=max(h, self.inner.winfo_reqheight()))

    def _update_scrollbar(self):
        """Scrollbar hanya muncul jika isi lebih tinggi dari area yang tersedia."""
        need = self.inner.winfo_reqheight() > self.canvas.winfo_height() > 1
        if need and not self._sb_shown:
            self.sb.pack(side="right", fill="y", before=self.canvas)
            self._sb_shown = True
        elif not need and self._sb_shown:
            self.sb.pack_forget()
            self._sb_shown = False
            self.canvas.yview_moveto(0)

    def _bind_wheel(self, _=None):
        if not self._sb_shown:
            return
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)
        self.canvas.bind_all("<Button-4>", self._on_wheel)
        self.canvas.bind_all("<Button-5>", self._on_wheel)

    def _unbind_wheel(self, _=None):
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")

    def _on_wheel(self, e):
        self.canvas.yview_scroll(_wheel_steps(e), "units")


# ================================================================= APP
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("S-DES Lab  -  Praktikum Kriptografi 2026")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1300, sw - 40), min(840, sh - 110)   # selalu muat di layar (taskbar aman)
        self.geometry(f"{w}x{h}+{max((sw - w) // 2, 0)}+8")
        self.minsize(min(1100, w), min(640, h))
        self.configure(bg=BG)

        self.last_trace = None
        self.last_output_bytes = b""
        self.last_op = "Enkripsi"
        self.last_in = ("Hex", "")
        self.last_view = ("Hex", "", True)   # (format tampil, teks tampil, valid)
        self.last_pair = None          # (plainteks, cipherteks, mode, iv) proses terakhir
        self.flow_data = []
        self.kflow_data = []

        self._style()

        # Footer dipasang lebih dulu agar selalu terlihat (tidak tertutup taskbar).
        footer = tk.Frame(self, bg=PANEL)
        footer.pack(fill="x", side="bottom")
        self.status = tk.StringVar(value="Siap. Isi kunci 10 bit dan data, lalu tekan PROSES.")
        tk.Label(footer, textvariable=self.status, bg=PANEL, fg=MUTED, anchor="w",
                 font=UI).pack(fill="x", padx=12, pady=(5, 10))

        self._header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self._left(body)
        self._right(body)

        self._fill_tables()
        self.on_op_change()
        self.load_vector(0)

    # ------------------------------------------------------------ style
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, font=UI)
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=PANEL, foreground=FG)
        s.configure("Muted.TLabel", background=PANEL, foreground=MUTED)
        s.configure("TRadiobutton", background=PANEL, foreground=FG)
        s.map("TRadiobutton", background=[("active", PANEL)])
        s.configure("TEntry", fieldbackground=PANEL2, foreground=FG,
                    insertcolor=FG, bordercolor=PANEL2, padding=4)
        s.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2,
                    foreground=FG, arrowcolor=FG, padding=3)
        s.map("TCombobox", fieldbackground=[("readonly", PANEL2)],
              foreground=[("readonly", FG)])
        self.option_add("*TCombobox*Listbox.background", PANEL2)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        s.configure("TButton", background=PANEL2, foreground=FG, padding=6,
                    borderwidth=0, font=UI)
        s.map("TButton", background=[("active", "#2b3d66")])
        s.configure("Accent.TButton", background=ACC, foreground="#04201c",
                    font=("Segoe UI", 11, "bold"), padding=9)
        s.map("Accent.TButton", background=[("active", "#2dd4bf")])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                    padding=(14, 7), font=UI_B)
        s.map("TNotebook.Tab", background=[("selected", PANEL2)],
              foreground=[("selected", ACC)])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                    foreground=FG, rowheight=24, font=MONO, borderwidth=0)
        s.configure("Treeview.Heading", background=PANEL2, foreground=ACC2,
                    font=UI_B, relief="flat")
        s.map("Treeview", background=[("selected", "#2b3d66")])

    def _header(self):
        h = tk.Frame(self, bg=BG)
        h.pack(fill="x", padx=14, pady=(6, 4))
        tk.Label(h, text="S-DES Lab", bg=BG, fg=ACC,
                 font=("Segoe UI", 18, "bold")).pack(side="left")
        tk.Label(h, text="  Simplified Data Encryption Standard  |  blok 8 bit  |  kunci 10 bit  |  2 putaran",
                 bg=BG, fg=MUTED, font=UI).pack(side="left", pady=(6, 0))

    def _card(self, parent, title):
        f = tk.Frame(parent, bg=PANEL, padx=10, pady=7)
        tk.Label(f, text=title, bg=PANEL, fg=ACC2, font=UI_B).pack(anchor="w", pady=(0, 3))
        return f

    @staticmethod
    def _autowrap(label, container, margin=70):
        """Teks panjang menyesuaikan lebar wadahnya (tidak terpotong di kanan)."""
        container.bind("<Configure>",
                       lambda e: label.configure(wraplength=max(220, e.width - margin)), add="+")

    def _autowrap_all(self, container):
        """Semua Label berbungkus-teks di dalam container ikut menyesuaikan lebar."""
        def walk(w):
            for c in w.winfo_children():
                yield c
                yield from walk(c)
        for w in walk(container):
            if not isinstance(w, tk.Label):
                continue
            # cget() di Windows mengembalikan objek Tcl, jadi dikonversi dengan str() dulu.
            wrap = int(float(str(w.cget("wraplength")) or 0))
            bg = str(w.cget("bg")).lower()
            if wrap > 0 and bg != PANEL2.lower():
                self._autowrap(w, container)

    def _banner(self, parent, text, color=WARN):
        f = tk.Frame(parent, bg=PANEL2, padx=10, pady=8)
        lb = tk.Label(f, text=text, bg=PANEL2, fg=color, font=SMALL, justify="left",
                      anchor="w", wraplength=680)
        lb.pack(fill="x")
        self._autowrap(lb, parent, margin=80)
        return f

    # ------------------------------------------------------------ kiri
    def _left(self, parent):
        left = tk.Frame(parent, bg=BG, width=410)
        left.grid(row=0, column=0, sticky="ns", padx=(0, 10))
        left.grid_propagate(False)
        left.pack_propagate(False)

        # tombol bawah dipasang lebih dulu agar selalu terlihat
        bf = tk.Frame(left, bg=BG)
        bf.pack(fill="x", side="bottom", pady=(6, 6))
        ttk.Button(bf, text="PROSES", style="Accent.TButton",
                   command=self.process).pack(fill="x", pady=(0, 6))
        r = tk.Frame(bf, bg=BG)
        r.pack(fill="x")
        ttk.Button(r, text="Pakai output sbg input", command=self.swap).pack(
            side="left", expand=True, fill="x", padx=(0, 4))
        ttk.Button(r, text="Bersihkan", command=self.clear).pack(
            side="left", expand=True, fill="x")

        # tiga kartu di area yang bisa di-scroll (scrollbar muncul hanya jika layar terlalu pendek)
        sfl = ScrollFrame(left, BG)
        sfl.pack(fill="both", expand=True)
        cards = sfl.inner

        # --- operasi
        c = self._card(cards, "1. Operasi & Mode")
        c.pack(fill="x", pady=(0, 6))
        self.op = tk.StringVar(value="Enkripsi")
        r = tk.Frame(c, bg=PANEL)
        r.pack(fill="x")
        for t in ("Enkripsi", "Dekripsi"):
            ttk.Radiobutton(r, text=t, value=t, variable=self.op,
                            command=self.on_op_change).pack(side="left", padx=(0, 16))
        r2 = tk.Frame(c, bg=PANEL)
        r2.pack(fill="x", pady=(5, 0))
        ttk.Label(r2, text="Mode blok:").pack(side="left")
        self.mode = tk.StringVar(value="ECB")
        cb = ttk.Combobox(r2, textvariable=self.mode, values=("ECB", "CBC"),
                          width=7, state="readonly")
        cb.pack(side="left", padx=8)
        cb.bind("<<ComboboxSelected>>", lambda e: self.on_mode_change())
        ttk.Label(r2, text="tanpa padding", style="Muted.TLabel").pack(side="left")

        # --- kunci
        c = self._card(cards, "2. Kunci & IV")
        c.pack(fill="x", pady=(0, 6))
        kh = tk.Frame(c, bg=PANEL)
        kh.pack(fill="x")
        ttk.Label(kh, text="Kunci master 10 bit:").pack(side="left")
        self.key_hint = tk.Label(kh, text="", bg=PANEL, font=SMALL, anchor="e")
        self.key_hint.pack(side="right")
        kr = tk.Frame(c, bg=PANEL)
        kr.pack(fill="x", pady=(2, 0))
        self.key = tk.StringVar()
        ttk.Entry(kr, textvariable=self.key, font=MONO_B, width=12).pack(side="left")
        ttk.Button(kr, text="Acak", width=5, command=self.rand_key).pack(side="left", padx=4)
        ttk.Button(kr, text="Dari huruf", command=self.key_from_char).pack(side="left")

        ih = tk.Frame(c, bg=PANEL)
        ih.pack(fill="x", pady=(6, 0))
        ttk.Label(ih, text="IV 8 bit (khusus CBC):").pack(side="left")
        self.iv_hint = tk.Label(ih, text="", bg=PANEL, font=SMALL, anchor="e")
        self.iv_hint.pack(side="right")
        ir = tk.Frame(c, bg=PANEL)
        ir.pack(fill="x", pady=(2, 0))
        self.iv = tk.StringVar()
        self.iv_entry = ttk.Entry(ir, textvariable=self.iv, font=MONO_B, width=12)
        self.iv_entry.pack(side="left")
        self.iv_btn = ttk.Button(ir, text="Acak (CSPRNG)", command=self.rand_iv)
        self.iv_btn.pack(side="left", padx=4)
        self.key.trace_add("write", lambda *a: self._validate())
        self.iv.trace_add("write", lambda *a: self._validate())

        # --- data
        c = self._card(cards, "3. Data")
        c.pack(fill="both", expand=True, pady=(0, 0))
        fr = tk.Frame(c, bg=PANEL)
        fr.pack(fill="x")
        ttk.Label(fr, text="Format input:").pack(side="left")
        self.in_fmt = tk.StringVar()
        self.in_cb = ttk.Combobox(fr, textvariable=self.in_fmt, state="readonly", width=12)
        self.in_cb.pack(side="left", padx=(6, 4))
        ttk.Label(fr, text="Output:").pack(side="left", padx=(4, 0))
        self.out_fmt = tk.StringVar()
        self.out_cb = ttk.Combobox(fr, textvariable=self.out_fmt, state="readonly", width=13)
        self.out_cb.pack(side="left", padx=(6, 0))

        # mengisi sisa ruang sampai tepat di atas PROSES (minimal 4 baris); teks panjang digulung
        # dengan roda mouse di dalam kotak (tanpa scrollbar tampak)
        self.in_text = tk.Text(c, height=4, bg=PANEL2, fg=FG, insertbackground=FG,
                               relief="flat", font=MONO, padx=8, pady=6, wrap="word")
        self.in_text.pack(fill="both", expand=True, pady=(6, 0))
        wheel_priority(self.in_text)

    # ----------------------------------------------------------- kanan
    def _right(self, parent):
        nb = ttk.Notebook(parent)
        nb.grid(row=0, column=1, sticky="nsew")
        self.nb = nb
        self.t_res = tk.Frame(nb, bg=PANEL)
        self.t_trace = tk.Frame(nb, bg=PANEL)
        self.t_flow = tk.Frame(nb, bg=PANEL)
        self.t_tab = tk.Frame(nb, bg=PANEL)
        self.t_sec = tk.Frame(nb, bg=PANEL)
        self.t_vec = tk.Frame(nb, bg=PANEL)
        nb.add(self.t_res, text="Hasil")
        nb.add(self.t_trace, text="Step-by-Step Trace")
        nb.add(self.t_flow, text="Diagram Alur")
        nb.add(self.t_tab, text="Tabel Algoritma")
        nb.add(self.t_sec, text="Uji Keamanan")
        nb.add(self.t_vec, text="Test Vector")
        self._build_result()
        self._build_trace()
        self._build_flow()
        self._build_tables()
        self._build_security()
        self._build_vectors()

    # ---- hasil
    def _build_result(self):
        p = self.t_res
        top = tk.Frame(p, bg=PANEL, padx=14, pady=12)
        top.pack(fill="x")
        self.res_title = tk.Label(top, text="Hasil", bg=PANEL, fg=ACC2, font=UI_B)
        self.res_title.pack(anchor="w")
        self.res_out = make_readonly_text(top, height=4, bg=PANEL2, fg=OK,
                                          font=("Consolas", 12, "bold"), padx=10, pady=8, wrap="word")
        self.res_out.pack(fill="x", pady=(6, 6))
        row = tk.Frame(top, bg=PANEL)
        row.pack(fill="x")
        ttk.Button(row, text="Salin hasil", command=self.copy_result).pack(side="left")
        self.res_info = tk.Label(row, text="", bg=PANEL, fg=MUTED, font=UI)
        self.res_info.pack(side="left", padx=12)

        tk.Label(p, text="  Rincian per blok (1 byte = 1 blok S-DES)", bg=PANEL, fg=ACC2,
                 font=UI_B, anchor="w").pack(fill="x", padx=12, pady=(6, 2))
        cols = ("no", "in", "pre", "out", "hex")
        tv = ttk.Treeview(p, columns=cols, show="headings")
        heads = {"no": ("Blok", 60), "in": ("Input (biner)", 150),
                 "pre": ("Nilai antara", 260), "out": ("Output (biner)", 150),
                 "hex": ("Output (hex)", 90)}
        for c, (t, w) in heads.items():
            tv.heading(c, text=t)
            tv.column(c, width=w, anchor="center")
        sb = ttk.Scrollbar(p, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        tv.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=(0, 12))
        sb.pack(side="left", fill="y", pady=(0, 12), padx=(0, 12))
        self.tv = tv

    def set_pre_heading(self, decrypt, mode):
        if mode == "ECB":
            txt = "Nilai antara (tidak ada XOR di ECB)"
        elif decrypt:
            txt = "Keluar S-DES, SEBELUM XOR IV/C(i-1)"
        else:
            txt = "Plainteks XOR IV/C(i-1) = masuk S-DES"
        self.tv.heading("pre", text=txt)

    # ---- trace
    def _build_trace(self):
        p = self.t_trace
        top = tk.Frame(p, bg=PANEL)
        top.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(top, text="Rincian perhitungan blok pertama: key generation + seluruh 2 putaran",
                 bg=PANEL, fg=MUTED, font=UI).pack(side="left")
        ttk.Button(top, text="Salin trace", command=self.copy_trace).pack(side="right")
        fr = tk.Frame(p, bg=PANEL)
        fr.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.trace_txt = make_readonly_text(fr, bg="#0e1730", fg=FG, font=MONO,
                                            padx=14, pady=10, wrap="none")
        ys = ttk.Scrollbar(fr, orient="vertical", command=self.trace_txt.yview)
        xs = ttk.Scrollbar(fr, orient="horizontal", command=self.trace_txt.xview)
        self.trace_txt.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.trace_txt.pack(fill="both", expand=True)
        t = self.trace_txt
        t.tag_configure("h1", background=ACC, foreground="#04201c",
                        font=("Consolas", 11, "bold"), spacing1=10, spacing3=6)
        t.tag_configure("h2", foreground=ACC2, font=("Consolas", 11, "bold"),
                        spacing1=12, spacing3=3, underline=True)
        t.tag_configure("label", foreground=MUTED)
        t.tag_configure("val", foreground="#7dd3fc", font=MONO_B)
        t.tag_configure("note", foreground=WARN, font=("Consolas", 9, "italic"))
        t.tag_configure("result", foreground=OK, font=("Consolas", 10, "bold"),
                        spacing1=2, spacing3=2)

    def render_trace(self, trace):
        t = self.trace_txt
        with unlocked(t):
            t.delete("1.0", "end")
            for style, p in trace.items:
                if style == "h1":
                    t.insert("end", f" {p} \n", "h1")
                elif style == "h2":
                    t.insert("end", f"{p}\n", "h2")
                elif style == "kv":
                    a, b, c = p
                    t.insert("end", f"  {a:<28}", "label")
                    t.insert("end", f" {b}", "val")
                    if c:
                        t.insert("end", f"    {c}", "note")
                    t.insert("end", "\n")
                elif style == "result":
                    t.insert("end", f"  >> {p[0]}: {p[1]}\n", "result")
                elif style == "note":
                    t.insert("end", f"  * {p}\n", "note")
        t.yview_moveto(0)

    # ---- diagram
    def _build_flow(self):
        tk.Label(self.t_flow, bg=PANEL, fg=MUTED, font=SMALL, anchor="w", justify="left", wraplength=800,
                 text="Angka di kanan tiap kotak dihitung dari kunci dan blok pertama yang sedang diproses "
                      "(berubah mengikuti input). Kiri: pembangkitan kunci. Kanan: alur blok."
                 ).pack(fill="x", padx=12, pady=(8, 0))
        self.flow_canvas = tk.Canvas(self.t_flow, bg=PANEL, highlightthickness=0)
        self.flow_canvas.pack(fill="both", expand=True, padx=8, pady=8)
        self.flow_canvas.bind("<Configure>", lambda e: self.draw_flow())

    def _draw_col(self, x0, colw, heading, data, colors, area_h):
        c = self.flow_canvas
        c.create_text(x0 + colw / 2, 14, text=heading, fill=FG, font=UI_B)
        n = len(data)
        gap = 12
        top = 32
        bh = max(34, min(54, (area_h - top - 10) / n - gap))
        y = top
        for i, (title, val) in enumerate(data):
            col = colors[i % len(colors)]
            c.create_rectangle(x0, y, x0 + colw, y + bh, fill=PANEL2, outline=col, width=2)
            c.create_text(x0 + 12, y + bh / 2, anchor="w", text=title, fill=FG, font=UI_B)
            shown = val[:4] + "  " + val[4:] if len(val) == 8 and set(val) <= {"0", "1"} else val
            c.create_text(x0 + colw - 12, y + bh / 2, anchor="e", text=shown, fill=col,
                          font=("Consolas", 13, "bold"))
            if i < n - 1:
                c.create_line(x0 + colw / 2, y + bh, x0 + colw / 2, y + bh + gap,
                              fill=MUTED, width=2, arrow="last")
            y += bh + gap

    def draw_flow(self):
        c = self.flow_canvas
        c.delete("all")
        w = max(c.winfo_width(), 700)
        h = max(c.winfo_height(), 460)
        if not self.flow_data:
            c.create_text(w / 2, 120, fill=MUTED, font=UI,
                          text="Tekan PROSES untuk melihat alur data blok pertama.")
            return
        colw = min(470, (w - 50) / 2)
        xl = (w - 2 * colw - 30) / 2
        self._draw_col(xl, colw, "PEMBANGKITAN KUNCI", self.kflow_data,
                       [ACC2, ACC, PINK, WARN, PINK, OK], h)
        self._draw_col(xl + colw + 30, colw, "ALUR BLOK PERTAMA", self.flow_data,
                       [ACC2, ACC, PINK, WARN, PINK, OK], h)

    # ---- tabel
    def _build_tables(self):
        tk.Label(self.t_tab, bg=PANEL, fg=MUTED, font=SMALL, anchor="w", justify="left", wraplength=800,
                 text="Tabel konstanta S-DES; isinya sama untuk semua kunci dan data. "
                      "P10, P8, P4, S0, S1 sesuai slide Pertemuan 8; IP, IP^-1, EP memakai nilai standar S-DES."
                 ).pack(fill="x", padx=12, pady=(8, 0))
        fr = tk.Frame(self.t_tab, bg=PANEL)
        fr.pack(fill="both", expand=True, padx=12, pady=10)
        self.tab_txt = make_readonly_text(fr, bg="#0e1730", fg=FG, font=MONO,
                                          padx=14, pady=10, wrap="none")
        ys = ttk.Scrollbar(fr, orient="vertical", command=self.tab_txt.yview)
        self.tab_txt.configure(yscrollcommand=ys.set)
        ys.pack(side="right", fill="y")
        self.tab_txt.pack(fill="both", expand=True)

    def _fill_tables(self):
        t = self.tab_txt
        t.tag_configure("h", foreground=ACC2, font=("Consolas", 11, "bold"), spacing1=8)
        t.tag_configure("v", foreground="#7dd3fc", font=MONO_B)
        t.tag_configure("n", foreground=MUTED)
        with unlocked(t):
            def sec(name, seq, desc):
                t.insert("end", f"{name}\n", "h")
                t.insert("end", "  " + " ".join(f"{x:>2}" for x in seq) + "\n", "v")
                t.insert("end", f"  {desc}\n", "n")

            sec("P10", core.P10, "permutasi kunci 10 bit")
            sec("P8", core.P8, "pemilihan 8 bit dari 10 bit (K1 dan K2)")
            sec("IP", core.IP, "initial permutation")
            sec("IP^-1", core.IP_INV, "permutasi balikan")
            sec("EP", core.EP, "expansion permutation 4 -> 8 bit")
            sec("P4", core.P4, "permutasi 4 bit setelah S-Box")
            for nm, box in (("S0", core.S0), ("S1", core.S1)):
                t.insert("end", f"{nm}\n", "h")
                t.insert("end", "        kol: 0  1  2  3\n", "n")
                for r, row in enumerate(box):
                    t.insert("end", f"  baris {r}:  " + "  ".join(map(str, row)) + "\n", "v")
            t.insert("end", "\nAturan S-Box\n", "h")
            t.insert("end", "  Input 4 bit b1 b2 b3 b4 -> baris = b1b4, kolom = b2b3.\n"
                            "  S0 untuk 4 bit kiri, S1 untuk 4 bit kanan. Keluaran 2 bit tiap S-Box.\n", "n")
            t.insert("end", "\nAlur\n", "h")
            t.insert("end", "  Enkripsi: IP -> fk(K1) -> SW -> fk(K2) -> IP^-1\n"
                            "  Dekripsi: IP -> fk(K2) -> SW -> fk(K1) -> IP^-1\n"
                            "  fk(L,R,K) = (L XOR P4(S0|S1(EP(R) XOR K)), R)\n", "v")

    # ---- keamanan
    def _build_security(self):
        sf = ScrollFrame(self.t_sec, PANEL)
        sf.pack(fill="both", expand=True)
        pad = tk.Frame(sf.inner, bg=PANEL, padx=16, pady=10)
        pad.pack(fill="both", expand=True)

        self._banner(pad, "Bagian A memakai isian di tab ini; Bagian B memakai kunci dan IV dari panel kiri "
                          "dengan data tetap 'AAAAAAAA'."
                     ).pack(fill="x", pady=(0, 10))

        tk.Label(pad, text="A. Serangan brute force known-plaintext", bg=PANEL, fg=ACC2,
                 font=UI_B).pack(anchor="w")
        tk.Label(pad, bg=PANEL, fg=MUTED, font=SMALL, justify="left", anchor="w", wraplength=780,
                 text="Penyerang tahu (sebagian) plainteks dan cipherteksnya, tapi tidak tahu kunci. Ia mencoba "
                      "semua 2^10 = 1024 kunci; kunci yang menghasilkan cipherteks yang sama disebut kandidat. "
                      "Plainteks yang diketahui boleh lebih pendek dari cipherteks (dianggap bagian awal pesan)."
                 ).pack(anchor="w", pady=(2, 8))

        # Tiga pilihan (mode, format plainteks, format cipherteks) dalam SATU kolom grid -> sejajar.
        g = tk.Frame(pad, bg=PANEL)
        g.pack(fill="x")
        g.columnconfigure(4, weight=1)
        LBL = 37          # lebar label (karakter) sama untuk semua baris
        COMBO = 30        # lebar dropdown sama untuk semua baris

        def label(row, text):
            tk.Label(g, text=text, bg=PANEL, fg=FG, font=UI, width=LBL, anchor="w").grid(
                row=row, column=0, sticky="w", pady=(6, 0))

        def textbox(row):
            holder, box = scrolled_text(
                g, bg=PANEL, height=3, background=PANEL2, fg=FG, insertbackground=FG,
                font=MONO, padx=8, pady=5, wrap="word")
            holder.grid(row=row, column=0, columnspan=5, sticky="ew", pady=(3, 0))
            return box

        label(0, "Mode yang diasumsikan penyerang:")
        self.bf_mode = tk.StringVar(value="ECB")
        mcb = ttk.Combobox(g, textvariable=self.bf_mode, values=list(MODE_LABELS),
                           state="readonly", width=COMBO)
        mcb.grid(row=0, column=1, sticky="w", pady=(6, 0))
        mcb.bind("<<ComboboxSelected>>", lambda e: self._bf_mode_changed())

        label(1, "IV yang diketahui (opsional, 8 bit):")
        self.bf_iv = tk.StringVar()
        self.bf_iv_entry = ttk.Entry(g, textvariable=self.bf_iv, font=MONO_B, width=11)
        self.bf_iv_entry.grid(row=1, column=1, sticky="w", pady=(6, 0))

        label(2, "Plainteks yang diketahui, format:")
        self.bf_pt_fmt = tk.StringVar(value="Biner")
        ttk.Combobox(g, textvariable=self.bf_pt_fmt, values=("Teks (UTF-8)", "Hex", "Biner"),
                     state="readonly", width=COMBO).grid(row=2, column=1, sticky="w", pady=(6, 0))
        self.bf_pt = textbox(3)

        label(4, "Cipherteks yang diketahui, format:")
        self.bf_ct_fmt = tk.StringVar(value="Biner")
        ttk.Combobox(g, textvariable=self.bf_ct_fmt, values=("Hex", "Biner", "Base64"),
                     state="readonly", width=COMBO).grid(row=4, column=1, sticky="w", pady=(6, 0))
        self.bf_ct = textbox(5)

        br = tk.Frame(pad, bg=PANEL)
        br.pack(fill="x", pady=(10, 4))
        ttk.Button(br, text="Jalankan brute force", style="Accent.TButton",
                   command=self.run_attack).pack(side="left")
        ttk.Button(br, text="Contoh 1: ECB, 1 blok", command=self.fill_bf1).pack(side="left", padx=(10, 4))
        ttk.Button(br, text="Contoh 2: CBC 'halo!', IV rahasia", command=self.fill_bf2).pack(side="left", padx=4)
        ttk.Button(br, text="Ambil dari proses terakhir", command=self.fill_bf_last).pack(side="left", padx=4)

        tk.Label(pad, bg=PANEL, fg=MUTED, font=SMALL, justify="left", anchor="w", wraplength=780,
                 text="Contoh 1: pasangan Stallings (kunci asli 1010000010). Contoh 2: 'halo!' CBC, kunci asli 0111001001, "
                      "IV 10101010 (tidak diisikan). Ambil dari proses terakhir: menyalin data dari panel kiri, tanpa kunci."
                 ).pack(anchor="w")

        h, self.bf_out = scrolled_text(pad, readonly=True, bg=PANEL, height=20, background="#0e1730",
                                       fg=FG, font=MONO, padx=10, pady=8, wrap="word")
        h.pack(fill="x", pady=(8, 0))
        for tag, col in (("h", ACC2), ("ok", OK), ("warn", WARN), ("n", MUTED), ("err", ERR)):
            self.bf_out.tag_configure(tag, foreground=col,
                                      font=MONO_B if tag in ("h", "ok") else MONO)
        self._bf_mode_changed()

        tk.Label(pad, text="B. Demo kelemahan mode ECB", bg=PANEL, fg=ACC2,
                 font=UI_B).pack(anchor="w", pady=(18, 0))
        tk.Label(pad, bg=PANEL, fg=MUTED, font=SMALL, anchor="w", justify="left", wraplength=780,
                 text="Mengenkripsi 'AAAAAAAA' dengan kunci dan IV dari panel kiri (IV acak jika kosong). "
                      "ECB: blok sama menghasilkan cipherteks sama (pola bocor); CBC: berbeda-beda."
                 ).pack(anchor="w", pady=(2, 6))
        ttk.Button(pad, text="Bandingkan ECB vs CBC", command=self.run_ecb_demo).pack(anchor="w")
        h, self.ecb_out = scrolled_text(pad, readonly=True, bg=PANEL, height=7, background="#0e1730",
                                        fg=FG, font=MONO, padx=10, pady=8)
        h.pack(fill="x", pady=(6, 10))
        self._autowrap_all(pad)

    def _bf_mode_changed(self):
        if MODE_LABELS[self.bf_mode.get()] == "ECB":
            self.bf_iv_entry.state(["disabled"])
        else:
            self.bf_iv_entry.state(["!disabled"])

    def _set_bf(self, mode, iv, pt_fmt, pt, ct_fmt, ct):
        self.bf_mode.set(mode)
        self.bf_iv.set(iv)
        self.bf_pt_fmt.set(pt_fmt)
        self.bf_ct_fmt.set(ct_fmt)
        self.bf_pt.delete("1.0", "end")
        self.bf_pt.insert("1.0", pt)
        self.bf_ct.delete("1.0", "end")
        self.bf_ct.insert("1.0", ct)
        self._bf_mode_changed()

    def fill_bf1(self):
        self._set_bf("ECB", "", "Biner", "01110010", "Biner", "01110111")
        self.status.set("Contoh 1 dimuat: pasangan Stallings (kunci asli 1010000010). Tekan 'Jalankan brute force'.")

    def fill_bf2(self):
        ct, _ = core.run_bytes(b"halo!", "0111001001", "CBC", "10101010")
        self._set_bf("Tidak tahu (coba ECB dan CBC)", "", "Teks (UTF-8)", "halo!", "Hex", ct.hex())
        self.status.set("Contoh 2 dimuat: 'halo!' CBC, kunci asli 0111001001, IV 10101010 (tidak diberikan ke penyerang).")

    def fill_bf_last(self):
        if not self.last_pair:
            messagebox.showinfo("Belum ada data", "Lakukan enkripsi atau dekripsi di panel kiri dulu.")
            return
        _, _, mode, iv = self.last_pair
        in_view = (*self.last_in, True)
        out_view = self.last_view
        pt_view, ct_view = (in_view, out_view) if self.last_op == "Enkripsi" else (out_view, in_view)

        def pick(view, data):
            fmt, txt, valid = view
            if not valid:                  # teks bukan UTF-8 sah -> Hex agar byte tidak rusak
                return "Hex", data.hex()
            return fmt, txt
        pt, ct = self.last_pair[0], self.last_pair[1]
        pt_fmt, pt_show = pick(pt_view, pt)
        ct_fmt, ct_show = pick(ct_view, ct)
        self._set_bf(mode, iv or "", pt_fmt, pt_show, ct_fmt, ct_show)
        self.status.set("Data dari proses terakhir disalin ke Bagian A sesuai format di panel kiri (kunci tidak ikut disalin).")

    def run_attack(self):
        try:
            pt = parse_data(self.bf_pt.get("1.0", "end"), self.bf_pt_fmt.get())
            ct = parse_data(self.bf_ct.get("1.0", "end"), self.bf_ct_fmt.get())
            mode = MODE_LABELS[self.bf_mode.get()]
            iv = self.bf_iv.get().strip() or None
            if mode == "ECB":
                iv = None
            if iv and not core.is_bits(iv, 8):
                raise ValueError("IV harus tepat 8 bit biner (atau kosongkan jika tidak diketahui).")
            t0 = time.perf_counter()
            results = core.known_plaintext_attack(pt, ct, mode, iv)
            dt = (time.perf_counter() - t0) * 1000
        except ValueError as e:
            messagebox.showerror("Input tidak valid", str(e))
            return

        o = self.bf_out
        with unlocked(o):
            o.delete("1.0", "end")
            o.insert("end", f"Plainteks diketahui : {len(pt)} byte ({pt.hex()})\n", "n")
            o.insert("end", f"Cipherteks          : {len(ct)} byte ({ct.hex()})\n", "n")
            o.insert("end", f"IV diketahui        : {iv if iv else 'tidak'}\n", "n")
            o.insert("end", f"Waktu total         : {dt:.1f} ms (1024 kunci per hipotesis)\n", "n")
            hits = []
            for r in results:
                m = r["mode"]
                o.insert("end", f"\n=== Hipotesis mode {m} ===\n", "h")
                if not r["informative"]:
                    o.insert("end", "Tidak ada informasi: CBC tanpa IV dan hanya 1 blok. Untuk SETIAP kunci ada IV yang\n"
                                    "cocok, jadi 1024 kunci semuanya masih kandidat. Butuh minimal 2 blok plainteks\n"
                                    "yang diketahui (blok ke-2 dst. memakai cipherteks sebelumnya, bukan IV).\n", "warn")
                    continue
                f = r["found"]
                o.insert("end", f"Pasangan blok dipakai : {r['pairs']}"
                                + ("  (blok 1 memakai IV)" if r["iv_used"] else
                                   ("  (blok 1 dilewati: IV tidak diketahui)" if m == "CBC" else "")) + "\n", "n")
                if r["chance"] >= 1:
                    o.insert("end", f"Perkiraan kunci salah yang lolos kebetulan: sekitar {r['chance']:.0f} "
                                    f"(hanya {r['pairs']} pasangan blok)\n", "n")
                else:
                    o.insert("end", "Peluang kunci salah lolos kebetulan: sangat kecil\n", "n")
                if not f:
                    if mode == "AUTO":
                        o.insert("end", f"Hipotesis {m} DITOLAK: tidak ada kunci yang konsisten dengan data.\n", "warn")
                    else:
                        o.insert("end", f"Tidak ada kunci cocok: data tidak konsisten dengan mode {m} "
                                        "(coba mode lain, atau periksa data).\n", "err")
                    continue
                hits.append(r)
                o.insert("end", f"Kunci cocok : {len(f)}\n", "ok")
                for k in f[:16]:
                    o.insert("end", f"   {k}\n", "ok")
                if len(f) > 16:
                    o.insert("end", f"   ... dan {len(f) - 16} lainnya\n", "n")
                if len(f) == 1:
                    key = f[0]
                    use_iv = iv if iv else (r["iv_recovered"] or "00000000")
                    d, _ = core.run_bytes(ct, key, m, use_iv, decrypt=True)
                    txt = d.decode("utf-8", "replace")
                    o.insert("end", f"Kunci TUNGGAL ditemukan: {key}\n", "ok")
                    if r["iv_recovered"]:
                        o.insert("end", f"IV terpulihkan   : {r['iv_recovered']}   (IV = D(C1) XOR P1, "
                                        "karena plainteks blok 1 diketahui)\n", "ok")
                    o.insert("end", f"Seluruh cipherteks didekripsi: '{txt}'  (hex {d.hex()})\n", "ok")
                else:
                    o.insert("end", "Lebih dari 1 kandidat. Tambah plainteks yang diketahui untuk mempersempit.\n", "warn")
            if mode == "AUTO":
                o.insert("end", "\n--- Kesimpulan ---\n", "h")
                if len(hits) == 1:
                    o.insert("end", f"Hanya hipotesis {hits[0]['mode']} yang punya kunci konsisten -> kemungkinan besar "
                                    f"mode yang dipakai {hits[0]['mode']}.\n", "ok")
                elif len(hits) == 2:
                    o.insert("end", "Kedua hipotesis punya kandidat -> data terlalu sedikit untuk menentukan mode.\n", "warn")
                else:
                    o.insert("end", "Tidak ada hipotesis yang punya kunci konsisten.\n", "err")
        o.yview_moveto(0)
        self.status.set("Brute force selesai. Lihat hasil di tab Uji Keamanan.")

    def run_ecb_demo(self):
        key = self.key.get().strip()
        if not core.is_bits(key, 10):
            messagebox.showerror("Kunci belum valid", "Isi kunci 10 bit di panel kiri dulu.")
            return
        data = b"AAAAAAAA"
        iv_left = self.iv.get().strip()
        if core.is_bits(iv_left, 8):
            iv, src = iv_left, "dari panel kiri"
        else:
            iv, src = format(secrets.randbits(8), "08b"), "acak (IV panel kiri kosong/tidak valid)"
        ecb, _ = core.run_bytes(data, key, "ECB")
        cbc, _ = core.run_bytes(data, key, "CBC", iv)
        txt = (f"Parameter : kunci {key} (dari panel kiri) | IV {iv} ({src})\n"
               f"Data tetap: AAAAAAAA = {data.hex()}\n\n"
               f"ECB : {ecb.hex()}   <- blok sama => cipherteks sama\n"
               f"CBC : {cbc.hex()}   <- tiap blok berbeda\n")
        set_readonly(self.ecb_out, txt)

    # ---- test vector
    def _build_vectors(self):
        sf = ScrollFrame(self.t_vec, PANEL)
        sf.pack(fill="both", expand=True)
        pad = tk.Frame(sf.inner, bg=PANEL, padx=16, pady=10)
        pad.pack(fill="both", expand=True)
        self._banner(pad, "Data tab ini tetap (lihat TEST_VECTORS di sdes_core.py). 'Muat ke form' mengisi panel kiri, lalu "
                          "tekan PROSES. 'Jalankan semua pengujian' menampilkan PASS/FAIL."
                     ).pack(fill="x", pady=(0, 8))
        for i, v in enumerate(core.TEST_VECTORS):
            card = tk.Frame(pad, bg=PANEL, padx=12, pady=8, highlightbackground=ACC2, highlightthickness=1)
            card.pack(fill="x", pady=(0, 8))
            top = tk.Frame(card, bg=PANEL)
            top.pack(fill="x")
            tk.Label(top, text=v["nama"], bg=PANEL, fg=ACC2, font=UI_B).pack(side="left")
            ttk.Button(top, text="Muat ke form", command=lambda i=i: self.load_vector(i)).pack(side="right")
            tk.Label(card, text="Sumber: " + v["sumber"], bg=PANEL, fg=MUTED, font=SMALL, anchor="w",
                     justify="left", wraplength=720).pack(fill="x", pady=(2, 0))
            tk.Label(card, bg=PANEL, fg=FG, font=MONO, anchor="w", justify="left",
                     text=f"kunci {v['key']}  |  plainteks {v['pt']}  |  cipherteks harapan {v['ct']}\n"
                          f"K1 {v['k1']}  |  K2 {v['k2']}").pack(fill="x", pady=(4, 0))
        r = tk.Frame(pad, bg=PANEL)
        r.pack(anchor="w", pady=(2, 8))
        ttk.Button(r, text="Jalankan semua pengujian", style="Accent.TButton",
                   command=self.run_vectors).pack(side="left")
        h, self.vec_out = scrolled_text(pad, readonly=True, bg=PANEL, height=18, background="#0e1730",
                                        fg=FG, font=MONO, padx=12, pady=10, wrap="word")
        h.pack(fill="x")
        self._autowrap_all(pad)
        for tag, col in (("pass", OK), ("fail", ERR), ("h", ACC2), ("n", MUTED), ("info", WARN)):
            self.vec_out.tag_configure(tag, foreground=col,
                                       font=MONO_B if tag in ("pass", "fail") else
                                       (("Consolas", 11, "bold") if tag == "h" else MONO))
        with unlocked(self.vec_out):
            self._write_vector_params(initial=True)

    def _write_vector_params(self, initial=False):
        o = self.vec_out
        o.insert("end", "Data pengujian tambahan (selain dua vektor di atas)\n", "h")
        o.insert("end", "  Round-trip: seluruh 1024 kunci x 256 plainteks (tambahan, bukan vektor standar)\n", "n")
        o.insert("end", '  Teks UTF-8: "Halo Kripto 2026! Test S-DES", kunci 1010000010, IV 10101010 (ECB & CBC)\n', "n")
        if initial:
            o.insert("end", "\nTekan 'Jalankan semua pengujian' untuk melihat hasil PASS/FAIL.\n", "info")

    def run_vectors(self):
        o = self.vec_out
        with unlocked(o):
            o.delete("1.0", "end")
            self._write_vector_params()
            allok = True

            def line(ok, text):
                nonlocal allok
                allok &= ok
                o.insert("end", "[PASS] " if ok else "[FAIL] ", "pass" if ok else "fail")
                o.insert("end", text + "\n")

            o.insert("end", "\n1. Test vector\n", "h")
            for v in core.TEST_VECTORS:
                k1, k2 = core.generate_keys(v["key"])
                o.insert("end", f"   {v['nama']}   (kunci {v['key']})\n", "n")
                line(k1 == v["k1"], f"K1 = {k1}   (harapan {v['k1']})")
                line(k2 == v["k2"], f"K2 = {k2}   (harapan {v['k2']})")
                ct = core.encrypt_block(v["pt"], v["key"])
                pt = core.decrypt_block(v["ct"], v["key"])
                line(ct == v["ct"], f"Enkripsi {v['pt']} -> {ct}   (harapan {v['ct']})")
                line(pt == v["pt"], f"Dekripsi {v['ct']} -> {pt}   (harapan {v['pt']})")

            o.insert("end", "\n2. Round-trip semua 256 plainteks x 1024 kunci (kunci 0000000000 s.d. 1111111111)\n", "h")
            bad = 0
            for k in range(1024):
                key = format(k, "010b")
                k1, k2 = core.generate_keys(key)
                seen = set()
                for m in range(256):
                    pt = format(m, "08b")
                    ct = core.process_block(pt, k1, k2)
                    seen.add(ct)
                    if core.process_block(ct, k2, k1) != pt:
                        bad += 1
                if len(seen) != 256:
                    bad += 1
            line(bad == 0, f"{1024 * 256} blok: D(E(m)) = m dan E bijektif untuk setiap kunci (gagal: {bad})")

            o.insert("end", '\n3. Teks UTF-8, kunci 1010000010, IV 10101010\n', "h")
            msg = "Halo Kripto 2026! Test S-DES".encode("utf-8")
            for mode in ("ECB", "CBC"):
                c, _ = core.run_bytes(msg, "1010000010", mode, "10101010")
                d, _ = core.run_bytes(c, "1010000010", mode, "10101010", decrypt=True)
                line(d == msg, f"{mode}: cipherteks {c.hex()[:24]}... -> dekripsi '{d.decode('utf-8', 'replace')}'")

            o.insert("end", "\n" + ("SEMUA PENGUJIAN LULUS" if allok else "ADA PENGUJIAN GAGAL") + "\n",
                     "pass" if allok else "fail")
        self.status.set("Pengujian test vector selesai.")

    # --------------------------------------------------------- logika UI
    def on_op_change(self):
        enc = self.op.get() == "Enkripsi"
        ins = ("Teks (UTF-8)", "Hex", "Biner") if enc else ("Hex", "Biner", "Base64")
        outs = ("Hex", "Biner", "Base64") if enc else ("Teks (UTF-8)", "Hex", "Biner")
        self.in_cb["values"] = ins
        self.out_cb["values"] = outs
        self.in_fmt.set(ins[0])
        self.out_fmt.set(outs[0])

    def on_mode_change(self):
        cbc = self.mode.get() == "CBC"
        self.iv_entry.state(["!disabled"] if cbc else ["disabled"])
        self.iv_btn.state(["!disabled"] if cbc else ["disabled"])
        if cbc and not self.iv.get():
            self.rand_iv()
        self._validate()

    def _validate(self):
        k = self.key.get().strip()
        if not k:
            self.key_hint.config(text="Masukkan 10 digit 0/1", fg=MUTED)
        elif core.is_bits(k, 10):
            self.key_hint.config(text="Kunci valid (10 bit)", fg=OK)
        else:
            self.key_hint.config(text=f"Belum valid: {len(k)}/10 bit, hanya 0 dan 1", fg=ERR)
        if self.mode.get() == "CBC":
            v = self.iv.get().strip()
            if core.is_bits(v, 8):
                self.iv_hint.config(text="IV valid (8 bit)", fg=OK)
            else:
                self.iv_hint.config(text=f"IV harus 8 bit biner ({len(v)}/8)", fg=ERR if v else MUTED)
        else:
            self.iv_hint.config(text="tidak dipakai di ECB", fg=MUTED)

    def rand_key(self):
        self.key.set(format(secrets.randbits(10), "010b"))

    def rand_iv(self):
        self.iv.set(format(secrets.randbits(8), "08b"))

    def key_from_char(self):
        ch = simpledialog.askstring(
            "Kunci dari huruf",
            "Huruf kunci (mis. huruf terakhir nama, kecil).\nKunci = ASCII 8 bit + '01':", parent=self)
        if not ch:
            return
        try:
            self.key.set(core.char_to_key(ch[0]))
        except ValueError as e:
            messagebox.showerror("Salah", str(e))

    def load_vector(self, i):
        """Mengisi panel kiri dengan test vector ke-i."""
        v = core.TEST_VECTORS[i]
        self.op.set("Enkripsi")
        self.mode.set("ECB")
        self.on_op_change()
        self.in_fmt.set("Biner")
        self.out_fmt.set("Biner")
        self.key.set(v["key"])
        self.in_text.delete("1.0", "end")
        self.in_text.insert("1.0", v["pt"])
        self.on_mode_change()
        self.status.set(f"{v['nama']} dimuat: kunci {v['key']}, plainteks {v['pt']}. "
                        f"Tekan PROSES, harapan cipherteks {v['ct']}.")

    def clear(self):
        self.in_text.delete("1.0", "end")
        self.last_output_bytes = b""
        self.last_view = ("Hex", "", True)
        set_readonly(self.res_out, "")
        for i in self.tv.get_children():
            self.tv.delete(i)
        self.res_info.config(text="")
        self.flow_data = []
        self.kflow_data = []
        self.draw_flow()
        set_readonly(self.trace_txt, "")

    def swap(self):
        if not self.last_output_bytes:
            messagebox.showinfo("Belum ada hasil", "Proses sesuatu dulu.")
            return
        # operasi dibalik berdasarkan proses terakhir
        was_enc = self.last_op == "Enkripsi"
        self.op.set("Dekripsi" if was_enc else "Enkripsi")
        self.on_op_change()
        fmt, txt, valid = self.last_view
        note = ""
        if not valid:                 # hasil teks bukan UTF-8 sah: pakai Hex agar data tidak rusak
            fmt = "Hex"
            txt = self.last_output_bytes.hex()
            note = " (hasil bukan UTF-8 valid, dipakai format Hex agar data tidak rusak)"
        self.in_fmt.set(fmt)
        self.in_text.delete("1.0", "end")
        self.in_text.insert("1.0", txt)
        self.status.set(f"Output ({fmt}) dipindah menjadi input dan operasi dibalik{note}. Tekan PROSES.")

    # ------------------------------------------------------------ proses
    def process(self):
        try:
            key = self.key.get().strip()
            if not core.is_bits(key, 10):
                raise ValueError("Kunci harus tepat 10 bit biner (hanya 0 dan 1).")
            mode = self.mode.get()
            iv = self.iv.get().strip() if mode == "CBC" else None
            if mode == "CBC" and not core.is_bits(iv, 8):
                raise ValueError("IV harus tepat 8 bit biner untuk mode CBC.")
            data = parse_data(self.in_text.get("1.0", "end"), self.in_fmt.get())
            decrypt = self.op.get() == "Dekripsi"
            tr = core.Trace()
            out, blocks = core.run_bytes(data, key, mode, iv, decrypt, tr)
        except ValueError as e:
            messagebox.showerror("Input tidak valid", str(e))
            self.status.set("Gagal: " + str(e))
            return

        self.last_trace = tr
        self.last_output_bytes = out
        self.last_in = (self.in_fmt.get(), self.in_text.get("1.0", "end").rstrip("\n"))
        self.last_pair = (out, data, mode, iv) if decrypt else (data, out, mode, iv)
        self.render_trace(tr)
        self.flow_data = tr.flow
        self.kflow_data = tr.kflow
        self.draw_flow()

        of = self.out_fmt.get()
        note = ""
        valid = True
        if of == "Hex":
            shown = out.hex()
        elif of == "Biner":
            shown = bits_spaced("".join(format(b, "08b") for b in out))
        elif of == "Base64":
            shown = base64.b64encode(out).decode()
        else:
            try:
                shown = out.decode("utf-8")
            except UnicodeDecodeError:
                shown = out.decode("utf-8", "replace")
                valid = False
                note = "Bukan UTF-8 valid (kunci/IV/mode kemungkinan salah)."
        self.last_op = "Dekripsi" if decrypt else "Enkripsi"
        self.last_view = (of, shown, valid)
        self.res_title.config(text=f"Hasil {self.op.get()} ({of})")
        set_readonly(self.res_out, shown)
        self.res_info.config(text=f"{len(out)} blok  |  kunci {key}  |  mode {mode}" +
                                  (f"  |  IV {iv}" if iv else "") + (f"  |  {note}" if note else ""),
                             fg=WARN if note else MUTED)

        self.set_pre_heading(decrypt, mode)
        for i in self.tv.get_children():
            self.tv.delete(i)
        for i, b in enumerate(blocks, 1):
            pre = "-" if mode == "ECB" else b["pre"]
            self.tv.insert("", "end", values=(i, b["in"], pre, b["out"], format(int(b["out"], 2), "02x")))
        self.status.set(f"{self.op.get()} selesai: {len(out)} blok. Lihat tab 'Step-by-Step Trace' untuk rincian blok pertama.")

    def copy_result(self):
        self.clipboard_clear()
        self.clipboard_append(self.res_out.get("1.0", "end").strip())
        self.status.set("Hasil disalin ke clipboard.")

    def copy_trace(self):
        if self.last_trace:
            self.clipboard_clear()
            self.clipboard_append(self.last_trace.as_text())
            self.status.set("Trace disalin ke clipboard.")


if __name__ == "__main__":
    App().mainloop()