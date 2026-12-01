"""
sdes_core.py
============
Implementasi Simplified-DES (S-DES) dari nol, TANPA library kriptografi.

Semua operasi (permutasi, pergeseran, XOR, S-Box, pembangkitan kunci,
enkripsi, dekripsi) ditulis sendiri. Bit direpresentasikan sebagai string
'0'/'1' agar mudah ditampilkan pada Step-by-Step Trace.

Urutan langkah mengikuti materi Pertemuan 8:
  Key generation : P10 -> split -> LS-1 -> P8 (K1) -> LS-2 -> P8 (K2)
  Enkripsi       : IP -> fk(K1) -> SW -> fk(K2) -> IP^-1
  Dekripsi       : sama, tetapi kunci dipakai terbalik (K2 dulu, lalu K1)
"""

# ----------------------------------------------------------------------
# Tabel standar S-DES (sama dengan materi Pertemuan 8)
# ----------------------------------------------------------------------
P10 = (3, 5, 2, 7, 4, 10, 1, 9, 8, 6)
P8 = (6, 3, 7, 4, 8, 5, 10, 9)
P4 = (2, 4, 3, 1)
IP = (2, 6, 3, 1, 4, 8, 5, 7)
IP_INV = (4, 1, 3, 5, 7, 2, 8, 6)
EP = (4, 1, 2, 3, 2, 3, 4, 1)

S0 = (
    (1, 0, 3, 2),
    (3, 2, 1, 0),
    (0, 2, 1, 3),
    (3, 1, 3, 2),
)
S1 = (
    (0, 1, 2, 3),
    (2, 0, 1, 3),
    (3, 0, 1, 0),
    (2, 1, 0, 3),
)


# ----------------------------------------------------------------------
# Trace: wadah rincian perhitungan (dirender oleh GUI)
# ----------------------------------------------------------------------
class Trace:
    def __init__(self):
        self.items = []   # (style, payload)
        self.flow = []    # (judul, nilai) untuk diagram alur blok
        self.kflow = []   # (judul, nilai) untuk diagram alur key generation

    def h1(self, text):
        self.items.append(("h1", text))

    def h2(self, text):
        self.items.append(("h2", text))

    def kv(self, label, value, note=""):
        self.items.append(("kv", (label, value, note)))

    def note(self, text):
        self.items.append(("note", text))

    def result(self, label, value):
        self.items.append(("result", (label, value)))

    def sep(self):
        self.items.append(("sep", ""))

    def step(self, title, value):
        self.flow.append((title, value))

    def kstep(self, title, value):
        self.kflow.append((title, value))

    def as_text(self):
        """Versi teks polos (untuk disalin / disimpan)."""
        lines = []
        for style, p in self.items:
            if style == "h1":
                lines.append("=" * 64)
                lines.append(p)
                lines.append("=" * 64)
            elif style == "h2":
                lines.append("")
                lines.append("--- " + p + " ---")
            elif style == "kv":
                a, b, c = p
                lines.append(f"{a:<28}: {b}" + (f"   ({c})" if c else ""))
            elif style == "result":
                lines.append(f">> {p[0]}: {p[1]}")
            elif style == "note":
                lines.append("   * " + p)
            else:
                lines.append("")
        return "\n".join(lines)


# ----------------------------------------------------------------------
# Operasi bit dasar
# ----------------------------------------------------------------------
def is_bits(s, n):
    return len(s) == n and all(c in "01" for c in s)


def permute(bits, table):
    """Permutasi: output[i] = bits[table[i]-1] (indeks tabel mulai dari 1)."""
    return "".join(bits[i - 1] for i in table)


def xor(a, b):
    return "".join("0" if x == y else "1" for x, y in zip(a, b))


def left_shift(bits, n):
    n %= len(bits)
    return bits[n:] + bits[:n]


def sbox_lookup(box, nibble):
    """Baris = bit ke-1 & ke-4, kolom = bit ke-2 & ke-3. Return (r, c, nilai, 2-bit)."""
    r = int(nibble[0] + nibble[3], 2)
    c = int(nibble[1] + nibble[2], 2)
    v = box[r][c]
    return r, c, v, format(v, "02b")


# ----------------------------------------------------------------------
# Pembangkitan kunci
# ----------------------------------------------------------------------
def generate_keys(key10, trace=None):
    """Return (K1, K2) dari kunci master 10 bit."""
    if not is_bits(key10, 10):
        raise ValueError("Kunci harus tepat 10 bit biner.")
    t = trace
    p10 = permute(key10, P10)
    l0, r0 = p10[:5], p10[5:]
    l1, r1 = left_shift(l0, 1), left_shift(r0, 1)
    k1 = permute(l1 + r1, P8)
    l2, r2 = left_shift(l1, 2), left_shift(r1, 2)
    k2 = permute(l2 + r2, P8)

    if t:
        t.h1("PEMBANGKITAN KUNCI (Key Generation)")
        t.kv("Kunci master (10 bit)", key10)
        t.kv("P10", p10, "tabel P10 = " + " ".join(map(str, P10)))
        t.kv("Dibagi dua", f"{l0}  |  {r0}", "kiri 5 bit | kanan 5 bit")
        t.kv("LS-1 (geser kiri 1)", f"{l1}  |  {r1}")
        t.kv("P8 -> K1", k1, "tabel P8 = " + " ".join(map(str, P8)))
        t.kv("LS-2 (geser kiri 2 lagi)", f"{l2}  |  {r2}", "dari hasil LS-1")
        t.kv("P8 -> K2", k2)
        t.result("K1", k1)
        t.result("K2", k2)
        t.kstep("Kunci master (10 bit)", key10)
        t.kstep("P10", f"{p10[:5]} | {p10[5:]}")
        t.kstep("LS-1 (geser kiri 1)", f"{l1} | {r1}")
        t.kstep("P8  ->  K1", k1)
        t.kstep("LS-2 (geser kiri 2 lagi)", f"{l2} | {r2}")
        t.kstep("P8  ->  K2", k2)
    return k1, k2


# ----------------------------------------------------------------------
# Fungsi fk (satu putaran Feistel)
# ----------------------------------------------------------------------
def fk(left, right, subkey, trace=None, rnd=1):
    """Return left baru = left XOR P4(S-Box(EP(right) XOR subkey))."""
    t = trace
    ep = permute(right, EP)
    x = xor(ep, subkey)
    a, b = x[:4], x[4:]
    r0, c0, v0, s0 = sbox_lookup(S0, a)
    r1, c1, v1, s1 = sbox_lookup(S1, b)
    sb = s0 + s1
    p4 = permute(sb, P4)
    new_left = xor(left, p4)

    if t:
        t.h2(f"PUTARAN {rnd}  (fk dengan K{rnd} = {subkey})")
        t.kv("Input L | R", f"{left}  |  {right}")
        t.kv("EP(R)", ep, "EP = " + " ".join(map(str, EP)))
        t.kv(f"EP(R) XOR K{rnd}", x, f"{ep} XOR {subkey}")
        t.kv("Dibagi untuk S-Box", f"{a}  |  {b}", "kiri -> S0, kanan -> S1")
        t.kv("S0", f"baris={a[0]+a[3]}({r0}) kolom={a[1]+a[2]}({c0})  ->  S0[{r0}][{c0}] = {v0} = {s0}")
        t.kv("S1", f"baris={b[0]+b[3]}({r1}) kolom={b[1]+b[2]}({c1})  ->  S1[{r1}][{c1}] = {v1} = {s1}")
        t.kv("Gabungan S0 | S1", sb)
        t.kv("P4", p4, "P4 = " + " ".join(map(str, P4)))
        t.kv("L XOR P4", new_left, f"{left} XOR {p4}")
        t.result(f"Hasil fk putaran {rnd} (L' | R)", f"{new_left}  |  {right}")
    return new_left


# ----------------------------------------------------------------------
# Satu blok 8 bit
# ----------------------------------------------------------------------
def process_block(block, first_key, second_key, trace=None):
    """Alur S-DES satu blok: IP -> fk(first) -> SW -> fk(second) -> IP^-1."""
    if not is_bits(block, 8):
        raise ValueError("Blok harus 8 bit.")
    t = trace
    ip = permute(block, IP)
    left, right = ip[:4], ip[4:]
    if t:
        t.h2("PERMUTASI AWAL (IP)")
        t.kv("Blok input", block)
        t.kv("IP", ip, "IP = " + " ".join(map(str, IP)))
        t.kv("Dibagi L | R", f"{left}  |  {right}")
        t.step("Input ke S-DES", block)
        t.step("IP (Initial Permutation)", ip)

    new_left = fk(left, right, first_key, t, 1)
    if t:
        t.step(f"Putaran 1: fk (kunci {first_key})", new_left + right)

    # Switch (SW)
    sw_left, sw_right = right, new_left
    if t:
        t.h2("SWITCH (SW)")
        t.kv("Sebelum SW (L' | R)", f"{new_left}  |  {right}")
        t.kv("Sesudah SW (R | L')", f"{sw_left}  |  {sw_right}", "kedua nibble ditukar")
        t.step("SW (Switch)", sw_left + sw_right)

    new_left2 = fk(sw_left, sw_right, second_key, t, 2)
    pre = new_left2 + sw_right
    if t:
        t.step(f"Putaran 2: fk (kunci {second_key})", pre)

    out = permute(pre, IP_INV)
    if t:
        t.h2("PERMUTASI BALIKAN (IP^-1)")
        t.kv("Sebelum IP^-1", pre)
        t.kv("IP^-1", out, "IP^-1 = " + " ".join(map(str, IP_INV)))
        t.result("Output blok 8 bit", out)
        t.step("IP^-1 -> Output", out)
    return out


def encrypt_block(block, key10, trace=None):
    k1, k2 = generate_keys(key10, trace)
    return process_block(block, k1, k2, trace)


def decrypt_block(block, key10, trace=None):
    k1, k2 = generate_keys(key10, trace)
    return process_block(block, k2, k1, trace)


# ----------------------------------------------------------------------
# Banyak byte: ECB atau CBC
# 1 byte = 1 blok S-DES (8 bit), sehingga TIDAK diperlukan padding.
# ----------------------------------------------------------------------
def run_bytes(data, key10, mode="ECB", iv8=None, decrypt=False, trace=None):
    """
    Enkripsi/dekripsi deretan byte.
    Return (hasil_bytes, daftar_info_blok).
    info blok: dict(in, pre, out) semuanya string 8 bit.
    """
    if mode not in ("ECB", "CBC"):
        raise ValueError("Mode harus ECB atau CBC.")
    if mode == "CBC" and not is_bits(iv8 or "", 8):
        raise ValueError("IV harus 8 bit biner untuk mode CBC.")
    if len(data) == 0:
        raise ValueError("Data kosong.")

    k1, k2 = generate_keys(key10, trace)
    ka, kb = (k2, k1) if decrypt else (k1, k2)
    prev = iv8
    out = bytearray()
    blocks = []
    n = len(data)

    for i, byte in enumerate(data):
        bits = format(byte, "08b")
        t = trace if i == 0 else None
        if t:
            t.h1(f"STEP-BY-STEP BLOK PERTAMA ({'DEKRIPSI' if decrypt else 'ENKRIPSI'}, mode {mode})")
            t.note(f"Total {n} blok (1 byte = 1 blok 8 bit). Rincian hanya untuk blok ke-1.")
            if decrypt:
                t.note("Dekripsi: urutan kunci dibalik -> K2 dipakai di putaran 1, K1 di putaran 2.")

        if not decrypt:
            if mode == "CBC":
                pre = xor(bits, prev)
                if t:
                    t.h2("CBC: XOR plainteks dengan IV")
                    t.kv("Plainteks", bits)
                    t.kv("IV", prev)
                    t.kv("Plainteks XOR IV", pre)
            else:
                pre = bits
            res = process_block(pre, ka, kb, t)
            if mode == "CBC":
                prev = res
            blocks.append({"in": bits, "pre": pre, "out": res})
        else:
            raw = process_block(bits, ka, kb, t)
            if mode == "CBC":
                res = xor(raw, prev)
                if t:
                    t.h2("CBC: XOR hasil dekripsi dengan IV")
                    t.kv("Hasil blok", raw)
                    t.kv("IV", prev)
                    t.kv("Plainteks", res, f"{raw} XOR {prev}")
                    t.result("Plainteks blok 1", res)
                prev = bits
            else:
                res = raw
            blocks.append({"in": bits, "pre": raw, "out": res})
        out.append(int(res, 2))

    return bytes(out), blocks


# ----------------------------------------------------------------------
# Utilitas bantu
# ----------------------------------------------------------------------
def char_to_key(ch):
    """Aturan tugas Pertemuan 8: kode ASCII 8 bit + '01' di belakang."""
    code = ord(ch)
    if code > 255:
        raise ValueError("Gunakan karakter ASCII.")
    return format(code, "08b") + "01"


def brute_force(pairs):
    """
    Serangan known-plaintext: coba semua 2^10 = 1024 kunci.
    pairs: daftar (plaintext8, ciphertext8). Return daftar kunci yang cocok.
    """
    found = []
    for k in range(1024):
        key = format(k, "010b")
        k1, k2 = generate_keys(key)
        if all(process_block(p, k1, k2) == c for p, c in pairs):
            found.append(key)
    return found


def known_plaintext_attack(pt, ct, mode="ECB", iv8=None):
    """
    Serangan known-plaintext dengan brute force 2^10 kunci.

    pt  : bytes plainteks yang diketahui penyerang (boleh LEBIH PENDEK dari ct:
          dianggap sebagai bagian awal pesan yang diketahui).
    ct  : bytes cipherteks (semua blok yang ditangkap penyerang).
    mode: "ECB", "CBC", atau "AUTO" (penyerang tidak tahu mode -> coba keduanya).
    iv8 : IV 8 bit jika penyerang mengetahuinya (opsional, hanya untuk CBC).

    Prinsip: ubah setiap blok menjadi pasangan (masukan_S-DES, keluaran_S-DES)
      ECB : (P_i, C_i)
      CBC : (P_1 XOR IV, C_1) jika IV diketahui, dan (P_i XOR C_{i-1}, C_i) untuk i >= 2
            (blok ke-2 dst. TIDAK butuh IV, karena yang dipakai adalah cipherteks blok sebelumnya)
    Kunci yang lolos semua pasangan = kandidat kunci.

    Return: daftar hasil per hipotesis mode (dict).
    """
    if len(pt) == 0 or len(ct) == 0:
        raise ValueError("Plainteks dan cipherteks yang diketahui tidak boleh kosong.")
    if len(pt) > len(ct):
        raise ValueError("Plainteks yang diketahui tidak boleh lebih panjang dari cipherteks.")
    if mode not in ("ECB", "CBC", "AUTO"):
        raise ValueError("Mode harus ECB, CBC, atau AUTO.")
    if iv8 and not is_bits(iv8, 8):
        raise ValueError("IV harus 8 bit biner.")

    pb = [format(b, "08b") for b in pt]
    cb = [format(b, "08b") for b in ct]
    hypotheses = ["ECB", "CBC"] if mode == "AUTO" else [mode]
    results = []
    for m in hypotheses:
        pairs = []
        iv_used = False
        for i, p in enumerate(pb):
            if m == "ECB":
                pairs.append((p, cb[i]))
            elif i == 0:
                if iv8:
                    pairs.append((xor(p, iv8), cb[0]))
                    iv_used = True
            else:
                pairs.append((xor(p, cb[i - 1]), cb[i]))
        informative = len(pairs) > 0
        found = brute_force(pairs) if informative else []
        # Jika kunci tunggal ketemu pada CBC tanpa IV, IV dapat dipulihkan dari blok 1:
        #   D(C1) = P1 XOR IV   ->   IV = D(C1) XOR P1   (P1 diketahui penyerang)
        iv_recovered = None
        if m == "CBC" and not iv_used and len(found) == 1:
            iv_recovered = xor(decrypt_block(cb[0], found[0]), pb[0])
        results.append({
            "mode": m,
            "pairs": len(pairs),
            "iv_used": iv_used,
            "informative": informative,
            "found": found,
            "iv_recovered": iv_recovered,
            # perkiraan jumlah kunci SALAH yang kebetulan lolos semua pasangan
            "chance": 1024 / (256 ** len(pairs)) if informative else 1024.0,
        })
    return results


# ----------------------------------------------------------------------
# Test vector
# 1. Contoh slide Pertemuan 8 ("B" dengan kunci "y"+01); K1, K2, dan
#    cipherteks sesuai contoh di slide.
# 2. Contoh S-DES buku Stallings, "Cryptography and Network Security"
#    (angka yang sama dimuat di https://www.sandilands.info/sgordon/teaching/
#    reports/simplified-des-example.pdf).
# ----------------------------------------------------------------------
TEST_VECTORS = [
    {
        "nama": "Vektor 1: contoh slide Pertemuan 8",
        "sumber": "Slide Pertemuan 8: plainteks 'B', kunci 'y'+01",
        "key": "0111100101", "pt": "01000010", "ct": "10100111",
        "k1": "00011110", "k2": "11011100",
    },
    {
        "nama": "Vektor 2: contoh buku Stallings",
        "sumber": "Stallings, Cryptography and Network Security (contoh S-DES; sumber luar)",
        "key": "1010000010", "pt": "01110010", "ct": "01110111",
        "k1": "10100100", "k2": "01000011",
    },
]