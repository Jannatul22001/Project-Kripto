# S-DES Lab — Project Akhir Praktikum Kriptografi 2026

Program GUI untuk enkripsi dan dekripsi **S-DES (Simplified DES)** yang ditulis tanpa library kriptografi.
Langkah algoritma mengikuti materi S-DES di slide Pertemuan 8.

## Identitas Kelompok

**Algoritma:** S-DES (Simplified DES) | **Mata kuliah:** Praktikum Kriptografi 2026 — Project Akhir

| No  | Nama                            | NPM          |
| --- | ------------------------------- | ------------ |
| 1   | Jannatul Salsabila Putri Sanesa | 140810220030 |
| 2   | Gabriella Marie Keira Wibawa    | 140810240086 |

## 1. Cara menjalankan

1. Python 3.9 atau lebih baru (Tkinter sudah termasuk di Windows/macOS; Linux: `sudo apt install python3-tk`).
2. Buka folder ini di VS Code, lalu jalankan `python app.py` di terminal (di Windows bisa juga `py app.py`).
3. Tidak ada paket tambahan. Unit test algoritma: `python test_sdes.py`.

| File           | Isi                                                                                           |
| -------------- | --------------------------------------------------------------------------------------------- |
| `sdes_core.py` | Algoritma S-DES: tabel, key generation, fk, SW, mode ECB/CBC, trace, brute force, test vector |
| `app.py`       | Antarmuka grafis (Tkinter)                                                                    |
| `test_sdes.py` | Unit test (test vector, round-trip, serangan)                                                 |

Library yang dipakai: `tkinter` (GUI), `base64` (format input/output), `secrets` (CSPRNG untuk kunci dan IV acak),
`time`, `contextlib`. Tidak ada library kriptografi.

## 2. Sumber nilai

| Nilai                                                                                                                       | Sumber                                                                                                                                                                                                             |
| --------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| P10, P8, P4, S0, S1, IP, IP⁻¹, EP                                                                                           | Slide Pertemuan 8 (nilai tetap)                                                                                                                                                                                    |
| Alur key generation, enkripsi (IP → fk(K1) → SW → fk(K2) → IP⁻¹), dekripsi (kunci terbalik)                                 | Slide Pertemuan 8                                                                                                                                                                                                  |
| Test vector 1: kunci `0111100101` ("y"+01), plainteks `01000010` ("B"), K1 `00011110`, K2 `11011100`, cipherteks `10100111` | Contoh di slide Pertemuan 8                                                                                                                                                                                        |
| Test vector 2: kunci `1010000010`, plainteks `01110010`, K1 `10100100`, K2 `01000011`, cipherteks `01110111`                | Contoh S-DES di buku Stallings, _Cryptography and Network Security_; angka yang sama ada di [Simplified DES example (Sandilands)](https://www.sandilands.info/sgordon/teaching/reports/simplified-des-example.pdf) |
| Mode ECB/CBC dan IV 8 bit                                                                                                   | Tambahan dari kriptografi umum, tidak ada di slide S-DES                                                                                                                                                           |

## 3. Mode ECB, CBC, dan IV

S-DES hanya mengenkripsi satu blok 8 bit dengan kunci 10 bit. Untuk pesan yang lebih panjang, pesan dipecah menjadi
blok 8 bit (1 byte = 1 blok, jadi tidak perlu padding) dan diproses dengan mode operasi. E() adalah enkripsi S-DES
dan D() dekripsinya.

|          | ECB (_Electronic Codebook_)                      | CBC (_Cipher Block Chaining_)                                          |
| -------- | ------------------------------------------------ | ---------------------------------------------------------------------- |
| Enkripsi | C1 = E(P1), C2 = E(P2), ...                      | C1 = E(P1 XOR IV), C2 = E(P2 XOR C1), ...                              |
| Dekripsi | P1 = D(C1), P2 = D(C2), ...                      | P1 = D(C1) XOR IV, P2 = D(C2) XOR C1, ...                              |
| IV       | tidak dipakai                                    | 8 bit, tidak rahasia, harus sama saat dekripsi                         |
| Sifat    | blok plainteks sama menghasilkan cipherteks sama | blok pertama memakai IV, blok berikutnya memakai cipherteks sebelumnya |

Tugas satu huruf di Pertemuan 8 setara dengan ECB satu blok. IV adalah parameter terpisah dari kunci. IV dan kunci
acak dibuat dengan `secrets`.

## 4. Panel kiri

- **Operasi dan mode:** Enkripsi/Dekripsi, ECB/CBC.
- **Kunci 10 bit:** diisi pengguna. _Acak_ membuat kunci acak; _Dari huruf_ memakai aturan Pertemuan 8 (ASCII 8 bit + `01`, mis. `r` → `0111001001`).
- **IV 8 bit:** aktif hanya di CBC; _Acak (CSPRNG)_ membuat IV acak.
- **Format input/output:** Teks (UTF-8), Hex, Biner, dan Base64. Format hanya cara menulis byte yang sama; Base64 bukan enkripsi (mis. `e0 9d 0d 2f 29` ditulis `4J0NLyk=`). Karakter non-ASCII memakai lebih dari 1 byte.
- **PROSES:** menjalankan enkripsi/dekripsi dan mengisi tab Hasil, Trace, dan Diagram.
- **Pakai output sbg input:** memindahkan hasil ke kotak input dan membalik operasi. Format input mengikuti format hasil yang tampil (Base64, Biner, atau Hex). Hasil dekripsi teks yang bukan UTF-8 sah dipindah sebagai Hex agar byte tidak rusak.
- **Bersihkan:** mengosongkan input dan hasil; kunci, IV, dan mode tetap.

## 5. Tab di panel kanan

- **Hasil:** hasil dalam format pilihan dan tabel per blok. Kolom "Nilai antara" bernilai `-` di ECB, plainteks XOR IV/C(i−1) pada CBC enkripsi, dan hasil S-DES sebelum XOR pada CBC dekripsi.
- **Step-by-Step Trace:** rincian blok pertama: key generation (P10, bagi dua, LS-1, P8 → K1, LS-2, P8 → K2), lalu 2 putaran (IP, EP, XOR kunci, S0/S1 dengan baris b1b4 dan kolom b2b3, P4, XOR dengan L, SW, IP⁻¹). Dekripsi memakai K2 lebih dulu.
- **Diagram Alur:** pembangkitan kunci (kiri) dan alur blok pertama (kanan); angkanya mengikuti input.
- **Tabel Algoritma:** konstanta S-DES.
- **Uji Keamanan:**
  - _A. Brute force known-plaintext:_ penyerang tahu sebagian plainteks dan cipherteksnya, lalu mencoba semua 1024 kunci. Mode bisa ECB, CBC, atau "tidak tahu" (keduanya dicoba); IV boleh dikosongkan. Pada CBC tanpa IV, blok 2 dan seterusnya tetap bisa dipakai, dan IV dipulihkan dari blok 1 (IV = D(C1) XOR P1) setelah kunci ditemukan.
  - _B. Demo ECB vs CBC:_ mengenkripsi `AAAAAAAA` dengan kunci dan IV dari panel kiri untuk memperlihatkan pola yang bocor di ECB.
- **Test Vector:** dua test vector tetap dengan tombol _Muat ke form_, dan _Jalankan semua pengujian_ untuk memeriksa K1, K2, enkripsi, dekripsi, round-trip 1024 kunci × 256 plainteks, dan teks UTF-8 di ECB/CBC.

## 6. Batasan

- Mode ECB/CBC dan IV adalah tambahan di luar slide S-DES.
- S-DES adalah algoritma pembelajaran dan tidak aman untuk data nyata.
