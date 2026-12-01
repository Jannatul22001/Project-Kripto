"""Unit test inti S-DES. Jalankan: python test_sdes.py"""
import unittest
import sdes_core as c


class TestSDES(unittest.TestCase):
    def test_keygen_stallings(self):
        self.assertEqual(c.generate_keys("1010000010"), ("10100100", "01000011"))

    def test_keygen_materi(self):
        # Contoh Pertemuan 8: kunci 'y' + 01
        self.assertEqual(c.generate_keys("0111100101"), ("00011110", "11011100"))

    def test_encrypt_stallings(self):
        self.assertEqual(c.encrypt_block("01110010", "1010000010"), "01110111")

    def test_decrypt_stallings(self):
        self.assertEqual(c.decrypt_block("01110111", "1010000010"), "01110010")

    def test_roundtrip_all(self):
        for k in range(0, 1024, 7):
            key = format(k, "010b")
            seen = set()
            for m in range(256):
                p = format(m, "08b")
                ct = c.encrypt_block(p, key)
                seen.add(ct)
                self.assertEqual(c.decrypt_block(ct, key), p)
            self.assertEqual(len(seen), 256)

    def test_modes(self):
        msg = "Halo S-DES ✓".encode("utf-8")
        for mode in ("ECB", "CBC"):
            ct, _ = c.run_bytes(msg, "0111001001", mode, "11001010")
            pt, _ = c.run_bytes(ct, "0111001001", mode, "11001010", decrypt=True)
            self.assertEqual(pt, msg)

    def test_char_key(self):
        self.assertEqual(c.char_to_key("r"), "0111001001")

    def test_bruteforce_contains_key(self):
        self.assertIn("1010000010", c.brute_force([("01110010", "01110111")]))

    def test_attack_ecb_single_block(self):
        r = c.known_plaintext_attack(b"\x72", b"\x77", "ECB")[0]
        self.assertEqual(len(r["found"]), 4)          # 1 pasangan -> 4 kandidat
        self.assertIn("1010000010", r["found"])

    def test_attack_cbc_iv_unknown_uses_block2(self):
        key = "0111001001"
        ct, _ = c.run_bytes(b"halo!", key, "CBC", "10101010")
        res = {r["mode"]: r for r in c.known_plaintext_attack(b"halo!", ct, "AUTO", None)}
        self.assertEqual(res["CBC"]["found"], [key])  # kunci ketemu tanpa IV
        self.assertEqual(res["ECB"]["found"], [])     # hipotesis ECB ditolak
        self.assertFalse(res["CBC"]["iv_used"])

    def test_attack_cbc_recovers_iv(self):
        key, iv = "0111001001", "10101010"
        ct, _ = c.run_bytes(b"halo!", key, "CBC", iv)
        r = c.known_plaintext_attack(b"halo!", ct, "CBC", None)[0]
        self.assertEqual(r["found"], [key])
        self.assertEqual(r["iv_recovered"], iv)       # IV rahasia terpulihkan
        pt, _ = c.run_bytes(ct, key, "CBC", r["iv_recovered"], decrypt=True)
        self.assertEqual(pt, b"halo!")                # seluruh pesan, byte pertama benar

    def test_vectors_all(self):
        for v in c.TEST_VECTORS:
            self.assertEqual(c.generate_keys(v["key"]), (v["k1"], v["k2"]))
            self.assertEqual(c.encrypt_block(v["pt"], v["key"]), v["ct"])
            self.assertEqual(c.decrypt_block(v["ct"], v["key"]), v["pt"])

    def test_vector_slide_is_first(self):
        v = c.TEST_VECTORS[0]
        self.assertEqual((v["pt"], v["key"], v["ct"]), ("01000010", "0111100101", "10100111"))

    def test_attack_cbc_one_block_no_iv_uninformative(self):
        ct, _ = c.run_bytes(b"h", "0111001001", "CBC", "10101010")
        r = c.known_plaintext_attack(b"h", ct, "CBC", None)[0]
        self.assertFalse(r["informative"])

    def test_attack_cbc_iv_known(self):
        key = "0111001001"
        ct, _ = c.run_bytes(b"halo!", key, "CBC", "10101010")
        r = c.known_plaintext_attack(b"halo!", ct, "CBC", "10101010")[0]
        self.assertEqual(r["found"], [key])
        self.assertTrue(r["iv_used"])

    def test_attack_plaintext_prefix_only(self):
        key = "1010000010"
        ct, _ = c.run_bytes(b"halo dunia", key, "ECB")
        r = c.known_plaintext_attack(b"hal", ct, "ECB")[0]   # hanya 3 byte pertama diketahui
        self.assertEqual(r["found"], [key])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            c.generate_keys("101")


if __name__ == "__main__":
    unittest.main(verbosity=2)