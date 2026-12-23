"""
Tests for password_checker.py  (standard library only)
Run with:  py -m unittest test_password_checker -v
"""
import os
import tempfile
import unittest
import urllib.error

import password_checker as pc


class TestStrength(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        r = pc.analyze("password")
        self.assertTrue(r["common"])
        self.assertEqual(r["rating"], "Very weak")

    def test_leetspeak_does_not_fool_it(self):
        self.assertLess(pc.analyze("P@ssw0rd")["bits"], 20)

    def test_repeats_sequences_keyboard(self):
        self.assertLess(pc.analyze("aaaaaaaaaaaa")["bits"], 25)
        self.assertLess(pc.analyze("abcdefgh")["bits"], 25)
        self.assertLess(pc.analyze("qwertyuiop")["bits"], 25)

    def test_pattern_types_reported(self):
        kinds = {p["type"] for p in pc.analyze("zzzzwertyu1999")["patterns"]}
        self.assertTrue({"repeated characters", "keyboard pattern", "year"} <= kinds)

    def test_random_password_is_strong(self):
        r = pc.analyze("k7#Qz!v9Lp2@Xw8m")
        self.assertEqual(r["rating"], "Very strong")
        self.assertEqual(r["patterns"], [])

    def test_longer_is_stronger(self):
        self.assertGreater(pc.analyze("k7#Qz!v9Lp2@Xw8m")["bits"], pc.analyze("k7#Qz!v9")["bits"])

    def test_word_plus_digit_is_weak(self):
        self.assertLess(pc.analyze("Dragon2024!")["bits"], 40)

    def test_famous_passphrase_is_common(self):
        self.assertTrue(pc.analyze("correct horse battery staple")["common"])

    def test_random_word_passphrase_is_estimated_per_word(self):
        r = pc.analyze("maple tiger orbit velvet")
        self.assertGreaterEqual(r["bits"], 60)
        self.assertLess(r["bits"], 80)  # not the ~110 bits a per-character count would give
        self.assertEqual(r["patterns"][0]["type"], "passphrase")

    def test_empty(self):
        self.assertEqual(pc.analyze("")["rating"], "Very weak")

    def test_result_never_contains_password(self):
        pw = "SuperSecret_unique_Zq9"
        self.assertNotIn(pw, repr(pc.analyze(pw)))


class TestCrackTime(unittest.TestCase):
    def test_humanize(self):
        self.assertEqual(pc.humanize(0.2), "instantly")
        self.assertEqual(pc.humanize(30), "30 seconds")
        self.assertEqual(pc.humanize(3600 * 5), "5 hours")
        self.assertIn("years", pc.humanize(1e12))

    def test_three_scenarios(self):
        self.assertEqual(len(pc.crack_times(50)), 3)


class TestBreachCheck(unittest.TestCase):
    # SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    def test_found(self):
        seen = {}

        def fake(prefix, timeout):
            seen["prefix"] = prefix
            return "0000000000000000000000000000000000A:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n"

        self.assertEqual(pc.breach_count("password", fetch=fake), 9545824)
        self.assertEqual(seen["prefix"], "5BAA6")  # only 5 chars are ever sent

    def test_not_found(self):
        self.assertEqual(pc.breach_count("password", fetch=lambda p, t: "ABC:1\r\n"), 0)

    def test_offline_returns_none(self):
        def boom(prefix, timeout):
            raise urllib.error.URLError("offline")

        self.assertIsNone(pc.breach_count("password", fetch=boom))


class TestGenerator(unittest.TestCase):
    def test_length_and_classes(self):
        for _ in range(50):
            pw = pc.generate(16)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(c in pc.SYMBOLS for c in pw))

    def test_no_symbols(self):
        self.assertTrue(pc.generate(20, symbols=False).isalnum())

    def test_unique(self):
        self.assertEqual(len({pc.generate(16) for _ in range(100)}), 100)

    def test_too_short(self):
        with self.assertRaises(ValueError):
            pc.generate(4)

    def test_generated_is_strong(self):
        self.assertGreaterEqual(pc.analyze(pc.generate(16))["bits"], 80)


class TestWordlist(unittest.TestCase):
    def test_external_wordlist(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("zebrafish\nunicornpower\n")
            path = f.name
        try:
            words = pc.load_wordlist(path)
            self.assertLess(pc.analyze("zebrafish", words)["bits"], 10)
            self.assertGreater(pc.analyze("zebrafish")["bits"], 30)  # unknown to the built-in list
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
