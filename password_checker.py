#!/usr/bin/env python3
"""
Password Strength Checker (advanced)
====================================
Defensive security tool - Cybersecurity internship, Project 2.

What it does
  * estimates real strength in bits of entropy, not just "has a symbol"
  * finds weak patterns: common passwords/words (including leetspeak such as
    p@ssw0rd), keyboard walks (qwerty), sequences (abcd, 4321), repeats
    (aaaa) and years (1999)
  * estimates crack time for three attacker scenarios
  * checks the Have I Been Pwned breach database with k-anonymity: only the
    first 5 characters of the password's SHA-1 hash ever leave your computer
  * generates strong random passwords with Python's `secrets` module
  * never stores or logs your password; the CLI reads it without echoing

Examples
  py password_checker.py                    (asks for the password, hidden)
  py password_checker.py --no-breach-check  (works offline)
  py password_checker.py --generate -l 20
  py password_checker.py --wordlist rockyou.txt

Standard library only. Strength numbers are estimates, not guarantees.
"""

import argparse
import getpass
import hashlib
import json
import math
import re
import secrets
import string
import sys
import urllib.error
import urllib.request

__version__ = "1.0"

# Ordered roughly by popularity: a word's position (rank) sets its guess cost.
COMMON = """
password 123456 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
123123 baseball abc123 football monkey letmein shadow master 666666 qwertyuiop
123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212
000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter
buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert
thomas hockey ranger daniel starwars klaster 112233 george computer michelle
jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777 pass maggie
159753 aaaaaa ginger princess joshua cheese amanda summer love ashley nicole
chelsea biteme matthew access yankees 987654321 dallas austin thunder taylor
matrix welcome admin login passw0rd password1 qwerty123 welcome1 root toor
guest test user hello secret internet cricket india krishna ganesh sachin
dhoni mumbai delhi bangalore iloveu flower lovely whatever hottie loveme
zaq12wsx abcd1234 abcdef abcdefgh winter spring autumn monsoon apple google
android iphone samsung facebook instagram whatsapp youtube netflix pokemon
naruto goku minecraft fortnite blue red green black white purple orange
""".split()

# Famous phrases that appear in every attacker's list.
PHRASES = ["correct horse battery staple", "let me in", "i love you", "open sesame",
           "password123", "to be or not to be", "the quick brown fox"]

# Passphrase = 3+ letter-only words joined by space, - or _
PASSPHRASE_RE = re.compile(r"[A-Za-z]{3,12}(?:[ \-_][A-Za-z]{3,12}){2,}")
WORD_BITS = 17.0   # each unknown word ~ one pick from a ~130,000-word dictionary

SYMBOLS = string.punctuation
LEET_I = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o",
                        "5": "s", "$": "s", "7": "t", "!": "i", "+": "t", "8": "b"})
LEET_L = {**LEET_I, ord("1"): "l"}

KEY_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
KEYWALKS = set()
for _row in KEY_ROWS:
    for _r in (_row, _row[::-1]):
        for _i in range(len(_r)):
            for _j in range(_i + 4, len(_r) + 1):
                KEYWALKS.add(_r[_i:_j])

# Guess rates (guesses per second) for the three attacker scenarios.
SCENARIOS = [
    ("Online attack (rate-limited, 100/s)", 1e2),
    ("Offline, slow hash such as bcrypt (10,000/s)", 1e4),
    ("Offline, fast hash such as MD5 on GPUs (10 billion/s)", 1e10),
]


# -------------------------------------------------------------- dictionary
def build_dictionary(words) -> dict[str, int]:
    """word -> rank (1 = most common). First occurrence wins."""
    d = {}
    for w in words:
        w = w.strip().lower()
        if w and w not in d:
            d[w] = len(d) + 1
    return d


def load_wordlist(path: str) -> dict[str, int]:
    """Load an external wordlist (one word per line, most common first)."""
    with open(path, encoding="utf-8", errors="ignore") as f:
        external = (line.strip() for line in f)
        return build_dictionary(list(external) + COMMON + PHRASES)


DEFAULT_WORDS = build_dictionary(COMMON + PHRASES)


# ---------------------------------------------------------------- analysis
def pool_size(pw: str) -> int:
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(c in SYMBOLS for c in pw): pool += len(SYMBOLS)
    if any(c == " " for c in pw): pool += 1
    if any(ord(c) > 127 for c in pw): pool += 128
    return max(pool, 2)


def rating_for(bits: float) -> str:
    if bits < 28: return "Very weak"
    if bits < 36: return "Weak"
    if bits < 60: return "Fair"
    if bits < 80: return "Strong"
    return "Very strong"


def humanize(seconds: float) -> str:
    if seconds < 1: return "instantly"
    units = [("second", 60), ("minute", 60), ("hour", 24), ("day", 365),
             ("year", 1000), ("thousand years", 1000), ("million years", 1000),
             ("billion years", 1000)]
    value = seconds
    for name, step in units:
        if value < step:
            n = int(value)
            return f"{n} {name}{'' if n == 1 or ' ' in name else 's'}"
        value /= step
    return "trillions of years or more"


def crack_times(bits: float) -> list[tuple[str, str]]:
    guesses = 2.0 ** min(bits, 1000) / 2  # on average the attacker needs half
    return [(name, humanize(guesses / rate)) for name, rate in SCENARIOS]


def analyze(password: str, words: dict[str, int] | None = None) -> dict:
    """Estimate password strength. Returns a dict that never contains the password."""
    words = words or DEFAULT_WORDS
    n = len(password)
    if n == 0:
        return {"length": 0, "bits": 0.0, "rating": "Very weak", "score": 0, "common": False,
                "patterns": [], "feedback": ["Enter a password."], "crack_times": crack_times(0)}

    pool = pool_size(password)
    base = math.log2(pool)
    low = password.lower()
    norm_i, norm_l = low.translate(LEET_I), low.translate(LEET_L)
    maxlen = max(len(w) for w in words)

    # 1) the whole password is a known common password (maybe with leetspeak)
    for variant in (low, norm_i, norm_l):
        if variant in words:
            bits = math.log2(words[variant] + 1) + (1 if variant != low else 0) \
                   + (1 if password != low else 0)
            return _result(password, bits, [(0, n, "common password")], True)

    # 2) passphrase of separate words: estimate per word, not per character
    if PASSPHRASE_RE.fullmatch(password):
        tokens = re.split(r"[ \-_]", password)
        bits = (len(tokens) - 1) * math.log2(3)
        for t in tokens:
            tl = t.lower()
            if tl in words:
                cost = math.log2(words[tl] + 1)
            else:
                cost = min(len(t) * math.log2(26 if t.islower() else 52), WORD_BITS)
            bits += cost + (1 if t != tl else 0)
        return _result(password, bits, [(0, n, "passphrase")], False)

    # 3) dynamic programming: cheapest way to "explain" the password
    def candidates(i):
        # repeated characters
        j = i
        while j < n and password[j] == password[i]:
            j += 1
        for L in range(3, j - i + 1):
            yield L, base + math.log2(L), "repeated characters"
        # sequences (abc, 4321)
        for step in (1, -1):
            j = i + 1
            while j < n and ord(low[j]) - ord(low[j - 1]) == step and low[j].isalnum():
                j += 1
            for L in range(3, j - i + 1):
                yield L, 6.0, "sequence"
        # keyboard walks
        for L in range(4, min(n - i, 10) + 1):
            if low[i:i + L] in KEYWALKS:
                yield L, 6.5, "keyboard pattern"
        # years
        if i + 4 <= n and password[i:i + 4].isdigit() and password[i:i + 2] in ("19", "20"):
            yield 4, 6.7, "year"
        # dictionary words, with leetspeak and capital letters
        for L in range(min(maxlen, n - i), 3, -1):
            for variant in (norm_i, norm_l):
                seg = variant[i:i + L]
                if seg in words:
                    cost = math.log2(words[seg] + 1)
                    cost += 1 if any(c.isupper() for c in password[i:i + L]) else 0
                    cost += 1 if seg != low[i:i + L] else 0
                    yield L, cost, "common word"
                    break

    INF = float("inf")
    dp = [INF] * (n + 1)
    back = [None] * (n + 1)
    dp[0] = 0.0
    for i in range(n):
        if dp[i] + base < dp[i + 1]:
            dp[i + 1], back[i + 1] = dp[i] + base, (i, None)
        for L, cost, label in candidates(i):
            if dp[i] + cost < dp[i + L]:
                dp[i + L], back[i + L] = dp[i] + cost, (i, label)

    patterns, pos = [], n
    while pos > 0:
        start, label = back[pos]
        if label:
            patterns.append((start, pos, label))
        pos = start
    return _result(password, dp[n], sorted(patterns), False)


def _result(password: str, bits: float, patterns, common: bool) -> dict:
    bits = round(max(bits, 1.0), 1)
    n = len(password)
    labels = sorted({p[2] for p in patterns})
    fb = []
    if common:
        fb.append("This is (or is a trivial variation of) a very common password.")
    for lab in labels:
        if lab != "common password":
            fb.append({"common word": "Contains a common word or name; attackers try these first.",
                       "keyboard pattern": "Contains a keyboard pattern such as 'qwerty'.",
                       "sequence": "Contains a sequence such as 'abcd' or '4321'.",
                       "repeated characters": "Contains repeated characters such as 'aaaa'.",
                       "year": "Contains a year; dates are easy to guess.",
                       "passphrase": "Looks like a passphrase. This estimate assumes the words were "
                                     "picked at random (not a quote, lyric or phrase you know). "
                                     "Add more words to make it stronger."}[lab])
    if n < 12:
        fb.append("Use at least 12 characters; 14 or more is better.")
    if not fb and bits < 80:
        fb.append("No obvious patterns. More length is the easiest way to improve it.")
    if bits >= 80 and not fb:
        fb.append("Looks strong. Use a different password for every account.")
    return {"length": n, "bits": bits, "rating": rating_for(bits), "score": int(min(bits, 100)),
            "common": common, "patterns": [{"start": s, "end": e, "type": t} for s, e, t in patterns],
            "feedback": fb, "crack_times": crack_times(bits)}


# ------------------------------------------------------------ breach check
def _fetch_range(prefix: str, timeout: float) -> str:
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "password-checker-internship", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def breach_count(password: str, fetch=None, timeout: float = 6.0):
    """How many times the password appears in known breaches.
    Returns an int (0 = not found) or None if the check could not run.

    k-anonymity: only the first 5 hex characters of the SHA-1 hash are sent.
    The service replies with every hash sharing that prefix, and the match is
    done locally, so the server never learns which password was checked."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        body = (fetch or _fetch_range)(prefix, timeout)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    for line in body.splitlines():
        h, _, count = line.strip().partition(":")
        if h == suffix:
            return int(count or 0)
    return 0


# --------------------------------------------------------------- generator
def generate(length: int = 16, symbols: bool = True, avoid_ambiguous: bool = False) -> str:
    """Random password using the OS's cryptographically secure generator."""
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        classes.append(SYMBOLS)
    if avoid_ambiguous:
        classes = ["".join(c for c in cl if c not in "O0Il1|`'\"") for cl in classes]
    if length < 8:
        raise ValueError("length must be at least 8")
    alphabet = "".join(classes)
    chars = [secrets.choice(cl) for cl in classes]  # at least one of each class
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# --------------------------------------------------------------------- CLI
def print_report(result: dict, breaches):
    print(f"\nLength           : {result['length']} characters")
    print(f"Estimated        : {result['bits']} bits of entropy -> {result['rating'].upper()}")
    print("\nEstimated time to crack (average case):")
    for name, t in result["crack_times"]:
        print(f"  {name:<55} {t}")
    print("\nFeedback:")
    for f in result["feedback"]:
        print(f"  - {f}")
    print("\nBreach check (Have I Been Pwned, k-anonymity):")
    if breaches is None:
        print("  Skipped or unavailable (offline?).")
    elif breaches == 0:
        print("  Not found in known breaches. (That does not prove it is safe.)")
    else:
        print(f"  FOUND {breaches:,} times in known breaches. Do not use this password.")
    print("\nNote: strength figures are estimates, not guarantees.\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Password strength checker and generator")
    ap.add_argument("--generate", action="store_true", help="generate a random password")
    ap.add_argument("-l", "--length", type=int, default=16, help="generated length (default 16)")
    ap.add_argument("--no-symbols", action="store_true", help="generator: letters and digits only")
    ap.add_argument("--no-breach-check", action="store_true", help="do not contact the breach API")
    ap.add_argument("--wordlist", metavar="FILE", help="extra wordlist, most common first")
    ap.add_argument("--stdin", action="store_true", help="read the password from stdin (for scripts)")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    args = ap.parse_args(argv)

    if args.generate:
        try:
            pw = generate(args.length, symbols=not args.no_symbols)
        except ValueError as e:
            ap.error(str(e))
        print(pw)
        r = analyze(pw)
        print(f"({r['bits']} bits - {r['rating']})", file=sys.stderr)
        return

    words = None
    if args.wordlist:
        try:
            words = load_wordlist(args.wordlist)
        except OSError as e:
            sys.exit(f"Cannot read wordlist: {e}")

    pw = sys.stdin.readline().rstrip("\r\n") if args.stdin else getpass.getpass("Password (hidden): ")
    result = analyze(pw, words)
    breaches = None if args.no_breach_check or not pw else breach_count(pw)
    if args.json:
        print(json.dumps({**result, "breach_count": breaches}, indent=2))
    else:
        print_report(result, breaches)


if __name__ == "__main__":
    main()
