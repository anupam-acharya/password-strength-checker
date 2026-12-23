Intern ID : CIS 1227

# Password Strength Checker

A defensive-security tool that estimates how strong a password really is, finds the weak patterns attackers exploit,
checks whether it appears in known data breaches **without ever sending the password anywhere**, and generates strong
random passwords. Pure Python (standard library only), with a command-line tool and a desktop window.

Built as **Project 2** of the Codtech Cybersecurity & Ethical Hacking internship.

> **Privacy:** the password is read without echo, is never stored or logged, and never leaves your computer.
> The optional breach check sends only the first 5 characters of a SHA-1 hash (see "How the breach check works").
> Use made-up test passwords in screenshots and demos, never a real one.

## Screenshots

**A very common password: Very weak, and found in 52 million breach records**

![Weak password result](docs/cli_weak.png)

**A random-word passphrase: Strong, not found in known breaches**

![Strong passphrase result](docs/cli_strong.png)

**Desktop window**

![Desktop window](docs/gui.png)

## Features

- **Real strength estimate in bits of entropy**, not just "has a symbol and a number"
- **Pattern detection:** common passwords and words (including leetspeak such as `P@ssw0rd`), keyboard walks (`qwerty`),
  sequences (`abcd`, `4321`), repeated characters (`aaaa`) and years (`1999`)
- **Passphrase scoring per word**, so `maple tiger orbit velvet` is judged as four words, not 24 random characters
- **Crack-time estimates** for three attackers: online (rate-limited), offline with a slow hash such as bcrypt, and offline with a fast hash such as MD5 on GPUs
- **Breach check** against Have I Been Pwned using k-anonymity
- **Secure password generator** using Python's `secrets` module
- **Hidden input** in the command line (`getpass`), so the password never lands in your shell history
- **Optional external wordlist** (`--wordlist`) for sharper dictionary detection
- **22 unit tests**, no extra packages needed

## Requirements

- Python 3.9+ (developed on 3.14)
- Nothing to install. The desktop window uses Tkinter, which ships with Python on Windows.

## Usage

```bash
# Check a password (you are asked for it; typing is hidden)
py password_checker.py

# Work offline (skip the breach check)
py password_checker.py --no-breach-check

# Generate a strong random password
py password_checker.py --generate -l 20

# Letters and digits only
py password_checker.py --generate -l 20 --no-symbols

# Use a bigger wordlist (one word per line, most common first)
py password_checker.py --wordlist wordlist.txt

# Machine-readable output
py password_checker.py --json

# Open the desktop window
py password_gui.py
```

(On Linux or macOS use `python3` instead of `py`.)

| Option | Meaning |
|---|---|
| `--generate`, `-l` | Generate a password of the given length (default 16, minimum 8) |
| `--no-symbols` | Generator: letters and digits only |
| `--no-breach-check` | Do not contact the breach API |
| `--wordlist FILE` | Extra wordlist, most common first |
| `--stdin` | Read the password from standard input (for scripts) |
| `--json` | Print the result as JSON (never contains the password) |

## Example results

| Test password | Result |
|---|---|
| `password` | Very weak. Common password; found 52,373,976 times in known breaches |
| `maple tiger orbit velvet` | Strong, 72.8 bits. About 13 thousand years offline at 10 billion guesses/s. Not found in breaches |
| `correct horse battery staple` | Very weak (7.3 bits): a famous phrase that is on every attacker's list |
| `k7#Qz!v9Lp2@Xw8m` | Very strong (random, no patterns) |

| Bits of entropy | Rating |
|---|---|
| under 28 | Very weak |
| 28 to 35 | Weak |
| 36 to 59 | Fair |
| 60 to 79 | Strong |
| 80 and above | Very strong |

## How it works

Counting characters over-credits predictable passwords, so the tool looks for the **cheapest way an attacker could
produce** the password from known patterns, using dynamic programming:

1. Measure the character pool (lowercase, uppercase, digits, symbols).
2. If the whole password is a known common password (even with leetspeak), score it by its popularity rank.
3. If it looks like a passphrase of separate words, score it per word.
4. Otherwise find the minimum-cost mix of patterns (common words, keyboard walks, sequences, repeats, years) and
   plain characters.
5. Convert the total bits into a rating, crack-time estimates and feedback.

Example: `zzzzqwerty1999` has 14 characters, which simple counting scores at about 72 bits. Pattern analysis finds
repeats + a common word + a year and scores it at **16.2 bits**.

## How the breach check works

1. The tool computes the SHA-1 hash of the password on your computer.
2. Only the **first 5 characters** of that hash are sent to the Have I Been Pwned service.
3. The service returns every hash suffix that shares those 5 characters, with breach counts.
4. The match is made locally, so the service never learns which password was checked.

If you are offline, the check is skipped and the rest of the tool still works.

## Tests

```bash
py -m unittest test_password_checker -v
```

The tests cover strength scoring, pattern detection, passphrases, crack-time formatting, the breach check
(with a simulated service, including the offline case), the generator, and external wordlists.

![All 22 tests passing](docs/tests.png)

## Limitations

- The built-in wordlist is small, so unusual dictionary words can look stronger than they are. The breach check and
  `--wordlist` cover much of this.
- Passphrase scoring assumes the words were chosen at random. A quote or lyric is weaker than it looks.
- Results are estimates, not guarantees. Real strength also depends on how a website stores passwords.

## Ideas for future work

- Larger built-in wordlist and a diceware passphrase generator
- Batch audit mode (ratings only, never the passwords) to feed a security dashboard
- Browser-based version

## Author

Anupam Acharya, Cybersecurity & Ethical Hacking Intern, Codtech IT Solutions
