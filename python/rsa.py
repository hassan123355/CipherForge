#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 05: RSA

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as rsa.py and run

    python3 rsa.py

Python 3.8 or newer, standard library only: no packages, no network, no files.

It is interactive. Run it and it asks what you want:

    encrypt or decrypt?  ->  the text  ->  the key

and prints the result for whatever you typed. Nothing is hardcoded: every run
works on your own input, and a bad answer (an empty line, a letter where a
number belongs, a wrong-sized key, text the cipher cannot handle) gets a clear
message and the question again instead of a traceback. Ctrl-D quits.

The file has three parts:

  PART 1  support     - the byte and hex helpers, the step builders and the
                        lookup tables the station uses
  PART 2  station     - the RSA itself
  PART 3  interactive - the prompts and main()

Everything stays in the order it has in the full project file, so the code runs
top to bottom with nothing missing.
"""

# =====================================================================
# PART 1 - SUPPORT
# Byte and hex helpers, the step builders and the lookup tables. None of
# this is the cipher; it is what the cipher needs in order to run and to
# describe its own steps.
# =====================================================================


def step(title, note="", block=None, formula=""):
    return {"t": title, "note": note or "", "block": block, "f": formula or ""}


def lines_block(items, note=""):
    return {"type": "lines", "lines": list(items), "note": note or ""}


def table_block(head, rows, note=""):
    return {"type": "table", "head": list(head), "rows": [list(r) for r in rows], "note": note or ""}


def tiles_block(groups, head=None, note=""):
    return {"type": "tiles", "groups": [list(g) for g in groups], "head": head, "note": note or ""}


def gcd(a, b):
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


# =====================================================================
# PART 2 - STATION 05: RSA
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def bmod(a, m):
    return a % m if a >= 0 else (a % m + m) % m


def bmodpow(base, exp, mod):
    """Square and multiply, one bit of the exponent at a time."""
    base = bmod(base, mod)
    result, b, e = 1, base, exp
    while e > 0:
        if e & 1:
            result = (result * b) % mod
        b = (b * b) % mod
        e >>= 1
    return result


def bmodpow_trace(base, exp, mod, limit):
    """bmodpow with one trace row per exponent bit (square, then multiply when the bit is 1)."""
    rows, result, b, e, i = [], 1, bmod(base, mod), exp, 0
    bits = format(exp, "b")
    while e > 0:
        bit = e & 1
        square = (b * b) % mod
        before = result
        if bit:
            result = (result * b) % mod
        if i < limit:
            rows.append([str(i), "1" if bit else "0", str(before), str(square), str(result)])
        b = square
        e >>= 1
        i += 1
    return {"value": result, "rows": rows, "bits": bits}


def begcd(a, b):
    """Extended Euclidean algorithm: g = a*x + b*y, with the division steps kept."""
    old_r, r, old_s, s, old_t, t = a, b, 1, 0, 0, 1
    rows = []
    while r != 0:
        q = old_r // r
        rows.append([str(old_r), str(r), str(q), str(old_s), str(s)])
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return {"g": old_r, "x": old_s, "y": old_t, "rows": rows}


def is_prime(n):
    """Miller-Rabin, the same twelve small primes and eight odd bases as the page."""
    n = int(n)
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in range(8):
        x = bmodpow(small[a] * 2 + 1, d, n)
        if x == 1 or x == n - 1:
            continue
        ok = False
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                ok = True
                break
        if not ok:
            return False
    return True


def rsa_pick_e(phi):
    """The smallest e greater than 1 that is coprime with phi(n) - the page's rule."""
    for e in range(2, phi):
        if begcd(e, phi)["g"] == 1:
            return e
    raise ValueError("No usable public exponent for this phi(n); pick different primes")


def rsa_keys(p_str, q_str, e_str=None):
    p, q = int(str(p_str).strip()), int(str(q_str).strip())
    if not is_prime(p):
        raise ValueError("p = %d is not prime" % p)
    if not is_prime(q):
        raise ValueError("q = %d is not prime" % q)
    if p == q:
        raise ValueError("p and q must be different primes")
    n = p * q
    phi = (p - 1) * (q - 1)
    given = None
    if e_str is not None and str(e_str).strip() != "":
        given = int(str(e_str).strip())
    e = rsa_pick_e(phi) if given is None else given
    if e <= 1 or e >= phi:
        raise ValueError("e must satisfy 1 < e < phi(n) = %d" % phi)
    eg = begcd(e, phi)
    if eg["g"] != 1:
        raise ValueError("e = %d shares a factor with phi(n); pick another e" % e)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": bmod(eg["x"], phi), "egcd": eg}


def rsa_number(value_str, keys, decrypt=False):
    """The RSA station's integer mode: one number mod n, with the square-and-multiply table."""
    raw = "".join(str(value_str).strip().split()).replace(",", "")
    if not raw:
        raise ValueError("Enter the ciphertext c" if decrypt else "Enter the message m")
    if not raw.isdigit():
        raise ValueError("Only whole numbers are allowed here (this station works on integers "
                         "mod n)")
    v = int(raw)
    if v >= keys["n"]:
        raise ValueError("%s = %d must be smaller than n = %d; choose larger primes"
                         % ("c" if decrypt else "m", v, keys["n"]))
    exp = keys["d"] if decrypt else keys["e"]
    tr = bmodpow_trace(v, exp, keys["n"], 40)
    out = tr["value"]
    f_main = "m = c^d mod n" if decrypt else "c = m^e mod n"
    steps = [
        step("Key",
             "Two primes give the modulus; phi(n) counts the numbers coprime to it. e and d are "
             "inverses mod phi(n).",
             lines_block(["p        : %d" % keys["p"],
                          "q        : %d" % keys["q"],
                          "n = p*q  : %d" % keys["n"],
                          "phi(n)   : %d" % keys["phi"],
                          "e        : %d   (public exponent, the smallest e > 1 with "
                          "gcd(e, phi) = 1)" % keys["e"],
                          "d        : %d   (private exponent)" % keys["d"],
                          "gcd(e, phi(n)) = %d   -> e and phi(n) are coprime" % keys["egcd"]["g"],
                          "check    : e*d mod phi = %d" % bmod(keys["e"] * keys["d"],
                                                               keys["phi"])]),
             "n = p\u00b7q ,  \u03c6(n) = (p\u22121)(q\u22121)"),
        step("Private exponent by the extended Euclidean algorithm",
             "Solve e*x + phi*y = 1; x mod phi is d, because e and phi are coprime",
             table_block(["a", "b", "quotient", "x coeff", "y coeff"], keys["egcd"]["rows"]),
             "e\u00b7x + \u03c6\u00b7y = 1  \u2192  d = x mod \u03c6(n)"),
        step("Decrypt: modular exponentiation" if decrypt else "Encrypt: modular exponentiation",
             "Square and multiply, one bit of the exponent at a time. Each row is one bit: square "
             "the running value, multiply by the base when the bit is 1.",
             table_block(["step", "bit", "result before", "square", "result after"], tr["rows"]),
             f_main),
        step("Result",
             ("c = %d becomes m = %d" % (v, out)) if decrypt else ("m = %d becomes c = %d" % (v, out)),
             tiles_block([[str(v), str(out)]], ["c", "m"] if decrypt else ["m", "c"]), f_main),
    ]
    return {"out": str(out), "steps": steps, "value": out}


# =====================================================================
# PART 3 - INTERACTIVE
# Run the file and it asks what you want: encrypt or decrypt, the text,
# then the key. Bad input gets a message and the question again, never a
# traceback. Ctrl-D quits.
# =====================================================================


def ask(question):
    """input() that survives an empty answer, Ctrl-D and Ctrl-C."""
    try:
        return input(question).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nbye")
        raise SystemExit(0)


def ask_text(question):
    while True:
        answer = ask(question)
        if answer:
            return answer
        print("  that was empty - type something.")


def ask_letters(question):
    while True:
        answer = ask_text(question)
        if any(c.isalpha() for c in answer):
            return answer
        print("  no letters in that - the cipher needs at least one letter.")


def ask_choice(question, options, default):
    while True:
        answer = ask(question).lower()
        if not answer:
            return default
        for option in options:
            if answer.startswith(option):
                return option
        print("  answer " + " / ".join(options) + ", please.")


def ask_int(question, low=None, high=None):
    while True:
        answer = ask(question)
        try:
            value = int(answer)
        except ValueError:
            print("  " + (repr(answer) if answer else "an empty answer") +
                  " is not a whole number - try again.")
            continue
        if low is not None and value < low:
            print("  %d is too small; it has to be %d or more." % (value, low))
            continue
        if high is not None and value > high:
            print("  %d is too large; it has to be %d or less." % (value, high))
            continue
        return value


def main():
    print("RSA: c = m^e mod n, m = c^d mod n")
    mode = ask_choice("Encrypt or decrypt? [e/d] (e): ", ["e", "d"], "e")
    while True:
        p = ask_int("Prime p: ", 2)
        q = ask_int("Prime q: ", 2)
        try:
            keys = rsa_keys(str(p), str(q), "")
            break
        except ValueError as problem:
            print("  " + str(problem))
            print("  try two different primes.")
    print("  n = %d, phi(n) = %d, e = %d, d = %d"
          % (keys["n"], keys["phi"], keys["e"], keys["d"]))
    top = keys["n"] - 1
    while True:
        if mode == "e":
            number = ask_int("Message m (0 to %d): " % top, 0, top)
        else:
            number = ask_int("Ciphertext c (0 to %d): " % top, 0, top)
        try:
            result = rsa_number(str(number), keys, mode == "d")
            break
        except ValueError as problem:
            print("  " + str(problem))
    print("")
    print(("message   m : " if mode == "d" else "cipher    c : ") + result["out"])


if __name__ == "__main__":
    main()
