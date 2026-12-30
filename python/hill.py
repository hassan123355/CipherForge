#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 03: Hill cipher

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as hill.py and run

    python3 hill.py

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
  PART 2  station     - the Hill cipher itself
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


def grid_block(cells, head=None, row_head=None, note=""):
    return {"type": "grid", "cells": [list(r) for r in cells], "head": head, "rowHead": row_head,
            "note": note or ""}


def tiles_block(groups, head=None, note=""):
    return {"type": "tiles", "groups": [list(g) for g in groups], "head": head, "note": note or ""}


A2Z = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# =====================================================================
# PART 2 - STATION 03: Hill cipher
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def gcd(a, b):
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def mod_inv(a, m):
    a = (a % m + m) % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError("No modular inverse: gcd(%d, %d) = %d" % (a, m, gcd(a, m)))


def det2(m):
    return m[0][0] * m[1][1] - m[0][1] * m[1][0]


def det3(m):
    return (m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
            - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]))


def mod_m(x, m):
    return (x % m + m) % m


def inverse_matrix(m):
    """K^-1 = adj(K) * det(K)^-1 mod 26, for a 2x2 or 3x3 key matrix."""
    n = len(m)
    det = det2(m) if n == 2 else det3(m)
    dm = mod_m(det, 26)
    if gcd(dm, 26) != 1:
        raise ValueError("Key matrix is not invertible mod 26 (det = %d -> %d, gcd %d != 1). "
                         "Pick another matrix." % (det, dm, gcd(dm, 26)))
    inv = mod_inv(dm, 26)
    if n == 2:
        out = [[mod_m(m[1][1] * inv, 26), mod_m(-m[0][1] * inv, 26)],
               [mod_m(-m[1][0] * inv, 26), mod_m(m[0][0] * inv, 26)]]
    else:
        cof = []
        for r in range(3):
            cof.append([])
            for c in range(3):
                minor_rows = [[m[i][j] for j in range(3) if j != c] for i in range(3) if i != r]
                minor = minor_rows[0][0] * minor_rows[1][1] - minor_rows[0][1] * minor_rows[1][0]
                cof[r].append(mod_m((-1 if (r + c) % 2 else 1) * minor, 26))
        out = [[mod_m(cof[c][r] * inv, 26) for c in range(3)] for r in range(3)]
    return {"inv": out, "det": det, "detMod": dm, "detInv": inv}


def hill(text, key_matrix, decrypt=False):
    """C = K * P mod 26, one block of n letters at a time."""
    n = len(key_matrix)
    inv_info = inverse_matrix(key_matrix)
    use = inv_info["inv"] if decrypt else key_matrix
    t = "".join(c for c in str(text or "").upper() if "A" <= c <= "Z")
    padded = t
    while len(padded) % n:
        padded += "X"
    rows, out = [], ""
    for i in range(0, len(padded), n):
        vec = [A2Z.index(ch) for ch in padded[i:i + n]]
        res, terms = [], []
        for r in range(n):
            total, parts = 0, []
            for c in range(n):
                total += use[r][c] * vec[c]
                parts.append("%d*%d" % (use[r][c], vec[c]))
            value = mod_m(total, 26)
            res.append(value)
            terms.append(" + ".join(parts) + " = %d mod 26 = %d -> %s" % (total, value, A2Z[value]))
        out += "".join(A2Z[x] for x in res)
        rows.append([str(i // n + 1), padded[i:i + n], "[" + ", ".join(map(str, vec)) + "]",
                     "[" + ", ".join(map(str, res)) + "]", "".join(A2Z[x] for x in res),
                     " | ".join(terms)])
    key_rows = [[str(x) for x in row] for row in key_matrix]
    f = "P = K\u207b\u00b9 \u00b7 C mod 26" if decrypt else "C = K \u00b7 P mod 26"
    blocks = [padded[i:i + n] for i in range(0, len(padded), n)]
    steps = [
        step("Key matrix K", "%dx%d over Z26 (letters A=0 ... Z=25)" % (n, n),
             grid_block(key_rows), "K \u2208 Z\u2082\u2086\u207f\u02e3\u207f"),
        step("Is K invertible?", "A Hill key must have gcd(det, 26) = 1, otherwise decryption is "
             "impossible",
             lines_block(["det(K) = %d" % inv_info["det"],
                          "det mod 26 = %d" % inv_info["detMod"],
                          "gcd(%d, 26) = %d" % (inv_info["detMod"], gcd(inv_info["detMod"], 26)),
                          "det^-1 mod 26 = %d" % inv_info["detInv"]]), "gcd(det K, 26) = 1"),
        step("Inverse matrix K^-1", "adj(K) * det^-1 mod 26",
             grid_block([[str(x) for x in row] for row in inv_info["inv"]]),
             "K\u207b\u00b9 = adj(K) \u00b7 det(K)\u207b\u00b9 mod 26"),
        step("Prepared plaintext",
             ("Padded with X to a multiple of %d" % n) if len(padded) != len(t)
             else ("Length already a multiple of %d" % n),
             lines_block(["letters : " + t, "padded  : " + padded]), "P \u2192 blocks of %d" % n),
        step("The message, block by block",
             "Each block of %d letters is multiplied as one vector" % n,
             tiles_block([list(b) for b in blocks], ["plain", "block"]),
             "P \u2192 P\u2081 | P\u2082 | \u2026"),
        step("Decrypt block by block (K^-1 * C)" if decrypt else "Encrypt block by block (K * P)",
             "Each output letter is one row of K times the block, reduced mod 26",
             table_block(["#", "block", "vector", "result", "letters", "arithmetic"], rows), f),
    ]
    return {"out": out, "steps": steps}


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
    print("Hill cipher: C = K . P mod 26")
    mode = ask_choice("Encrypt or decrypt? [e/d] (e): ", ["e", "d"], "e")
    text = ask_letters("Text: ")
    size = ask_int("Matrix size, 2 or 3: ", 2, 3)
    while True:
        key = []
        for row in range(size):
            line = []
            for col in range(size):
                line.append(ask_int("Matrix row %d col %d (0-25): " % (row + 1, col + 1), 0, 25))
            key.append(line)
        try:
            result = hill(text, key, mode == "d")
            break
        except ValueError as problem:
            print("  " + str(problem))
            print("  enter the matrix again.")
    print("")
    print(("decrypted : " if mode == "d" else "cipher    : ") + result["out"])


if __name__ == "__main__":
    main()
