#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 02: Playfair cipher

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as playfair.py and run

    python3 playfair.py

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
  PART 2  station     - the Playfair cipher itself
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


PF_ALPHA = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # 25 letters, I and J share a cell


# =====================================================================
# PART 2 - STATION 02: Playfair cipher
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def playfair_square(key):
    """Build the 5x5 square: the key's letters first, then the rest of the alphabet."""
    seen, sq = set(), []
    src = "".join(c for c in str(key or "").upper().replace("J", "I") if "A" <= c <= "Z")

    def add(ch):
        if ch not in seen and len(sq) < 25:
            seen.add(ch)
            sq.append(ch)

    for ch in src:
        add(ch)
    for ch in PF_ALPHA:
        add(ch)
    pos = {ch: [i // 5, i % 5] for i, ch in enumerate(sq)}
    return {"sq": sq, "pos": pos}


def playfair_prepare(text, filler="X"):
    """Upper-case, J -> I, drop everything else, split doubles, pad to an even length."""
    t = "".join(c for c in str(text or "").upper().replace("J", "I") if "A" <= c <= "Z")
    out, pairs, notes = "", [], []
    for ch in t:
        if len(out) % 2 == 1 and out[-1] == ch:
            out += filler
            notes.append('Double "%s%s": inserted %s' % (ch, ch, filler))
        out += ch
    if len(out) % 2:
        out += filler
        notes.append("Odd length: padded with " + filler)
    for i in range(0, len(out), 2):
        pairs.append(out[i:i + 2])
    return {"text": out, "pairs": pairs, "notes": notes}


def playfair(text, key, decrypt=False, filler="X"):
    filler = "".join(c for c in str(filler or "X").upper() if "A" <= c <= "Z") or "X"
    if filler == "J":
        filler = "I"
    sq = playfair_square(key)
    if decrypt:
        raw = "".join(c for c in str(text or "").upper().replace("J", "I") if "A" <= c <= "Z")
        if len(raw) % 2:
            raise ValueError("Ciphertext has an odd number of letters (%d); a Playfair ciphertext "
                             "is always in digraphs" % len(raw))
        pairs = [raw[i:i + 2] for i in range(0, len(raw), 2)]
        p = {"text": raw, "pairs": pairs, "notes": []}
    else:
        p = playfair_prepare(text, filler)

    d = 4 if decrypt else 1
    rows, out = [], ""
    for n, pair in enumerate(p["pairs"]):
        a, b = pair[0], pair[1]
        if a == "J":
            a = "I"
        if b == "J":
            b = "I"
        pa, pb = sq["pos"][a], sq["pos"][b]
        if pa[0] == pb[0]:
            rule = "same row: shift " + ("left" if decrypt else "right")
            ca = sq["sq"][pa[0] * 5 + (pa[1] + d) % 5]
            cb = sq["sq"][pb[0] * 5 + (pb[1] + d) % 5]
        elif pa[1] == pb[1]:
            rule = "same column: shift " + ("up" if decrypt else "down")
            ca = sq["sq"][((pa[0] + d) % 5) * 5 + pa[1]]
            cb = sq["sq"][((pb[0] + d) % 5) * 5 + pb[1]]
        else:
            rule = "rectangle: swap columns"
            ca = sq["sq"][pa[0] * 5 + pb[1]]
            cb = sq["sq"][pb[0] * 5 + pa[1]]
        out += ca + cb
        rows.append([str(n + 1), a + b, rule, ca + cb])

    sq_rows = [sq["sq"][r * 5:r * 5 + 5] for r in range(5)]
    f = ("C\u2081C\u2082 = row-(P) | col-(P) | rect(P)" if decrypt
         else "C\u2081C\u2082 = row+(P) | col+(P) | rect(P)")
    steps = [
        step("5x5 key square", 'Key "%s" -> 25 letters, J folded into I' % (key or ""),
             grid_block(sq_rows, ["c0", "c1", "c2", "c3", "c4"], ["r0", "r1", "r2", "r3", "r4"]),
             "K \u2192 5\u00d75 grid, I \u2261 J"),
        step("Prepared plaintext",
             "; ".join(p["notes"]) if p["notes"] else "No filler needed",
             lines_block(["clean   : " + p["text"], "digraphs: " + " ".join(p["pairs"])]),
             "P \u2192 (P\u2081P\u2082)(P\u2083P\u2084)\u2026 , P\u1d62 \u2260 P\u1d62\u208a\u2081"),
        step("The message, digraph by digraph",
             "Letters leave the message two at a time, one digraph per step",
             tiles_block([list(x) for x in p["pairs"]], ["plain", "pair"]),
             "P \u2192 P\u2081P\u2082 | P\u2083P\u2084 | \u2026"),
        step("Decrypt digraph by digraph" if decrypt else "Encrypt digraph by digraph",
             "Rules: same row -> shift along the row, same column -> shift along the column, "
             "otherwise take the other corners of the rectangle",
             table_block(["#", "digraph", "rule", "out"], rows), f),
    ]
    return {"out": out, "steps": steps, "prepared": p["text"]}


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
    print("Playfair cipher: 5x5 key square, letters in pairs")
    mode = ask_choice("Encrypt or decrypt? [e/d] (e): ", ["e", "d"], "e")
    key = ask_letters("Key word: ")
    filler = "X"
    while True:
        typed = ask("Filler for doubled letters (X): ").upper()
        if not typed:
            break
        if typed[:1].isalpha():
            filler = typed[:1]
            break
        print("  the filler has to be a letter.")
    while True:
        text = ask_letters("Text: ")
        try:
            result = playfair(text, key, mode == "d", filler)
            break
        except ValueError as problem:
            print("  " + str(problem))
    print("")
    print("prepared  : " + result["prepared"])
    print(("decrypted : " if mode == "d" else "cipher    : ") + result["out"])


if __name__ == "__main__":
    main()
