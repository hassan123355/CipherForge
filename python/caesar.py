#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 01: Caesar cipher

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as caesar.py and run

    python3 caesar.py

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
  PART 2  station     - the Caesar cipher itself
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


A2Z = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# =====================================================================
# PART 2 - STATION 01: Caesar cipher
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def caesar(text, shift, decrypt=False):
    """Shift every letter k places; anything that is not a letter passes through."""
    s = (int(shift) % 26 + 26) % 26
    k = (26 - s) % 26 if decrypt else s
    f = "P = (C - k) mod 26" if decrypt else "C = (P + k) mod 26"
    out, rows = "", []
    for i, ch in enumerate(str(text)):
        up = ch.upper()
        idx = A2Z.find(up)
        if idx < 0:
            out += ch
            continue
        ni = (idx + k) % 26
        enc = A2Z[ni]
        out += enc if ch == up else enc.lower()
        if len(rows) < 40:
            rows.append([str(i), ch, str(idx), "+" + str(k), str(ni), enc])
    note = "Shift k = %d" % s
    if decrypt:
        note += " (decrypt uses 26 - %d = %d)" % (s, k)
    steps = [
        step("Key", note, lines_block(["alphabet  : " + A2Z,
                                       "shifted   : " + A2Z[k:] + A2Z[:k]]), f),
        step("Substitution table", "Each letter maps to the letter k positions to its right",
             table_block(["plain", "cipher"],
                         [[c, A2Z[(i + k) % 26]] for i, c in enumerate(A2Z)]), f),
    ]
    if rows:
        steps.append(step("Letter by letter", "first 40 characters" if len(rows) >= 40 else "",
                          table_block(["#", "in", "index", "shift", "out index", "out"], rows), f))
        steps.append(step("The message, letter by letter",
                          "Every letter moves %d places; anything that is not a letter passes "
                          "through" % k,
                          tiles_block([[r[1], r[5]] for r in rows], ["plain", "cipher"]), f))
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
    print("Caesar cipher: C = (P + k) mod 26")
    mode = ask_choice("Encrypt or decrypt? [e/d] (e): ", ["e", "d"], "e")
    text = ask_letters("Text: ")
    shift = ask_int("Shift k (0-25): ", 0, 25)
    result = caesar(text, shift, mode == "d")
    print("")
    print(("decrypted : " if mode == "d" else "cipher    : ") + result["out"])


if __name__ == "__main__":
    main()
