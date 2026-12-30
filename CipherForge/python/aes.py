#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 06: AES

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as aes.py and run

    python3 aes.py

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
  PART 2  station     - the AES itself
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


HEXD = "0123456789abcdef"


def to_hex(data):
    """Lower-case hex of a bytes-like object."""
    return "".join(HEXD[b >> 4] + HEXD[b & 15] for b in data)


def from_hex(text):
    """Hex string -> bytearray. Spaces and other non-hex characters are dropped."""
    clean = "".join(c for c in str(text) if c in "0123456789abcdefABCDEF")
    if len(clean) % 2:
        raise ValueError("Hex input needs an even number of digits (got %d)" % len(clean))
    return bytearray(int(clean[i:i + 2], 16) for i in range(0, len(clean), 2))


def utf8(text):
    return str(text).encode("utf-8")


def from_utf8(data):
    return bytes(data).decode("utf-8", "replace")


def chunk_hex(data, size):
    return [to_hex(data[i:i + size]) for i in range(0, len(data), size)]


def pkcs7_pad(data, block_size):
    pad = block_size - (len(data) % block_size)
    return bytearray(data) + bytearray([pad]) * pad


def pkcs7_unpad(data, block_size):
    if not data:
        return bytearray(data)
    pad = data[-1]
    if pad < 1 or pad > block_size or pad > len(data):
        raise ValueError("Bad PKCS#7 padding (last byte 0x%x) - wrong key or not padded "
                         "ciphertext?" % pad)
    for i in range(len(data) - pad, len(data)):
        if data[i] != pad:
            raise ValueError("Bad PKCS#7 padding byte - wrong key?")
    return bytearray(data[:len(data) - pad])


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


# =====================================================================
# PART 2 - STATION 06: AES
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def gmul(a, b):
    """Multiply two bytes in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return p & 0xff


def rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xff


def _build_sbox():
    """S[x] = inverse(x) in GF(2^8) followed by the AES affine transform."""
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if gmul(i, j) == 1:
                inv[i] = j
                break
    return [(inv[i] ^ rotl8(inv[i], 1) ^ rotl8(inv[i], 2) ^ rotl8(inv[i], 3)
             ^ rotl8(inv[i], 4) ^ 0x63) for i in range(256)]


AES_SBOX = _build_sbox()


AES_INV_SBOX = [0] * 256


for _i, _v in enumerate(AES_SBOX):
    AES_INV_SBOX[_v] = _i


def aes_key_bytes(key):
    """32/48/64 hex digits, or a 16/24/32-character passphrase, or zero-padded to the next size."""
    k = str("" if key is None else key).strip()
    compact = "".join(k.split())
    if compact and all(c in "0123456789abcdefABCDEF" for c in compact) and \
            len(compact) in (32, 48, 64):
        return from_hex(compact)
    b = utf8("" if key is None else key)
    for size in (16, 24, 32):
        if len(b) == size:
            return b
    for size in (16, 24, 32):
        if len(b) < size:
            return bytearray(b) + bytearray(size - len(b))
    return bytearray(b[:32])


def aes_expand(key_bytes):
    """Key schedule: Nk words in, 4*(Nr+1) words out."""
    nk = len(key_bytes) // 4
    nr = nk + 6
    w = [[key_bytes[4 * i], key_bytes[4 * i + 1], key_bytes[4 * i + 2], key_bytes[4 * i + 3]]
         for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [AES_SBOX[x] for x in (t[1], t[2], t[3], t[0])]
            t[0] ^= rcon
            rcon = gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [AES_SBOX[x] for x in t]
        w.append([w[i - nk][k] ^ t[k] for k in range(4)])
    return {"w": w, "Nr": nr, "Nk": nk}


def state_grid(s):
    """The 16-byte state as 4 rows of 4 hex bytes (column by column)."""
    return [[format(s[4 * c + r], "02x") for c in range(4)] for r in range(4)]


def add_round_key(s, w, rnd):
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= w[rnd * 4 + c][r]
    return s


def shift_rows(s, inverse=False):
    out = bytearray(16)
    for r in range(4):
        for c in range(4):
            sc = (c + r) % 4 if inverse else (c - r + 4) % 4
            out[4 * sc + r] = s[4 * c + r]
    return out


def mix_columns(s, inverse=False):
    out = bytearray(16)
    for c in range(4):
        a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]]
        if not inverse:
            out[4 * c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3]
            out[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3]
            out[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3)
            out[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2)
        else:
            out[4 * c] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9)
            out[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13)
            out[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11)
            out[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14)
    return out


_SUB_DIGITS = "\u2080\u2081\u2082\u2083\u2084\u2085\u2086\u2087\u2088\u2089"


def sub(n):
    """Round numbers written with subscript digits, as the page shows them (K\u2080, K\u2081, ...)."""
    return "".join(_SUB_DIGITS[int(d)] for d in str(n))


def aes_block(block16, key_schedule, decrypt, trace):
    """One 128-bit block through Nr rounds."""
    s = bytearray(block16)
    nr, w = key_schedule["Nr"], key_schedule["w"]
    if trace is not None:
        trace.append(step("Input state",
                          "AES loads the 16 bytes column by column: byte 0 is row 0 column 0, "
                          "byte 4 is row 0 column 1",
                          grid_block(state_grid(s), ["col 0", "col 1", "col 2", "col 3"],
                                     ["row 0", "row 1", "row 2", "row 3"]),
                          "s[r][c] = in[r + 4c]"))
    if not decrypt:
        s = add_round_key(s, w, 0)
        if trace is not None:
            trace.append(step("Initial AddRoundKey", "XOR the block with round key 0 (the key itself)",
                              grid_block(state_grid(s)), "s \u2190 s \u2295 K\u2080"))
        for r in range(1, nr + 1):
            for i in range(16):
                s[i] = AES_SBOX[s[i]]
            if trace is not None:
                trace.append(step("Round %d - SubBytes" % r,
                                  "Every byte is replaced by its S-box value (multiplicative inverse "
                                  "in GF(2^8), then an affine transform)",
                                  grid_block(state_grid(s)), "s \u2190 S[s]"))
            s = shift_rows(s, False)
            if trace is not None:
                trace.append(step("Round %d - ShiftRows" % r,
                                  "Row 0 stays, row 1 shifts 1 left, row 2 shifts 2, row 3 shifts 3",
                                  grid_block(state_grid(s)), "s[r][c] \u2190 s[r][(c + r) mod 4]"))
            if r != nr:
                s = mix_columns(s, False)
                if trace is not None:
                    trace.append(step("Round %d - MixColumns" % r,
                                      "Each column is multiplied by the fixed matrix [2 3 1 1] in "
                                      "GF(2^8), so one byte change spreads to the whole column",
                                      grid_block(state_grid(s)),
                                      "s \u2190 M \u00b7 s   in GF(2\u2078)"))
            s = add_round_key(s, w, r)
            if trace is not None:
                trace.append(step("Round %d - AddRoundKey" % r,
                                  "XOR with round key %d%s" % (r, " (final round has no MixColumns)"
                                                               if r == nr else ""),
                                  grid_block(state_grid(s)), "s \u2190 s \u2295 K" + sub(r)))
    else:
        s = add_round_key(s, w, nr)
        if trace is not None:
            trace.append(step("Initial AddRoundKey", "Decryption starts with the last round key",
                              grid_block(state_grid(s)), "s \u2190 s \u2295 K" + sub(nr)))
        for r in range(nr - 1, -1, -1):
            s = shift_rows(s, True)
            if trace is not None:
                trace.append(step("Round %d - InvShiftRows" % (r + 1),
                                  "Rows shift right instead of left",
                                  grid_block(state_grid(s)), "s[r][c] \u2190 s[r][(c - r) mod 4]"))
            for k in range(16):
                s[k] = AES_INV_SBOX[s[k]]
            if trace is not None:
                trace.append(step("Round %d - InvSubBytes" % (r + 1),
                                  "Inverse S-box restores each byte",
                                  grid_block(state_grid(s)), "s \u2190 S\u207b\u00b9[s]"))
            s = add_round_key(s, w, r)
            if trace is not None:
                trace.append(step("Round %d - AddRoundKey" % (r + 1),
                                  "XOR with round key %d (XOR is its own inverse)" % r,
                                  grid_block(state_grid(s)), "s \u2190 s \u2295 K" + sub(r)))
            if r != 0:
                s = mix_columns(s, True)
                if trace is not None:
                    trace.append(step("Round %d - InvMixColumns" % (r + 1),
                                      "Multiply by the inverse matrix [14 11 13 9]",
                                      grid_block(state_grid(s)),
                                      "s \u2190 M\u207b\u00b9 \u00b7 s   in GF(2\u2078)"))
    return s


def aes(text, key, decrypt=False):
    """ECB with PKCS#7 padding. Encrypting returns hex, decrypting returns the text."""
    key_bytes = aes_key_bytes(key)
    ks = aes_expand(key_bytes)
    trace = []
    data = from_hex(text) if decrypt else utf8(text)
    if not decrypt:
        data = pkcs7_pad(data, 16)
    elif len(data) % 16:
        raise ValueError("Ciphertext must be a multiple of 16 bytes (got %d)" % len(data))
    out = bytearray(len(data))
    first = True
    for i in range(0, len(data), 16):
        block = aes_block(data[i:i + 16], ks, decrypt, trace if first else None)
        out[i:i + 16] = block
        first = False
    if decrypt:
        out = pkcs7_unpad(out, 16)
    kr = [[str(r)] + [to_hex(ks["w"][r * 4 + c]).upper() for c in range(4)]
          for r in range(ks["Nr"] + 1)]
    trace.insert(0, step("Key expansion",
                         "AES-%d: %d key words -> %d words, %d rounds. Each new word is the "
                         "previous one (rotated, S-boxed, XORed with a round constant) XOR the "
                         "word %d places back." % (len(key_bytes) * 8, ks["Nk"],
                                                   4 * (ks["Nr"] + 1), ks["Nr"], ks["Nk"]),
                         table_block(["round key", "w0", "w1", "w2", "w3"], kr),
                         "w\u1d62 = w\u1d62\u208b\u2099\u2096 \u2295 SubWord(RotWord(w\u1d62\u208b"
                         "\u2081)) \u2295 Rcon"))
    trace.insert(0, step("Parameters",
                         "AES block size is fixed at 128 bits; the key decides the round count",
                         lines_block(["key (%d bits) : %s" % (len(key_bytes) * 8,
                                                              to_hex(key_bytes).upper()),
                                      "rounds          : %d" % ks["Nr"],
                                      "mode            : ECB + PKCS#7",
                                      "blocks          : %d" % (len(data) // 16)]),
                         "P = AES\u207b\u00b9( C, K )" if decrypt else "C = AES( P, K )"))
    trace.insert(1, step("Blocks",
                         "The message is cut into 128-bit blocks; each block runs the rounds on "
                         "its own (ECB)",
                         tiles_block([[h.upper()[j:j + 2] for j in range(0, len(h), 2)]
                                      for h in chunk_hex(data, 16)], ["block", "hex"]),
                         "P \u2192 P\u2081 \u2016 P\u2082 \u2016 \u2026"))
    return {"out": from_utf8(out) if decrypt else to_hex(out).upper(), "steps": trace,
            "bytes": out}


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


def aes_key_shape_ok(key):
    """16/24/32 characters, or 32/48/64 hex digits - what aes_key_bytes() expects."""
    compact = "".join(key.split())
    if compact and all(c in "0123456789abcdefABCDEF" for c in compact) and \
            len(compact) in (32, 48, 64):
        return True
    return len(key) in (16, 24, 32)


def main():
    print("AES: 128/192/256-bit key, 4x4 state, PKCS#7 padding")
    mode = ask_choice("Encrypt or decrypt? [e/d] (e): ", ["e", "d"], "e")
    if mode == "e":
        text = ask_text("Plaintext: ")
    else:
        while True:
            text = ask_text("Ciphertext (hex): ")
            try:
                from_hex(text)
                break
            except ValueError as problem:
                print("  " + str(problem))
    while True:
        key = ask("Key (16/24/32 characters or 32/48/64 hex digits): ")
        if aes_key_shape_ok(key):
            break
        print("  an AES key is 16, 24 or 32 characters (or 32, 48, 64 hex digits);"
              " you gave %d character(s)." % len(key))
    while True:
        try:
            result = aes(text, key, mode == "d")
            break
        except ValueError as problem:
            print("  " + str(problem))
            text = ask_text("Ciphertext (hex): " if mode == "d" else "Plaintext: ")
    print("")
    print(("decrypted : " if mode == "d" else "cipher    : ") + result["out"])


if __name__ == "__main__":
    main()
