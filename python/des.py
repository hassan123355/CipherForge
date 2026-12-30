#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 04: DES

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as des.py and run

    python3 des.py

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
  PART 2  station     - the DES itself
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


def looks_hex(text):
    return all(c in "0123456789abcdefABCDEF \t\r\n" for c in str(text))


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


def tiles_block(groups, head=None, note=""):
    return {"type": "tiles", "groups": [list(g) for g in groups], "head": head, "note": note or ""}


DES_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
          62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
          57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
          61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]


DES_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]


DES_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
         16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30,
         31, 32, 1]


DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
         2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]


DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27,
           19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
           14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]


DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20,
           13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46,
           42, 50, 36, 29, 32]


DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


DES_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def permute(bits, table):
    return [bits[t - 1] for t in table]


def bits_to_hex(bits):
    out = ""
    for i in range(0, len(bits), 4):
        value = 0
        for j in range(4):
            value = (value << 1) | (bits[i + j] if i + j < len(bits) else 0)
        out += HEXD[value]
    return out


def bytes_to_bits_arr(data):
    bits = []
    for byte in data:
        for j in range(7, -1, -1):
            bits.append((byte >> j) & 1)
    return bits


def bits_arr_to_bytes(bits):
    out = bytearray(len(bits) // 8)
    for i in range(len(out)):
        value = 0
        for j in range(8):
            value = (value << 1) | bits[i * 8 + j]
        out[i] = value
    return out


def rotl(bits, n):
    return bits[n:] + bits[:n]


# =====================================================================
# PART 2 - STATION 04: DES
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def des_subkeys(key_bytes, trace):
    """64-bit key -> PC-1 -> 56 bits -> 16 left shifts -> PC-2 -> 16 subkeys of 48 bits."""
    k = bytes_to_bits_arr(key_bytes)
    kp = permute(k, DES_PC1)
    c, d = kp[:28], kp[28:56]
    subs, rows = [], [["0", bits_to_hex(c).upper(), bits_to_hex(d).upper(), "-"]]
    for i in range(16):
        c, d = rotl(c, DES_SHIFTS[i]), rotl(d, DES_SHIFTS[i])
        sub = permute(c + d, DES_PC2)
        subs.append(sub)
        rows.append([str(i + 1), bits_to_hex(c).upper(), bits_to_hex(d).upper(),
                     bits_to_hex(sub).upper()])
    if trace is not None:
        trace.append(step("Key schedule (PC-1, 16 left shifts, PC-2)",
                          "64-bit key -> 56 bits -> 16 subkeys of 48 bits. C and D are the two "
                          "28-bit halves; shift amounts follow "
                          "1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1",
                          table_block(["round", "C (28 bits)", "D (28 bits)", "subkey K (48 bits)"],
                                      rows),
                          "K\u1d62 = PC-2( C\u1d62 \u2016 D\u1d62 )"))
    return subs


def des_feistel(right, sub, detail):
    """f(R, K) = P( S( E(R) xor K ) ), plus the eight S-box lookups when detail is set."""
    e = permute(right, DES_E)
    x = [e[i] ^ sub[i] for i in range(48)]
    out, rows = [], []
    for b in range(8):
        six = x[b * 6:b * 6 + 6]
        row = (six[0] << 1) | six[5]
        col = (six[1] << 3) | (six[2] << 2) | (six[3] << 1) | six[4]
        value = DES_SBOX[b][row * 16 + col]
        out.extend([(value >> 3) & 1, (value >> 2) & 1, (value >> 1) & 1, value & 1])
        if detail:
            rows.append(["S" + str(b + 1), "".join(map(str, six)), str(row), str(col),
                         str(value), format(value, "04b")])
    return {"out": permute(out, DES_P), "sboxRows": rows}


def des_block_bytes(block8, key_bytes, decrypt, trace):
    """One 64-bit block through the 16 Feistel rounds."""
    subs = des_subkeys(key_bytes, trace)
    bits = bytes_to_bits_arr(block8)
    p = permute(bits, DES_IP)
    left, right = p[:32], p[32:64]
    rows = []
    if trace is not None:
        trace.append(step("Initial permutation (IP)",
                          "The 64 input bits are shuffled by a fixed table before any round runs",
                          lines_block(["input   : " + to_hex(block8).upper(),
                                       "after IP: " + bits_to_hex(p).upper()]),
                          "(L\u2080, R\u2080) = IP(P)"))
    for i in range(16):
        sub = subs[15 - i] if decrypt else subs[i]
        f = des_feistel(right, sub, i == 0)
        new_right = [left[j] ^ f["out"][j] for j in range(32)]
        left, right = right, new_right
        rows.append([str(i + 1), bits_to_hex(sub).upper(), bits_to_hex(left).upper(),
                     bits_to_hex(right).upper()])
        if i == 0 and trace is not None:
            trace.append(step("Round 1 in detail",
                              "E expands R to 48 bits, XOR with K1, eight S-boxes map 6 bits to "
                              "4, P permutes the 32 bits, then XOR with L",
                              table_block(["box", "6-bit input", "row", "col", "S value", "4 bits"],
                                          f["sboxRows"]),
                              "f(R, K) = P( S( E(R) \u2295 K ) )"))
    if trace is not None:
        trace.append(step("16 rounds",
                          "After round 16 the halves are swapped (L16 R16 -> R16 L16), which is "
                          "undone by IP^-1. Decryption runs the same loop with the subkeys in "
                          "reverse.",
                          table_block(["round", "subkey", "L", "R"], rows),
                          "L\u1d62 = R\u1d62\u208b\u2081 , R\u1d62 = L\u1d62\u208b\u2081 \u2295 "
                          "f(R\u1d62\u208b\u2081, K\u2081\u2087\u208b\u1d62)" if decrypt else
                          "L\u1d62 = R\u1d62\u208b\u2081 , R\u1d62 = L\u1d62\u208b\u2081 \u2295 "
                          "f(R\u1d62\u208b\u2081, K\u1d62)"))
    pre = right + left
    ct = permute(pre, DES_FP)
    if trace is not None:
        trace.append(step("Final permutation (IP^-1)", "Swap the halves, then apply the inverse of IP",
                          lines_block(["before FP: " + bits_to_hex(pre).upper(),
                                       "output   : " + bits_to_hex(ct).upper()]),
                          "C = IP\u207b\u00b9( R\u2081\u2086 \u2016 L\u2081\u2086 )"))
    return bits_arr_to_bytes(ct)


def des_key_bytes(key):
    """16 hex digits, or 8 characters, or whatever is there zero-padded to 8 bytes."""
    k = str("" if key is None else key).strip()
    if looks_hex(k) and len(k.replace(" ", "").replace("\t", "")) == 16:
        return from_hex(k)
    b = utf8(k)
    if len(b) == 8:
        return b
    return bytearray(b[:8]) + bytearray(max(0, 8 - len(b)))


def des(text, key, decrypt=False):
    """ECB with PKCS#7 padding. Encrypting returns hex, decrypting returns the text."""
    key_bytes = des_key_bytes(key)
    trace = []
    data = from_hex(text) if decrypt else utf8(text)
    if not decrypt:
        data = pkcs7_pad(data, 8)
    elif len(data) % 8:
        raise ValueError("Ciphertext must be a multiple of 8 bytes (got %d)" % len(data))
    out = bytearray(len(data))
    first = True
    for i in range(0, len(data), 8):
        block = des_block_bytes(data[i:i + 8], key_bytes, decrypt, trace if first else None)
        out[i:i + 8] = block
        first = False
    if decrypt:
        out = pkcs7_unpad(out, 8)
    trace.insert(0, step("Parameters", "DES: 64-bit block, 56-bit effective key, 16 Feistel rounds",
                         lines_block(["key bytes : " + to_hex(key_bytes).upper(),
                                      "mode      : ECB + PKCS#7",
                                      "blocks    : " + str(len(data) // 8)]),
                         "P = DES\u207b\u00b9( C, K\u2081\u2086 \u2026 K\u2081 )" if decrypt
                         else "C = DES( P, K\u2081 \u2026 K\u2081\u2086 )"))
    trace.insert(1, step("Blocks",
                         "The message is cut into 64-bit blocks; each block is processed on its "
                         "own (ECB)",
                         tiles_block([[h.upper()[j:j + 2] for j in range(0, len(h), 2)]
                                      for h in chunk_hex(data, 8)], ["block", "hex"]),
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


def des_key_shape_ok(key):
    """8 characters, or 16 hex digits - what des_key_bytes() expects."""
    compact = "".join(key.split())
    if len(compact) == 16 and all(c in "0123456789abcdefABCDEF" for c in compact):
        return True
    return len(key) == 8


def main():
    print("DES: 64-bit block, 16 Feistel rounds, PKCS#7 padding")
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
        key = ask("Key (8 characters or 16 hex digits): ")
        if des_key_shape_ok(key):
            break
        print("  a DES key is 8 characters or 16 hex digits; you gave %d character(s)."
              % len(key))
    while True:
        try:
            result = des(text, key, mode == "d")
            break
        except ValueError as problem:
            print("  " + str(problem))
            text = ask_text("Ciphertext (hex): " if mode == "d" else "Plaintext: ")
    print("")
    print(("decrypted : " if mode == "d" else "cipher    : ") + result["out"])


if __name__ == "__main__":
    main()
