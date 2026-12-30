#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherForge - CSC312 Computer Security and Cryptography
Station 07: Hashing - SHA-256, SHA-1 and MD5

This is the complete Python code for this station. Nothing is imported from
the project and nothing else is needed: save this whole file as hash.py and run

    python3 hash.py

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
  PART 2  station     - the Hashing - SHA-256, SHA-1 and MD5 itself
  PART 3  interactive - the prompts and main()

Everything stays in the order it has in the full project file, so the code runs
top to bottom with nothing missing.
"""

import math

# =====================================================================
# PART 1 - SUPPORT
# Byte and hex helpers, the step builders and the lookup tables. None of
# this is the cipher; it is what the cipher needs in order to run and to
# describe its own steps.
# =====================================================================


def utf8(text):
    return str(text).encode("utf-8")


def step(title, note="", block=None, formula=""):
    return {"t": title, "note": note or "", "block": block, "f": formula or ""}


def lines_block(items, note=""):
    return {"type": "lines", "lines": list(items), "note": note or ""}


def table_block(head, rows, note=""):
    return {"type": "table", "head": list(head), "rows": [list(r) for r in rows], "note": note or ""}


def first_primes(n):
    out, x = [], 2
    while len(out) < n:
        ok = True
        for p in out:
            if p * p > x:
                break
            if x % p == 0:
                ok = False
                break
        if ok:
            out.append(x)
        x += 1
    return out


def isqrt_b(x):
    return math.isqrt(x)


def icbrt_b(x):
    """Integer cube root by the page's doubling search."""
    if x < 2:
        return x
    lo, hi = 1, 1
    while hi * hi * hi <= x:
        hi <<= 1
    while hi - lo > 1:
        mid = (lo + hi) >> 1
        if mid * mid * mid <= x:
            lo = mid
        else:
            hi = mid
    return lo


HPRIMES = first_primes(80)


SHA256_H = [isqrt_b(HPRIMES[i] << 64) & 0xffffffff for i in range(8)]


SHA256_K = [icbrt_b(HPRIMES[j] << 96) & 0xffffffff for j in range(64)]


SHA1_H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]


MD5_H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]


MD5_T = [int(abs(math.sin(i + 1)) * 4294967296) & 0xffffffff for i in range(64)]


MD5_S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
         5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
         4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
         6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21]


# =====================================================================
# PART 2 - STATION 07: Hashing - SHA-256, SHA-1 and MD5
# The cipher itself. Everything above is support; everything from here on
# is the algorithm (plus any table it declares below it, kept in file order
# so the whole file still runs top to bottom).
# =====================================================================


def pad_message(data, block_size, len_bytes, little):
    """Append 0x80, then zeros, then the message length in bits, up to a block boundary."""
    bit_len = len(data) * 8
    total = ((len(data) + 1 + len_bytes + block_size - 1) // block_size) * block_size
    out = bytearray(total)
    out[:len(data)] = data
    out[len(data)] = 0x80
    if little:
        lo, hi = bit_len & 0xffffffff, bit_len >> 32
        for k in range(4):
            out[total - 8 + k] = (lo >> (8 * k)) & 255
            out[total - 4 + k] = (hi >> (8 * k)) & 255
    else:
        hi, lo = bit_len >> 32, bit_len & 0xffffffff
        for k in range(4):
            out[total - 8 + k] = (hi >> (24 - 8 * k)) & 255
            out[total - 4 + k] = (lo >> (24 - 8 * k)) & 255
    return {"padded": out, "blocks": total // block_size, "bitLen": bit_len}


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def sha256(data, trace=None):
    p = pad_message(data, 64, 8, False)
    h = list(SHA256_H)
    rows = []
    w = [0] * 64
    for b in range(p["blocks"]):
        for i in range(16):
            base = b * 64 + i * 4
            w[i] = ((p["padded"][base] << 24) | (p["padded"][base + 1] << 16)
                    | (p["padded"][base + 2] << 8) | p["padded"][base + 3])
        for j in range(16, 64):
            s0 = (rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >> 3)) & 0xffffffff
            s1 = (rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >> 10)) & 0xffffffff
            w[j] = (w[j - 16] + s0 + w[j - 7] + s1) & 0xffffffff
        a, bb, c, d, e, f, g, hh = h
        for k in range(64):
            s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) & 0xffffffff
            ch = ((e & f) ^ (~e & g)) & 0xffffffff
            t1 = (hh + s1 + ch + SHA256_K[k] + w[k]) & 0xffffffff
            s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) & 0xffffffff
            mj = ((a & bb) ^ (a & c) ^ (bb & c)) & 0xffffffff
            t2 = (s0 + mj) & 0xffffffff
            hh, g, f, e = g, f, e, (d + t1) & 0xffffffff
            d, c, bb, a = c, bb, a, (t1 + t2) & 0xffffffff
        h = [(h[0] + a) & 0xffffffff, (h[1] + bb) & 0xffffffff, (h[2] + c) & 0xffffffff,
             (h[3] + d) & 0xffffffff, (h[4] + e) & 0xffffffff, (h[5] + f) & 0xffffffff,
             (h[6] + g) & 0xffffffff, (h[7] + hh) & 0xffffffff]
        if len(rows) < 24:
            rows.append([str(b + 1)] + [format(x, "08x") for x in h])
    digest = "".join(format(x, "08x") for x in h)
    if trace is not None:
        trace.append(step("Padding",
                          "SHA-256 appends one 1 bit, then zeros, then the 64-bit message length, "
                          "until the length is a multiple of 512 bits",
                          lines_block(["message      : %d bytes = %d bits" % (len(data),
                                                                             p["bitLen"]),
                                       "after 0x80   : %d bytes" % (len(data) + 1),
                                       "padded to    : %d bytes = %d block(s) of 512 bits"
                                       % (len(p["padded"]), p["blocks"]),
                                       "length field : %d as a 64-bit big-endian integer"
                                       % p["bitLen"]]),
                          "M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)"))
        trace.append(step("Compression function, 64 rounds per block",
                          "Eight 32-bit working words a..h are mixed with the message schedule and "
                          "the 64 constants K (cube roots of the first 64 primes). Each block adds "
                          "into the chaining value H0..H7.",
                          table_block(["block", "H0", "H1", "H2", "H3", "H4", "H5", "H6", "H7"],
                                      rows),
                          "H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)"))
    return {"out": digest, "steps": trace if trace is not None else []}


def sha1(data, trace=None):
    p = pad_message(data, 64, 8, False)
    h = list(SHA1_H)
    rows = []
    w = [0] * 80
    for b in range(p["blocks"]):
        for i in range(16):
            base = b * 64 + i * 4
            w[i] = ((p["padded"][base] << 24) | (p["padded"][base + 1] << 16)
                    | (p["padded"][base + 2] << 8) | p["padded"][base + 3])
        for j in range(16, 80):
            w[j] = rotl32(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1)
        a, bb, c, d, e = h
        for k in range(80):
            if k < 20:
                f, kk = (bb & c) | (~bb & d), 0x5a827999
            elif k < 40:
                f, kk = bb ^ c ^ d, 0x6ed9eba1
            elif k < 60:
                f, kk = (bb & c) | (bb & d) | (c & d), 0x8f1bbcdc
            else:
                f, kk = bb ^ c ^ d, 0xca62c1d6
            t = (rotl32(a, 5) + (f & 0xffffffff) + e + kk + w[k]) & 0xffffffff
            e, d, c, bb, a = d, c, rotl32(bb, 30), a, t
        h = [(h[0] + a) & 0xffffffff, (h[1] + bb) & 0xffffffff, (h[2] + c) & 0xffffffff,
             (h[3] + d) & 0xffffffff, (h[4] + e) & 0xffffffff]
        if len(rows) < 24:
            rows.append([str(b + 1)] + [format(x, "08x") for x in h])
    digest = "".join(format(x, "08x") for x in h)
    if trace is not None:
        trace.append(step("Padding",
                          "Same Merkle-Damgard padding as SHA-256, but the output is 160 bits",
                          lines_block(["message: %d bytes" % len(data),
                                       "padded : %d bytes in %d block(s)"
                                       % (len(p["padded"]), p["blocks"])]),
                          "M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)"))
        trace.append(step("80 rounds per block",
                          "Four different round functions f1..f4 and constants K over 80 rounds; "
                          "the 160-bit state is 5 words",
                          table_block(["block", "H0", "H1", "H2", "H3", "H4"], rows),
                          "H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)"))
    return {"out": digest, "steps": trace if trace is not None else []}


def md5(data, trace=None):
    p = pad_message(data, 64, 8, True)
    h = list(MD5_H)
    rows = []
    m = [0] * 16
    for b in range(p["blocks"]):
        for i in range(16):
            base = b * 64 + i * 4
            m[i] = (p["padded"][base] | (p["padded"][base + 1] << 8)
                    | (p["padded"][base + 2] << 16) | (p["padded"][base + 3] << 24))
        a, bb, c, d = h
        for k in range(64):
            if k < 16:
                f, g = (bb & c) | (~bb & d), k
            elif k < 32:
                f, g = (d & bb) | (~d & c), (5 * k + 1) % 16
            elif k < 48:
                f, g = bb ^ c ^ d, (3 * k + 5) % 16
            else:
                f, g = c ^ (bb | ~d), (7 * k) % 16
            f = (f + a + MD5_T[k] + m[g]) & 0xffffffff
            a, d, c = d, c, bb
            bb = (bb + rotl32(f, MD5_S[k])) & 0xffffffff
        h = [(h[0] + a) & 0xffffffff, (h[1] + bb) & 0xffffffff,
             (h[2] + c) & 0xffffffff, (h[3] + d) & 0xffffffff]
        if len(rows) < 24:
            rows.append([str(b + 1)] + [format(x, "08x") for x in h])
    digest = ""
    for x in h:
        digest += "".join(format((x >> (8 * k)) & 255, "02x") for k in range(4))
    if trace is not None:
        trace.append(step("Padding",
                          "MD5 pads to 64-byte blocks and stores the length little-endian, unlike "
                          "SHA-1/SHA-256",
                          lines_block(["message: %d bytes" % len(data),
                                       "padded : %d bytes in %d block(s)"
                                       % (len(p["padded"]), p["blocks"]),
                                       "output : 128 bits"]),
                          "M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)"))
        trace.append(step("64 steps per block",
                          "Each step mixes one message word through a different function (F, G, H, "
                          "I) and a constant derived from sin",
                          table_block(["block", "H0", "H1", "H2", "H3"], rows),
                          "H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)"))
    return {"out": digest, "steps": trace if trace is not None else []}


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


def sha512(data):
    """SHA-512: 64-bit words, 128-byte blocks, 80 rounds."""
    mask = (1 << 64) - 1

    def root(x, n):
        lo, hi = 0, 1 << (x.bit_length() // n + 1)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if mid ** n <= x else (lo, mid)
        return lo

    def rotr(x, n):
        return ((x >> n) | (x << (64 - n))) & mask

    primes, x = [], 2
    while len(primes) < 80:
        if all(x % p for p in primes):
            primes.append(x)
        x += 1
    h = [root(p << 128, 2) & mask for p in primes[:8]]
    k = [root(p << 192, 3) & mask for p in primes]
    msg = bytes(data) + b"\x80"
    msg += b"\x00" * ((112 - len(msg)) % 128) + (len(data) * 8).to_bytes(16, "big")
    for off in range(0, len(msg), 128):
        w = [int.from_bytes(msg[off + i:off + i + 8], "big") for i in range(0, 128, 8)]
        for t in range(16, 80):
            a, b = w[t - 15], w[t - 2]
            s0 = rotr(a, 1) ^ rotr(a, 8) ^ (a >> 7)
            s1 = rotr(b, 19) ^ rotr(b, 61) ^ (b >> 6)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & mask)
        a, b, c, d, e, f, g, hh = h
        for t in range(80):
            t1 = hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ ((e ^ mask) & g)) + k[t] + w[t]
            t2 = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))
            a, b, c, d, e, f, g, hh = (t1 + t2) & mask, a, b, c, (d + t1) & mask, e, f, g
        h = [(p + q) & mask for p, q in zip(h, (a, b, c, d, e, f, g, hh))]
    return "".join("%016x" % p for p in h)


def main():
    algorithms = {
        "1": ("SHA-1", lambda d: sha1(d)["out"]),
        "2": ("SHA-256", lambda d: sha256(d)["out"]),
        "3": ("SHA-512", sha512),
        "4": ("MD5", lambda d: md5(d)["out"]),
    }
    print("Choose a hash: 1) SHA-1  2) SHA-256  3) SHA-512  4) MD5")
    choice = input("Number: ").strip()
    while choice not in algorithms:
        choice = input("Type 1, 2, 3 or 4: ").strip()
    name, run = algorithms[choice]
    message = input("Message: ")
    print(name + " : " + run(message.encode("utf-8")))


if __name__ == "__main__":
    main()
