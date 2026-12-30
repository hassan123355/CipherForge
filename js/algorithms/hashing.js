/* ============================ Hashing ============================ */
function firstPrimes(n) {
  var out = [], x = 2;
  while (out.length < n) { var ok = true; for (var i = 0; i < out.length && out[i] * out[i] <= x; i++) if (x % out[i] === 0) { ok = false; break; } if (ok) out.push(x); x++; }
  return out;
}
function isqrtB(x) { if (x < 2n) return x; var lo = 1n, hi = x; while (hi - lo > 1n) { var mid = (lo + hi) >> 1n; if (mid * mid <= x) lo = mid; else hi = mid; } return lo; }
function icbrtB(x) { if (x < 2n) return x; var lo = 1n, hi = 1n; while (hi * hi * hi <= x) hi <<= 1n; while (hi - lo > 1n) { var mid = (lo + hi) >> 1n; if (mid * mid * mid <= x) lo = mid; else hi = mid; } return lo; }
var HPRIMES = firstPrimes(80);
var SHA256_H = [], SHA256_K = [];
(function () {
  for (var i = 0; i < 8; i++) SHA256_H.push(Number(isqrtB(BigInt(HPRIMES[i]) << 64n) & 0xffffffffn));
  for (var j = 0; j < 64; j++) SHA256_K.push(Number(icbrtB(BigInt(HPRIMES[j]) << 96n) & 0xffffffffn));
})();
var SHA1_H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
var MD5_H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
var MD5_T = (function () { var t = []; for (var i = 0; i < 64; i++) t.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0); return t; })();
var MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22, 5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20, 4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23, 6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
function padMessage(bytes, blockSize, lenBytes, little) {
  var ml = bytes.length * 8, withOne = bytes.length + 1;
  var total = Math.ceil((withOne + lenBytes) / blockSize) * blockSize;
  var out = new Uint8Array(total);
  out.set(bytes); out[bytes.length] = 0x80;
  if (little) {
    var lo = ml >>> 0, hi = Math.floor(ml / 4294967296);
    out[total - 8] = lo & 255; out[total - 7] = (lo >>> 8) & 255; out[total - 6] = (lo >>> 16) & 255; out[total - 5] = (lo >>> 24) & 255;
    out[total - 4] = hi & 255; out[total - 3] = (hi >>> 8) & 255; out[total - 2] = (hi >>> 16) & 255; out[total - 1] = (hi >>> 24) & 255;
  } else {
    var h2 = Math.floor(ml / 4294967296);
    out[total - 8] = (h2 >>> 24) & 255; out[total - 7] = (h2 >>> 16) & 255; out[total - 6] = (h2 >>> 8) & 255; out[total - 5] = h2 & 255;
    out[total - 4] = (ml >>> 24) & 255; out[total - 3] = (ml >>> 16) & 255; out[total - 2] = (ml >>> 8) & 255; out[total - 1] = ml & 255;
  }
  return { padded: out, blocks: total / blockSize, bitLen: ml };
}
function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
function rotl32(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
function sha256(bytes, trace) {
  var p = padMessage(bytes, 64, 8, false), H = SHA256_H.slice(), rows = [], w = new Uint32Array(64);
  for (var b = 0; b < p.blocks; b++) {
    for (var i = 0; i < 16; i++) w[i] = (p.padded[b * 64 + i * 4] << 24) | (p.padded[b * 64 + i * 4 + 1] << 16) | (p.padded[b * 64 + i * 4 + 2] << 8) | p.padded[b * 64 + i * 4 + 3];
    for (var j = 16; j < 64; j++) {
      var s0 = (rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3)) >>> 0;
      var s1 = (rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10)) >>> 0;
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (var k = 0; k < 64; k++) {
      var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      var ch = ((e & f) ^ (~e & g)) >>> 0;
      var t1 = (h + S1 + ch + SHA256_K[k] + w[k]) >>> 0;
      var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      var mj = ((a & bb) ^ (a & c) ^ (bb & c)) >>> 0;
      var t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = bb; bb = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + bb) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    if (rows.length < 24) rows.push([String(b + 1)].concat(H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); })));
  }
  var digest = H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); }).join('');
  if (trace) {
    trace.push(S('Padding', 'SHA-256 appends one 1 bit, then zeros, then the 64-bit message length, until the length is a multiple of 512 bits', lines([
      'message      : ' + bytes.length + ' bytes = ' + p.bitLen + ' bits',
      'after 0x80   : ' + (bytes.length + 1) + ' bytes',
      'padded to    : ' + p.padded.length + ' bytes = ' + p.blocks + ' block(s) of 512 bits',
      'length field : ' + p.bitLen + ' as a 64-bit big-endian integer'
    ]), 'M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)'));
    trace.push(S('Compression function, 64 rounds per block', 'Eight 32-bit working words a..h are mixed with the message schedule and the 64 constants K (cube roots of the first 64 primes). Each block adds into the chaining value H0..H7.', table(['block', 'H0', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7'], rows), 'H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)'));
  }
  return { out: digest, steps: trace || [] };
}
function sha1(bytes, trace) {
  var p = padMessage(bytes, 64, 8, false), H = SHA1_H.slice(), rows = [], w = new Uint32Array(80);
  for (var b = 0; b < p.blocks; b++) {
    for (var i = 0; i < 16; i++) w[i] = (p.padded[b * 64 + i * 4] << 24) | (p.padded[b * 64 + i * 4 + 1] << 16) | (p.padded[b * 64 + i * 4 + 2] << 8) | p.padded[b * 64 + i * 4 + 3];
    for (var j = 16; j < 80; j++) w[j] = rotl32(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
    var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4];
    for (var k = 0; k < 80; k++) {
      var f, kk;
      if (k < 20) { f = (bb & c) | (~bb & d); kk = 0x5a827999; }
      else if (k < 40) { f = bb ^ c ^ d; kk = 0x6ed9eba1; }
      else if (k < 60) { f = (bb & c) | (bb & d) | (c & d); kk = 0x8f1bbcdc; }
      else { f = bb ^ c ^ d; kk = 0xca62c1d6; }
      var t = (rotl32(a, 5) + (f >>> 0) + e + kk + w[k]) >>> 0;
      e = d; d = c; c = rotl32(bb, 30); bb = a; a = t;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + bb) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0; H[4] = (H[4] + e) >>> 0;
    if (rows.length < 24) rows.push([String(b + 1)].concat(H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); })));
  }
  var digest = H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); }).join('');
  if (trace) {
    trace.push(S('Padding', 'Same Merkle-Damgard padding as SHA-256, but the output is 160 bits', lines(['message: ' + bytes.length + ' bytes', 'padded : ' + p.padded.length + ' bytes in ' + p.blocks + ' block(s)']), 'M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)'));
    trace.push(S('80 rounds per block', 'Four different round functions f1..f4 and constants K over 80 rounds; the 160-bit state is 5 words', table(['block', 'H0', 'H1', 'H2', 'H3', 'H4'], rows), 'H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)'));
  }
  return { out: digest, steps: trace || [] };
}
function md5(bytes, trace) {
  var p = padMessage(bytes, 64, 8, true), H = MD5_H.slice(), rows = [], M = new Uint32Array(16);
  for (var b = 0; b < p.blocks; b++) {
    for (var i = 0; i < 16; i++) M[i] = (p.padded[b * 64 + i * 4]) | (p.padded[b * 64 + i * 4 + 1] << 8) | (p.padded[b * 64 + i * 4 + 2] << 16) | (p.padded[b * 64 + i * 4 + 3] << 24);
    var A = H[0], B = H[1], C = H[2], D = H[3];
    for (var k = 0; k < 64; k++) {
      var F, g;
      if (k < 16) { F = (B & C) | (~B & D); g = k; }
      else if (k < 32) { F = (D & B) | (~D & C); g = (5 * k + 1) % 16; }
      else if (k < 48) { F = B ^ C ^ D; g = (3 * k + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * k) % 16; }
      F = (F + A + MD5_T[k] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl32(F, MD5_S[k])) >>> 0;
    }
    H[0] = (H[0] + A) >>> 0; H[1] = (H[1] + B) >>> 0; H[2] = (H[2] + C) >>> 0; H[3] = (H[3] + D) >>> 0;
    if (rows.length < 24) rows.push([String(b + 1)].concat(H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); })));
  }
  var digest = H.map(function (x) {
    var v = x >>> 0;
    return [(v & 255), (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255].map(function (y) { return y.toString(16).padStart(2, '0'); }).join('');
  }).join('');
  if (trace) {
    trace.push(S('Padding', 'MD5 pads to 64-byte blocks and stores the length little-endian, unlike SHA-1/SHA-256', lines(['message: ' + bytes.length + ' bytes', 'padded : ' + p.padded.length + ' bytes in ' + p.blocks + ' block(s)', 'output : 128 bits']), 'M \u2016 1 \u2016 0\u2026 \u2016 |M|\u2086\u2084 \u2261 0 (mod 512)'));
    trace.push(S('64 steps per block', 'Each step mixes one message word through a different function (F, G, H, I) and a constant derived from sin', table(['block', 'H0', 'H1', 'H2', 'H3'], rows), 'H\u1d62 = H\u1d62\u208b\u2081 + C(M\u1d62, H\u1d62\u208b\u2081)'));
  }
  return { out: digest, steps: trace || [] };
}


var M64 = (1n << 64n) - 1n;
var SHA512_H = HPRIMES.slice(0, 8).map(function (p) { return isqrtB(BigInt(p) << 128n) & M64; });
var SHA512_K = HPRIMES.map(function (p) { return icbrtB(BigInt(p) << 192n) & M64; });
function rotr64(x, n) { return ((x >> n) | (x << (64n - n))) & M64; }
function sha512(bytes) {
  var total = Math.ceil((bytes.length + 17) / 128) * 128, m = new Uint8Array(total), H = SHA512_H.slice(), w = [];
  m.set(bytes); m[bytes.length] = 0x80;
  var len = BigInt(bytes.length) * 8n;
  for (var i = 0; i < 16; i++) m[total - 1 - i] = Number((len >> BigInt(8 * i)) & 255n);
  for (var off = 0; off < total; off += 128) {
    for (var t = 0; t < 80; t++) {
      if (t < 16) { w[t] = 0n; for (var j = 0; j < 8; j++) w[t] = (w[t] << 8n) | BigInt(m[off + t * 8 + j]); }
      else {
        var x = w[t - 15], y = w[t - 2];
        w[t] = (w[t - 16] + (rotr64(x, 1n) ^ rotr64(x, 8n) ^ (x >> 7n)) + w[t - 7] + (rotr64(y, 19n) ^ rotr64(y, 61n) ^ (y >> 6n))) & M64;
      }
    }
    var v = H.slice();
    for (var k = 0; k < 80; k++) {
      var a = v[0], e = v[4];
      var t1 = (v[7] + (rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n)) + ((e & v[5]) ^ ((e ^ M64) & v[6])) + SHA512_K[k] + w[k]) & M64;
      var t2 = ((rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n)) + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]))) & M64;
      v = [(t1 + t2) & M64, a, v[1], v[2], (v[3] + t1) & M64, e, v[5], v[6]];
    }
    H = H.map(function (h, i) { return (h + v[i]) & M64; });
  }
  return { out: H.map(function (h) { return h.toString(16).padStart(16, '0'); }).join(''), steps: [] };
}
