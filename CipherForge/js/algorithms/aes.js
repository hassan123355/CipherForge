/* ============================ AES ============================ */
function gmul(a, b) {
  var p = 0;
  for (var i = 0; i < 8; i++) { if (b & 1) p ^= a; var hi = a & 0x80; a = (a << 1) & 0xff; if (hi) a ^= 0x1b; b >>= 1; }
  return p & 0xff;
}
function rotl8(x, n) { return ((x << n) | (x >> (8 - n))) & 0xff; }
var AES_SBOX = (function () {
  var inv = new Uint8Array(256), s = new Uint8Array(256), i, j;
  for (i = 1; i < 256; i++) for (j = 1; j < 256; j++) if (gmul(i, j) === 1) { inv[i] = j; break; }
  for (i = 0; i < 256; i++) s[i] = inv[i] ^ rotl8(inv[i], 1) ^ rotl8(inv[i], 2) ^ rotl8(inv[i], 3) ^ rotl8(inv[i], 4) ^ 0x63;
  return s;
})();
var AES_INV_SBOX = (function () { var s = new Uint8Array(256); for (var i = 0; i < 256; i++) s[AES_SBOX[i]] = i; return s; })();

function aesKeyBytes(key) {
  var k = String(key == null ? '' : key).trim().replace(/\s/g, '');
  if (/^[0-9a-fA-F]+$/.test(k) && (k.length === 32 || k.length === 48 || k.length === 64)) return fromHex(k);
  var b = utf8(String(key == null ? '' : key));
  var sizes = [16, 24, 32], out;
  for (var i = 0; i < sizes.length; i++) if (b.length === sizes[i]) return b;
  for (var j = 0; j < sizes.length; j++) if (b.length < sizes[j]) { out = new Uint8Array(sizes[j]); out.set(b); return out; }
  return b.slice(0, 32);
}
function aesExpand(keyBytes) {
  var Nk = keyBytes.length / 4, Nr = Nk + 6, w = [], i, j;
  for (i = 0; i < Nk; i++) w.push([keyBytes[4 * i], keyBytes[4 * i + 1], keyBytes[4 * i + 2], keyBytes[4 * i + 3]]);
  var rcon = 1;
  for (i = Nk; i < 4 * (Nr + 1); i++) {
    var t = w[i - 1].slice();
    if (i % Nk === 0) {
      t = [t[1], t[2], t[3], t[0]].map(function (x) { return AES_SBOX[x]; });
      t[0] ^= rcon; rcon = gmul(rcon, 2);
    } else if (Nk > 6 && i % Nk === 4) {
      t = t.map(function (x) { return AES_SBOX[x]; });
    }
    w.push(w[i - Nk].map(function (x, k) { return x ^ t[k]; }));
  }
  return { w: w, Nr: Nr, Nk: Nk };
}
function stateGrid(s) {
  var rows = [];
  for (var r = 0; r < 4; r++) { var row = []; for (var c = 0; c < 4; c++) row.push(s[4 * c + r].toString(16).padStart(2, '0')); rows.push(row); }
  return rows;
}
function addRoundKey(s, w, round) { for (var c = 0; c < 4; c++) for (var r = 0; r < 4; r++) s[4 * c + r] ^= w[round * 4 + c][r]; return s; }
function shiftRows(s, inv) {
  var o = new Uint8Array(16);
  for (var r = 0; r < 4; r++) for (var c = 0; c < 4; c++) {
    var sc = inv ? (c + r) % 4 : (c - r + 4) % 4;
    o[4 * sc + r] = s[4 * c + r];
  }
  return o;
}
function mixColumns(s, inv) {
  var o = new Uint8Array(16);
  for (var c = 0; c < 4; c++) {
    var a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
    if (!inv) {
      o[4 * c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
      o[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
      o[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
      o[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
    } else {
      o[4 * c] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
      o[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
      o[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
      o[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
    }
  }
  return o;
}
function sub(n) { return String(n).split('').map(function (d) { return '\u2080\u2081\u2082\u2083\u2084\u2085\u2086\u2087\u2088\u2089'[+d]; }).join(''); }
function aesBlock(pt16, ks, decrypt, trace) {
  var s = new Uint8Array(pt16), Nr = ks.Nr, w = ks.w, r;
  if (trace) trace.push(S('Input state', 'AES loads the 16 bytes column by column: byte 0 is row 0 column 0, byte 4 is row 0 column 1', grid(stateGrid(s), ['col 0', 'col 1', 'col 2', 'col 3'], ['row 0', 'row 1', 'row 2', 'row 3']), 's[r][c] = in[r + 4c]'));
  if (!decrypt) {
    s = addRoundKey(s, w, 0);
    if (trace) trace.push(S('Initial AddRoundKey', 'XOR the block with round key 0 (the key itself)', grid(stateGrid(s)), 's \u2190 s \u2295 K\u2080'));
    for (r = 1; r <= Nr; r++) {
      for (var i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
      if (trace) trace.push(S('Round ' + r + ' - SubBytes', 'Every byte is replaced by its S-box value (multiplicative inverse in GF(2^8), then an affine transform)', grid(stateGrid(s)), 's \u2190 S[s]'));
      s = shiftRows(s, false);
      if (trace) trace.push(S('Round ' + r + ' - ShiftRows', 'Row 0 stays, row 1 shifts 1 left, row 2 shifts 2, row 3 shifts 3', grid(stateGrid(s)), 's[r][c] \u2190 s[r][(c + r) mod 4]'));
      if (r !== Nr) {
        s = mixColumns(s, false);
        if (trace) trace.push(S('Round ' + r + ' - MixColumns', 'Each column is multiplied by the fixed matrix [2 3 1 1] in GF(2^8), so one byte change spreads to the whole column', grid(stateGrid(s)), 's \u2190 M \u00b7 s   in GF(2\u2078)'));
      }
      s = addRoundKey(s, w, r);
      if (trace) trace.push(S('Round ' + r + ' - AddRoundKey', 'XOR with round key ' + r + (r === Nr ? ' (final round has no MixColumns)' : ''), grid(stateGrid(s)), 's \u2190 s \u2295 K' + sub(r)));
    }
  } else {
    s = addRoundKey(s, w, Nr);
    if (trace) trace.push(S('Initial AddRoundKey', 'Decryption starts with the last round key', grid(stateGrid(s)), 's \u2190 s \u2295 K' + sub(Nr)));
    for (r = Nr - 1; r >= 0; r--) {
      s = shiftRows(s, true);
      if (trace) trace.push(S('Round ' + (r + 1) + ' - InvShiftRows', 'Rows shift right instead of left', grid(stateGrid(s)), 's[r][c] \u2190 s[r][(c - r) mod 4]'));
      for (var k = 0; k < 16; k++) s[k] = AES_INV_SBOX[s[k]];
      if (trace) trace.push(S('Round ' + (r + 1) + ' - InvSubBytes', 'Inverse S-box restores each byte', grid(stateGrid(s)), 's \u2190 S\u207b\u00b9[s]'));
      s = addRoundKey(s, w, r);
      if (trace) trace.push(S('Round ' + (r + 1) + ' - AddRoundKey', 'XOR with round key ' + r + ' (XOR is its own inverse)', grid(stateGrid(s)), 's \u2190 s \u2295 K' + sub(r)));
      if (r !== 0) {
        s = mixColumns(s, true);
        if (trace) trace.push(S('Round ' + (r + 1) + ' - InvMixColumns', 'Multiply by the inverse matrix [14 11 13 9]', grid(stateGrid(s)), 's \u2190 M\u207b\u00b9 \u00b7 s   in GF(2\u2078)'));
      }
    }
  }
  return s;
}
function aes(text, key, decrypt, bits) {
  var keyBytes = aesKeyBytes(key), ks = aesExpand(keyBytes), trace = [];
  var data = decrypt ? fromHex(text) : utf8(text);
  if (!decrypt) data = pkcs7Pad(data, 16); else if (data.length % 16) throw new Error('Ciphertext must be a multiple of 16 bytes (got ' + data.length + ')');
  var out = new Uint8Array(data.length), first = true;
  for (var i = 0; i < data.length; i += 16) {
    var blk = aesBlock(data.slice(i, i + 16), ks, decrypt, first ? trace : null);
    out.set(blk, i); first = false;
  }
  if (decrypt) out = pkcs7Unpad(out, 16);
  var kr = [];
  for (var r = 0; r <= ks.Nr; r++) kr.push([String(r)].concat(ks.w.slice(r * 4, r * 4 + 4).map(function (word) { return toHex(word).toUpperCase(); })));
  trace.unshift(S('Key expansion', 'AES-' + (keyBytes.length * 8) + ': ' + ks.Nk + ' key words -> ' + (4 * (ks.Nr + 1)) + ' words, ' + ks.Nr + ' rounds. Each new word is the previous one (rotated, S-boxed, XORed with a round constant) XOR the word ' + ks.Nk + ' places back.', table(['round key', 'w0', 'w1', 'w2', 'w3'], kr), 'w\u1d62 = w\u1d62\u208b\u2099\u2096 \u2295 SubWord(RotWord(w\u1d62\u208b\u2081)) \u2295 Rcon'));
  trace.unshift(S('Parameters', 'AES block size is fixed at 128 bits; the key decides the round count', lines(['key (' + keyBytes.length * 8 + ' bits) : ' + toHex(keyBytes).toUpperCase(), 'rounds          : ' + ks.Nr, 'mode            : ECB + PKCS#7', 'blocks          : ' + (data.length / 16)]), decrypt ? 'P = AES\u207b\u00b9( C, K )' : 'C = AES( P, K )'));
  trace.splice(1, 0, S('Blocks', 'The message is cut into 128-bit blocks; each block runs the rounds on its own (ECB)', tiles(chunkHex(data, 16).map(function (h) { return (h.toUpperCase().match(/.{1,2}/g) || []); }), ['block', 'hex']), 'P \u2192 P\u2081 \u2016 P\u2082 \u2016 \u2026'));
  return { out: decrypt ? fromUtf8(out) : toHex(out).toUpperCase(), steps: trace, bytes: out };
}
