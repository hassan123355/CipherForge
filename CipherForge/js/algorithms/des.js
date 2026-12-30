/* ============================ DES ============================ */
var DES_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
var DES_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
var DES_E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
var DES_P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
var DES_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
var DES_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
var DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
var DES_SBOX = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8, 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5, 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1, 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9, 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6, 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8, 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6, 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2, 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
];
function permute(bits, tbl) { var o = new Array(tbl.length); for (var i = 0; i < tbl.length; i++) o[i] = bits[tbl[i] - 1]; return o; }
function bitsToHex(bits) {
  var s = '';
  for (var i = 0; i < bits.length; i += 4) { var v = 0; for (var j = 0; j < 4; j++) v = (v << 1) | (bits[i + j] || 0); s += HEXD[v]; }
  return s;
}
function hexToBits(hex) {
  var out = [];
  for (var i = 0; i < hex.length; i++) { var v = parseInt(hex[i], 16); for (var j = 3; j >= 0; j--) out.push((v >> j) & 1); }
  return out;
}
function bytesToBitsArr(bytes) { var b = []; for (var i = 0; i < bytes.length; i++) for (var j = 7; j >= 0; j--) b.push((bytes[i] >> j) & 1); return b; }
function bitsArrToBytes(bits) { var o = new Uint8Array(bits.length / 8); for (var i = 0; i < o.length; i++) { var v = 0; for (var j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j]; o[i] = v; } return o; }
function rotl(bits, n) { return bits.slice(n).concat(bits.slice(0, n)); }

function desSubkeys(keyBytes, trace) {
  var k = bytesToBitsArr(keyBytes);
  var kp = permute(k, DES_PC1), C = kp.slice(0, 28), D = kp.slice(28, 56), subs = [], rows = [];
  rows.push(['0', bitsToHex(C).toUpperCase(), bitsToHex(D).toUpperCase(), '-']);
  for (var i = 0; i < 16; i++) {
    C = rotl(C, DES_SHIFTS[i]); D = rotl(D, DES_SHIFTS[i]);
    var sub = permute(C.concat(D), DES_PC2);
    subs.push(sub);
    rows.push([String(i + 1), bitsToHex(C).toUpperCase(), bitsToHex(D).toUpperCase(), bitsToHex(sub).toUpperCase()]);
  }
  if (trace) trace.push(S('Key schedule (PC-1, 16 left shifts, PC-2)', '64-bit key -> 56 bits -> 16 subkeys of 48 bits. C and D are the two 28-bit halves; shift amounts follow 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1', table(['round', 'C (28 bits)', 'D (28 bits)', 'subkey K (48 bits)'], rows), 'K\u1d62 = PC-2( C\u1d62 \u2016 D\u1d62 )'));
  return subs;
}
function desFeistel(R, sub, detail) {
  var e = permute(R, DES_E), x = new Array(48);
  for (var i = 0; i < 48; i++) x[i] = e[i] ^ sub[i];
  var out = [], rows = [];
  for (var b = 0; b < 8; b++) {
    var six = x.slice(b * 6, b * 6 + 6);
    var row = (six[0] << 1) | six[5];
    var col = (six[1] << 3) | (six[2] << 2) | (six[3] << 1) | six[4];
    var val = DES_SBOX[b][row * 16 + col];
    out.push((val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1);
    if (detail) rows.push(['S' + (b + 1), six.join(''), String(row), String(col), String(val), val.toString(2).padStart(4, '0')]);
  }
  return { out: permute(out, DES_P), sboxRows: rows };
}
function desBlockBytes(pt8, keyBytes, decrypt, trace) {
  var subs = desSubkeys(keyBytes, trace);
  var bits = bytesToBitsArr(pt8);
  var p = permute(bits, DES_IP), L = p.slice(0, 32), R = p.slice(32, 64), rows = [];
  if (trace) trace.push(S('Initial permutation (IP)', 'The 64 input bits are shuffled by a fixed table before any round runs', lines(['input   : ' + toHex(pt8).toUpperCase(), 'after IP: ' + bitsToHex(p).toUpperCase()]), '(L\u2080, R\u2080) = IP(P)'));
  for (var i = 0; i < 16; i++) {
    var sub = decrypt ? subs[15 - i] : subs[i];
    var f = desFeistel(R, sub, i === 0);
    var nR = new Array(32);
    for (var j = 0; j < 32; j++) nR[j] = L[j] ^ f.out[j];
    L = R; R = nR;
    rows.push([String(i + 1), bitsToHex(sub).toUpperCase(), bitsToHex(L).toUpperCase(), bitsToHex(R).toUpperCase()]);
    if (i === 0 && trace) trace.push(S('Round 1 in detail', 'E expands R to 48 bits, XOR with K1, eight S-boxes map 6 bits to 4, P permutes the 32 bits, then XOR with L', table(['box', '6-bit input', 'row', 'col', 'S value', '4 bits'], f.sboxRows), 'f(R, K) = P( S( E(R) \u2295 K ) )'));
  }
  if (trace) trace.push(S('16 rounds', 'After round 16 the halves are swapped (L16 R16 -> R16 L16), which is undone by IP^-1. Decryption runs the same loop with the subkeys in reverse.', table(['round', 'subkey', 'L', 'R'], rows), decrypt ? 'L\u1d62 = R\u1d62\u208b\u2081 , R\u1d62 = L\u1d62\u208b\u2081 \u2295 f(R\u1d62\u208b\u2081, K\u2081\u2087\u208b\u1d62)' : 'L\u1d62 = R\u1d62\u208b\u2081 , R\u1d62 = L\u1d62\u208b\u2081 \u2295 f(R\u1d62\u208b\u2081, K\u1d62)'));
  var pre = R.concat(L), ct = permute(pre, DES_FP);
  if (trace) trace.push(S('Final permutation (IP^-1)', 'Swap the halves, then apply the inverse of IP', lines(['before FP: ' + bitsToHex(pre).toUpperCase(), 'output   : ' + bitsToHex(ct).toUpperCase()]), 'C = IP\u207b\u00b9( R\u2081\u2086 \u2016 L\u2081\u2086 )'));
  return bitsArrToBytes(ct);
}
function desKeyBytes(key) {
  var k = String(key == null ? '' : key).trim();
  if (looksHex(k) && k.replace(/\s/g, '').length === 16) return fromHex(k);
  var b = utf8(k);
  if (b.length === 8) return b;
  var out = new Uint8Array(8); out.set(b.slice(0, 8));
  for (var i = b.length; i < 8; i++) out[i] = 0;
  return out;
}
function des(text, key, decrypt, isHexInput) {
  var keyBytes = desKeyBytes(key), trace = [];
  var data = decrypt ? fromHex(text) : utf8(text);
  if (!decrypt) data = pkcs7Pad(data, 8); else if (data.length % 8) throw new Error('Ciphertext must be a multiple of 8 bytes (got ' + data.length + ')');
  var out = new Uint8Array(data.length), first = true;
  for (var i = 0; i < data.length; i += 8) {
    var blk = desBlockBytes(data.slice(i, i + 8), keyBytes, decrypt, first ? trace : null);
    out.set(blk, i); first = false;
  }
  if (decrypt) out = pkcs7Unpad(out, 8);
  trace.unshift(S('Parameters', 'DES: 64-bit block, 56-bit effective key, 16 Feistel rounds', lines(['key bytes : ' + toHex(keyBytes).toUpperCase(), 'mode      : ECB + PKCS#7', 'blocks    : ' + (data.length / 8)]), decrypt ? 'P = DES\u207b\u00b9( C, K\u2081\u2086 \u2026 K\u2081 )' : 'C = DES( P, K\u2081 \u2026 K\u2081\u2086 )'));
  trace.splice(1, 0, S('Blocks', 'The message is cut into 64-bit blocks; each block is processed on its own (ECB)', tiles(chunkHex(data, 8).map(function (h) { return (h.toUpperCase().match(/.{1,2}/g) || []); }), ['block', 'hex']), 'P \u2192 P\u2081 \u2016 P\u2082 \u2016 \u2026'));
  return { out: decrypt ? fromUtf8(out) : toHex(out).toUpperCase(), steps: trace, bytes: out };
}
