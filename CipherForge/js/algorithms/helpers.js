'use strict';
/* ============================ byte helpers ============================ */
var HEXD = '0123456789abcdef';
function toHex(bytes) { var s = ''; for (var i = 0; i < bytes.length; i++) s += HEXD[bytes[i] >> 4] + HEXD[bytes[i] & 15]; return s; }
function fromHex(h) {
  var c = String(h).replace(/[^0-9a-fA-F]/g, '');
  if (c.length % 2) throw new Error('Hex input needs an even number of digits (got ' + c.length + ')');
  var out = new Uint8Array(c.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
  return out;
}
function utf8(s) { return new TextEncoder().encode(s); }
function fromUtf8(b) { return new TextDecoder('utf-8', { fatal: false }).decode(b); }
function looksHex(s) { return /^[0-9a-fA-F\s]+$/.test(String(s)); }
function bitsOfByte(b) { return b.toString(2).padStart(8, '0'); }
function bytesToBits(bytes) { var s = ''; for (var i = 0; i < bytes.length; i++) s += bitsOfByte(bytes[i]); return s; }
function bitsToBytes(bits) {
  var out = new Uint8Array(bits.length / 8);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(bits.substr(i * 8, 8), 2);
  return out;
}
function xorBytes(a, b) { var o = new Uint8Array(a.length); for (var i = 0; i < a.length; i++) o[i] = a[i] ^ b[i]; return o; }
function chunkHex(bytes, size) {
  var parts = [];
  for (var i = 0; i < bytes.length; i += size) parts.push(toHex(bytes.slice(i, i + size)));
  return parts;
}
function pkcs7Pad(bytes, bs) {
  var pad = bs - (bytes.length % bs), out = new Uint8Array(bytes.length + pad);
  out.set(bytes); for (var i = 0; i < pad; i++) out[bytes.length + i] = pad;
  return out;
}
function pkcs7Unpad(bytes, bs) {
  if (!bytes.length) return bytes;
  var pad = bytes[bytes.length - 1];
  if (pad < 1 || pad > bs || pad > bytes.length) throw new Error('Bad PKCS#7 padding (last byte 0x' + pad.toString(16) + ') - wrong key or not padded ciphertext?');
  for (var i = bytes.length - pad; i < bytes.length; i++) if (bytes[i] !== pad) throw new Error('Bad PKCS#7 padding byte - wrong key?');
  return bytes.slice(0, bytes.length - pad);
}
/* step builder: every cipher returns {out, steps:[{t,note,block}]} */
function S(t, note, block, f) { return { t: t, note: note || '', block: block || null, f: f || '' }; }
function lines(lines, note) { return { type: 'lines', lines: lines, note: note || '' }; }
function table(head, rows, note) { return { type: 'table', head: head, rows: rows, note: note || '' }; }
function grid(cells, head, rowHead, note) { return { type: 'grid', cells: cells, head: head || null, rowHead: rowHead || null, note: note || '' }; }

function tiles(groups, head, note) { return { type: 'tiles', groups: groups, head: head || null, note: note || '' }; }
