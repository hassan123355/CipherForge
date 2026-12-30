/* ============================ Playfair ============================ */
var PF_ALPHA = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'; /* 25 letters, I and J share a cell */
function playfairSquare(key) {
  var seen = {}, sq = [];
  var src = (key || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  var add = function (ch) { if (!seen[ch] && sq.length < 25) { seen[ch] = 1; sq.push(ch); } };
  for (var i = 0; i < src.length; i++) add(src[i]);
  for (var j = 0; j < PF_ALPHA.length; j++) add(PF_ALPHA[j]);
  var pos = {};
  sq.forEach(function (ch, i) { pos[ch] = [Math.floor(i / 5), i % 5]; });
  return { sq: sq, pos: pos };
}
function playfairPrep(text, filler) {
  var t = (text || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  var out = '', pairs = [], notes = [];
  for (var i = 0; i < t.length; i++) {
    var a = t[i];
    if (out.length % 2 === 1 && out[out.length - 1] === a) { out += filler; notes.push('Double "' + a + a + '": inserted ' + filler); }
    out += a;
  }
  if (out.length % 2) { out += filler; notes.push('Odd length: padded with ' + filler); }
  for (var k = 0; k < out.length; k += 2) pairs.push(out.substr(k, 2));
  return { text: out, pairs: pairs, notes: notes };
}
function playfair(text, key, decrypt, filler) {
  filler = (filler || 'X').toUpperCase().replace(/[^A-Z]/g, '') || 'X';
  if (filler === 'J') filler = 'I';
  var sq = playfairSquare(key), p;
  if (decrypt) {
    var raw = (text || '').toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
    if (raw.length % 2) throw new Error('Ciphertext has an odd number of letters (' + raw.length + '); a Playfair ciphertext is always in digraphs');
    var pairs = [];
    for (var q = 0; q < raw.length; q += 2) pairs.push(raw.substr(q, 2));
    p = { text: raw, pairs: pairs, notes: [] };
  } else { p = playfairPrep(text, filler); }
  var d = decrypt ? 4 : 1, rows = [], out = '';
  p.pairs.forEach(function (pair, n) {
    var a = pair[0], b = pair[1];
    if (a === 'J') a = 'I'; if (b === 'J') b = 'I';
    var pa = sq.pos[a], pb = sq.pos[b], rule, ca, cb;
    if (pa[0] === pb[0]) { rule = 'same row: shift ' + (decrypt ? 'left' : 'right'); ca = sq.sq[pa[0] * 5 + (pa[1] + d) % 5]; cb = sq.sq[pb[0] * 5 + (pb[1] + d) % 5]; }
    else if (pa[1] === pb[1]) { rule = 'same column: shift ' + (decrypt ? 'up' : 'down'); ca = sq.sq[((pa[0] + d) % 5) * 5 + pa[1]]; cb = sq.sq[((pb[0] + d) % 5) * 5 + pb[1]]; }
    else { rule = 'rectangle: swap columns'; ca = sq.sq[pa[0] * 5 + pb[1]]; cb = sq.sq[pb[0] * 5 + pa[1]]; }
    out += ca + cb;
    rows.push([String(n + 1), a + b, rule, ca + cb]);
  });
  var sqRows = [];
  for (var r = 0; r < 5; r++) sqRows.push(sq.sq.slice(r * 5, r * 5 + 5));
  var f = decrypt ? 'C\u2081C\u2082 = row-(P) | col-(P) | rect(P)' : 'C\u2081C\u2082 = row+(P) | col+(P) | rect(P)';
  var steps = [
    S('5x5 key square', 'Key "' + (key || '') + '" -> 25 letters, J folded into I', grid(sqRows, ['c0', 'c1', 'c2', 'c3', 'c4'], ['r0', 'r1', 'r2', 'r3', 'r4']), 'K \u2192 5\u00d75 grid, I \u2261 J'),
    S('Prepared plaintext', p.notes.length ? p.notes.join('; ') : 'No filler needed', lines(['clean   : ' + p.text, 'digraphs: ' + p.pairs.join(' ')]), 'P \u2192 (P\u2081P\u2082)(P\u2083P\u2084)\u2026 , P\u1d62 \u2260 P\u1d62\u208a\u2081'),
    S('The message, digraph by digraph', 'Letters leave the message two at a time, one digraph per step', tiles(p.pairs.map(function (x) { return x.split(''); }), ['plain', 'pair']), 'P \u2192 P\u2081P\u2082 | P\u2083P\u2084 | \u2026'),
    S(decrypt ? 'Decrypt digraph by digraph' : 'Encrypt digraph by digraph', 'Rules: same row -> shift along the row, same column -> shift along the column, otherwise take the other corners of the rectangle', table(['#', 'digraph', 'rule', 'out'], rows), f)
  ];
  return { out: out, steps: steps, prepared: p.text };
}
