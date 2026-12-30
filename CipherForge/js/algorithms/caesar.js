/* ============================ Caesar ============================ */
var A2Z = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
function caesar(text, shift, decrypt) {
  var s = ((parseInt(shift, 10) || 0) % 26 + 26) % 26;
  var k = decrypt ? (26 - s) % 26 : s;
  var f = decrypt ? 'P = (C - k) mod 26' : 'C = (P + k) mod 26';
  var out = '', rows = [];
  for (var i = 0; i < text.length; i++) {
    var ch = text[i], up = ch.toUpperCase();
    var idx = A2Z.indexOf(up);
    if (idx < 0) { out += ch; continue; }
    var ni = (idx + k) % 26, enc = A2Z[ni];
    out += (ch === up) ? enc : enc.toLowerCase();
    if (rows.length < 40) rows.push([String(i), ch, String(idx), '+' + k, String(ni), enc]);
  }
  var steps = [
    S('Key', 'Shift k = ' + s + (decrypt ? ' (decrypt uses 26 - ' + s + ' = ' + k + ')' : ''), lines([
      'alphabet  : ' + A2Z,
      'shifted   : ' + A2Z.slice(k) + A2Z.slice(0, k)
    ]), f),
    S('Substitution table', 'Each letter maps to the letter k positions to its right', table(['plain', 'cipher'], A2Z.split('').map(function (c, i) { return [c, A2Z[(i + k) % 26]]; })), f)
  ];
  if (rows.length) {
    steps.push(S('Letter by letter', rows.length >= 40 ? 'first 40 characters' : '', table(['#', 'in', 'index', 'shift', 'out index', 'out'], rows), f));
    steps.push(S('The message, letter by letter', 'Every letter moves ' + k + ' places; anything that is not a letter passes through', tiles(rows.map(function (r) { return [r[1], r[5]]; }), ['plain', 'cipher']), f));
  }
  return { out: out, steps: steps };
}
