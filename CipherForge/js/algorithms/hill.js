/* ============================ Hill ============================ */
function gcd(a, b) { a = Math.abs(a); b = Math.abs(b); while (b) { var t = a % b; a = b; b = t; } return a; }
function modInv(a, m) {
  a = ((a % m) + m) % m;
  for (var x = 1; x < m; x++) if ((a * x) % m === 1) return x;
  throw new Error('No modular inverse: gcd(' + a + ', ' + m + ') = ' + gcd(a, m));
}
function det2(m) { return m[0][0] * m[1][1] - m[0][1] * m[1][0]; }
function det3(m) {
  return m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
    - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
    + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
}
function modM(x, m) { return ((x % m) + m) % m; }
function inverseMatrix(m) {
  var n = m.length, det = n === 2 ? det2(m) : det3(m), dm = modM(det, 26);
  if (gcd(dm, 26) !== 1) throw new Error('Key matrix is not invertible mod 26 (det = ' + det + ' -> ' + dm + ', gcd ' + gcd(dm, 26) + ' != 1). Pick another matrix.');
  var inv = modInv(dm, 26), out = [], r, c;
  if (n === 2) {
    out = [[modM(m[1][1] * inv, 26), modM(-m[0][1] * inv, 26)], [modM(-m[1][0] * inv, 26), modM(m[0][0] * inv, 26)]];
  } else {
    var cof = [];
    for (r = 0; r < 3; r++) { cof.push([]); for (c = 0; c < 3; c++) {
      var rr = [], i, j;
      for (i = 0; i < 3; i++) if (i !== r) { var row = []; for (j = 0; j < 3; j++) if (j !== c) row.push(m[i][j]); rr.push(row); }
      var minor = rr[0][0] * rr[1][1] - rr[0][1] * rr[1][0];
      cof[r].push(modM(((r + c) % 2 ? -1 : 1) * minor, 26));
    } }
    for (r = 0; r < 3; r++) { out.push([]); for (c = 0; c < 3; c++) out[r].push(modM(cof[c][r] * inv, 26)); }
  }
  return { inv: out, det: det, detMod: dm, detInv: inv };
}
function hill(text, keyMatrix, decrypt) {
  var n = keyMatrix.length, invInfo = inverseMatrix(keyMatrix);
  var use = decrypt ? invInfo.inv : keyMatrix;
  var t = (text || '').toUpperCase().replace(/[^A-Z]/g, '');
  var padded = t;
  while (padded.length % n) padded += 'X';
  var rows = [], out = '';
  for (var i = 0; i < padded.length; i += n) {
    var vec = padded.substr(i, n).split('').map(function (ch) { return A2Z.indexOf(ch); });
    var res = [], terms = [];
    for (var r = 0; r < n; r++) {
      var sum = 0, parts = [];
      for (var c = 0; c < n; c++) { sum += use[r][c] * vec[c]; parts.push(use[r][c] + '*' + vec[c]); }
      res.push(modM(sum, 26));
      terms.push(parts.join(' + ') + ' = ' + sum + ' mod 26 = ' + modM(sum, 26) + ' -> ' + A2Z[modM(sum, 26)]);
    }
    out += res.map(function (x) { return A2Z[x]; }).join('');
    rows.push([String(i / n + 1), padded.substr(i, n), '[' + vec.join(', ') + ']', '[' + res.join(', ') + ']', res.map(function (x) { return A2Z[x]; }).join(''), terms.join(' | ')]);
  }
  var keyRows = keyMatrix.map(function (row) { return row.map(String); });
  var f = decrypt ? 'P = K\u207b\u00b9 \u00b7 C mod 26' : 'C = K \u00b7 P mod 26';
  var steps = [
    S('Key matrix K', n + 'x' + n + ' over Z26 (letters A=0 ... Z=25)', grid(keyRows, null, null), 'K \u2208 Z\u2082\u2086\u207f\u02e3\u207f'),
    S('Is K invertible?', 'A Hill key must have gcd(det, 26) = 1, otherwise decryption is impossible', lines([
      'det(K) = ' + invInfo.det,
      'det mod 26 = ' + invInfo.detMod,
      'gcd(' + invInfo.detMod + ', 26) = ' + gcd(invInfo.detMod, 26),
      'det^-1 mod 26 = ' + invInfo.detInv
    ]), 'gcd(det K, 26) = 1'),
    S('Inverse matrix K^-1', 'adj(K) * det^-1 mod 26', grid(invInfo.inv.map(function (row) { return row.map(String); })), 'K\u207b\u00b9 = adj(K) \u00b7 det(K)\u207b\u00b9 mod 26'),
    S('Prepared plaintext', padded.length !== t.length ? 'Padded with X to a multiple of ' + n : 'Length already a multiple of ' + n, lines(['letters : ' + t, 'padded  : ' + padded]), 'P \u2192 blocks of ' + n),
    S('The message, block by block', 'Each block of ' + n + ' letters is multiplied as one vector', tiles((padded.match(new RegExp('.{1,' + n + '}', 'g')) || []).map(function (x) { return x.split(''); }), ['plain', 'block']), 'P \u2192 P\u2081 | P\u2082 | \u2026'),
    S(decrypt ? 'Decrypt block by block (K^-1 * C)' : 'Encrypt block by block (K * P)', 'Each output letter is one row of K times the block, reduced mod 26', table(['#', 'block', 'vector', 'result', 'letters', 'arithmetic'], rows), f)
  ];
  return { out: out, steps: steps };
}
