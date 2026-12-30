/* ============================ RSA ============================ */
function bmod(a, m) { var r = a % m; return r < 0n ? r + m : r; }
function bmodpow(base, exp, mod) {
  base = bmod(base, mod);
  var result = 1n, b = base, e = exp;
  while (e > 0n) { if (e & 1n) result = (result * b) % mod; b = (b * b) % mod; e >>= 1n; }
  return result;
}
function bmodpowTrace(base, exp, mod, limit) {
  var rows = [], result = 1n, b = bmod(base, mod), e = exp, i = 0;
  var bits = exp.toString(2);
  while (e > 0n) {
    var bit = Number(e & 1n), sq = (b * b) % mod, before = result;
    if (bit) result = (result * b) % mod;
    if (i < limit) rows.push([String(i), bit ? '1' : '0', String(before), String(sq), String(result)]);
    b = sq; e >>= 1n; i++;
  }
  return { value: result, rows: rows, bits: bits };
}
function begcd(a, b) {
  var old_r = a, r = b, old_s = 1n, s = 0n, old_t = 0n, t = 1n, rows = [];
  while (r !== 0n) {
    var q = old_r / r;
    rows.push([String(old_r), String(r), String(q), String(old_s), String(s)]);
    var tr = old_r - q * r; old_r = r; r = tr;
    var ts = old_s - q * s; old_s = s; s = ts;
    var tt = old_t - q * t; old_t = t; t = tt;
  }
  return { g: old_r, x: old_s, y: old_t, rows: rows };
}
function isPrime(n) {
  n = BigInt(n);
  if (n < 2n) return false;
  var small = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
  for (var i = 0; i < small.length; i++) { if (n === small[i]) return true; if (n % small[i] === 0n) return false; }
  var d = n - 1n, r = 0n;
  while (d % 2n === 0n) { d /= 2n; r++; }
  for (var a = 0; a < 8; a++) {
    var x = bmodpow(small[a] * 2n + 1n, d, n);
    if (x === 1n || x === n - 1n) continue;
    var ok = false;
    for (var j = 0n; j < r - 1n; j++) { x = (x * x) % n; if (x === n - 1n) { ok = true; break; } }
    if (!ok) return false;
  }
  return true;
}
function rsaPickE(phi) {
  /* the smallest e greater than 1 that is coprime with phi(n) */
  for (var e = 2n; e < phi; e++) if (begcd(e, phi).g === 1n) return e;
  throw new Error('No usable public exponent for this phi(n); pick different primes');
}
function rsaKeys(pStr, qStr, eStr) {
  var p = BigInt(String(pStr).trim()), q = BigInt(String(qStr).trim());
  if (!isPrime(p)) throw new Error('p = ' + p + ' is not prime');
  if (!isPrime(q)) throw new Error('q = ' + q + ' is not prime');
  if (p === q) throw new Error('p and q must be different primes');
  var n = p * q, phi = (p - 1n) * (q - 1n);
  var given = (eStr === undefined || eStr === null || String(eStr).trim() === '') ? null : BigInt(String(eStr).trim());
  var e = given === null ? rsaPickE(phi) : given;
  if (e <= 1n || e >= phi) throw new Error('e must satisfy 1 < e < phi(n) = ' + phi);
  var eg = begcd(e, phi);
  if (eg.g !== 1n) throw new Error('e = ' + e + ' shares a factor with phi(n); pick another e');
  var d = bmod(eg.x, phi);
  return { p: p, q: q, n: n, phi: phi, e: e, d: d, egcd: eg };
}
function rsaEncrypt(text, keys, trace) {
  var bytes = utf8(text), rows = [], out = [];
  if (keys.n <= 255n) throw new Error('n = ' + keys.n + ' is too small to hold a byte; choose larger primes');
  for (var i = 0; i < bytes.length; i++) {
    var m = BigInt(bytes[i]), c = bmodpow(m, keys.e, keys.n);
    out.push(c);
    if (rows.length < 60) rows.push([String(i + 1), JSON.stringify(String.fromCharCode(bytes[i])), String(m), String(c)]);
  }
  var t = [];
  t.push(S('Key', 'n = p*q, phi = (p-1)(q-1), d = e^-1 mod phi. The public key is (e, n), the private key is (d, n).', lines([
    'p = ' + keys.p, 'q = ' + keys.q, 'n = p*q = ' + keys.n, 'phi(n) = ' + keys.phi,
    'e = ' + keys.e + '  (public exponent)', 'd = ' + keys.d + '  (private exponent)',
    'public  key (e, n) = (' + keys.e + ', ' + keys.n + ')', 'private key (d, n) = (' + keys.d + ', ' + keys.n + ')',
    'check: e*d mod phi = ' + bmod(keys.e * keys.d, keys.phi)
  ])));
  t.push(S('Private exponent by the extended Euclidean algorithm', 'Solve e*x + phi*y = 1; x mod phi is d', table(['a', 'b', 'quotient', 'x coeff', 'y coeff'], keys.egcd.rows)));
  var first = bmodpowTrace(BigInt(bytes[0] || 0), keys.e, keys.n, 24);
  t.push(S('Modular exponentiation of the first byte (square and multiply)', 'c = m^e mod n, read bit by bit: square, and multiply when the bit is 1. m = ' + (bytes[0] || 0) + ', e = ' + keys.e + ' = ' + first.bits + ' in binary', table(['step', 'bit', 'result before', 'square', 'result after'], first.rows)));
  t.push(S('Encrypt byte by byte', 'Each character becomes its UTF-8 byte value, then c = m^e mod n. Textbook RSA needs m < n, so we encrypt one byte at a time.', table(['#', 'char', 'm', 'c = m^e mod n'], rows)));
  return { out: out.join(' '), steps: t };
}
function rsaDecrypt(cipherText, keys, trace) {
  var parts = String(cipherText).trim().split(/[\s,]+/).filter(Boolean), bytes = [], rows = [];
  if (!parts.length) throw new Error('Paste the ciphertext numbers (space separated)');
  for (var i = 0; i < parts.length; i++) {
    var c = BigInt(parts[i]);
    if (c >= keys.n) throw new Error('Cipher number ' + parts[i] + ' is not smaller than n = ' + keys.n + '; wrong key?');
    var m = bmodpow(c, keys.d, keys.n);
    if (m > 255n) throw new Error('Decrypted value ' + m + ' is not a byte; wrong key?');
    bytes.push(Number(m));
    if (rows.length < 60) rows.push([String(i + 1), String(c), String(m)]);
  }
  var t = [S('Key', 'Decryption uses the private exponent d', lines(['n = ' + keys.n, 'd = ' + keys.d, 'phi(n) = ' + keys.phi]))];
  t.push(S('Decrypt byte by byte', 'm = c^d mod n, then read the bytes as UTF-8', table(['#', 'c', 'm = c^d mod n'], rows)));
  return { out: fromUtf8(new Uint8Array(bytes)), steps: t, bytes: new Uint8Array(bytes) };
}

function rsaNumber(valueStr, keys, decrypt) {
  var raw = String(valueStr).trim().replace(/[\s,]/g, '');
  if (!raw) throw new Error(decrypt ? 'Enter the ciphertext c' : 'Enter the message m');
  if (!/^\d+$/.test(raw)) throw new Error('Only whole numbers are allowed here (this station works on integers mod n)');
  var v = BigInt(raw);
  if (v >= keys.n) throw new Error((decrypt ? 'c' : 'm') + ' = ' + v + ' must be smaller than n = ' + keys.n + '; choose larger primes');
  var exp = decrypt ? keys.d : keys.e;
  var tr = bmodpowTrace(v, exp, keys.n, 40);
  var out = tr.value;
  var fMain = decrypt ? 'm = c^d mod n' : 'c = m^e mod n';
  var steps = [
    S('Key', 'Two primes give the modulus; phi(n) counts the numbers coprime to it. e and d are inverses mod phi(n).', lines([
      'p        : ' + keys.p,
      'q        : ' + keys.q,
      'n = p*q  : ' + keys.n,
      'phi(n)   : ' + keys.phi,
      'e        : ' + keys.e + '   (public exponent, the smallest e > 1 with gcd(e, phi) = 1)',
      'd        : ' + keys.d + '   (private exponent)',
      'gcd(e, phi(n)) = ' + keys.egcd.g + '   -> e and phi(n) are coprime',
      'check    : e*d mod phi = ' + bmod(keys.e * keys.d, keys.phi)
    ]), 'n = p\u00b7q ,  \u03c6(n) = (p\u22121)(q\u22121)'),
    S('Private exponent by the extended Euclidean algorithm', 'Solve e*x + phi*y = 1; x mod phi is d, because e and phi are coprime', table(['a', 'b', 'quotient', 'x coeff', 'y coeff'], keys.egcd.rows), 'e\u00b7x + \u03c6\u00b7y = 1  \u2192  d = x mod \u03c6(n)'),
    S(decrypt ? 'Decrypt: modular exponentiation' : 'Encrypt: modular exponentiation', 'Square and multiply, one bit of the exponent at a time. Each row is one bit: square the running value, multiply by the base when the bit is 1.', table(['step', 'bit', 'result before', 'square', 'result after'], tr.rows), fMain),
    S('Result', (decrypt ? 'c = ' + v + ' becomes m = ' + out : 'm = ' + v + ' becomes c = ' + out), tiles([[String(v), String(out)]], [decrypt ? 'c' : 'm', decrypt ? 'm' : 'c']), fMain)
  ];
  return { out: String(out), steps: steps, value: out };
}
