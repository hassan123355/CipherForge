/* ===================== CipherLab - interface ===================== */
(function () {
'use strict';
var C = window.CryptoLab;
function $(s, r) { return (r || document).querySelector(s); }
function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
function val(sel) { var e = $(sel); return e ? e.value : ''; }
function setOut(sel, html, isErr) { var e = $(sel); if (!e) return; e.innerHTML = html; e.classList.toggle('err', !!isErr); }
function setErr(sel, msg) { var e = $(sel); if (!e) return; e.textContent = msg || ''; e.classList.toggle('on', !!msg); }
function label(k, v) { return '<div><span class="k">' + esc(k) + '</span>  ' + esc(v) + '</div>'; }
var REDUCED = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ---------------- segmented controls ---------------- */
var segState = {};
$$('.seg').forEach(function (seg) {
  var on = seg.querySelector('button[aria-pressed="true"]');
  segState[seg.dataset.seg] = on ? on.dataset.val : null;
  seg.addEventListener('click', function (ev) {
    var b = ev.target.closest('button'); if (!b) return;
    $$('button', seg).forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); });
    var changed = segState[seg.dataset.seg] !== b.dataset.val;
    segState[seg.dataset.seg] = b.dataset.val;
    if (seg.dataset.seg === 'hi-size') syncHillSize();
    if (seg.dataset.seg === 'de-dir') syncDesDir();
    if (seg.dataset.seg === 'ae-dir') syncAesDir();
    if (seg.dataset.seg === 'rs-preset') applyRsaPreset(b.dataset.val);
    if (changed) rerun(seg.dataset.seg);
  });
});
function rerun(segName) {
  var map = { 'ca-dir': 'caesar', 'pf-dir': 'playfair', 'hi-dir': 'hill', 'hi-size': 'hill', 'de-dir': 'des', 'ae-dir': 'aes', 'hs-alg': 'hash', 'rs-preset': 'rsa' };
  var st = map[segName]; if (!st) return;
  var sec = $('#st-' + st);
  if (sec && sec.dataset.ran === '1') RUNNERS[st]();
}
function setSeg(name, v) {
  var seg = $('.seg[data-seg="' + name + '"]');
  if (!seg) return;
  $$('button', seg).forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.val === v)); });
  segState[name] = v;
}
function syncHillSize() {
  var n = +segState['hi-size'];
  var box = $('#hi-matrix');
  if (box) box.style.gridTemplateColumns = 'repeat(' + n + ', 1fr)';
  for (var r = 0; r < 3; r++) for (var c = 0; c < 3; c++) {
    var el = $('#hi-m' + r + c);
    if (el) el.hidden = (r >= n || c >= n);
  }
}
function syncDesDir() {
  var dec = segState['de-dir'] === 'dec';
  $('#de-text-lbl').textContent = dec ? 'Ciphertext' : 'Plaintext';
  $('#de-text-hint').textContent = dec ? 'hex, a multiple of 16 digits' : 'UTF-8, padded with PKCS#7';
  $('#de-text').placeholder = dec ? 'paste the hex DES output' : 'type any text';
}
function syncAesDir() {
  var dec = segState['ae-dir'] === 'dec';
  $('#ae-text-lbl').textContent = dec ? 'Ciphertext' : 'Plaintext';
  $('#ae-text-hint').textContent = dec ? 'hex, a multiple of 32 digits' : 'UTF-8, padded with PKCS#7';
  $('#ae-text').placeholder = dec ? 'paste the hex AES output' : 'type any text';
}

/* ---------------- blocks ---------------- */
function fmtLine(l) {
  var m = /^([^:]{1,26}):\s*(.*)$/.exec(l);
  if (m) return '<i>' + esc(m[1]) + '</i><span style="color:#3d4757">:</span> <b>' + esc(m[2]) + '</b>';
  return esc(l);
}
function matrixHTML(b, fill) {
  var cols = b.cells[0].length;
  var tmpl = (b.rowHead ? 'auto ' : '') + 'repeat(' + cols + ', ' + (fill ? 'minmax(0,1fr)' : 'auto') + ')';
  var h = '<div class="mtx' + (fill ? ' fill' : '') + '" style="grid-template-columns:' + tmpl + '">';
  if (b.head) {
    if (b.rowHead) h += '<span class="hd"></span>';
    b.head.forEach(function (c) { h += '<span class="hd">' + esc(c) + '</span>'; });
  }
  b.cells.forEach(function (row, ri) {
    if (b.rowHead) h += '<span class="hd">' + esc(b.rowHead[ri] || '') + '</span>';
    row.forEach(function (cell, ci) {
      var hot = b.hot && b.hot.indexOf(ri * cols + ci) >= 0;
      h += '<span class="c' + (hot ? ' hot' : '') + '">' + esc(cell) + '</span>';
    });
  });
  return h + '</div>';
}
function renderBlock(b) {
  if (!b) return '';
  if (b.type === 'lines') return '<div class="screen">' + b.lines.map(function (l) { return '<div class="ln">' + fmtLine(l) + '</div>'; }).join('') + '</div>';
  if (b.type === 'table') {
    var t = '<div class="screen" style="padding:0"><table class="k"><thead><tr>';
    b.head.forEach(function (h) { t += '<th>' + esc(h) + '</th>'; });
    t += '</tr></thead><tbody>';
    b.rows.forEach(function (r) {
      t += '<tr>';
      r.forEach(function (c, i) {
        var cls = (String(c).length > 26 || (i === r.length - 1 && String(c).indexOf('=') > 0)) ? ' class="wrap"' : '';
        t += '<td' + cls + '>' + esc(c) + '</td>';
      });
      t += '</tr>';
    });
    return t + '</tbody></table></div>';
  }
  if (b.type === 'grid') return '<div class="screen"><div class="mtx-wrap">' + matrixHTML(b) + '</div></div>';
  if (b.type === 'tiles') return '<div class="screen">' + tilesHTML(b, false) + '</div>';
  if (b.type === 'raw') return b.html;
  return '';
}
function tilesHTML(b, big) {
  var h = '<div class="tiles' + (big ? ' tiles-big' : '') + '">';
  var head = b.head || [];
  b.groups.forEach(function (g, gi) {
    h += '<div class="tgroup" style="animation-delay:' + Math.min(gi * 18, 260) + 'ms">';
    g.forEach(function (c, ci) {
      h += '<span class="tcell' + (ci === 1 ? ' out' : '') + '">' + esc(c) + '</span>';
    });
    h += '</div>';
  });
  h += '</div>';
  if (head.length) h = '<div class="tiles-head">' + head.map(function (x) { return '<span>' + esc(x) + '</span>'; }).join('') + '</div>' + h;
  return h;
}

/* ---------------- stage ---------------- */
function stageHTML(station, step) {
  var head = '<div class="stage-head"><span class="stage-title">' + esc(step.t || step.label || '') + '</span>' +
    (step.f ? '<span class="stage-f">' + step.f + '</span>' : '') + '</div>';
  var b = step.block, body = '';
  if (!b) body = '<div class="stage-none">no data for this step</div>';
  else if (b.type === 'grid') {
    var cells = '', n = 0;
    b.cells.forEach(function (row, ri) {
      row.forEach(function (cell, ci) {
        var hot = b.hot && b.hot.indexOf(ri * row.length + ci) >= 0;
        cells += '<span class="s-cell' + (hot ? ' hot' : '') + '" style="animation-delay:' + Math.min(n++ * 10, 240) + 'ms">' + esc(cell) + '</span>';
      });
    });
    body = '<div class="s-grid" style="grid-template-columns:repeat(' + b.cells[0].length + ',1fr)">' + cells + '</div>';
  } else if (b.type === 'tiles') {
    body = tilesHTML(b, true);
  } else if (b.type === 'lines') {
    body = '<div class="s-lines">' + b.lines.map(function (l, i) {
      return '<div class="s-line" style="animation-delay:' + Math.min(i * 45, 240) + 'ms">' + fmtLine(l) + '</div>';
    }).join('') + '</div>';
  } else if (b.type === 'table') {
    var rows = b.rows.slice(0, 14).map(function (r, ri) {
      var tds = r.map(function (c, ci) {
        return '<span class="s-td' + (ci >= r.length - 2 ? ' s-side' : '') + '" style="animation-delay:' + Math.min(ri * 35, 220) + 'ms">' + esc(String(c).slice(0, 44)) + '</span>';
      }).join('');
      return '<div class="s-tr" style="animation-delay:' + Math.min(ri * 35, 220) + 'ms">' + tds + '</div>';
    }).join('');
    body = '<div class="s-table">' + rows + (b.rows.length > 14 ? '<div class="s-more">+ ' + (b.rows.length - 14) + ' more rows in the trace below</div>' : '') + '</div>';
  } else if (b.type === 'raw') body = '<div class="stage-none">see the trace card</div>';
  return head + '<div class="stage-body">' + body + '</div>';
}

/* ---------------- player ---------------- */
function Player(station) {
  this.station = station;
  this.trace = $('#st-' + station + ' .trace');
  this.stage = $('#st-' + station + ' .stage');
  this.bar = $('#st-' + station + ' .player');
  this.count = $('#st-' + station + ' .player-count');
  this.frames = []; this.cards = []; this.i = 0; this.playing = false; this.speed = 6; this.timer = null;
}
Player.prototype.load = function (steps) {
  var groups = groupSteps(steps || []);
  var trace = this.trace;
  trace.innerHTML = '';
  this.cards = [];
  var self = this, frames = [];
  groups.forEach(function (g, gi) {
    var el = document.createElement('article');
    el.className = 'step';
    var cardIdx = gi;
    var html = '<span class="step-num">' + String(gi + 1).padStart(2, '0') + '</span>';
    html += '<div class="step-head"><h3>' + esc(g.t) + '</h3>' + (g.grouped ? '<span class="tag">' + g.items.length + ' steps</span>' : '') + '</div>';
    if (g.note) html += '<div class="step-note">' + esc(g.note) + '</div>';
    html += '<div class="step-body">';
    if (g.grouped) {
      html += '<div class="screen"><div class="round-strip">';
      g.items.forEach(function (it, k) {
        html += '<div class="round-card" data-item="' + k + '"><h4>' + esc(it.label) + '</h4>' + matrixHTML(it.block, true) + (it.f ? '<div class="item-f">' + it.f + '</div>' : '') + '</div>';
      });
      html += '</div></div>';
    } else {
      if (g.items[0].f) html += '<div class="formula">' + g.items[0].f + '</div>';
      html += renderBlock(g.items[0].block);
    }
    html += '</div>';
    el.innerHTML = html;
    el.classList.add('is-hidden');
    trace.appendChild(el);
    self.cards.push(el);
    g.items.forEach(function (it, k) {
      frames.push({ card: cardIdx, item: g.grouped ? k : 0, step: it });
    });
  });
  this.frames = frames;
  if (!frames.length) { this.seek(0); return; }
  this.i = -1;
  this.seek(0);
};
Player.prototype.seek = function (i, silent) {
  var n = this.frames.length;
  if (!n) { if (this.count) this.count.textContent = '0 / 0'; return; }
  i = Math.max(0, Math.min(n - 1, i));
  this.i = i;
  var f = this.frames[i];
  this.cards.forEach(function (card, ci) {
    var first = null, last = null;
    // reveal every card whose first frame is <= i
    card.classList.toggle('is-hidden', ci > f.card);
    card.classList.toggle('is-active', ci === f.card);
  });
  var card = this.cards[f.card];
  if (card) {
    $$('.round-card', card).forEach(function (rc, k) {
      rc.classList.toggle('item-active', k === f.item && card.querySelector('.round-strip') !== null);
    });
    if (this.playing && !silent) {
      var r = card.getBoundingClientRect();
      /* only follow the trace while its station is the visible view */
      if (current === this.station && r.top > window.innerHeight - 140) card.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
  }
  if (this.stage) this.stage.innerHTML = stageHTML(this.station, f.step);
  if (this.count) this.count.textContent = (i + 1) + ' / ' + n;
  this.setBtn();
};
Player.prototype.setBtn = function () {
  if (!this.bar) return;
  var b = this.bar.querySelector('[data-play]');
  if (b) { b.textContent = this.playing ? '\u2016 Pause' : '\u25b6 Play'; b.classList.toggle('is-playing', this.playing); }
};
Player.prototype.play = function () {
  var self = this;
  if (!this.frames.length) return;
  if (this.i >= this.frames.length - 1) this.seek(0);
  this.playing = true; this.setBtn();
  clearInterval(this.timer);
  var ms = Math.max(60, Math.round(1000 / this.speed));
  this.timer = setInterval(function () {
    if (self.i >= self.frames.length - 1) { self.pause(); return; }
    self.seek(self.i + 1);
  }, ms);
};
Player.prototype.pause = function () {
  this.playing = false; clearInterval(this.timer); this.timer = null; this.setBtn();
};
Player.prototype.step = function (d) { this.pause(); this.seek(this.i + (d || 1)); };
Player.prototype.skip = function () { this.pause(); this.seek(this.frames.length - 1); };
Player.prototype.setSpeed = function (s) { this.speed = s; if (this.playing) this.play(); };
var players = {};
function playerFor(station) {
  if (!players[station]) players[station] = new Player(station);
  return players[station];
}
function loadTrace(station, steps, autoplay) {
  var p = playerFor(station);
  p.load(steps || []);
  if (autoplay && !REDUCED) p.play();
  return p;
}

/* ---------------- code viewer ---------------- */
var KEYWORDS = /^(function|var|let|const|return|if|else|for|while|new|throw|typeof|in|of|do|switch|case|break|continue|true|false|null|undefined|this)$/;
function highlightJS(src) {
  var out = '', i = 0;
  var re = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|\b(0x[0-9a-fA-F]+|\d+)\b|([A-Za-z_$][\w$]*)/g, m;
  while ((m = re.exec(src))) {
    out += esc(src.slice(i, m.index));
    if (m[1]) out += '<span class="c-com">' + esc(m[1]) + '</span>';
    else if (m[2]) out += '<span class="c-str">' + esc(m[2]) + '</span>';
    else if (m[3]) out += '<span class="c-num">' + esc(m[3]) + '</span>';
    else if (m[4]) {
      var w = m[4];
      if (KEYWORDS.test(w)) out += '<span class="c-kw">' + esc(w) + '</span>';
      else if (/^\s*\(/.test(src.slice(re.lastIndex, re.lastIndex + 40))) out += '<span class="c-fn">' + esc(w) + '</span>';
      else out += esc(w);
    }
    i = re.lastIndex;
  }
  return out + esc(src.slice(i));
}
/* The panels hold Python (cipher_stations.py), so they get their own highlighter:
   # comments, triple-quoted docstrings, Python keywords. Same span classes as the
   JS one, so the panel looks exactly as before. */
var PY_KEYWORDS = /^(def|class|return|if|elif|else|for|while|in|not|and|or|is|None|True|False|import|from|as|with|try|except|finally|raise|pass|break|continue|lambda|global|nonlocal|yield|assert|del|async|await|print|len|range|enumerate|str|int|bytes|bytearray|list|dict|set|tuple|abs|min|max|sum|zip|ord|chr)$/;
function highlightPY(src) {
  var out = '', i = 0;
  var re = /(#[^\n]*)|("""[\s\S]*?"""|'''[\s\S]*?''')|('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|\b(0x[0-9a-fA-F]+|\d+)\b|([A-Za-z_]\w*)/g, m;
  while ((m = re.exec(src))) {
    out += esc(src.slice(i, m.index));
    if (m[1]) out += '<span class="c-com">' + esc(m[1]) + '</span>';
    else if (m[2]) out += '<span class="c-str">' + esc(m[2]) + '</span>';
    else if (m[3]) out += '<span class="c-str">' + esc(m[3]) + '</span>';
    else if (m[4]) out += '<span class="c-num">' + esc(m[4]) + '</span>';
    else if (m[5]) {
      var w = m[5];
      if (PY_KEYWORDS.test(w)) out += '<span class="c-kw">' + esc(w) + '</span>';
      else if (/^\s*\(/.test(src.slice(re.lastIndex, re.lastIndex + 40))) out += '<span class="c-fn">' + esc(w) + '</span>';
      else out += esc(w);
    }
    i = re.lastIndex;
  }
  return out + esc(src.slice(i));
}
function buildCodePanel(station) {
  var src = (C.SOURCES && C.SOURCES[station]) || '';
  if (!src) return null;
  var wrap = document.createElement('div');
  wrap.className = 'code-panel';
  wrap.id = 'code-' + station;
  wrap.hidden = true;
  wrap.innerHTML = '<div class="code-head"><span>' + station + '.py &mdash; the same algorithm in Python</span>' +
    '<span class="code-actions"><button class="btn ghost small" data-code-copy="' + station + '">Copy</button>' +
    '<button class="btn ghost small" data-code-close="' + station + '">Close</button></span></div>' +
    '<pre class="code"><code>' + highlightPY(src) + '</code></pre>';
  return wrap;
}

/* ---------------- grouping ---------------- */
function groupSteps(steps) {
  var groups = [], i = 0, prev = null;
  while (i < steps.length) {
    var s = steps[i], m = /^Round (\d+) [-\u2013] (.+)$/.exec(s.t);
    if (m) {
      var items = [], round = m[1];
      while (i < steps.length) {
        var m2 = /^Round (\d+) [-\u2013] (.+)$/.exec(steps[i].t);
        if (!m2 || m2[1] !== round) break;
        var blk = steps[i].block;
        if (blk && blk.type === 'grid' && prev) {
          var hot = [];
          blk.cells.forEach(function (row, ri) { row.forEach(function (cell, ci) { if (prev[ri][ci] !== cell) hot.push(ri * row.length + ci); }); });
          blk.hot = hot;
        }
        if (blk && blk.type === 'grid') prev = blk.cells;
        items.push({ label: m2[2], t: steps[i].t, note: steps[i].note, block: blk, f: steps[i].f });
        i++;
      }
      groups.push({ t: 'Round ' + round, note: '', items: items, grouped: true });
    } else {
      groups.push({ t: s.t, note: s.note, items: [{ label: '', t: s.t, note: '', block: s.block, f: s.f }], grouped: false });
      if (s.block && s.block.type === 'grid') prev = s.block.cells;
      i++;
    }
  }
  return groups;
}

/* ---------------- station runners ---------------- */
function runCaesar() {
  try {
    var r = C.caesar(val('#ca-text'), +val('#ca-shift'), segState['ca-dir'] === 'dec');
    setOut('#ca-out', esc(r.out)); setErr('#ca-err', '');
    loadTrace('caesar', r.steps, true);
  } catch (e) { setErr('#ca-err', e.message); }
}
function runPlayfair() {
  try {
    var r = C.playfair(val('#pf-text'), val('#pf-key'), segState['pf-dir'] === 'dec', val('#pf-filler'));
    setOut('#pf-out', esc(r.out)); setErr('#pf-err', '');
    loadTrace('playfair', r.steps, true);
  } catch (e) { setErr('#pf-err', e.message); }
}
function readHillMatrix() {
  var n = +segState['hi-size'], m = [];
  for (var r = 0; r < n; r++) { var row = []; for (var c = 0; c < n; c++) row.push(parseInt($('#hi-m' + r + c).value, 10) || 0); m.push(row); }
  return m;
}
function runHill() {
  try {
    var r = C.hill(val('#hi-text'), readHillMatrix(), segState['hi-dir'] === 'dec');
    setOut('#hi-out', esc(r.out)); setErr('#hi-err', '');
    loadTrace('hill', r.steps, true);
  } catch (e) {
    setErr('#hi-err', e.message); setOut('#hi-out', '&mdash;', true);
    var p = playerFor('hill'); p.trace.innerHTML = '<div class="trace-empty"><b>No trace</b>' + esc(e.message) + '</div>';
    if (p.stage) p.stage.innerHTML = '';
  }
}
function runDes() {
  var dec = segState['de-dir'] === 'dec';
  try {
    var r = C.des(val('#de-text'), val('#de-key'), dec);
    setOut('#de-out', esc(r.out)); setErr('#de-err', '');
    loadTrace('des', r.steps, true);
    return r;
  } catch (e) { setErr('#de-err', e.message); setOut('#de-out', '&mdash;', true); return null; }
}
function runAes() {
  var dec = segState['ae-dir'] === 'dec';
  try {
    var r = C.aes(val('#ae-text'), val('#ae-key'), dec);
    setOut('#ae-out', esc(r.out)); setErr('#ae-err', '');
    loadTrace('aes', r.steps, true);
    return r;
  } catch (e) { setErr('#ae-err', e.message); setOut('#ae-out', '&mdash;', true); return null; }
}

/* ---- RSA ---- */
function rsaKeysFromForm() { return C.rsaKeys(val('#rs-p'), val('#rs-q'), ''); }
function updateRsaKeybox() {
  var box = $('#rs-keybox');
  if (!box) return;
  if (!val('#rs-p').trim() || !val('#rs-q').trim()) { box.textContent = '\u2014'; setErr('#rs-err', ''); return; }
  try {
    var k = rsaKeysFromForm();
    box.innerHTML = '<div class="kb-row"><span>n</span><b>' + k.n + '</b></div>' +
      '<div class="kb-row"><span>&phi;(n)</span><b>' + k.phi + '</b></div>' +
      '<div class="kb-row"><span>e <i class="kb-note">smallest coprime</i></span><b>' + k.e + '</b></div>' +
      '<div class="kb-row"><span>gcd(e, &phi;(n))</span><b class="kb-ok">' + k.egcd.g + ' &check;</b></div>' +
      '<div class="kb-row"><span>d</span><b>' + k.d + '</b></div>';
    box.classList.remove('kb-err');
    setErr('#rs-err', '');
  } catch (e) {
    box.innerHTML = '<div class="kb-row"><span>key</span><b class="kb-bad">' + esc(e.message) + '</b></div>';
    box.classList.add('kb-err');
  }
}
function runRsaEnc() {
  try {
    var keys = rsaKeysFromForm();
    var r = C.rsaNumber(val('#rs-m'), keys, false);
    setOut('#rs-out', label('m', String(BigInt(String(val('#rs-m')).trim()))) + label('c', r.out));
    $('#rs-c').value = r.out;
    setErr('#rs-err', '');
    loadTrace('rsa', r.steps, true);
  } catch (e) { setErr('#rs-err', e.message); setOut('#rs-out', '&mdash;', true); }
}
function runRsaDec() {
  try {
    var keys = rsaKeysFromForm();
    var r = C.rsaNumber(val('#rs-c'), keys, true);
    setOut('#rs-out', label('c', String(BigInt(String(val('#rs-c')).trim()))) + label('m', r.out));
    setErr('#rs-err', '');
    loadTrace('rsa', r.steps, true);
  } catch (e) { setErr('#rs-err', e.message); setOut('#rs-out', '&mdash;', true); }
}

/* ---- hashing: only the algorithm chosen in the list ---- */
function runHash() {
  var alg = val('#hs-alg'), name = $('#hs-alg').selectedOptions[0].text;
  setOut('#hs-out', label(name, C[alg](C.utf8(val('#hs-text'))).out));
  setErr('#hs-err', '');
}

/* ---------------- round trip ---------------- */
function roundTrip(kind) {
  if (kind === 'des') {
    setSeg('de-dir', 'enc'); syncDesDir();
    var enc = runDes(); if (!enc) return;
    $('#de-text').value = enc.out;
    setSeg('de-dir', 'dec'); syncDesDir();
    var dec = runDes(); if (!dec) return;
    setOut('#de-out', label('cipher', enc.out) + label('back', dec.out));
  } else {
    setSeg('ae-dir', 'enc'); syncAesDir();
    var e2 = runAes(); if (!e2) return;
    $('#ae-text').value = e2.out;
    setSeg('ae-dir', 'dec'); syncAesDir();
    var d2 = runAes(); if (!d2) return;
    setOut('#ae-out', label('cipher', e2.out) + label('back', d2.out));
  }
}

/* ---------------- examples ---------------- */
var EXAMPLES = {
  caesar: function () { $('#ca-text').value = 'THE DIE IS CAST'; $('#ca-shift').value = '7'; setSeg('ca-dir', 'enc'); },
  playfair: function () { $('#pf-text').value = 'ATTACK AT DAWN'; $('#pf-key').value = 'MONARCHY'; setSeg('pf-dir', 'enc'); },
  hill: function () {
    setSeg('hi-size', '3'); syncHillSize();
    var m = [6, 24, 1, 13, 16, 10, 20, 17, 15];
    m.forEach(function (v, i) { $('#hi-m' + Math.floor(i / 3) + (i % 3)).value = v; });
    $('#hi-text').value = 'ACT';
  },
  des: function () { $('#de-text').value = 'Now is the time for all good men'; $('#de-key').value = '133457799BBCDFF1'; setSeg('de-dir', 'enc'); syncDesDir(); },
  rsa: function () { $('#rs-p').value = '61'; $('#rs-q').value = '53'; $('#rs-m').value = '65'; $('#rs-c').value = '1317'; updateRsaKeybox(); },
  aes: function () { $('#ae-text').value = 'Attack at dawn, bring the whole team.'; $('#ae-key').value = '000102030405060708090a0b0c0d0e0f'; setSeg('ae-dir', 'enc'); syncAesDir(); },
  hash: function () { $('#hs-text').value = 'abc'; }
};
function applyRsaPreset(which) {
  if (which === 'small') { $('#rs-p').value = '61'; $('#rs-q').value = '53'; $('#rs-m').value = '65'; }
  else { $('#rs-p').value = '1000003'; $('#rs-q').value = '1000033'; $('#rs-m').value = '12345'; }
  $('#rs-c').value = '';
  updateRsaKeybox();
}

/* ---------------- hero tape ---------------- */
var TAPE = [
  { alg: 'Caesar', key: 'shift 3', f: function () { return C.caesar('ATTACK AT DAWN', 3, false).out; } },
  { alg: 'Playfair', key: 'MONARCHY', f: function () { return C.playfair('ATTACK AT DAWN', 'MONARCHY', false).out; } },
  { alg: 'Hill', key: 'matrix [[3,3],[2,5]]', f: function () { return C.hill('ATTACK AT DAWN', [[3, 3], [2, 5]], false).out; } },
  { alg: 'DES', key: 'key 133457799BBCDFF1', f: function () { return C.des('ATTACK AT DAWN', '133457799BBCDFF1', false).out; } },
  { alg: 'RSA', key: 'p=61 q=53, m=65', f: function () { return C.rsaNumber('65', C.rsaKeys(61, 53, ''), false).out; } },
  { alg: 'AES-128', key: 'key 0001...0e0f', f: function () { return C.aes('ATTACK AT DAWN', '000102030405060708090a0b0c0d0e0f', false).out; } },
  { alg: 'SHA-256', key: 'one-way', f: function () { return C.sha256(C.utf8('ATTACK AT DAWN')).out; } }
];
var tapeI = 0;
function tapeShow(i) {
  var t = TAPE[i % TAPE.length], out, t0 = performance.now();
  try { out = t.f(); } catch (e) { out = '-'; }
  var ms = performance.now() - t0;
  if (out.length > 78) out = out.slice(0, 78) + ' ...';
  $('#tape-alg').textContent = t.alg;
  $('#tape-key').textContent = t.key;
  $('#tape-out').textContent = out;
  var tt = $('#tape-time');
  if (tt) tt.textContent = (ms < 1 ? ms.toFixed(2) : ms.toFixed(1)) + ' ms';
}
function tapeStart() {
  var body = $('.signal-body');
  body.style.transition = 'opacity .25s ease';
  tapeShow(0);
  setInterval(function () {
    tapeI++;
    body.style.opacity = '0';
    setTimeout(function () { tapeShow(tapeI); body.style.opacity = '1'; }, 240);
  }, 2900);
}

/* ---------------- empty-field check ---------------- */
var NEEDS = { caesar: ['ca-text', 'ca-shift'], playfair: ['pf-text', 'pf-key'], hill: ['hi-text'], des: ['de-text', 'de-key'], aes: ['ae-text', 'ae-key'], 'rsa-enc': ['rs-p', 'rs-q', 'rs-m'], 'rsa-dec': ['rs-p', 'rs-q', 'rs-c'] };
function filled(kind) {
  var ids = (NEEDS[kind] || []).slice(), n = +segState['hi-size'];
  if (kind === 'hill') for (var r = 0; r < n; r++) for (var c = 0; c < n; c++) ids.push('hi-m' + r + c);
  var ok = ids.every(function (id) { return $('#' + id).value.trim() !== ''; });
  var key = kind.slice(0, 3) === 'rsa' ? 'rsa' : kind;
  var p = { caesar: 'ca', playfair: 'pf', hill: 'hi', des: 'de', aes: 'ae', rsa: 'rs' }[key];
  if (!ok) setErr('#' + p + '-err', 'Fill in all the fields first.');
  return ok;
}

/* ---------------- router ---------------- */
var STATIONS = ['caesar', 'playfair', 'hill', 'des', 'rsa', 'aes', 'hash'];
var RUNNERS = { caesar: runCaesar, playfair: runPlayfair, hill: runHill, des: runDes, rsa: runRsaEnc, aes: runAes, hash: runHash };
var current = 'home';
var viewScroll = { home: 0 };   /* where the reader was in each view, so Back lands where they left */
var openTrigger = null;         /* the control that opened the current station, refocused on the way home */

function go(id, quiet) {
  if (STATIONS.indexOf(id) < 0) id = 'home';
  var from = current;
  if (!quiet) viewScroll[from] = window.pageYOffset || 0;
  if (from !== id && players[from] && players[from].playing) players[from].pause();
  current = id;
  var home = id === 'home';
  document.body.classList.toggle('in-station', !home);
  STATIONS.forEach(function (s) {
    var sec = $('#st-' + s);
    if (sec) sec.classList.toggle('is-live', s === id);
  });
  $$('.nav-item').forEach(function (n) { n.setAttribute('aria-current', String(n.dataset.go === id)); });
  if (!quiet && location.hash !== '#' + id) history.replaceState(null, '', id === 'home' ? location.pathname + location.search : '#' + id);
  if (!home) {
    var sec2 = $('#st-' + id);
    if (sec2 && sec2.dataset.ran !== '1') { sec2.dataset.ran = '1'; }
  }
  if (!quiet) {
    var target = viewScroll[id] || 0;
    focusView(id, from);
    window.requestAnimationFrame(function () { window.scrollTo(0, target); });
  }
}

/* keyboard and screen-reader users land on the heading they just opened, and back on the control
   they left from. preventScroll keeps our own scroll restore in charge of the position. */
function focusView(id, from) {
  var el = null;
  if (id === 'home') {
    if (openTrigger && openTrigger.offsetParent !== null) el = openTrigger;
    if (!el) el = $('.nav-item[data-go="' + from + '"]');
    if (!el) el = $('.hero h1');
  } else {
    var sec = $('#st-' + id);
    el = sec ? sec.querySelector('h2') : null;
  }
  if (!el) return;
  if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '-1');
  try { el.focus({ preventScroll: true }); } catch (e) { el.focus(); }
}

/* ---------------- copy ---------------- */
function copyText(btn, text) {
  var done = function () { var old = btn.textContent; btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = old; }, 1200); };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
  else { fallbackCopy(text); done(); }
}
function copyFrom(btn) {
  var el = $('#' + btn.dataset.copy);
  copyText(btn, el ? el.innerText.trim() : '');
}
/* The panel's Copy button copies the Python file itself, exactly as generated,
   not the highlighted HTML around it. */
function copyCode(btn) {
  var text = (C.SOURCES && C.SOURCES[btn.dataset.codeCopy]) || '';
  copyText(btn, text);
}
function fallbackCopy(text) {
  var ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch (e) {}
  document.body.removeChild(ta);
}

/* ---------------- wiring ---------------- */
document.addEventListener('click', function (ev) {
  var goEl = ev.target.closest('[data-go]');
  if (goEl) {
    ev.preventDefault();
    if (goEl.dataset.go !== 'home') openTrigger = goEl;
    go(goEl.dataset.go);
    return;
  }
  var sec = ev.target.closest('.station');
  var sid = sec ? sec.id.replace('st-', '') : null;
  var playEl = ev.target.closest('[data-play]');
  if (playEl && sid) { var p = playerFor(sid); p.playing ? p.pause() : p.play(); return; }
  var stepEl = ev.target.closest('[data-step]');
  if (stepEl && sid) { playerFor(sid).step(+stepEl.dataset.step); return; }
  var skipEl = ev.target.closest('[data-skip]');
  if (skipEl && sid) { playerFor(sid).skip(); return; }
  var speedEl = ev.target.closest('[data-speed] button');
  if (speedEl && sid) {
    $$('[data-speed] button', sec).forEach(function (x) { x.setAttribute('aria-pressed', String(x === speedEl)); });
    var v = +speedEl.dataset.val;
    var pl = playerFor(sid);
    if (v === 0) pl.skip(); else pl.setSpeed(v);
    return;
  }
  var runEl = ev.target.closest('[data-run]');
  if (runEl) {
    var k = runEl.dataset.run;
    if (!filled(k)) return;
    if (k === 'rsa-enc') runRsaEnc();
    else if (k === 'rsa-dec') runRsaDec();
    else if (RUNNERS[k]) RUNNERS[k]();
    return;
  }
  var exEl = ev.target.closest('[data-example]');
  if (exEl) {
    var f = EXAMPLES[exEl.dataset.example];
    if (f) { f(); var st = exEl.dataset.example; if (RUNNERS[st]) RUNNERS[st](); }
    return;
  }
  var cpEl = ev.target.closest('[data-copy]');
  if (cpEl) { copyFrom(cpEl); return; }
  var rtEl = ev.target.closest('[data-roundtrip]');
  if (rtEl) { if (filled(rtEl.dataset.roundtrip)) roundTrip(rtEl.dataset.roundtrip); return; }
});
document.addEventListener('keydown', function (ev) {
  var t = ev.target.tagName;
  if (t === 'INPUT' || t === 'TEXTAREA' || t === 'SELECT' || ev.metaKey || ev.ctrlKey || ev.altKey) return;
  if (ev.key >= '1' && ev.key <= '7') { openTrigger = null; go(STATIONS[+ev.key - 1]); ev.preventDefault(); }
  else if (ev.key === '0' || ev.key === 'Escape') { go('home'); ev.preventDefault(); }
  else if (ev.key === 'r' || ev.key === 'R') { if (current !== 'home' && filled(current === 'rsa' ? 'rsa-enc' : current)) RUNNERS[current](); }
  else if (ev.key === ' ' && current !== 'home') { ev.preventDefault(); var p = playerFor(current); p.playing ? p.pause() : p.play(); }
});

/* ---------------- init ---------------- */
function buildEmblem() {
  var g = document.getElementById('em-ticks');
  if (g) {
    var out = '';
    for (var i = 0; i < 26; i++) {
      var a = (i * 360 / 26 - 90) * Math.PI / 180, long = (i % 5 === 0);
      var r1 = long ? 128 : 137, r2 = 150;
      out += '<line x1="' + (200 + Math.cos(a) * r1).toFixed(1) + '" y1="' + (200 + Math.sin(a) * r1).toFixed(1) +
        '" x2="' + (200 + Math.cos(a) * r2).toFixed(1) + '" y2="' + (200 + Math.sin(a) * r2).toFixed(1) +
        '" stroke="rgba(63,240,200,' + (long ? '.8' : '.28') + ')" stroke-width="' + (long ? 1.5 : 1) + '"/>';
    }
    g.innerHTML = out;
  }
  var l = document.getElementById('em-lattice');
  if (l) {
    var t = '';
    for (var r = 0; r < 5; r++) for (var c = 0; c < 5; c++) {
      t += '<rect x="' + (200 + (c - 2) * 24 - 8) + '" y="' + (200 + (r - 2) * 24 - 8) + '" width="16" height="16" fill="none" stroke="rgba(126,214,255,' + (r === 2 && c === 2 ? '.4' : '.18') + ')"/>';
    }
    l.innerHTML = t;
  }
}
function buildStationChrome(id) {
  var trace = $('#st-' + id + ' .trace');
  if (!trace) return;
  var col = document.createElement('div');
  col.className = 'trace-col';
  trace.parentNode.insertBefore(col, trace);
  var player = document.createElement('div');
  player.className = 'player';
  player.innerHTML = '<button class="btn small" data-play>\u25b6 Play</button>' +
    '<button class="btn ghost small" data-step="-1">\u25c0 Step</button>' +
    '<button class="btn ghost small" data-step="1">Step \u25b6</button>' +
    '<button class="btn ghost small" data-skip>Skip</button>' +
    '<div class="seg seg-speed" data-speed><button data-val="2">0.5\u00d7</button><button data-val="6" aria-pressed="true">1\u00d7</button><button data-val="14">2\u00d7</button><button data-val="0">Instant</button></div>' +
    '<span class="player-count">0 / 0</span>';
  var stage = document.createElement('div');
  stage.className = 'stage';
  col.appendChild(player);
  col.appendChild(stage);
  col.appendChild(trace);
}
var themeBtn = $('#theme-toggle');
function setTheme(light) {
  document.body.classList.toggle('light-theme', light);
  var t = themeBtn.querySelector('.theme-label');
  if (t) t.textContent = light ? 'Dark' : 'Light';
  try { localStorage.setItem('theme', light ? 'light' : 'dark'); } catch (e) {}
}
var saved = null;
try { saved = localStorage.getItem('theme'); } catch (e) {}
setTheme(saved === 'light');
themeBtn.addEventListener('click', function () { setTheme(!document.body.classList.contains('light-theme')); });
$('#hs-alg').addEventListener('change', function () { setOut('#hs-out', '&mdash;'); });
buildEmblem();
/* Interactive cipher forms run directly; algorithm playback panels are intentionally disabled. */
syncHillSize(); syncDesDir(); syncAesDir(); updateRsaKeybox();
var pp = $('#rs-p'), qq = $('#rs-q');
if (pp) pp.addEventListener('input', updateRsaKeybox);
if (qq) qq.addEventListener('input', updateRsaKeybox);
['ca', 'pf', 'hi', 'de', 'rs', 'ae', 'hs'].forEach(function (p) {
  var el = $('#' + p + '-trace');
  if (el) el.innerHTML = '<div class="trace-empty"><b>Trace</b>Press the run button to watch this cipher execute, step by step.</div>';
});
tapeStart();
var qs = new URLSearchParams(location.search);
var start = qs.get('go') || (location.hash ? location.hash.slice(1) : 'home');
go(start, true);
if (qs.get('go') && qs.get('run') !== '0') { var s2 = $('#st-' + start); if (s2) s2.dataset.ran = '1'; if (RUNNERS[start]) RUNNERS[start](); }
})();

