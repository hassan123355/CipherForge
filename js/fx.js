/* Visual effects only: no cipher logic here. */
(function () {
'use strict';
if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
var chars = '01ABCDEF#$%&*<>{}';
function rnd() { return chars[Math.floor(Math.random() * chars.length)]; }

/* falling code in the background */
var cv = document.createElement('canvas'), g = cv.getContext('2d'), drops = [];
cv.id = 'matrix'; cv.setAttribute('aria-hidden', 'true');
document.body.appendChild(cv);
function size() {
  cv.width = innerWidth; cv.height = innerHeight;
  drops = [];
  for (var i = 0; i < cv.width / 18; i++) drops.push(Math.random() * -50);
}
addEventListener('resize', size); size();
setInterval(function () {
  g.globalCompositeOperation = 'destination-out';
  g.fillStyle = 'rgba(0,0,0,.14)'; g.fillRect(0, 0, cv.width, cv.height);
  g.globalCompositeOperation = 'source-over';
  g.fillStyle = getComputedStyle(document.body).getPropertyValue('--acc'); g.font = '14px monospace';
  drops.forEach(function (y, i) {
    g.fillText(rnd(), i * 18, y * 18);
    drops[i] = y * 18 > cv.height && Math.random() > .97 ? 0 : y + 1;
  });
}, 70);

/* "decrypting" effect whenever a result appears */
function scramble(el) {
  var walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), nodes = [], n;
  while ((n = walker.nextNode())) nodes.push([n, n.nodeValue]);
  var step = 0, total = 18;
  var timer = setInterval(function () {
    step++;
    nodes.forEach(function (p) {
      var done = Math.floor(p[1].length * step / total);
      p[0].nodeValue = p[1].slice(0, done) + p[1].slice(done).replace(/\S/g, rnd);
    });
    if (step >= total) clearInterval(timer);
  }, 35);
}
document.querySelectorAll('.out').forEach(function (el) {
  new MutationObserver(function () { scramble(el); }).observe(el, { childList: true });
});
})();
