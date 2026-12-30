/* Arrow button that opens and closes the side list. */
(function () {
'use strict';
var btn = document.createElement('button');
btn.id = 'rail-toggle'; btn.type = 'button'; btn.textContent = '\u2039';
document.body.appendChild(btn);
function set(closed) {
  document.body.classList.toggle('rail-closed', closed);
  btn.setAttribute('aria-expanded', String(!closed));
  btn.setAttribute('aria-label', closed ? 'Open sidebar' : 'Close sidebar');
  try { localStorage.setItem('rail', closed ? 'closed' : 'open'); } catch (e) {}
}
var saved = null;
try { saved = localStorage.getItem('rail'); } catch (e) {}
set(saved === 'closed');
btn.addEventListener('click', function () { set(!document.body.classList.contains('rail-closed')); });
})();
