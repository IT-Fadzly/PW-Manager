/* Start-up safety net. If the app fails to start (for example, a mix of old and new cached files right
 * after an update), clear the cached APP FILES only and reload. Your vault lives in separate browser
 * storage and is never touched here. */
(function () {
  'use strict';
  var booted = false, failed = false;
  window.__kvBooted = function () { booted = true; };
  function clearAppCache() {
    var jobs = [];
    try { if (navigator.serviceWorker) jobs.push(navigator.serviceWorker.getRegistrations().then(function (rs) { return Promise.all(rs.map(function (r) { return r.unregister(); })); })); } catch (e) {}
    try { if (window.caches) jobs.push(caches.keys().then(function (ks) { return Promise.all(ks.map(function (k) { return caches.delete(k); })); })); } catch (e) {}
    return Promise.all(jobs).catch(function () {});
  }
  function reloadFresh() { location.replace(location.pathname + '?fresh=' + Date.now()); }
  function fail(reason) {
    if (booted || failed) return;
    failed = true;
    var tried = false;
    try { tried = sessionStorage.getItem('kv-repair') === '1'; sessionStorage.setItem('kv-repair', '1'); } catch (e) {}
    if (!tried) { clearAppCache().then(reloadFresh); return; }   // first time: repair automatically
    var sec = document.getElementById('loading');
    if (!sec) return;
    for (var s of document.querySelectorAll('main > section')) s.hidden = s !== sec;
    sec.hidden = false;
    sec.textContent = '';
    var card = document.createElement('div'); card.className = 'card narrow';
    var h = document.createElement('h1'); h.textContent = 'KeyVault couldn’t start';
    var p1 = document.createElement('p'); p1.className = 'muted';
    p1.textContent = 'This usually happens right after an update. Your passwords are safe: they are stored separately from the app files.';
    var btn = document.createElement('button'); btn.className = 'btn primary block'; btn.type = 'button'; btn.textContent = 'Repair & reload';
    btn.onclick = function () { btn.disabled = true; btn.textContent = 'Repairing…'; clearAppCache().then(reloadFresh); };
    var p2 = document.createElement('p'); p2.className = 'hint'; p2.textContent = 'Details: ' + reason;
    card.append(h, p1, btn, p2); sec.append(card);
  }
  window.addEventListener('error', function (e) { fail((e && e.message) || 'script error'); });
  window.addEventListener('unhandledrejection', function (e) { if (!booted) fail(String(e && e.reason)); });
  setTimeout(function () { if (!booted) fail('the app took too long to start'); }, 12000);
})();
