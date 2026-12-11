/* KeyVault: local-first encrypted password manager.
 *
 * Crypto design
 *  - A random 256-bit Data Encryption Key (DEK) encrypts the vault contents with AES-256-GCM.
 *  - The DEK is "wrapped" (encrypted) separately by each unlock method:
 *      pw    : HKDF(PBKDF2-SHA256(password, 600k iterations))
 *      key   : HKDF(security-key PRF / hmac-secret output)            -- key + PIN
 *      pwkey : HKDF(PBKDF2(password) || PRF output)                   -- key + PIN + password
 *      rec   : HKDF(PBKDF2(recovery code))
 *  - Every wrapper and the data blob are AES-GCM sealed with authenticated data binding them to their id.
 *  - The security key's PRF secret never leaves the key without user verification (PIN / biometric).
 */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
function b64(buf) { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64u = buf => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const sleep = ms => new Promise(r => setTimeout(r, ms));

const STORE = 'keyvault.v1', PREFS = 'keyvault.prefs';
const PBKDF2_ITER = 600000, REC_ITER = 210000;
const DEFAULT_GROUPS = ['Personal', 'Office'];
const S = { vault: null, dek: null, key: null, items: [], groups: [], gupd: 0, filter: '', view: 'pw', openIds: new Set(), idle: null, hiddenAt: 0, editing: null };
let prefs = { autolock: 5 };
try { Object.assign(prefs, JSON.parse(localStorage.getItem(PREFS) || '{}')); } catch {}
const savePrefs = () => { try { localStorage.setItem(PREFS, JSON.stringify(prefs)); } catch {} };

/* ---------------- storage ---------------- */
function loadVault() { try { const s = localStorage.getItem(STORE); return s ? JSON.parse(s) : null; } catch { return null; } }
function writeVault(v) { localStorage.setItem(STORE, JSON.stringify(v)); }

/* ---------------- crypto ---------------- */
async function pbkdf2(secret, salt, iter) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256));
}
async function hkdf(ikm, salt, info) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, bytes, aad) {
  const iv = rnd(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, bytes);
  return { iv: b64(iv), ct: b64(ct) };
}
async function unseal(key, box, aad) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: aad, tagLength: 128 }, key, unb64(box.ct)));
}
const wAad = w => enc.encode(`keyvault1|${w.type}|${w.id}`);
const dAad = v => enc.encode(`keyvault1|data|${v.vid}`);
const newKdf = () => ({ alg: 'PBKDF2-SHA256', salt: b64(rnd(16)), iter: PBKDF2_ITER });
const pwIkm = (pw, kdf = S.vault.kdf) => pbkdf2(pw.normalize('NFKC'), unb64(kdf.salt), kdf.iter);
const normCode = c => c.toUpperCase().replace(/[^A-Z0-9]/g, '');

async function makeWrapper(type, ikm, extra = {}, dek = S.dek) {
  const w = { id: b64u(rnd(9)), type, salt: b64(rnd(16)), created: Date.now(), ...extra };
  const kek = await hkdf(ikm, unb64(w.salt), 'keyvault1-kek-' + type);
  w.box = await seal(kek, dek, wAad(w));
  return w;
}
async function tryWrapper(w, ikm) {
  try { const kek = await hkdf(ikm, unb64(w.salt), 'keyvault1-kek-' + w.type); return await unseal(kek, w.box, wAad(w)); }
  catch { return null; }
}
async function makeRecovery(code) {
  const rsalt = b64(rnd(16));
  return makeWrapper('rec', await pbkdf2(normCode(code), unb64(rsalt), REC_ITER), { rsalt, riter: REC_ITER });
}
function newRecoveryCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 symbols -> 5 bits each, unbiased
  const c = Array.from(rnd(25), b => A[b & 31]).join('');
  return c.match(/.{5}/g).join('-');
}
async function useDek(bytes) {
  S.dek = bytes;
  S.key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function persist(opts = {}) {
  const v = S.vault;
  // wrapper metadata is bound inside the authenticated payload so a tampered backup can't swap unlock methods
  const meta = { wupd: v.wupd || 0, wids: v.wrappers.map(w => w.id).sort(), kdfSalt: v.kdf.salt };
  v.data = await seal(S.key, enc.encode(JSON.stringify({ items: S.items, groups: S.groups, gupd: S.gupd, meta })), dAad(v));
  v.updated = Date.now();
  writeVault(v);
  scheduleAuto(JSON.stringify(v), v.updated);
  if (!opts.noSync) scheduleGSync();
}
const touchWrappers = () => { S.vault.wupd = Date.now(); };
const wr = (...types) => S.vault.wrappers.filter(w => types.includes(w.type));

/* ---------------- WebAuthn / security key (PRF = CTAP2 hmac-secret) ---------------- */
const webauthnOK = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
async function registerKey(label) {
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: 'KeyVault' },
    user: { id: rnd(16), name: label, displayName: label },
    challenge: rnd(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'discouraged', requireResidentKey: false, userVerification: 'required' },
    excludeCredentials: wr('key', 'pwkey').map(w => ({ type: 'public-key', id: unb64u(w.cred) })),
    hints: ['security-key'],
    timeout: 120000,
    extensions: { prf: {} },
  } });
  const ext = cred.getClientExtensionResults();
  if (!ext.prf || ext.prf.enabled === false)
    throw new Error('This key or browser does not support the PRF (hmac-secret) extension, so it cannot be used for encryption.');
  return b64u(cred.rawId);
}
async function keyPRF(ws) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: rnd(32),
    allowCredentials: ws.map(w => ({ type: 'public-key', id: unb64u(w.cred) })),
    userVerification: 'required',
    hints: ['security-key'],
    timeout: 120000,
    extensions: { prf: { evalByCredential: Object.fromEntries(ws.map(w => [w.cred, { first: unb64(w.prfSalt) }])) } },
  } });
  const first = a.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new Error('The key did not return its secret. This browser may not support PRF with security keys.');
  return { cred: b64u(a.rawId), prf: new Uint8Array(first) };
}
function keyErr(e) {
  if (e?.name === 'NotAllowedError') return 'Cancelled or timed out.';
  if (e?.name === 'InvalidStateError') return 'That key is already registered.';
  if (e?.name === 'SecurityError') return 'Security keys need HTTPS (or localhost).';
  return e?.message || String(e);
}

/* ---------------- UI helpers ---------------- */
function show(id) { for (const s of document.querySelectorAll('main > section')) s.hidden = s.id !== id; window.scrollTo(0, 0); }
function toast(msg, ms = 2600) { const t = $('#toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('on'), ms); }
function busy(on, text = 'Working…') { $('#busy').hidden = !on; $('#busy-t').textContent = text; }
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k);
  return e;
}
function ask(title, fields = [], { ok = 'OK', danger = false, text = '', cancel = 'Cancel' } = {}) {
  return new Promise(resolve => {
    const d = $('#dlg'), f = el('form', { class: 'card' }), inputs = {};
    f.append(el('h2', {}, title));
    if (text) f.append(el('p', { class: 'muted' }, text));
    for (const fl of fields) {
      let i;
      if (fl.type === 'select') i = el('select', { name: fl.name }, fl.options.map(o => el('option', { value: o.value }, o.label)));
      else i = el('input', { name: fl.name, type: fl.type || 'text', autocomplete: fl.autocomplete || 'off', required: !!fl.required, value: fl.value ?? null, placeholder: fl.placeholder ?? null, autocapitalize: 'off', spellcheck: 'false' });
      inputs[fl.name] = i;
      f.append(el('label', {}, fl.label, i));
      if (fl.hint) f.append(el('p', { class: 'hint' }, fl.hint));
    }
    const c = el('button', { type: 'button', class: 'btn ghost' }, cancel);
    const o = el('button', { type: 'submit', class: 'btn ' + (danger ? 'danger' : 'primary') }, ok);
    f.append(el('div', { class: 'row' }, el('span', { class: 'grow' }), cancel ? c : null, o));
    let done = false;
    const finish = v => { if (done) return; done = true; if (d.open) d.close(); resolve(v); };
    c.onclick = () => finish(null);
    f.onsubmit = e => { e.preventDefault(); const out = {}; for (const [k, i] of Object.entries(inputs)) out[k] = i.value; finish(out); };
    d.onclose = () => { if (!d.open) finish(null); }; // ignore a stale close event from a previous dialog
    d.replaceChildren(f); d.showModal();
    (f.querySelector('input,select') || o).focus();
  });
}
const confirmBox = (title, text, ok = 'Confirm', danger = true) => ask(title, [], { ok, danger, text }).then(r => !!r);

function strength(p) {
  if (!p) return 0;
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26; if (/[A-Z]/.test(p)) pool += 26; if (/\d/.test(p)) pool += 10; if (/[^A-Za-z0-9]/.test(p)) pool += 33;
  let bits = p.length * Math.log2(pool || 1);
  bits *= Math.min(1, new Set(p).size / Math.max(4, p.length * 0.5));
  if (/^(password|qwerty|123456|letmein|admin|welcome)/i.test(p)) bits = Math.min(bits, 15);
  return Math.round(bits);
}
function meter(barEl, textEl, p) {
  const b = strength(p);
  const [w, c, t] = !p ? [0, 'transparent', ''] : b < 45 ? [25, 'var(--danger)', 'Weak'] : b < 65 ? [50, 'var(--warn)', 'Fair'] : b < 85 ? [75, 'var(--ok)', 'Good'] : [100, 'var(--ok)', 'Strong'];
  barEl.style.width = w + '%'; barEl.style.background = c;
  if (textEl) textEl.textContent = p ? `${t} (~${b} bits)` : 'Use 12+ characters, or a passphrase of 4+ random words.';
}
function genPassword(len, o) {
  const sets = [];
  if (o.lower) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (o.upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (o.digits) sets.push('23456789');
  if (o.symbols) sets.push('!@#$%^&*-_=+?.:;~');
  if (!sets.length) return '';
  const all = sets.join('');
  const lim = 256 - (256 % all.length);
  const pick = () => { let b; do { b = rnd(1)[0]; } while (b >= lim); return all[b % all.length]; };
  let out;
  do { out = Array.from({ length: len }, pick); } while (!sets.every(s => out.some(c => s.includes(c))));
  return out.join('');
}
let clipTimer;
async function copy(text, what = 'Copied') {
  if (!text) return toast('Nothing to copy');
  try { await navigator.clipboard.writeText(text); } catch { return toast('Clipboard not available'); }
  toast(`${what}. Clipboard clears in 30 s`);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30000);
}
function download(name, text, type) {
  const a = el('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
/** Turn a saved website into a safe, openable https/http link (adds https:// if missing). Returns null otherwise. */
function safeUrl(u) {
  u = String(u || '').trim();
  if (!u || /\s/.test(u)) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(u)) u = 'https://' + u.replace(/^\/+/, '');
  try { const x = new URL(u); const okProto = x.protocol === 'https:' || x.protocol === 'http:';
    const okHost = x.hostname.includes('.') || x.hostname === 'localhost';
    return okProto && okHost ? x.href : null; } catch { return null; }
}
/** A real link (most reliable way to open a site, including from an installed app on a phone). */
/** Pop-up listing every ID of an entry, each with Copy ID / Copy password. */
function pickLogin(i) {
  const d = $('#dlg');
  const cp = (txt, what) => { copy(txt, what); d.close(); };
  const rows = itemLogins(i).filter(l => l.user || l.pass).map((l, n) => el('li', { class: 'grp' },
    el('div', {}, el('b', {}, l.label || l.user || '(no ID)'), el('small', {}, [l.label ? l.user : '', n === 0 || !l.pass ? 'Main password' : 'Own password'].filter(Boolean).join(' · '))),
    el('span', { class: 'acts' },
      el('button', { class: 'btn ghost', type: 'button', disabled: !l.user, onclick: () => cp(l.user, 'ID copied') }, 'Copy ID'),
      el('button', { class: 'btn ghost', type: 'button', disabled: !loginPass(i, l), onclick: () => cp(loginPass(i, l), 'Password copied') }, 'Copy password'))));
  d.onclose = null;
  d.replaceChildren(el('div', { class: 'card' }, el('h2', {}, i.title || 'Entry'), el('p', { class: 'muted' }, 'Choose which ID to copy.'),
    el('ul', { class: 'keys' }, rows),
    el('div', { class: 'row' }, el('span', { class: 'grow' }), el('button', { class: 'btn ghost', type: 'button', onclick: () => d.close() }, 'Close'))));
  d.showModal();
}
/** Website links for a list row: the first two, then "+N more" which reveals the rest. */
function siteLinks(sites) {
  const box = el('div', { class: 'sites' }, sites.slice(0, 2).map(h => siteLink(h, 'site', siteName(h))));
  if (sites.length > 2) {
    const more = el('button', { class: 'more', type: 'button', onclick: e => { e.stopPropagation(); more.replaceWith(...sites.slice(2).map(h => siteLink(h, 'site', siteName(h)))); } }, `+${sites.length - 2} more`);
    box.append(more);
  }
  return box;
}
function siteLink(href, cls, content, label) {
  return el('a', { class: cls, href, target: '_blank', rel: 'noopener noreferrer', title: label || href, 'aria-label': label || null,
    onclick: e => e.stopPropagation(), onkeydown: e => e.stopPropagation() }, content);
}
const siteName = href => { try { const u = new URL(href); return u.hostname.replace(/^www\./, '') + (u.pathname.length > 1 ? u.pathname : ''); } catch { return href; } };
/** All logins (IDs) of an entry. The first uses the main password; others may have their own (empty = main). */
const itemLogins = i => (Array.isArray(i.logins) && i.logins.length ? i.logins : [{ user: i.user || '', pass: '' }]);
const itemIp = i => i.ip || (Array.isArray(i.logins) && i.logins[0]?.ip) || '';
const loginPass = (i, l) => l.pass || i.pass || '';
/** All websites of an entry (newer entries keep a list in `urls`; `url` is always the first one). */
const itemUrls = i => (Array.isArray(i.urls) && i.urls.length ? i.urls : i.url ? [i.url] : []);
const normUrl = u => { u = String(u || '').trim(); const h = safeUrl(u); return h && !/^[a-z][a-z0-9+.-]*:/i.test(u) ? h : u; };
function openSite(u) {
  const h = safeUrl(u);
  if (!h) return toast('That is not a valid web address');
  window.open(h, '_blank', 'noopener,noreferrer');
}
const today = () => new Date().toISOString().slice(0, 10);

/* ---------------- setup ---------------- */
$('#s-pw1').addEventListener('input', e => meter($('#s-meter'), $('#s-meter-t'), e.target.value));
$('#setupForm').addEventListener('submit', async e => {
  e.preventDefault();
  const p1 = $('#s-pw1').value, p2 = $('#s-pw2').value, err = $('#s-err');
  err.textContent = '';
  if (p1.length < 10) return (err.textContent = 'Use at least 10 characters.');
  if (p1 !== p2) return (err.textContent = 'Passwords do not match.');
  if (strength(p1) < 45 && !(await confirmBox('Weak password', 'This password is easy to guess. Your vault is only as strong as your master password. Use it anyway?', 'Use anyway'))) return;
  busy(true, 'Creating vault…');
  try {
    await useDek(rnd(32));
    S.vault = { format: 'keyvault', v: 1, vid: b64u(rnd(12)), kdf: newKdf(), wrappers: [], created: Date.now(), wupd: Date.now() };
    S.vault.wrappers.push(await makeWrapper('pw', await pwIkm(p1)));
    const code = newRecoveryCode();
    S.vault.wrappers.push(await makeRecovery(code));
    S.items = []; S.groups = [...DEFAULT_GROUPS]; S.gupd = Date.now();
    await persist();
    $('#setupForm').reset(); meter($('#s-meter'), $('#s-meter-t'), '');
    navigator.storage?.persist?.().catch(() => {});
    showRecovery(code, () => { enterVault(); toast('Vault created. Add a security key in Settings.', 4000); });
  } catch (x) { err.textContent = 'Failed: ' + x.message; }
  busy(false);
});
function showRecovery(code, next) {
  $('#r-code').textContent = code; $('#r-ok').checked = false; $('#r-done').disabled = true;
  $('#r-copy').onclick = () => copy(code, 'Recovery code copied');
  $('#r-ok').onchange = e => ($('#r-done').disabled = !e.target.checked);
  $('#r-done').onclick = () => { $('#r-code').textContent = ''; next(); };
  show('recovery');
}

/* ---------------- lock / unlock ---------------- */
function showLock(msg = '') {
  const hasPw = wr('pw').length > 0, keys = wr('key', 'pwkey'), needsPwWithKey = wr('pwkey').length > 0;
  $('#l-pw-wrap').hidden = !hasPw && !needsPwWithKey;
  $('#l-unlock').hidden = !hasPw;
  $('#l-key').hidden = !keys.length;
  $('#l-key').classList.toggle('primary', !hasPw);
  $('#l-sub').textContent = !hasPw ? (needsPwWithKey ? 'Enter your password, then tap your security key' : 'Tap your security key to unlock') : keys.length ? 'Enter your master password or use your security key' : 'Enter your master password';
  $('#l-err').textContent = msg;
  $('#l-pw').value = '';
  show('lock');
  if (hasPw || needsPwWithKey) setTimeout(() => $('#l-pw').focus(), 50);
}
async function finishUnlock(dekBytes, how) {
  await useDek(dekBytes);
  try {
    const p = S.vault.data ? JSON.parse(dec.decode(await unseal(S.key, S.vault.data, dAad(S.vault)))) : { items: [] };
    S.items = p.items || []; S.groups = p.groups || [...DEFAULT_GROUPS]; S.gupd = p.gupd || 0; S.filter = '';
  } catch { lock(); throw new Error('Vault data is corrupted or was tampered with.'); }
  $('#l-pw').value = '';
  enterVault();
  if (how === 'rec') {
    toast('Unlocked with recovery code', 3500);
    if (await confirmBox('Set a new master password?', 'You unlocked with your recovery code. You may want to set a new master password and generate a new recovery code.', 'Change password', false)) changePassword();
  }
}
async function failDelay() { await sleep(700); }

$('#lockForm').addEventListener('submit', async e => {
  e.preventDefault();
  const pw = $('#l-pw').value;
  if (!wr('pw').length) return unlockWithKey();
  if (!pw) return;
  busy(true, 'Unlocking…');
  try {
    const ikm = await pwIkm(pw);
    for (const w of wr('pw')) { const d = await tryWrapper(w, ikm); if (d) { busy(false); return await finishUnlock(d, 'pw'); } }
    await failDelay();
    $('#l-err').textContent = 'Wrong password.';
    $('#l-pw').select();
  } catch (x) { $('#l-err').textContent = x.message; }
  busy(false);
});
$('#l-key').addEventListener('click', () => unlockWithKey());
async function unlockWithKey() {
  $('#l-err').textContent = '';
  const ws = wr('key', 'pwkey');
  if (!ws.length) return;
  if (!webauthnOK()) return ($('#l-err').textContent = 'Security keys need HTTPS and a modern browser.');
  let pw = $('#l-pw').value;
  if (!wr('key').length && !pw) { $('#l-err').textContent = 'Enter your password first.'; return $('#l-pw').focus(); }
  try {
    toast('Insert or tap your security key…', 4000);
    const { cred, prf } = await keyPRF(ws);
    const w = ws.find(x => x.cred === cred);
    if (!w) throw new Error('Unknown key.');
    let ikm = prf;
    if (w.type === 'pwkey') {
      if (!pw) pw = (await ask('Password required', [{ name: 'pw', label: 'Master password', type: 'password', autocomplete: 'current-password' }], { ok: 'Unlock', text: `“${w.label}” is set up to need your password as well.` }))?.pw;
      if (!pw) return;
      busy(true, 'Unlocking…');
      ikm = concat(await pwIkm(pw), prf);
    }
    const d = await tryWrapper(w, ikm);
    busy(false);
    if (!d) { await failDelay(); return ($('#l-err').textContent = w.type === 'pwkey' ? 'Wrong password.' : 'Key secret did not match.'); }
    await finishUnlock(d, 'key');
  } catch (x) { busy(false); $('#l-err').textContent = keyErr(x); }
}
$('#l-rec').addEventListener('click', async () => {
  const r = await ask('Recovery code', [{ name: 'c', label: 'Recovery code', placeholder: 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX' }], { ok: 'Unlock' });
  if (!r?.c) return;
  busy(true, 'Checking code…');
  try {
    for (const w of wr('rec')) {
      const d = await tryWrapper(w, await pbkdf2(normCode(r.c), unb64(w.rsalt), w.riter));
      if (d) { busy(false); return await finishUnlock(d, 'rec'); }
    }
    await failDelay();
    $('#l-err').textContent = 'Invalid recovery code.';
  } catch (x) { $('#l-err').textContent = x.message; }
  busy(false);
});

function lock() {
  clearTimeout(G.timer);
  if (S.dek) S.dek.fill(0);
  S.dek = S.key = null; S.items = []; S.groups = []; S.filter = ''; S.editing = null;
  clearTimeout(S.idle);
  closeEditor($('#edit')); closeEditor($('#nedit')); window.kvImportReset?.();
  $('#noteForm').reset();
  if ($('#dlg').open) $('#dlg').close();
  $('#list').replaceChildren(); $('#q').value = '';
  $('#editForm').reset();
  if (S.vault) showLock(); else show('setup');
}
$('#b-lock').addEventListener('click', lock);

/* ---------------- auto-lock ---------------- */
function bumpIdle() {
  if (!S.key) return;
  clearTimeout(S.idle);
  S.idle = setTimeout(() => { lock(); toast('Locked after inactivity'); }, prefs.autolock * 60000);
}
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => addEventListener(ev, bumpIdle, { passive: true }));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { S.hiddenAt = Date.now(); if (G.timer) { clearTimeout(G.timer); G.timer = null; gSync(true); } }
  else if (S.key && S.hiddenAt && Date.now() - S.hiddenAt > prefs.autolock * 60000) lock();
});

/* ---------------- vault list ---------------- */
const live = () => S.items.filter(i => !i.deleted);
const isNote = i => i.kind === 'note';
/** Live items of the current section: passwords or notes & scripts. */
const viewItems = () => live().filter(i => isNote(i) === (S.view === 'notes'));
function setView(v) {
  if (S.view === v) return;
  S.view = v; S.filter = ''; $('#q').value = ''; renderList(); scrollTo(0, 0);
}
$('#t-pw').addEventListener('click', () => setView('pw'));
$('#t-notes').addEventListener('click', () => setView('notes'));
function enterVault() {
  renderList(); show('app'); bumpIdle(); updateBackupUI();
  if (prefs.gdrive && GCID) gValid() ? gSync(true) : (!iosStandalone && gConnect().then(() => gSync(true), () => updateBackupUI()));
  // after unlocking, try to resume auto-backup (browser may ask for permission again after a restart)
  if (autoHandle) autoPerm(false).then(ok => { if (ok) { autoState = autoState || 'ok'; if ((S.vault.updated || 0) > (prefs.backedUpVer || 0)) scheduleAuto(JSON.stringify(S.vault), S.vault.updated, 0); } else autoState = 'needs-permission'; updateBackupUI(); });
}
function hue(s) { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; }
/* ---------------- groups & subgroups ----------------
 * A group is a path: "Personal" or "Personal/Gmail" (two levels max). Entries store the full path.
 */
const sameGroup = (a, b) => (a || '').toLowerCase() === (b || '').toLowerCase();
const hasGroup = name => S.groups.some(g => sameGroup(g, name));
const parentOf = path => (path || '').includes('/') ? path.slice(0, path.indexOf('/')) : null;
const leafOf = path => (path || '').split('/').pop();
const labelOf = path => (path || '').replace('/', ' › ');
const isUnder = (path, top) => sameGroup(path, top) || (path || '').toLowerCase().startsWith(top.toLowerCase() + '/');
/** All groups (tops followed by their subgroups) in display order: the saved list, then any found only on entries. */
function allGroups() {
  const raw = [];
  const add = g => { if (g && !raw.some(x => sameGroup(x, g))) raw.push(g); };
  S.groups.forEach(add);   // de-duplicates
  for (const i of live()) { add(parentOf(i.group)); add(i.group); }
  for (const g of [...raw]) add(parentOf(g));
  const tops = raw.filter(g => !parentOf(g));
  return tops.flatMap(t => [t, ...raw.filter(g => sameGroup(parentOf(g), t))]);
}
const topGroups = () => allGroups().filter(g => !parentOf(g));
const subGroups = top => allGroups().filter(g => sameGroup(parentOf(g), top));
function groupDot(g) { const d = el('i', { class: 'dot' }); d.style.background = `hsl(${hue(parentOf(g) || g)} 60% 50%)`; return d; }
function renderChips() {
  const items = viewItems(), count = f => items.filter(f).length;
  const chip = (key, label, n, cls = '') => el('button', { class: 'chip ' + cls + (S.filter === key ? ' on' : ''), type: 'button', onclick: () => { S.filter = key; renderList(); } },
    label, n != null ? el('span', { class: 'n' }, String(n)) : null);
  const f = S.filter.startsWith('g:') ? S.filter.slice(2) : null;
  const activeTop = f ? (parentOf(f) || f) : null;
  const kids = [chip('', 'All', items.length)];
  if (items.some(i => i.fav)) kids.push(chip('★', '★ Favorites', count(i => i.fav)));
  for (const t of topGroups()) {
    const c = chip('g:' + t, t, count(i => isUnder(i.group, t)));
    if (activeTop && sameGroup(t, activeTop)) c.classList.add('on');
    c.prepend(groupDot(t)); kids.push(c);
  }
  if (items.some(i => !i.group) && allGroups().length) kids.push(chip('∅', 'No group', count(i => !i.group)));
  kids.push(el('button', { class: 'chip add', type: 'button', title: 'Manage groups', 'aria-label': 'Manage groups', onclick: manageGroups }, '＋ Groups'));
  $('#chips').replaceChildren(...kids);
  // second row: subgroups of the selected group
  const sub = $('#subchips');
  if (activeTop) {
    const subs = subGroups(activeTop);
    const row = [chip('g:' + activeTop, 'All ' + activeTop, count(i => isUnder(i.group, activeTop)), 'sm')];
    for (const g of subs) row.push(chip('g:' + g, leafOf(g), count(i => sameGroup(i.group, g)), 'sm'));
    row.push(el('button', { class: 'chip sm add', type: 'button', onclick: async () => { const n = await newGroup(activeTop); if (n) { S.filter = 'g:' + n; } renderList(); } }, '＋ Subgroup'));
    sub.replaceChildren(...row); sub.hidden = false;
  } else { sub.hidden = true; sub.replaceChildren(); }
  // keep the selected chip visible by scrolling the chip row sideways only (never the page)
  for (const c of document.querySelectorAll('.chips .chip.on')) {
    const n = c.parentElement, l = c.offsetLeft - n.offsetLeft;
    if (l < n.scrollLeft || l + c.offsetWidth > n.scrollLeft + n.clientWidth) n.scrollLeft = Math.max(0, l - 16);
  }
  if (f && !allGroups().some(g => sameGroup(g, f))) { S.filter = ''; return renderChips(); }
}
function renderList() {
  renderChips();
  const notes = S.view === 'notes';
  for (const [id, v] of [['#t-pw', 'pw'], ['#t-notes', 'notes']]) { $(id).classList.toggle('on', S.view === v); $(id).setAttribute('aria-selected', String(S.view === v)); }
  $('#t-pw-n').textContent = String(live().filter(i => !isNote(i)).length); $('#t-notes-n').textContent = String(live().filter(isNote).length);
  $('#q').placeholder = notes ? 'Search notes & scripts' : 'Search passwords';
  $('#b-add').title = notes ? 'Add note or script' : 'Add entry'; $('#b-add').setAttribute('aria-label', $('#b-add').title);
  const q = $('#q').value.trim().toLowerCase();
  const f = S.filter, fg = f.startsWith('g:') ? f.slice(2) : null;
  const byName = (a, b) => (b.fav - a.fav) || (a.title || '').localeCompare(b.title || '', undefined, { sensitivity: 'base' });
  const items = viewItems()
    .filter(i => q ? [i.title, i.ntype, i.body, itemIp(i), ...itemLogins(i).flatMap(l => [l.user, l.label, l.ip]), ...itemUrls(i), i.notes, i.group].some(x => (x || '').toLowerCase().includes(q))  // search covers all groups
      : !f ? true : f === '★' ? i.fav : f === '∅' ? !i.group : (parentOf(fg) ? sameGroup(i.group, fg) : isUnder(i.group, fg)))
    .sort(byName);
  const copyBtn = (label, fn, svg) => el('button', { class: 'icon sm', title: label, 'aria-label': label, onclick: e => { e.stopPropagation(); fn(); } }, svg());
  const userSvg = () => svgEl('<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>');
  const extSvg = () => svgEl('<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>');
  const keySvg = () => svgEl('<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3 21 2M16 7l3 3M19 4l2 2"/>');
  const noteRow = (i, showGroup) => {
    const av = el('div', { class: 'av note' }, svgEl('<path d="M4 17l6-6-6-6"/><path d="M12 19h8"/>'));
    const lines = (i.body || '').replace(/\t/g, '    ').split('\n'), shown = lines.slice(0, 3).join('\n'), more = lines.length - 3;
    return el('li', { class: 'item note', tabindex: 0, onclick: () => openNote(i), onkeydown: e => e.key === 'Enter' && openNote(i) },
      av,
      el('div', { class: 'meta' }, el('b', {}, i.title || '(untitled)', i.ntype ? el('em', { class: 'ntype' }, i.ntype) : null, i.fav ? el('span', { class: 'star' }, '★') : null),
        showGroup && i.group ? el('span', {}, el('em', { class: 'gtag' }, labelOf(i.group))) : null,
        i.body ? el('code', { class: 'npre' }, shown + (more > 0 ? `\n… ${more} more line${more === 1 ? '' : 's'}` : '')) : el('span', {}, 'Empty')),
      i.body ? copyBtn('Copy content', () => copy(i.body, 'Copied'), () => svgEl(COPY_SVG)) : null);
  };
  const row = (i, showGroup) => {
    if (isNote(i)) return noteRow(i, showGroup);
    const sites = itemUrls(i).map(safeUrl).filter(Boolean), site = sites[0], logins = itemLogins(i).filter((l, n) => l.user || l.pass || (n > 0 && l.ip));
    const av = el('div', { class: 'av' }, (i.title || '?').trim().charAt(0).toUpperCase());
    av.style.background = `hsl(${hue(i.title || '')} 55% 48%)`;
    const listIds = logins.length > 1 || logins.slice(1).some(l => l.ip);
    const ip = itemIp(i);
    const xs = (label, fn, content) => el('button', { class: 'icon xs', type: 'button', title: label, 'aria-label': label, onclick: e => { e.stopPropagation(); fn(); } }, content);
    // Several IDs (or an IP): list every ID right in the row, each with its own copy buttons
    const collapsed = logins.length > 2 && !S.openIds.has(i.id);
    const toggle = logins.length > 2 ? el('button', { class: 'idmore', type: 'button', 'aria-expanded': String(!collapsed),
      onclick: e => { e.stopPropagation(); S.openIds.has(i.id) ? S.openIds.delete(i.id) : S.openIds.add(i.id); renderList(); } },
      collapsed ? `▾ Show all ${logins.length} IDs` : '▴ Show less') : null;
    const idList = listIds ? el('div', { class: 'idlist' }, (collapsed ? logins.slice(0, 1) : logins).map(l => el('div', { class: 'idline' },
      el('div', { class: 'idtxt' },
        el('span', {}, l.label ? el('b', {}, l.label + ': ') : null, l.user || '(no ID)'),
        l.ip && l !== logins[0] ? el('small', {}, 'IP ' + l.ip) : null),
      el('span', { class: 'idbtns' },
        l.user ? xs(`Copy ${l.label || 'ID'}`, () => copy(l.user, `${l.label || 'ID'} copied`), userSvg()) : null,
        loginPass(i, l) ? xs(`Copy ${l.label ? l.label + ' ' : ''}password`, () => copy(loginPass(i, l), 'Password copied'), keySvg()) : null,
        l.ip && l !== logins[0] ? xs('Copy IP address', () => copy(l.ip, 'IP address copied'), 'IP') : null))), toggle) : null;
    return el('li', { class: 'item' + (listIds ? ' multi' : ''), tabindex: 0, onclick: () => openEditor(i), onkeydown: e => e.key === 'Enter' && openEditor(i) },
      av,
      el('div', { class: 'meta' }, el('b', {}, i.title || '(untitled)', i.fav ? el('span', { class: 'star' }, '★') : null),
        ip ? el('div', { class: 'ipline' }, el('code', {}, 'IP ' + ip), xs('Copy IP address', () => copy(ip, 'IP address copied'), 'IP')) : null,
        el('span', {}, showGroup && i.group ? el('em', { class: 'gtag' }, labelOf(i.group)) : null, listIds ? '' : (logins[0]?.label && i.user ? `${logins[0].label}: ${i.user}` : i.user) || (site ? '' : itemUrls(i)[0] || '')),
        idList,
        sites.length ? siteLinks(sites) : null),
      site ? siteLink(site, 'icon sm', extSvg(), 'Open website') : null,
      listIds ? null :
i.user ? copyBtn('Copy username / ID', () => copy(i.user, 'ID copied'), userSvg) : null,
      listIds ? null : i.pass ? copyBtn('Copy password', () => copy(i.pass, 'Password copied'), keySvg) : null);
  };
  const sections = (paths, label) => {
    const out = [];
    for (const g of paths) {
      const its = items.filter(i => g ? sameGroup(i.group, g) : !i.group);
      if (!its.length) continue;
      out.push(el('li', { class: 'section' + (parentOf(g) ? ' sub' : '') }, label(g), el('span', {}, String(its.length))));
      out.push(...its.map(i => row(i, false)));
    }
    return out;
  };
  let rows;
  if (!q && !f && items.some(i => i.group)) rows = sections([...allGroups(), ''], g => g ? labelOf(g) : 'No group');      // "All"
  else if (!q && fg && !parentOf(fg) && subGroups(fg).length) rows = sections([fg, ...subGroups(fg)], g => parentOf(g) ? leafOf(g) : `${g} (general)`); // a group with subgroups
  else rows = items.map(i => row(i, !!q));
  $('#list').replaceChildren(...rows);
  renderDupBar();
  const e = $('#empty');
  e.hidden = items.length > 0;
  e.textContent = !viewItems().length ? (notes ? 'No notes yet. Tap + to save a command, script or any note.' : 'No entries yet. Tap + to add one, or bring in a whole list from Excel or your notes with Settings › Import from Excel / notes.') : q ? 'No matches.' : (notes ? 'Nothing here yet. Tap + to add a note.' : 'Nothing here yet. Tap + to add an entry.');
}
/* ---------------- same name used more than once ---------------- */
const nameKey = i => (i.title || '').trim().toLowerCase().replace(/\s+/g, ' ');
const dupSetKey = its => its.map(i => i.id).sort().join('+');
/** Password entries that share a name, ignoring sets you chose to keep separate. */
function dupGroups(only) {
  const by = new Map();
  for (const i of live()) { if (isNote(i)) continue; const k = nameKey(i); if (!k || (only && k !== only)) continue; if (!by.has(k)) by.set(k, []); by.get(k).push(i); }
  const ign = new Set(prefs.dupIgnore || []);
  return [...by.values()].filter(g => g.length > 1 && (only || !ign.has(dupSetKey(g))));
}
function renderDupBar() {
  const n = S.view === 'pw' ? dupGroups().length : 0;
  $('#dupbar').hidden = !n;
  if (n) $('#dup-t').textContent = n === 1 ? `“${dupGroups()[0][0].title}” is used by more than one entry.` : `${n} names are used by more than one entry.`;
}
$('#dup-go').addEventListener('click', () => reviewDups());
const sameText = (a, b) => (a || '').trim().toLowerCase() === (b || '').trim().toLowerCase();
/** Merge `others` into `main`: their IDs (with their own password when it differs), websites, IP addresses and notes. */
function combineInto(main, others) {
  const out = itemLogins(main).map((l, n) => ({ label: l.label || '', user: l.user || '', pass: n ? l.pass || '' : '', ...(l.ip ? { ip: l.ip } : {}) }));
  let pass = main.pass || '', ip = itemIp(main);
  if (out[0].ip && out[0].ip === ip) delete out[0].ip;
  const urls = [...itemUrls(main)], notes = main.notes ? [main.notes] : [];
  let fav = !!main.fav;
  if (!out[0].user && !pass) out.shift();          // the main entry had no login: the first combined one takes its place
  for (const o of others) {
    const oip = itemIp(o);
    itemLogins(o).forEach((l, n) => {
      const eff = loginPass(o, l), lip = n === 0 ? l.ip || oip : l.ip || '';
      if (!l.user && !eff && !lip) return;
      const same = out.find(x => sameText(x.user, l.user) && (x === out[0] ? pass : x.pass || pass) === eff);
      if (same) { if (lip && lip !== ip && !same.ip) same.ip = lip; if (!same.label && l.label) same.label = l.label; return; }
      if (!out.length) { pass = eff; if (!ip) ip = lip; out.push({ label: l.label || '', user: l.user || '', pass: '', ...(lip && lip !== ip ? { ip: lip } : {}) }); return; }
      out.push({ label: l.label || '', user: l.user || '', pass: eff === pass ? '' : eff, ...(lip && lip !== ip ? { ip: lip } : {}) });
    });
    for (const u of itemUrls(o)) if (u && !urls.some(x => sameText(x, u))) urls.push(u);
    if (o.notes && !notes.some(x => x.includes(o.notes.trim()))) notes.push(o.notes);
    fav ||= !!o.fav;
  }
  if (!out.length) out.push({ label: '', user: '', pass: '' });
  return { logins: out, user: out[0].user, pass, ip, urls, url: urls[0] || '', notes: notes.join('\n'), fav };
}
/** Review sets of entries that share a name, and combine them or keep them apart. */
function reviewDups(only = null) {
  const d = $('#dlg');
  const mains = new Map();
  const render = () => {
    const groups = dupGroups(only);
    if (!groups.length) { d.close(); return; }
    const box = (g, k) => {
      const key = dupSetKey(g);
      if (!mains.has(key) || !g.some(i => i.id === mains.get(key))) mains.set(key, [...g].sort((a, b) => itemLogins(b).length - itemLogins(a).length || itemUrls(b).length - itemUrls(a).length || (a.created || 0) - (b.created || 0) || (b.updated || 0) - (a.updated || 0))[0].id);
      const main = g.find(i => i.id === mains.get(key)), others = g.filter(i => i !== main);
      const r = combineInto(main, others);
      const pw = (i, l) => { const p = loginPass(i, l); return !p ? 'no password' : p === main.pass ? 'same password as main' : 'different password'; };
      const card = i => {
        const ls = itemLogins(i).filter(l => l.user || loginPass(i, l));
        return el('label', { class: 'dupent' + (i === main ? ' main' : '') },
          el('input', { type: 'radio', name: 'm' + k, checked: i === main, onchange: () => { mains.set(key, i.id); render(); } }),
          el('div', {}, el('b', {}, i === main ? 'Keep as the main entry' : 'Add into the main entry'),
            el('small', {}, [i.group ? labelOf(i.group) : 'No group', `changed ${new Date(i.updated || i.created || 0).toLocaleDateString()}`].join(' · ')),
            el('ul', {}, ls.length ? ls.map(l => el('li', {}, l.label ? el('b', {}, l.label + ': ') : null, l.user || '(no ID)', el('em', {}, ' · ' + pw(i, l)), l.ip ? el('em', {}, ' · IP ' + l.ip) : null)) : el('li', { class: 'muted' }, 'No ID or password'),
              itemIp(i) && !itemLogins(i)[0]?.ip ? el('li', {}, 'IP ' + itemIp(i)) : null,
              ...itemUrls(i).map(u => el('li', { class: 'muted' }, u)))));
      };
      return el('section', { class: 'dupset' },
        el('h3', {}, `“${main.title.trim()}” · ${g.length} entries`),
        ...g.map(card),
        el('div', { class: 'dupres' }, el('b', {}, 'After combining, one entry with:'),
          el('ul', {}, r.ip ? el('li', {}, 'IP ' + r.ip) : null,
            ...r.logins.map((l, n) => el('li', {}, l.label ? el('b', {}, l.label + ': ') : null, l.user || '(no ID)', el('em', {}, n === 0 || !l.pass ? ' · main password' : ' · its own password'), l.ip ? el('em', {}, ' · IP ' + l.ip) : null)),
            ...r.urls.map(u => el('li', { class: 'muted' }, u)))),
        el('div', { class: 'row wrap' },
          el('button', { class: 'btn primary', type: 'button', onclick: async () => {
            const now = Date.now(), res = combineInto(main, others);
            Object.assign(main, res, { updated: now });
            for (const o of others) { for (const k2 of Object.keys(o)) if (!['id', 'created'].includes(k2)) delete o[k2]; Object.assign(o, { deleted: true, updated: now }); }
            await persist(); toast(`Combined into one “${main.title.trim()}”`); render();
          } }, 'Combine into one'),
          el('button', { class: 'btn ghost', type: 'button', onclick: () => { prefs.dupIgnore = [...new Set([...(prefs.dupIgnore || []), key])]; savePrefs(); render(); } }, 'Keep separate')));
    };
    d.replaceChildren(el('div', { class: 'card' },
      el('h2', {}, 'Same name, more than one entry'),
      el('p', { class: 'muted' }, 'Combine them to keep every ID, website and IP address in one entry. Pick which entry to keep as the main one. The others are added into it and then removed.'),
      ...groups.map(box),
      el('div', { class: 'row' }, el('span', { class: 'grow' }), el('button', { class: 'btn ghost', type: 'button', onclick: () => d.close() }, 'Done'))));
    if (!d.open) d.showModal();
  };
  d.onclose = () => renderList();
  render();
}
function cleanGroupName(n) { return String(n || '').replace(/[\/\\]/g, '-').trim().replace(/\s+/g, ' ').slice(0, 30); }
/** Prompt for a new group (optionally inside `parent`); returns its path or null. */
async function newGroup(parent = null) {
  const tops = topGroups();
  const fields = [{ name: 'n', label: parent ? `Subgroup name (inside ${parent})` : 'Group name', placeholder: parent ? 'e.g. Gmail, Social media, Bank, Streaming' : 'e.g. Banking, Shopping, Family', required: true }];
  if (!parent && tops.length) fields.push({ name: 'p', label: 'Put it inside', type: 'select', options: [{ value: '', label: 'Nothing (main group)' }, ...tops.map(t => ({ value: t, label: t }))] });
  const r = await ask(parent ? 'New subgroup' : 'New group', fields, { ok: 'Create' });
  const n = cleanGroupName(r?.n);
  if (!n) return null;
  const par = parent || r.p || '';
  const path = par ? `${par}/${n}` : n;
  const existing = allGroups().find(g => sameGroup(g, path));
  if (existing) { toast('That group already exists'); return existing; }
  if (par && !hasGroup(par)) S.groups.push(par);
  S.groups.push(path); S.gupd = Date.now();
  await persist();
  return path;
}
async function manageGroups() {
  const d = $('#dlg');
  const render = () => {
    const counts = g => live().filter(i => isUnder(i.group, g)).length;
    const entries = n => `${n} entr${n === 1 ? 'y' : 'ies'}`;
    const list = el('ul', { class: 'keys' }, allGroups().map(g => {
      const sub = !!parentOf(g);
      return el('li', { class: 'grp' + (sub ? ' sub' : '') }, groupDot(g), el('div', {}, el('b', {}, leafOf(g)), el('small', {}, entries(counts(g)))), el('span', { class: 'acts' },
        sub ? null : el('button', { class: 'btn ghost', type: 'button', title: 'Add subgroup', onclick: async () => { d.close(); await newGroup(g); render(); } }, '＋ Sub'),
        el('button', { class: 'btn ghost', type: 'button', onclick: () => renameGroup(g).then(render) }, 'Rename'),
        el('button', { class: 'btn danger ghost', type: 'button', onclick: () => deleteGroup(g).then(render) }, 'Delete')));
    }));
    if (!allGroups().length) list.append(el('li', { class: 'muted' }, 'No groups yet.'));
    const card = el('div', { class: 'card' }, el('h2', {}, 'Groups'),
      el('p', { class: 'muted' }, 'Organize entries into groups, and groups into subgroups. For example, Personal can hold Gmail, Social media, Bank and Streaming. Groups are encrypted and sync with your vault.'),
      list,
      el('div', { class: 'row' }, el('button', { class: 'btn primary', type: 'button', onclick: async () => { d.close(); await newGroup(); render(); } }, '＋ New group'),
        el('span', { class: 'grow' }), el('button', { class: 'btn ghost', type: 'button', onclick: () => d.close() }, 'Done')));
    d.onclose = () => renderList();
    d.replaceChildren(card);
    if (!d.open) d.showModal();
  };
  async function renameGroup(g) {
    d.close();
    const r = await ask(parentOf(g) ? 'Rename subgroup' : 'Rename group', [{ name: 'n', label: 'New name', value: leafOf(g), required: true }], { ok: 'Rename' });
    const n = cleanGroupName(r?.n);
    if (!n || n === leafOf(g)) return;
    const np = parentOf(g) ? `${parentOf(g)}/${n}` : n;
    if (!sameGroup(np, g) && allGroups().some(x => sameGroup(x, np))) return toast('A group with that name already exists');
    const now = Date.now();
    const re = p => sameGroup(p, g) ? np : isUnder(p, g) ? np + p.slice(g.length) : p;   // also moves its subgroups
    const list = allGroups().map(re);
    for (const i of live()) if (i.group && isUnder(i.group, g)) { i.group = re(i.group); i.updated = now; }
    S.groups = list; S.gupd = now;
    if (S.filter.startsWith('g:')) S.filter = 'g:' + re(S.filter.slice(2));
    await persist(); toast('Renamed');
  }
  async function deleteGroup(g) {
    d.close();
    const par = parentOf(g), n = live().filter(i => isUnder(i.group, g)).length, subs = par ? 0 : subGroups(g).length;
    const dest = par ? `“${par}”` : '“No group”';
    const text = (subs ? `Its ${subs} subgroup${subs === 1 ? '' : 's'} will be removed too. ` : '') + (n ? (n === 1 ? `The entry inside will NOT be deleted. It'll move to ${dest}.` : `The ${n} entries inside will NOT be deleted. They'll move to ${dest}.`) : 'It has no entries.');
    if (!(await confirmBox(`Delete “${labelOf(g)}”?`, text, 'Delete'))) return;
    const now = Date.now();
    for (const i of live()) if (isUnder(i.group, g)) { i.group = par || ''; i.updated = now; }
    S.groups = allGroups().filter(x => !isUnder(x, g)); S.gupd = now;
    if (S.filter.startsWith('g:') && isUnder(S.filter.slice(2), g)) S.filter = par ? 'g:' + par : '';
    await persist(); toast('Deleted');
  }
  render();
}
function svgEl(inner) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  for (const part of inner.match(/<[^>]+>/g)) {
    const m = part.match(/<(\w+)\s([^/]*)\/>/);
    const n = document.createElementNS('http://www.w3.org/2000/svg', m[1]);
    for (const a of m[2].matchAll(/([\w-]+)="([^"]*)"/g)) n.setAttribute(a[1], a[2]);
    s.append(n);
  }
  return s;
}
$('#q').addEventListener('input', renderList);
$('#b-add').addEventListener('click', () => S.view === 'notes' ? openNote(null) : openEditor(null));

/* ---------------- editor ---------------- */
/* Tapping the dimmed area around an editor closes it without saving (like Cancel). Esc / Back do the same. */
const markClean = () => {};
function closeEditor(d) { if (d.open) d.close(); }
for (const d of [$('#edit'), $('#nedit')]) {
  // after Save / Cancel / Delete stay where you were in the list
  let y = 0;
  new MutationObserver(() => { if (d.open) y = scrollY; }).observe(d, { attributes: true, attributeFilter: ['open'] });
  d.addEventListener('close', () => {
    const back = () => scrollTo(0, Math.min(y, document.documentElement.scrollHeight - innerHeight));
    back(); requestAnimationFrame(back); setTimeout(back, 60);    // the browser may scroll to the entry it refocuses
  });
  let downOutside = false;   // only a tap that starts and ends outside the card counts (not a text selection dragged out)
  d.addEventListener('pointerdown', e => { downOutside = e.target === d; });
  d.addEventListener('click', e => { if (e.target === d && downOutside) closeEditor(d); downOutside = false; });
}
function regen() { $('#g-out').textContent = genPassword(+$('#g-len').value, { lower: $('#g-lower').checked, upper: $('#g-upper').checked, digits: $('#g-digits').checked, symbols: $('#g-symbols').checked }); }
['g-lower', 'g-upper', 'g-digits', 'g-symbols'].forEach(id => $('#' + id).addEventListener('change', regen));
$('#g-len').addEventListener('input', e => { $('#g-len-v').textContent = e.target.value; regen(); });
$('#g-new').addEventListener('click', regen);
$('#g-use').addEventListener('click', () => { $('#e-pass').value = $('#g-out').textContent; $('#e-pass').type = 'text'; meter($('#e-meter'), null, $('#e-pass').value); });
$('#gen').addEventListener('toggle', e => e.target.open && regen());
$('#e-pass').addEventListener('input', e => meter($('#e-meter'), null, e.target.value));
$('#e-eye').addEventListener('click', () => { const p = $('#e-pass'); p.type = p.type === 'password' ? 'text' : 'password'; });
document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => copy($('#' + b.dataset.copy).value, b.dataset.copy === 'e-pass' ? 'Password copied' : 'Username copied')));
$('#e-cancel').addEventListener('click', () => closeEditor($('#edit')));
const EXT_SVG = '<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>';
function syncOpen(inp, a) {
  const h = safeUrl(inp.value);
  if (h) { a.href = h; a.classList.remove('off'); a.removeAttribute('aria-disabled'); }
  else { a.removeAttribute('href'); a.classList.add('off'); a.setAttribute('aria-disabled', 'true'); }
}
/** One website row in the editor: address, open link, remove button. */
function urlRow(value = '') {
  const box = $('#e-urls'), first = !box.children.length;
  const inp = el('input', { class: 'e-url', id: first ? 'e-url' : null, inputmode: 'url', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', placeholder: first ? 'https://' : 'Another website, e.g. drive.google.com', value, 'aria-label': 'Website' });
  const a = el('a', { class: 'icon sm off', id: first ? 'e-open' : null, target: '_blank', rel: 'noopener noreferrer', title: 'Open website', 'aria-label': 'Open website',
    onclick: e => { if (!a.getAttribute('href')) { e.preventDefault(); toast('Enter a website address first'); } } }, svgEl(EXT_SVG));
  const rm = el('button', { type: 'button', class: 'icon sm rm', title: 'Remove website', 'aria-label': 'Remove website', onclick: () => { row.remove(); fixUrlRows(); } }, svgEl('<path d="M6 6l12 12"/><path d="M18 6L6 18"/>'));
  inp.addEventListener('input', () => syncOpen(inp, a));
  const row = el('span', { class: 'field url-row' }, inp, a, rm);
  box.append(row); syncOpen(inp, a); fixUrlRows();
  return inp;
}
function fixUrlRows() {
  const rows = [...$('#e-urls').children];
  rows.forEach((r, n) => { r.querySelector('.rm').hidden = rows.length === 1; const i = r.querySelector('input'); i.id = n ? '' : 'e-url'; r.querySelector('a').id = n ? '' : 'e-open'; });
  $('#e-urls-l').textContent = rows.length > 1 ? `Websites (${rows.length})` : 'Website';
}
const COPY_SVG = '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>';
const EYE_SVG = '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>';
/** An extra ID row in the editor: ID + its own password (blank = same as the main password). */
function loginRow(l = { user: '', pass: '' }) {
  const nm = el('input', { class: 'l-label', list: 'id-names', autocomplete: 'off', placeholder: 'Name, e.g. AnyDesk, UltraViewer, TeamViewer', value: l.label || '', 'aria-label': 'Name of this ID' });
  const u = el('input', { class: 'l-user', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', placeholder: 'ID / username', value: l.user, 'aria-label': 'ID' });
  const pw = el('input', { class: 'l-pass', type: 'password', autocomplete: 'new-password', autocapitalize: 'off', spellcheck: 'false', placeholder: 'Same as main password', value: l.pass, 'aria-label': 'Password for this ID' });
  const ib = (title, svg, fn) => el('button', { type: 'button', class: 'icon sm', title, 'aria-label': title, onclick: fn }, svgEl(svg));
  const ip = el('input', { class: 'l-ip', inputmode: 'url', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', placeholder: 'IP address, e.g. 10.10.1.200', value: l.ip || '', 'aria-label': 'IP address' });
  const ipBox = el('span', { class: 'field', hidden: !l.ip }, ip, ib('Copy IP address', COPY_SVG, () => copy(ip.value, 'IP address copied')));
  const ipLink = el('button', { type: 'button', class: 'link sm', hidden: !!l.ip, onclick: () => { ipBox.hidden = false; ipLink.hidden = true; ip.focus(); } }, '＋ IP address');
  const card = el('div', { class: 'login-row' }, nm,
    el('span', { class: 'field' }, u, ib('Copy ID', COPY_SVG, () => copy(u.value, 'ID copied')),
      ib('Remove this ID', '<path d="M6 6l12 12"/><path d="M18 6L6 18"/>', () => { card.remove(); fixLoginRows(); })),
    ipBox,
    el('span', { class: 'field' }, pw, ib('Show / hide', EYE_SVG, () => { pw.type = pw.type === 'password' ? 'text' : 'password'; }),
      ib('Copy password', COPY_SVG, () => copy(pw.value || $('#e-pass').value, 'Password copied'))),
    el('button', { type: 'button', class: 'link sm', onclick: () => { pw.value = genPassword(+$('#g-len').value, { lower: true, upper: true, digits: true, symbols: $('#g-symbols').checked }); pw.type = 'text'; } }, 'Generate a different password for this ID'), ipLink);
  $('#e-logins').append(card); fixLoginRows();
  return u;
}
function fixLoginRows() {
  const n = $('#e-logins').children.length;
  $('#e-logins-l').textContent = n ? `More IDs (${n})` : ''; $('#e-logins-l').hidden = !n;
  $('#e-ulabel-w').hidden = !n && !$('#e-ulabel').value;   // first ID's name only matters once there are several
}
const ID_NAMES = ['AnyDesk', 'UltraViewer', 'TeamViewer', 'RustDesk', 'Chrome Remote Desktop', 'Remote Desktop (RDP)', 'Splashtop', 'VNC', 'Parsec', 'Zoho Assist', 'LogMeIn', 'SSH', 'Windows login', 'Router admin', 'Wi-Fi'];
function fillIdNames() {
  const used = live().filter(i => !isNote(i)).flatMap(i => itemLogins(i).map(l => l.label)).filter(Boolean);
  const names = [...new Set([...used, ...ID_NAMES])];
  $('#id-names').replaceChildren(...names.map(n => el('option', { value: n })));
}
const editorLogins = () => [{ label: $('#e-ulabel').value.trim(), user: $('#e-user').value.trim(), pass: '' },
  ...[...document.querySelectorAll('#e-logins .login-row')].map(r => ({ label: r.querySelector('.l-label').value.trim(), user: r.querySelector('.l-user').value.trim(), pass: r.querySelector('.l-pass').value, ip: r.querySelector('.l-ip').value.trim() }))
    .filter(l => l.user || l.pass || l.ip)];
function showMainIp(on) { $('#e-ip-w').hidden = !on; $('#e-addip').hidden = on; }
$('#e-addip').addEventListener('click', () => { showMainIp(true); $('#e-ip').focus(); });
$('#e-ip-copy').addEventListener('click', () => copy($('#e-ip').value, 'IP address copied'));
$('#e-addlogin').addEventListener('click', () => loginRow().focus());
const editorUrls = () => [...document.querySelectorAll('#e-urls .e-url')].map(i => normUrl(i.value)).filter(Boolean);
$('#e-addurl').addEventListener('click', () => urlRow().focus());

function fillGroupSelect(value, sel = $('#e-group')) {
  const gs = allGroups();
  if (value && !gs.some(g => sameGroup(g, value))) gs.push(value);
  sel.replaceChildren(el('option', { value: '' }, 'No group'),
    ...gs.map(g => el('option', { value: g }, parentOf(g) ? `   └ ${leafOf(g)}` : g)),
    el('option', { value: '__new__' }, '＋ New group / subgroup…'));
  sel.value = gs.find(g => sameGroup(g, value)) || '';
  sel.dataset.prev = sel.value;
}
for (const id of ['#e-group', '#n-group']) $(id).addEventListener('change', async e => {
  const sel = e.target;
  if (sel.value !== '__new__') { sel.dataset.prev = sel.value; return; }
  const prev = sel.dataset.prev || '';
  const n = await newGroup(null);
  fillGroupSelect(n || prev, sel);
});
function openEditor(item) {
  S.editing = item;
  $('#editForm').reset();
  $('#e-h').textContent = item ? 'Edit entry' : 'New entry';
  $('#e-title').value = item?.title || '';
  const ls = item ? itemLogins(item) : [];
  $('#e-user').value = ls[0]?.user || '';
  $('#e-ulabel').value = ls[0]?.label || ''; fillIdNames();
  $('#e-ip').value = item ? itemIp(item) : ''; showMainIp(!!$('#e-ip').value);
  $('#e-logins').replaceChildren(); ls.slice(1).forEach(l => loginRow(l)); fixLoginRows();
  $('#e-pass').value = item?.pass || ''; $('#e-pass').type = 'password';
  $('#e-urls').replaceChildren();
  const us = item ? itemUrls(item) : [];
  (us.length ? us : ['']).forEach(u => urlRow(u));
  $('#e-notes').value = item?.notes || '';
  $('#e-fav').checked = !!item?.fav;
  fillGroupSelect(item ? item.group || '' : S.filter.startsWith('g:') ? S.filter.slice(2) : '');
  $('#e-del').hidden = !item;
  $('#e-meta').textContent = item ? `Last changed ${new Date(item.updated).toLocaleString()}` : '';
  $('#gen').open = !item;
  if (!item) { regen(); $('#e-pass').value = $('#g-out').textContent; }
  meter($('#e-meter'), null, $('#e-pass').value);
  $('#edit').showModal(); markClean($('#edit'));
  if (!item) $('#e-title').focus();
}
$('#editForm').addEventListener('submit', async e => {
  e.preventDefault();
  const now = Date.now();
  const data = { title: $('#e-title').value.trim(), user: $('#e-user').value.trim(), logins: editorLogins(), ip: $('#e-ip').value.trim(), pass: $('#e-pass').value, url: editorUrls()[0] || '', urls: editorUrls(), notes: $('#e-notes').value, fav: $('#e-fav').checked, group: $('#e-group').value === '__new__' ? '' : $('#e-group').value };
  const it = S.editing, oldTitle = it?.title;
  if (it) {
    if (it.pass && it.pass !== data.pass) { it.history = [{ pass: it.pass, until: now }, ...(it.history || [])].slice(0, 5); }
    for (const old of itemLogins(it).slice(1)) { const nw = data.logins.find(l => l.user === old.user); if (old.pass && nw && nw.pass !== old.pass) it.history = [{ pass: old.pass, user: old.user, until: now }, ...(it.history || [])].slice(0, 5); }
    Object.assign(it, data, { updated: now });
  } else S.items.push({ id: b64u(rnd(12)), ...data, created: now, updated: now });
  try {
    await persist(); closeEditor($('#edit')); renderList(); updateBackupUI(); toast('Saved');
    const me = it || S.items[S.items.length - 1];
    if ((!it || !sameText(oldTitle, me.title)) && dupGroups(nameKey(me)).length && await confirmBox(`“${me.title}” already exists`, 'Combine them into one entry? Their IDs, websites and IP addresses are added together.', 'Review & combine', false)) reviewDups(nameKey(me));
  }
  catch (x) { toast('Save failed: ' + x.message, 5000); }
});
$('#e-del').addEventListener('click', async () => {
  const it = S.editing;
  if (!it || !(await confirmBox('Delete entry?', `“${it.title}” will be permanently deleted.`, 'Delete'))) return;
  // keep a tombstone so deletions sync to other devices
  for (const k of Object.keys(it)) if (!['id', 'created'].includes(k)) delete it[k];
  Object.assign(it, { deleted: true, updated: Date.now() });
  await persist(); closeEditor($('#edit')); renderList(); toast('Deleted');
});

/* ---------------- notes & scripts ---------------- */
const NOTE_TYPES = ['Command', 'PowerShell', 'CMD / Batch', 'Bash', 'SQL', 'Python', 'Config', 'Note'];
function openNote(item) {
  S.editing = item;
  $('#noteForm').reset();
  $('#n-h').textContent = item ? 'Edit note' : 'New note / script';
  $('#n-title').value = item?.title || '';
  $('#n-type').value = item?.ntype || '';
  const used = live().filter(isNote).map(i => i.ntype).filter(Boolean);
  $('#note-types').replaceChildren(...[...new Set([...used, ...NOTE_TYPES])].map(n => el('option', { value: n })));
  $('#n-body').value = item?.body || '';
  $('#n-fav').checked = !!item?.fav;
  $('#n-wrap').checked = prefs.noteWrap !== false; $('#n-body').classList.toggle('nowrap', !$('#n-wrap').checked);
  fillGroupSelect(item ? item.group || '' : S.filter.startsWith('g:') ? S.filter.slice(2) : '', $('#n-group'));
  $('#n-del').hidden = !item;
  $('#n-meta').textContent = item ? `Last changed ${new Date(item.updated).toLocaleString()}` : '';
  $('#nedit').showModal(); markClean($('#nedit'));
  $(item ? '#n-body' : '#n-title').focus();
  if (item) { $('#n-body').setSelectionRange(0, 0); $('#n-body').scrollTop = 0; }
}
$('#n-cancel').addEventListener('click', () => closeEditor($('#nedit')));
$('#n-copy').addEventListener('click', () => $('#n-body').value ? copy($('#n-body').value, 'Copied') : toast('Nothing to copy yet'));
$('#n-wrap').addEventListener('change', e => { prefs.noteWrap = e.target.checked; savePrefs(); $('#n-body').classList.toggle('nowrap', !e.target.checked); });
$('#n-body').addEventListener('keydown', e => {
  if (e.key !== 'Tab' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey) return;
  e.preventDefault();
  const t = e.target, a = t.selectionStart, b = t.selectionEnd;
  t.setRangeText('\t', a, b, 'end');
});
$('#noteForm').addEventListener('submit', async e => {
  e.preventDefault();
  const now = Date.now();
  const data = { kind: 'note', title: $('#n-title').value.trim(), ntype: $('#n-type').value.trim(), body: $('#n-body').value, fav: $('#n-fav').checked, group: $('#n-group').value === '__new__' ? '' : $('#n-group').value };
  const it = S.editing;
  if (it) Object.assign(it, data, { updated: now });
  else S.items.push({ id: b64u(rnd(12)), ...data, created: now, updated: now });
  try { await persist(); closeEditor($('#nedit')); renderList(); updateBackupUI(); toast('Saved'); }
  catch (x) { toast('Save failed: ' + x.message, 5000); }
});
$('#n-del').addEventListener('click', async () => {
  const it = S.editing;
  if (!it || !(await confirmBox('Delete note?', `“${it.title}” will be permanently deleted.`, 'Delete'))) return;
  for (const k of Object.keys(it)) if (!['id', 'created'].includes(k)) delete it[k];
  Object.assign(it, { deleted: true, updated: Date.now() });
  await persist(); closeEditor($('#nedit')); renderList(); toast('Deleted');
});

/* ---------------- settings ---------------- */
$('#b-settings').addEventListener('click', () => { renderSettings(); show('settings'); });
$('#st-back').addEventListener('click', () => { renderList(); show('app'); });
function renderSettings() {
  const ks = wr('key', 'pwkey');
  $('#keys').replaceChildren(...ks.map(w => el('li', {},
    el('div', {}, el('b', {}, w.label), el('small', {}, `Added ${new Date(w.created).toLocaleDateString()}`)),
    el('span', { class: 'badge' }, w.type === 'pwkey' ? 'key + password' : 'key + PIN'),
    el('button', { class: 'btn danger ghost', onclick: () => removeKey(w) }, 'Remove'))));
  if (!ks.length) $('#keys').append(el('li', { class: 'muted' }, 'No keys registered yet.'));
  $('#st-addkey').disabled = !webauthnOK();
  $('#st-require').checked = !wr('pw').length;
  $('#st-autolock').value = String(prefs.autolock);
  updateBackupUI();
  $('#st-info').textContent = `${live().filter(i => !isNote(i)).length} entries · ${live().filter(isNote).length} notes · vault ${S.vault.vid.slice(0, 8)} · ${webauthnOK() ? 'security keys supported here' : 'security keys unavailable (needs HTTPS)'}`;
}
$('#st-autolock').addEventListener('change', e => { prefs.autolock = +e.target.value; savePrefs(); bumpIdle(); });

async function newPassword(title = 'Choose a master password') {
  for (;;) {
    const r = await ask(title, [
      { name: 'a', label: 'New master password', type: 'password', autocomplete: 'new-password', required: true },
      { name: 'b', label: 'Confirm', type: 'password', autocomplete: 'new-password', required: true }], { ok: 'Continue' });
    if (!r) return null;
    if (r.a !== r.b) { toast('Passwords do not match'); continue; }
    if (r.a.length < 10) { toast('Use at least 10 characters'); continue; }
    if (strength(r.a) < 45 && !(await confirmBox('Weak password', 'This password is easy to guess. Use it anyway?', 'Use anyway'))) continue;
    return r.a;
  }
}
/** Returns the current master password after proving it is correct (or sets one if none exists). */
async function verifiedPassword(reason) {
  const pws = wr('pw'), pks = wr('pwkey');
  if (!pws.length && !pks.length) {
    const p = await newPassword();
    if (p) S.vault.kdf = newKdf(); // no wrapper depends on the old salt
    return p;
  }
  const r = await ask('Confirm master password', [{ name: 'pw', label: 'Master password', type: 'password', autocomplete: 'current-password', required: true }], { text: reason, ok: 'Confirm' });
  if (!r) return null;
  busy(true, 'Checking…');
  try {
    const ikm = await pwIkm(r.pw);
    if (pws.length) { for (const w of pws) if (await tryWrapper(w, ikm)) return r.pw; }
    else {
      busy(false); toast('Tap one of your registered keys to confirm', 4000);
      const { cred, prf } = await keyPRF(pks);
      const w = pks.find(x => x.cred === cred);
      if (w && await tryWrapper(w, concat(ikm, prf))) return r.pw;
    }
  } finally { busy(false); }
  throw new Error('Wrong password.');
}

$('#st-addkey').addEventListener('click', async () => {
  const r = await ask('Add security key', [
    { name: 'label', label: 'Name', value: `Security key ${wr('key', 'pwkey').length + 1}`, required: true },
    { name: 'mode', label: 'Unlock with', type: 'select', options: [
      { value: 'key', label: 'Key + its PIN or fingerprint' },
      { value: 'pwkey', label: 'Key + PIN + master password (strongest)' }] }],
    { ok: 'Continue', text: 'You will be asked to set or enter the key’s PIN, then to tap the key twice.' });
  if (!r) return;
  try {
    const pw = r.mode === 'pwkey' ? await verifiedPassword('This key will require your master password as well.') : '';
    if (r.mode === 'pwkey' && !pw) return;
    toast('Insert your security key and touch it…', 5000);
    const cred = await registerKey(r.label);
    const tmp = { cred, prfSalt: b64(rnd(32)) };
    toast('Touch your key once more to finish…', 5000);
    const { prf } = await keyPRF([tmp]);
    busy(true, 'Saving…');
    const ikm = r.mode === 'key' ? prf : concat(await pwIkm(pw), prf);
    S.vault.wrappers.push(await makeWrapper(r.mode, ikm, { ...tmp, label: r.label }));
    touchWrappers(); await persist();
    busy(false); renderSettings();
    toast('Security key added. Export a new backup so your other devices get it.', 5000);
  } catch (x) { busy(false); toast(keyErr(x), 6000); }
});
async function removeKey(w) {
  if (!wr('pw').length && wr('key', 'pwkey').length === 1)
    return toast('This is your only way to unlock. Turn off “Require a security key” first.', 5000);
  if (!(await confirmBox('Remove key?', `“${w.label}” will no longer unlock this vault on this device. Copies of older backups still contain it.`, 'Remove'))) return;
  S.vault.wrappers = S.vault.wrappers.filter(x => x !== w);
  touchWrappers(); await persist(); renderSettings(); toast('Key removed');
}
$('#st-require').addEventListener('change', async e => {
  const on = e.target.checked;
  try {
    if (on) {
      if (!wr('key', 'pwkey').length) { e.target.checked = false; return toast('Add a security key first.', 4000); }
      if (wr('key', 'pwkey').length < 2 && !(await confirmBox('Only one key registered', 'If you lose it you will need your recovery code. Continue?', 'Continue'))) { e.target.checked = false; return; }
      S.vault.wrappers = S.vault.wrappers.filter(w => w.type !== 'pw');
      touchWrappers(); await persist(); toast('Password-only unlock disabled');
    } else {
      const pw = await verifiedPassword('Enter your master password to re-enable password unlock.');
      if (!pw) { e.target.checked = true; return; }
      busy(true, 'Saving…');
      S.vault.wrappers.push(await makeWrapper('pw', await pwIkm(pw)));
      touchWrappers(); await persist(); busy(false); toast('Password unlock enabled');
    }
  } catch (x) { busy(false); toast(keyErr(x), 5000); }
  renderSettings();
});
async function changePassword() {
  const p = await newPassword('New master password');
  if (!p) return;
  try {
    const kdf = newKdf();
    busy(true, 'Re-encrypting…');
    const ikm = await pwIkm(p, kdf);
    const next = S.vault.wrappers.filter(w => w.type !== 'pw' && w.type !== 'pwkey');
    if (wr('pw').length || !wr('key', 'pwkey').length) next.push(await makeWrapper('pw', ikm));
    for (const w of wr('pwkey')) { // keys that combine with the password must be re-bound
      busy(false); toast(`Touch “${w.label}” to re-bind it to the new password`, 5000);
      const { prf } = await keyPRF([w]);
      busy(true, 'Re-encrypting…');
      next.push(await makeWrapper('pwkey', concat(ikm, prf), { cred: w.cred, prfSalt: w.prfSalt, label: w.label }));
    }
    S.vault.kdf = kdf; S.vault.wrappers = next;
    touchWrappers(); await persist(); busy(false);
    toast('Master password changed. Export a fresh backup for your other devices.', 5000);
  } catch (x) { busy(false); toast('Not changed: ' + keyErr(x), 5000); }
  renderSettings();
}
$('#st-chpw').addEventListener('click', changePassword);
$('#st-rec').addEventListener('click', async () => {
  if (!(await confirmBox('New recovery code?', 'Your old recovery code will stop working on this device.', 'Generate', false))) return;
  const code = newRecoveryCode();
  S.vault.wrappers = S.vault.wrappers.filter(w => w.type !== 'rec');
  S.vault.wrappers.push(await makeRecovery(code));
  touchWrappers(); await persist();
  showRecovery(code, () => { renderSettings(); show('settings'); });
});
/* ---------------- backups: share, download, auto-backup to a synced folder, reminders ---------------- */
const DAY = 864e5, REMIND_AFTER = 3 * DAY;
const fsOK = 'showSaveFilePicker' in window;
let autoHandle = null, autoState = '', autoTimer = null, autoPending = null;
function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open('keyvault', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function kvGet(k) { const db = await idb(); return new Promise(res => { const q = db.transaction('kv').objectStore('kv').get(k); q.onsuccess = () => res(q.result); q.onerror = () => res(undefined); }); }
async function kvSet(k, v) { const db = await idb(); return new Promise(res => { const t = db.transaction('kv', 'readwrite'); const st = t.objectStore('kv'); v === undefined ? st.delete(k) : st.put(v, k); t.oncomplete = t.onerror = () => res(); }); }
function markBackedUp(ver) { prefs.lastBackup = Date.now(); prefs.backedUpVer = Math.max(prefs.backedUpVer || 0, ver || 0); savePrefs(); }
const needsBackup = () => S.vault && S.key && live().length > 0 && (S.vault.updated || 0) > (prefs.backedUpVer || 0) && Date.now() - (prefs.lastBackup || 0) > REMIND_AFTER;
function ago(t) { if (!t) return 'never'; const d = Math.floor((Date.now() - t) / DAY); return d < 1 ? 'today' : d === 1 ? 'yesterday' : `${d} days ago`; }

async function shareBackup() {
  const json = JSON.stringify(S.vault), ver = S.vault.updated, name = `keyvault-backup-${today()}`;
  // Some platforms (e.g. Chrome on Android) only share whitelisted types, so fall back to .txt; restore accepts both.
  const candidates = [new File([json], name + '.json', { type: 'application/json' }), new File([json], name + '.txt', { type: 'text/plain' })];
  const file = navigator.canShare && candidates.find(f => { try { return navigator.canShare({ files: [f] }); } catch { return false; } });
  if (!file) return downloadBackup();
  try {
    await navigator.share({ files: [file], title: 'KeyVault backup', text: 'Encrypted KeyVault backup' });
    markBackedUp(ver); updateBackupUI(); toast('Backup shared');
  } catch (e) { if (e.name !== 'AbortError') { toast('Sharing failed, so the backup was downloaded instead', 4000); downloadBackup(); } }
}
function downloadBackup() {
  download(`keyvault-backup-${today()}.json`, JSON.stringify(S.vault), 'application/json');
  markBackedUp(S.vault.updated); updateBackupUI(); toast('Encrypted backup downloaded');
}
$('#st-share').addEventListener('click', shareBackup);
$('#st-export').addEventListener('click', downloadBackup);
let bannerMode = '';
$('#banner-go').addEventListener('click', async () => {
  if (bannerMode === 'gconnect') return gConnectAndSync();
  if (bannerMode === 'gconflict') { renderSettings(); return show('settings'); }
  if (bannerMode === 'auto') { if (await autoPerm(true)) scheduleAuto(JSON.stringify(S.vault), S.vault.updated, 0); return; }
  shareBackup();
});

async function autoInit() { if (fsOK) autoHandle = (await kvGet('autoHandle').catch(() => null)) || null; }
async function autoPerm(ask) {
  if (!autoHandle) return false;
  const o = { mode: 'readwrite' };
  try {
    if ((await autoHandle.queryPermission(o)) === 'granted') return true;
    return ask && (await autoHandle.requestPermission(o)) === 'granted';
  } catch { return false; }
}
function scheduleAuto(json, ver, delay = 1200) {
  if (!autoHandle) return;
  autoPending = { json, ver };
  clearTimeout(autoTimer);
  autoTimer = setTimeout(autoWrite, delay);
}
async function autoWrite() {
  const job = autoPending; if (!job || !autoHandle) return;
  try {
    if (!(await autoPerm(false))) { autoState = 'needs-permission'; return updateBackupUI(); }
    const w = await autoHandle.createWritable();
    await w.write(job.json); await w.close();
    autoPending = null; autoState = 'ok'; markBackedUp(job.ver);
  } catch (e) { autoState = 'error: ' + e.message; }
  updateBackupUI();
}
$('#st-auto').addEventListener('click', async () => {
  try {
    const h = await window.showSaveFilePicker({ suggestedName: 'keyvault-backup.json', types: [{ description: 'KeyVault backup', accept: { 'application/json': ['.json'] } }] });
    autoHandle = h; await kvSet('autoHandle', h);
    scheduleAuto(JSON.stringify(S.vault), S.vault.updated, 0);
    toast(`Auto-backup on: ${h.name}`, 4000);
  } catch (e) { if (e.name !== 'AbortError') toast('Could not set up auto-backup: ' + e.message, 5000); }
});
$('#st-auto-off').addEventListener('click', async () => {
  autoHandle = null; autoState = ''; await kvSet('autoHandle', undefined); updateBackupUI(); toast('Auto-backup turned off');
});
function updateBackupUI() {
  const b = $('#banner');
  updateSyncUI();
  bannerMode = '';
  if (S.key && prefs.gdrive && GCID && G.err === 'conflict') {
    bannerMode = 'gconflict'; b.hidden = false; $('#banner-t').textContent = 'Google Drive holds a different vault, so sync is stopped.'; $('#banner-go').textContent = 'Resolve';
  } else if (S.key && prefs.gdrive && GCID && !gValid()) {
    bannerMode = 'gconnect'; b.hidden = false; $('#banner-t').textContent = 'Google Drive sync is paused. Tap to reconnect.'; $('#banner-go').textContent = 'Sync';
  } else if (S.key && autoHandle && autoState === 'needs-permission') {
    bannerMode = 'auto'; b.hidden = false; $('#banner-t').textContent = `Auto-backup to “${autoHandle.name}” needs your permission again.`; $('#banner-go').textContent = 'Allow';
  } else if (needsBackup()) {
    b.hidden = false; $('#banner-t').textContent = `You have changes that aren't backed up yet (last backup on this device: ${ago(prefs.lastBackup)}).`; $('#banner-go').textContent = 'Back up now';
  } else b.hidden = true;
  if (!S.vault) return;
  $('#st-last').textContent = `Last backup from this device: ${prefs.lastBackup ? new Date(prefs.lastBackup).toLocaleString() : 'never'}`;
  $('#gs-box').hidden = !GCID;
  const gt = $('#gs-t');
  if (prefs.gsaveAt) gt.replaceChildren(`Last saved to Google Drive: ${new Date(prefs.gsaveAt).toLocaleString()} · `,
    el('a', { href: 'https://drive.google.com/drive/folders/' + encodeURIComponent(prefs.gsaveFolder || ''), target: '_blank', rel: 'noopener noreferrer' }, `Open “${GS_FOLDER}” folder`));
  $('#st-auto-box').hidden = !fsOK;
  $('#st-auto').textContent = autoHandle ? 'Change backup file' : 'Choose backup file';
  $('#st-auto-off').hidden = !autoHandle;
  $('#st-auto-t').textContent = !autoHandle ? 'Off' : autoState === 'ok' ? `On: saving to “${autoHandle.name}” (last saved ${new Date(prefs.lastBackup).toLocaleTimeString()})`
    : autoState === 'needs-permission' ? `On, but paused: tap “Allow” in the banner to resume saving to “${autoHandle.name}”` : autoState.startsWith('error') ? `Problem: ${autoState.slice(7)}` : `On: saving to “${autoHandle.name}”`;
}
$('#st-csv').addEventListener('click', async () => {
  if (!(await confirmBox('Export unencrypted?', 'The CSV file will contain ALL your passwords in plain text. Anyone with the file can read them. Delete it as soon as you are done.', 'Export'))) return;
  const q = s => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const rows = [['name', 'url', 'username', 'password', 'note', 'folder', 'other_urls', 'ip'], ...live().filter(i => !isNote(i)).flatMap(i => itemLogins(i).filter((l, n) => n === 0 || l.user || l.pass).map(l => [l.label ? `${i.title} (${l.label})` : i.title, itemUrls(i)[0] || '', l.user, loginPass(i, l), i.notes, i.group || '', itemUrls(i).slice(1).join(' '), l.ip || itemIp(i)]))];
  download(`keyvault-export-${today()}.csv`, rows.map(r => r.map(q).join(',')).join('\r\n'), 'text/csv');
});
$('#st-erase').addEventListener('click', async () => {
  const r = await ask('Erase vault?', [{ name: 'c', label: 'Type ERASE to confirm' }], { danger: true, ok: 'Erase', text: 'This deletes the vault from this device. Make sure you have a backup or another device.' });
  if (r?.c !== 'ERASE') return;
  localStorage.removeItem(STORE); S.vault = null; lock(); toast('Vault erased');
});

/* ---------------- import / restore / sync ---------------- */
let fileMode = 'import';
$('#st-import').addEventListener('click', () => { fileMode = 'import'; $('#file').click(); });
$('#s-restore').addEventListener('click', () => { fileMode = 'restore'; $('#file').click(); });
$('#l-restore').addEventListener('click', () => { fileMode = 'restore'; $('#file').click(); });
$('#file').addEventListener('change', async e => {
  const f = e.target.files[0]; e.target.value = '';
  if (!f) return;
  try {
    if (/\.(csv|tsv|xlsx|xlsm|xls)$/i.test(f.name) || f.type === 'text/csv') {
      if (fileMode === 'restore' || !S.key) return toast('Create or unlock a vault first, then use Settings › Import from Excel / notes.', 5000);
      return window.kvImportFile(f);
    }
    const text = await f.text();
    const v = JSON.parse(text);
    if (v.format !== 'keyvault' || !Array.isArray(v.wrappers) || !v.vid) throw new Error('Not a KeyVault backup file.');
    if (fileMode === 'restore') {
      if (S.vault && !(await confirmBox('Replace vault on this device?', 'The vault currently on this device will be replaced by the backup.', 'Replace'))) return;
      writeVault(v); S.vault = v; lock(); toast('Backup restored. Unlock it with its password, key or recovery code.', 5000);
      navigator.storage?.persist?.().catch(() => {});
      return;
    }
    await importBackup(v);
  } catch (x) { busy(false); toast('Import failed: ' + keyErr(x), 6000); }
});
/** Group list: the most recently edited list wins (so renames/deletes sync); groups used by entries always show. */
function mergeGroups(groups, gupd, union = false) {
  if (!Array.isArray(groups)) return false;
  const before = JSON.stringify(S.groups);
  if (union) { for (const g of groups) if (!hasGroup(g)) S.groups.push(g); }
  else if ((gupd || 0) > (S.gupd || 0)) { S.groups = [...groups]; S.gupd = gupd; }
  return JSON.stringify(S.groups) !== before;
}
function merge(incoming) {
  const map = new Map(S.items.map(i => [i.id, i]));
  let added = 0, updated = 0;
  for (const it of incoming) {
    const cur = map.get(it.id);
    if (!cur) { map.set(it.id, it); if (!it.deleted) added++; }
    else if ((it.updated || 0) > (cur.updated || 0)) { map.set(it.id, it); updated++; }
  }
  S.items = [...map.values()];
  return { added, updated };
}
/** Decrypt a copy of this same vault (from a backup or Google Drive) and adopt its unlock settings if they are newer and authentic. */
async function openSameVault(v) {
  const p = JSON.parse(dec.decode(await unseal(S.key, v.data, dAad(v))));
  const ids = v.wrappers.map(w => w.id).sort();
  const authentic = p.meta && p.meta.wupd === v.wupd && p.meta.kdfSalt === v.kdf.salt && JSON.stringify(p.meta.wids) === JSON.stringify(ids);
  let wrappersChanged = false;
  if (authentic && (v.wupd || 0) > (S.vault.wupd || 0)) { S.vault.wrappers = v.wrappers; S.vault.kdf = v.kdf; S.vault.wupd = v.wupd; wrappersChanged = true; }
  const groupsChanged = mergeGroups(p.groups, p.gupd);
  return { items: p.items, wrappersChanged: wrappersChanged || groupsChanged };
}
async function importBackup(v, opts = {}) {
  let items, sameVault = v.vid === S.vault.vid;
  if (sameVault) {
    items = (await openSameVault(v)).items;
  } else {
    const r = await ask('Different vault', [{ name: 's', label: 'Its master password or recovery code', type: 'password' }], { ok: 'Unlock & merge', text: 'This backup belongs to another vault. Enter its master password or recovery code to merge its entries into this vault.' });
    if (!r?.s) return;
    busy(true, 'Decrypting…');
    let dk = null;
    const pik = await pbkdf2(r.s.normalize('NFKC'), unb64(v.kdf.salt), v.kdf.iter);
    for (const w of v.wrappers.filter(w => w.type === 'pw')) dk ||= await tryWrapper(w, pik);
    for (const w of v.wrappers.filter(w => w.type === 'rec')) if (!dk) dk = await tryWrapper(w, await pbkdf2(normCode(r.s), unb64(w.rsalt), w.riter));
    if (!dk) { busy(false); return toast('Could not decrypt that backup.', 4000); }
    const k = await crypto.subtle.importKey('raw', dk, 'AES-GCM', false, ['decrypt']);
    const op = JSON.parse(dec.decode(await unseal(k, v.data, dAad(v))));
    items = op.items; if (mergeGroups(op.groups, op.gupd, true)) S.gupd = Date.now();
    dk.fill(0);
  }
  const { added, updated } = merge(items);
  await persist(opts); busy(false); renderSettings();
  toast(`Merged: ${added} new, ${updated} updated`, 4000);
}

/* ---------------- Google Drive sync ----------------
 * Uses OAuth 2.0 (token flow) with the narrow `drive.appdata` scope: the app can only see its own hidden
 * folder in your Drive, never your other files. Only the encrypted vault is uploaded. No tokens are stored on disk.
 */
const GCID = (window.KV_CONFIG && window.KV_CONFIG.googleClientId) || '';
const GAPI = 'https://www.googleapis.com';
// drive.appdata: the hidden sync folder. drive.file: only files this app creates (the visible "KeyVault backups" copies).
const G_SCOPES = 'https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file';
const G = { token: null, scope: '', exp: 0, fileId: null, busy: false, again: false, timer: null, last: 0, err: '' };
const iosStandalone = navigator.standalone === true;
const REDIRECT = location.origin + location.pathname.replace(/index\.html$/, '');
const gValid = () => !!G.token && Date.now() < G.exp;
let oauthPopupReturn = false;
(function oauthReturn() {
  if (!/[#&]state=/.test(location.hash)) return;
  const h = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, '', location.pathname + location.search);
  const msg = { state: h.get('state') || '', token: h.get('access_token'), scope: h.get('scope') || '', exp: Date.now() + ((+h.get('expires_in') || 3600) - 60) * 1000, error: h.get('error') };
  if (msg.state.startsWith('p.')) { // we are the sign-in popup: hand the token to the app window and close
    oauthPopupReturn = true;
    try { const bc = new BroadcastChannel('kv-oauth'); bc.postMessage(msg); bc.close(); } catch {}
    setTimeout(() => window.close(), 400);
    return;
  }
  let st = null; try { st = sessionStorage.getItem('kv-oauth-state'); sessionStorage.removeItem('kv-oauth-state'); } catch {}
  if (st && st === msg.state && msg.token) { G.token = msg.token; G.scope = msg.scope; G.exp = msg.exp; }
})();
function gAuthUrl(state) {
  return 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: GCID, redirect_uri: REDIRECT, response_type: 'token', state,
    scope: G_SCOPES, include_granted_scopes: 'true' });
}
/** Must be called from a tap/click. Resolves once a token is available. */
function gConnect() {
  if (!GCID) return Promise.reject(new Error('Google Drive sync is not configured.'));
  if (iosStandalone) { // iOS home-screen apps can't use pop-ups: do a full-page round trip (you'll unlock again after)
    const st = 'r.' + b64u(rnd(16));
    try { sessionStorage.setItem('kv-oauth-state', st); } catch {}
    location.href = gAuthUrl(st);
    return new Promise(() => {});
  }
  const st = 'p.' + b64u(rnd(16));
  const w = window.open(gAuthUrl(st), 'kv-oauth', 'popup,width=480,height=640');
  if (!w) return Promise.reject(new Error('popup-blocked'));
  return new Promise((res, rej) => {
    const bc = new BroadcastChannel('kv-oauth');
    const done = (f, v) => { clearTimeout(t); clearInterval(poll); bc.close(); f(v); };
    const t = setTimeout(() => done(rej, new Error('Sign-in timed out.')), 300000);
    const poll = setInterval(() => { try { if (w.closed && !gValid()) setTimeout(() => !gValid() && done(rej, new Error('Sign-in window closed.')), 1500); } catch {} }, 1000);
    bc.onmessage = e => {
      const m = e.data || {};
      if (m.state !== st) return;
      if (m.error || !m.token) return done(rej, new Error(m.error === 'access_denied' ? 'Access was not granted.' : 'Sign-in failed: ' + (m.error || 'no token')));
      G.token = m.token; G.scope = m.scope || ''; G.exp = m.exp; done(res);
    };
  });
}
function gErr(e) {
  if (e?.message === 'popup-blocked') return 'Pop-up blocked. Allow pop-ups for this site, or tap Sync again.';
  return e?.message || String(e);
}
async function gFetch(url, opt = {}) {
  const r = await fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + G.token } });
  if (r.status === 401) { G.token = null; throw new Error('auth'); }
  if (!r.ok) throw new Error(`Google Drive error ${r.status}`);
  return r;
}
async function gFind() {
  if (G.fileId) return G.fileId;
  const q = encodeURIComponent("name='keyvault.json' and trashed=false");
  const j = await (await gFetch(`${GAPI}/drive/v3/files?spaces=appDataFolder&q=${q}&orderBy=modifiedTime%20desc&fields=files(id)`)).json();
  return (G.fileId = j.files?.[0]?.id || null);
}
const gDownload = async id => (await gFetch(`${GAPI}/drive/v3/files/${id}?alt=media`)).json();
async function gUpload(json, id) {
  if (id) { await gFetch(`${GAPI}/upload/drive/v3/files/${id}?uploadType=media`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: json }); return id; }
  const fd = new FormData();
  fd.append('metadata', new Blob([JSON.stringify({ name: 'keyvault.json', parents: ['appDataFolder'] })], { type: 'application/json' }));
  fd.append('file', new Blob([json], { type: 'application/json' }));
  return (G.fileId = (await (await gFetch(`${GAPI}/upload/drive/v3/files?uploadType=multipart&fields=id`, { method: 'POST', body: fd })).json()).id);
}
function scheduleGSync() {
  if (!prefs.gdrive || !gValid()) return updateBackupUI();
  clearTimeout(G.timer);
  G.timer = setTimeout(() => { G.timer = null; gSync(true); }, 1500);
}
/** Pull from Drive, merge (newest edit wins), push the result. */
async function gSync(quiet) {
  if (!S.key || !prefs.gdrive) return;
  if (!gValid()) return updateBackupUI();
  if (G.busy) { G.again = true; return; }
  G.busy = true; if (G.err !== 'conflict') G.err = ''; updateSyncUI();
  try {
    const id = await gFind();
    let note = '';
    if (id) {
      const remote = await gDownload(id);
      if (remote.format !== 'keyvault' || remote.vid !== S.vault.vid) { G.remote = remote; throw new Error('conflict'); }
      if (remote.updated !== S.vault.updated) {
        const { items, wrappersChanged } = await openSameVault(remote);
        const { added, updated } = merge(items);
        if (added || updated || wrappersChanged) { await persist({ noSync: true }); renderList(); note = `Synced: ${added} new, ${updated} updated`; }
      }
      if (remote.updated !== S.vault.updated) await gUpload(JSON.stringify(S.vault), id);
    } else await gUpload(JSON.stringify(S.vault), null);
    G.err = ''; G.remote = null; G.last = Date.now(); markBackedUp(S.vault.updated);
    if (note || !quiet) toast(note || 'Synced with Google Drive');
  } catch (e) {
    G.err = e.message === 'auth' ? '' : e.message;
    if (!quiet && G.err && G.err !== 'conflict') toast(gErr(e), 5000);
  }
  G.busy = false;
  updateBackupUI(); if ($('#settings').hidden === false) renderSettings();
  if (G.again) { G.again = false; gSync(true); }
}
/* ---- "Save to Google Drive": a visible, dated copy in My Drive › KeyVault backups ---- */
const GS_FOLDER = 'KeyVault backups';
const gCanFile = () => gValid() && /auth\/drive\.file\b/.test(G.scope);
const gq = s => s.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
async function gSaveCopy() {
  const json = JSON.stringify(S.vault), ver = S.vault.updated, name = `keyvault-backup-${today()}.json`;
  const list = async q => (await (await gFetch(`${GAPI}/drive/v3/files?spaces=drive&q=${encodeURIComponent(q)}&orderBy=createdTime&fields=files(id)`)).json()).files || [];
  let folder = (await list(`name='${GS_FOLDER}' and mimeType='application/vnd.google-apps.folder' and trashed=false`))[0]?.id;
  if (!folder) folder = (await (await gFetch(`${GAPI}/drive/v3/files?fields=id`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: GS_FOLDER, mimeType: 'application/vnd.google-apps.folder', description: 'Encrypted KeyVault backups. Restore one with “Restore backup” in the app.' }) })).json()).id;
  const same = (await list(`name='${gq(name)}' and '${gq(folder)}' in parents and trashed=false`))[0]?.id;   // one file per day: today's copy is replaced
  if (same) await gFetch(`${GAPI}/upload/drive/v3/files/${same}?uploadType=media`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: json });
  else {
    const fd = new FormData();
    fd.append('metadata', new Blob([JSON.stringify({ name, parents: [folder], mimeType: 'application/json' })], { type: 'application/json' }));
    fd.append('file', new Blob([json], { type: 'application/json' }));
    await gFetch(`${GAPI}/upload/drive/v3/files?uploadType=multipart&fields=id`, { method: 'POST', body: fd });
  }
  prefs.gsaveAt = Date.now(); prefs.gsaveFolder = folder; savePrefs();
  markBackedUp(ver); updateBackupUI();
  toast(`Saved to Google Drive › ${GS_FOLDER} › ${name}`, 4000);
}
$('#st-gsave').addEventListener('click', () => {
  // the Google sign-in pop-up must open straight from the tap, so connect first (no await before it)
  const ready = gCanFile() ? Promise.resolve() : gConnect();
  const btn = $('#st-gsave');
  ready.then(() => {
    if (!gCanFile()) throw new Error('nofile');
    btn.disabled = true; busy(true, 'Saving to Google Drive…');
    return gSaveCopy();
  }).catch(e => {
    if (e.message === 'nofile' || /error 403/.test(e.message)) { G.scope = ''; toast('Google did not allow access to the backup folder. Tap again and tick every box Google shows.', 6000); }
    else if (e.message === 'auth') toast('Google sign-in expired. Tap Save to Google Drive again.', 5000);
    else toast(gErr(e), 5000);
  }).finally(() => { btn.disabled = false; busy(false); });
});
async function gConnectAndSync() {
  try { if (!gValid()) await gConnect(); await gSync(false); } catch (e) { toast(gErr(e), 5000); updateBackupUI(); }
}
function updateSyncUI() {
  const b = $('#b-sync');
  b.hidden = !(prefs.gdrive && GCID);
  b.classList.toggle('spin', G.busy);
  b.dataset.state = G.err ? 'err' : gValid() ? 'ok' : 'off';
  b.title = G.busy ? 'Syncing…' : G.err ? 'Sync problem' : gValid() ? `Synced${G.last ? ' at ' + new Date(G.last).toLocaleTimeString() : ''}. Tap to sync now.` : 'Tap to sync with Google Drive';
  if (!S.vault) return;
  $('#gd-card').hidden = false;
  const conf = !!GCID;
  $('#gd-on').hidden = !!prefs.gdrive; $('#gd-on').disabled = !conf;
  $('#gd-now').hidden = $('#gd-off').hidden = !prefs.gdrive;
  $('#gd-conflict').hidden = G.err !== 'conflict';
  $('#gd-status').textContent = !conf ? 'Not set up yet: a Google Client ID needs to be added to config.js (see the README).'
    : !prefs.gdrive ? 'Off.'
    : G.busy ? 'Syncing…'
    : G.err === 'conflict' ? 'Google Drive contains a DIFFERENT vault (for example, one created separately on another device). Choose how to resolve this below.'
    : G.err ? 'Problem: ' + G.err
    : gValid() ? `On. Last synced ${G.last ? new Date(G.last).toLocaleTimeString() : 'not yet this session'}.`
    : 'On, but paused until you reconnect (Google sign-in lasts about 1 hour per session).';
}
$('#b-sync').addEventListener('click', gConnectAndSync);
$('#gd-on').addEventListener('click', async () => {
  prefs.gdrive = true; savePrefs();
  try { if (!gValid()) await gConnect(); await gSync(false); }
  catch (e) { toast(gErr(e), 5000); }
  renderSettings();
});
$('#gd-now').addEventListener('click', gConnectAndSync);
$('#gd-off').addEventListener('click', async () => {
  if (!(await confirmBox('Turn off Google Drive sync?', 'This device will stop syncing. The encrypted copy already in Google Drive is kept.', 'Turn off', false))) return;
  prefs.gdrive = false; savePrefs(); G.token = null; G.err = ''; G.fileId = null; renderSettings(); updateBackupUI();
});
$('#gd-merge').addEventListener('click', async () => {
  if (!G.remote) return;
  try { await importBackup(G.remote, { noSync: true }); await gUpload(JSON.stringify(S.vault), await gFind()); G.err = ''; G.remote = null; G.last = Date.now(); markBackedUp(S.vault.updated); toast('Merged. Google Drive now holds this vault.', 4000); }
  catch (e) { toast(gErr(e), 5000); }
  updateBackupUI(); renderSettings();
});
$('#gd-overwrite').addEventListener('click', async () => {
  if (!(await confirmBox('Replace the Google Drive copy?', 'The vault currently in Google Drive will be overwritten by the one on this device. Entries that only exist in the Drive vault will be lost.', 'Replace'))) return;
  try { if (!gValid()) await gConnect(); await gUpload(JSON.stringify(S.vault), await gFind()); G.err = ''; G.remote = null; G.last = Date.now(); markBackedUp(S.vault.updated); toast('Google Drive now holds this vault'); }
  catch (e) { toast(gErr(e), 5000); }
  updateBackupUI(); renderSettings();
});
$('#s-gdrive').addEventListener('click', async () => {
  try {
    if (!gValid()) await gConnect();
    busy(true, 'Downloading from Google Drive…');
    const id = await gFind();
    if (!id) { busy(false); return toast('No KeyVault found in this Google account.', 5000); }
    const v = await gDownload(id);
    if (v.format !== 'keyvault' || !v.vid) throw new Error('The file in Google Drive is not a KeyVault vault.');
    writeVault(v); S.vault = v; prefs.gdrive = true; savePrefs(); busy(false);
    navigator.storage?.persist?.().catch(() => {});
    lock(); toast('Vault restored from Google Drive. Unlock it to continue.', 5000);
  } catch (e) { busy(false); toast(gErr(e), 5000); }
});

/* ---------------- boot ---------------- */
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
S.vault = loadVault();
autoInit().catch(() => {});
$('#s-gdrive').hidden = !GCID;
if (oauthPopupReturn) { $('#loading p').textContent = 'Connected to Google Drive. You can close this window.'; show('loading'); }
else if (S.vault) showLock(); else show('setup');
window.__kvBooted?.();
try { sessionStorage.removeItem('kv-repair'); } catch {}
if (/[?&]fresh=/.test(location.search)) history.replaceState(null, '', location.pathname + location.hash);
