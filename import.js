'use strict';
/* ---------------- bulk import: Excel (.xlsx), CSV, pasted cells, free-form notes ----------------
 * Everything is read in the browser. Nothing is uploaded. The plain-text rows only live in memory
 * while this page is open and are wiped on import, on leaving the page and on lock.
 */
(function () {
  const IM = { sheets: [], rows: [], head: false, map: [], kind: '' };
  const FIELDS = [
    ['', 'Skip this column'], ['title', 'Name'], ['user', 'Username / email / ID'], ['pass', 'Password'],
    ['url', 'Website'], ['ip', 'IP address'], ['id', 'Another ID (column name becomes the ID name)'],
    ['notes', 'Notes'], ['group', 'Group'], ['sub', 'Subgroup'],
  ];
  const SYN = {
    title: ['name', 'title', 'account', 'account name', 'site', 'service', 'app', 'application', 'system', 'description', 'entry', 'item', 'computer', 'pc', 'device', 'server', 'server name', 'hostname', 'host name', 'branch', 'customer', 'client', 'company'],
    user: ['username', 'user name', 'user', 'login', 'login name', 'login id', 'login_username', 'userid', 'user id', 'email', 'e-mail', 'email address', 'id', 'account id', 'staff id', 'user/email', 'username/email'],
    pass: ['password', 'pass', 'pw', 'pwd', 'passwd', 'passcode', 'pin', 'login_password', 'password 1', 'kata laluan', 'katalaluan'],
    url: ['url', 'website', 'web', 'link', 'site url', 'web site', 'login_uri', 'uri', 'urls', 'address', 'web address', 'portal'],
    ip: ['ip', 'ip address', 'ip addr', 'ipaddress', 'ipv4', 'server ip', 'host ip'],
    notes: ['note', 'notes', 'remark', 'remarks', 'comment', 'comments', 'extra', 'info', 'details', 'catatan'],
    group: ['group', 'folder', 'category', 'type', 'grouping', 'department', 'dept'],
    skip: ['no', 'no.', '#', 'bil', 'bil.', 's/n', 'sn', 'num', 'number', 'index', 'seq', 'item no', 'row', 'favorite', 'fields', 'reminder', 'login totp', 'totp', 'reprompt', 'guid', 'httprealm', 'formactionorigin', 'timecreated', 'timelastused', 'timepasswordchanged', 'login fido2credentials'],
    sub: ['subgroup', 'sub group', 'subfolder', 'sub folder', 'subcategory', 'sub category'],
  };
  const REMOTE = /anydesk|teamviewer|ultraviewer|rustdesk|splashtop|vnc|rdp|remote|chrome remote|parsec|zoho|logmein|anyviewer/i;
  const norm = s => String(s || '').trim().toLowerCase().replace(/[_:]+/g, ' ').replace(/\s+/g, ' ');
  const isUrl = v => /^(https?:\/\/|www\.)\S+$/i.test(v) || /^[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|my|io|co|gov|edu|app|dev|biz|info)(\/\S*)?$/i.test(v);
  const isIp = v => /^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(v);
  const isEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);

  /* ---------- .xlsx reader (zip + XML, no libraries) ---------- */
  async function unzip(buf) {
    const dv = new DataView(buf), u8 = new Uint8Array(buf), out = {};
    let e = -1;
    for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { e = i; break; }
    if (e < 0) throw new Error('This file is not a valid .xlsx workbook.');
    let p = dv.getUint32(e + 16, true);
    const n = dv.getUint16(e + 10, true), td = new TextDecoder();
    for (let k = 0; k < n; k++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true);
      const nl = dv.getUint16(p + 28, true), xl = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), lo = dv.getUint32(p + 42, true);
      const name = td.decode(u8.subarray(p + 46, p + 46 + nl));
      p += 46 + nl + xl + cl;
      if (!/^(xl\/(workbook\.xml|sharedStrings\.xml|_rels\/workbook\.xml\.rels|worksheets\/[^/]+\.xml))$/.test(name)) continue;
      const start = lo + 30 + dv.getUint16(lo + 26, true) + dv.getUint16(lo + 28, true);
      const data = u8.subarray(start, start + csize);
      if (method === 0) out[name] = td.decode(data);
      else if (method === 8) out[name] = await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).text();
    }
    return out;
  }
  const xml = s => new DOMParser().parseFromString(s, 'application/xml');
  const kids = (node, name) => [...node.getElementsByTagName(name)];
  const colIdx = ref => { let n = 0; for (const c of ref.replace(/\d+/g, '')) n = n * 26 + c.charCodeAt(0) - 64; return n - 1; };
  async function readXlsx(buf) {
    if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot read Excel files. Save the sheet as CSV, or copy the cells and paste them.');
    const z = await unzip(buf);
    if (!z['xl/workbook.xml']) throw new Error('This file is not an Excel workbook.');
    const shared = z['xl/sharedStrings.xml'] ? kids(xml(z['xl/sharedStrings.xml']), 'si').map(si => kids(si, 't').filter(t => t.parentNode.nodeName !== 'rPh').map(t => t.textContent).join('')) : [];
    const rels = {};
    if (z['xl/_rels/workbook.xml.rels']) for (const r of kids(xml(z['xl/_rels/workbook.xml.rels']), 'Relationship')) rels[r.getAttribute('Id')] = r.getAttribute('Target');
    const sheets = [];
    kids(xml(z['xl/workbook.xml']), 'sheet').forEach((sh, n) => {
      const rid = sh.getAttribute('r:id') || [...sh.attributes].find(a => a.localName === 'id')?.value;
      let t = (rels[rid] || `worksheets/sheet${n + 1}.xml`).replace(/^\/?xl\//, '').replace(/^\//, '');
      const doc = z['xl/' + t];
      if (!doc || sh.getAttribute('state') === 'hidden' || sh.getAttribute('state') === 'veryHidden') return;
      const rows = [];
      for (const r of kids(xml(doc), 'row')) {
        const row = [];
        for (const c of kids(r, 'c')) {
          const ty = c.getAttribute('t'), v = kids(c, 'v')[0]?.textContent ?? '';
          const val = ty === 's' ? shared[+v] ?? '' : ty === 'inlineStr' ? kids(c, 't').map(x => x.textContent).join('') : ty === 'b' ? (v === '1' ? 'TRUE' : 'FALSE') : v;
          const at = c.getAttribute('r') ? colIdx(c.getAttribute('r')) : row.length;
          row[at] = val;
        }
        rows[(+r.getAttribute('r') || rows.length + 1) - 1] = Array.from(row, x => x ?? '');
      }
      const clean = Array.from(rows, r => r || []).filter(r => r.some(x => String(x).trim()));
      if (clean.length) sheets.push({ name: sh.getAttribute('name') || `Sheet ${n + 1}`, rows: clean });
    });
    if (!sheets.length) throw new Error('The workbook has no filled-in cells.');
    return sheets;
  }

  /* ---------- text: pasted cells, CSV, or free-form notes ---------- */
  function splitDelim(t, d) {
    if (d === ',' || d === ';' || d === '\t') {     // CSV-style quoting
      const rows = []; let row = [], f = '', q = false, line = 0, start = 0;
      const end = () => { row.push(f); row.src = [start, line]; rows.push(row); row = []; f = ''; };
      for (let i = 0; i < t.length; i++) {
        const c = t[i];
        if (c === '\r' && t[i + 1] === '\n') continue;
        if (q) { if (c === '"') { if (t[i + 1] === '"') { f += '"'; i++; } else q = false; } else { f += c; if (c === '\n' || c === '\r') line++; } }
        else if (c === '"' && !f.trim()) q = true;
        else if (c === d) { row.push(f); f = ''; }
        else if (c === '\n' || c === '\r') { end(); line++; start = line; }
        else f += c;
      }
      if (f || row.length) end();
      return rows.map(r => Object.assign(r.map(x => x.trim()), { src: r.src })).filter(r => r.some(Boolean));
    }
    return t.split(/\r?\n/).map((l, n) => Object.assign(l.split(d).map(x => x.trim()), { src: [n, n] })).filter(r => r.some(Boolean));
  }
  /** Pick the separator that splits most lines into the same number (≥2) of parts. */
  function guessDelim(t) {
    const lines = t.split(/\r?\n/).filter(l => l.trim());
    if (!lines.length) return null;
    let best = null;
    for (const d of ['\t', '|', ';', ',', ' / ', ' - ', ' : ']) {
      const counts = lines.map(l => l.split(d).length);
      const mode = [...counts].sort((a, b) => counts.filter(x => x === b).length - counts.filter(x => x === a).length)[0];
      const share = counts.filter(x => x === mode).length / lines.length;
      if (mode >= 2 && share >= 0.6 && (!best || share > best.share + 0.05 || (share >= best.share - 0.05 && mode > best.mode && d !== ' - '))) best = { d, mode, share };
    }
    return best?.d || null;
  }
  const KEYS = Object.entries(SYN).flatMap(([f, ws]) => ws.map(w => [w, f])).sort((a, b) => b[0].length - a[0].length);
  const keyOf = k => { const n = norm(k); return KEYS.find(([w]) => n === w)?.[1] || (REMOTE.test(n) ? 'id' : null); };
  const KV = /^\s*([A-Za-z][\w ./()-]{0,30}?)\s*(?::|=|-\s)\s*(.*)$/;
  /** Notes such as "Gmail\nuser: me\npassword: x" (blocks), turned into rows with a header. */
  function parseNotes(t) {
    const lines = t.split(/\r?\n/), recs = [];
    let cur = null;
    const flush = () => { if (cur && (cur.user || cur.pass || cur.ids.length || cur.url || cur.ip)) recs.push(cur); cur = null; };
    const fresh = () => (cur = { title: '', user: '', pass: '', url: '', ip: '', notes: [], group: '', ids: [], src: [ln, ln] });
    let ln = -1;
    for (const raw of lines) {
      ln++;
      const l = raw.trim();
      if (!l) { flush(); continue; }
      if (cur) cur.src[1] = ln;
      const m = l.match(KV); let f = m && keyOf(m[1]); if (f === 'skip') f = 'notes';
      if (f) {
        const v = m[2].trim();
        if (!cur) fresh();
        if (f === 'id') cur.ids.push([m[1].trim(), v]);
        else if (f === 'notes') cur.notes.push(v);
        else if (f === 'user' && cur.user) cur.ids.push([m[1].trim(), v]);
        else if (cur[f] && f !== 'title') { const t0 = cur.title; flush(); fresh(); cur.title = t0; cur[f] = v; }
        else if (f === 'sub') cur.group = cur.group ? cur.group + '/' + v : v;
        else cur[f] = v;
      } else {
        if (cur && !cur.user && !cur.pass && !cur.ids.length && !cur.url) { if (cur.title) cur.notes.push(l); else cur.title = l; continue; }
        if (cur && cur.title) flush();
        if (!cur) fresh();
        if (!cur.title && !(cur.user || cur.pass)) cur.title = l.replace(/[:\-–]+$/, '').trim(); else cur.notes.push(l);
      }
    }
    flush();
    if (!recs.length) return null;
    const idNames = [...new Set(recs.flatMap(r => r.ids.map(i => i[0])))];
    const head = ['Name', 'Username', 'Password', 'Website', 'IP address', 'Group', 'Notes', ...idNames];
    const rows = recs.map(r => Object.assign([r.title, r.user, r.pass, r.url, r.ip, r.group, r.notes.join('\n'), ...idNames.map(n => r.ids.find(i => i[0] === n)?.[1] || '')], { src: r.src }));
    IM.notesMap = ['title', 'user', 'pass', 'url', 'ip', 'group', 'notes', ...idNames.map(() => 'id')];
    return [head, ...rows];
  }
  function readText(t, fileName = '') {
    t = t.replace(/^﻿/, '');
    const lines = t.split(/\r?\n/).filter(l => l.trim());
    if (!lines.length) throw new Error('Nothing to import.');
    IM.notesMap = null;
    const kvShare = lines.filter(l => { const m = l.match(KV); return m && keyOf(m[1]); }).length / lines.length;
    const csv = /\.(csv|tsv)$/i.test(fileName);
    if (!csv && kvShare >= 0.25) { const r = parseNotes(t); if (r) return { rows: r, kind: 'notes' }; }
    const d = csv ? (/\.tsv$/i.test(fileName) ? '\t' : guessDelim(t) || ',') : guessDelim(t);
    if (d) return { rows: splitDelim(t, d), kind: d === '\t' ? 'cells' : 'table' };
    // one value per line: name / username / password, entries separated by blank lines (or every N lines)
    const blocks = t.split(/\r?\n[ \t]*\r?\n/).filter(b => b.trim());
    if (blocks.length >= 2 && blocks.filter(b => b.trim().split(/\r?\n/).length >= 2).length / blocks.length >= 0.6) return { sheets: lineSheets(t, 'blank'), kind: 'lines', split: 'blank' };
    if (lines.length >= 2 && blocks.length === 1) { const n = lines.length % 3 === 0 ? 3 : lines.length % 2 === 0 ? 2 : 3; return { sheets: lineSheets(t, n), kind: 'lines', split: String(n) }; }
    // one value per line, no structure: try "name user pass" separated by spaces
    const sp = t.split(/\r?\n/).map((l, n) => Object.assign(l.trim().split(/\s{2,}|\s+/), { src: [n, n] })).filter(r => r.some(Boolean));
    if (sp.every(p => p.length === sp[0].length) && sp[0].length >= 2 && sp[0].length <= 5) return { rows: sp, kind: 'table' };
    const r = parseNotes(t);
    if (r) return { rows: r, kind: 'notes' };
    throw new Error('Could not find passwords in this text. Put each entry on its own line like “Name | username | password”, or use “password: …” lines.');
  }

  /** Notes written one value per line. Entries are split at blank lines (split = 'blank') or every N lines.
   *  Entries are grouped by how many lines they have, and each group gets its own column choices. */
  function lineSheets(t, split) {
    const all = t.split(/\r?\n/).map((l, n) => ({ l: l.trim(), n }));
    let blocks = [];
    if (split === 'blank') { let cur = []; for (const x of all) { if (x.l) cur.push(x); else if (cur.length) { blocks.push(cur); cur = []; } } if (cur.length) blocks.push(cur); }
    else { const ls = all.filter(x => x.l), n = +split; for (let i = 0; i < ls.length; i += n) blocks.push(ls.slice(i, i + n)); }
    const by = new Map();
    for (const bx of blocks) {
      const b = bx.map(x => x.l), n = Math.min(b.length, 6);
      if (!by.has(n)) by.set(n, []);
      by.get(n).push(Object.assign(n < 6 ? b : [...b.slice(0, 5), b.slice(5).join('\n')], { src: [bx[0].n, bx[bx.length - 1].n] }));
    }
    return [...by.keys()].sort((a, b) => by.get(b).length - by.get(a).length).map(n => {
      const rows = by.get(n), col = i => rows.map(r => r[i] || '').filter(Boolean);
      const share = (i, f) => col(i).filter(f).length / Math.max(1, col(i).length);
      const map = n === 1 ? ['title'] : n === 2 ? ['title', share(1, isEmail) > 0.5 ? 'user' : 'pass'] : ['title', 'user', 'pass'];
      for (let i = 3; i < n; i++) map[i] = share(i, isIp) > 0.6 ? 'ip' : share(i, isUrl) > 0.6 ? 'url' : 'notes';
      return { name: n === 1 ? 'Single lines (not imported unless you pick columns)' : `Entries with ${n}${n === 6 ? ' or more' : ''} lines`, rows, noGroup: true, lineMap: map };
    });
  }

  /* ---------- column guessing ---------- */
  function looksLikeHeader(r) { return r.filter(c => keyOf(c)).length >= Math.min(2, r.filter(Boolean).length); }
  function guessMap(rows, head) {
    const width = Math.max(...rows.map(r => r.length));
    const body = head ? rows.slice(1) : rows;
    const map = Array(width).fill('');
    const used = new Set(), skipCols = new Set();
    if (head) rows[0].forEach((h, i) => {
      const f = keyOf(h);
      if (f === 'skip') { map[i] = ''; used.add('skip' + i); skipCols.add(i); return; }
      if (!f) return;
      if (f === 'id' || f === 'notes' || f === 'url') { map[i] = f; return; }
      if (used.has(f)) { map[i] = f === 'user' ? 'id' : f === 'group' || f === 'sub' ? '' : 'notes'; if (!map[i]) skipCols.add(i); return; }
      map[i] = f; used.add(f);
    });
    const col = i => body.map(r => (r[i] || '').trim()).filter(Boolean);
    for (let i = 0; i < width; i++) {
      if (map[i] || skipCols.has(i)) continue;
      const v = col(i); if (!v.length) continue;
      const share = f => v.filter(f).length / v.length;
      if (share(isIp) > 0.6 && !used.has('ip')) { map[i] = 'ip'; used.add('ip'); }
      else if (share(isUrl) > 0.6) map[i] = 'url';
      else if (share(isEmail) > 0.6 && !used.has('user')) { map[i] = 'user'; used.add('user'); }
    }
    for (const f of ['title', 'user', 'pass']) {      // fill the rest in order: name, username, password
      if (used.has(f)) continue;
      const i = map.findIndex((m, n) => !m && !skipCols.has(n) && col(n).length);
      if (i < 0) break;
      map[i] = f; used.add(f);
    }
    for (let i = 0; i < width; i++) if (!map[i] && !skipCols.has(i) && col(i).length && head && String(rows[0][i] || '').trim()) map[i] = 'notes';
    return map;
  }

  /* ---------- page ---------- */
  const T = () => $('#im-text');
  function wipe() {
    IM.sheets = []; IM.notesMap = null; IM.raw = ''; IM.file = ''; IM.list = []; IM.groupFor = new Map();
    $('#im-paste').value = ''; T().value = ''; $('#im-cols').replaceChildren(); $('#im-list').replaceChildren();
    $('#im-work').hidden = true; $('#im-src').hidden = false;
    document.body.classList.remove('wide');
  }
  window.kvImportReset = wipe;
  function open() { wipe(); show('import'); }
  $('#st-bulk').addEventListener('click', open);
  $('#im-back').addEventListener('click', () => { wipe(); renderSettings(); show('settings'); });
  $('#im-pick').addEventListener('click', () => $('#im-file').click());
  $('#im-file').addEventListener('change', async e => {
    const f = e.target.files[0]; e.target.value = '';
    if (f) await load(f);
  });
  $('#im-read').addEventListener('click', () => {
    const t = $('#im-paste').value;
    if (!t.trim()) return toast('Paste your list first');
    try { IM.file = ''; startText(t, readText(t)); } catch (x) { toast(x.message, 6000); }
  });
  async function load(f) {
    try {
      if (/\.xls$/i.test(f.name)) throw new Error('Old .xls files can\'t be read. In Excel use File › Save As › Excel Workbook (.xlsx) or CSV, or copy the cells and paste them here.');
      if (/\.(xlsx|xlsm)$/i.test(f.name) || /spreadsheetml/.test(f.type)) {
        busy(true, 'Reading workbook…'); const sh = await readXlsx(await f.arrayBuffer()); busy(false);
        IM.raw = ''; $('#im-split-w').hidden = true; return useSheets(sh, 'excel');
      }
      const t = (await f.text()).replace(/^﻿/, '');
      IM.file = f.name; startText(t, readText(t, f.name));
    } catch (x) { busy(false); toast(x.message, 7000); }
  }
  /** Called by app.js when a spreadsheet or CSV is picked through "Import / merge file". */
  window.kvImportFile = f => { open(); return load(f); };
  function startText(t, r) { IM.raw = t; T().value = t; useResult(r); }
  function useResult(r, keep = false) {
    $('#im-split-w').hidden = r.kind !== 'lines';
    if (r.kind === 'lines') { $('#im-split').value = r.split; return useSheets(r.sheets, 'lines', keep); }
    useSheets([{ name: IM.file ? IM.file.replace(/\.\w+$/, '') : 'Pasted', rows: r.rows }], r.kind, keep);
  }
  $('#im-split').addEventListener('change', e => { IM.notesMap = null; useSheets(lineSheets(T().value, e.target.value), 'lines'); });
  // the text on the left can be fixed on the spot: the list updates as you type
  let reTimer = null;
  T().addEventListener('input', () => { clearTimeout(reTimer); reTimer = setTimeout(reparse, 300); });
  function reparse() {
    const t = T().value; IM.raw = t;
    try {
      if (IM.kind === 'lines') useSheets(lineSheets(t, $('#im-split').value), 'lines', true);
      else useResult(readText(t, IM.file), true);
    } catch (x) { IM.sheets = []; $('#im-cols').replaceChildren(); $('#im-found').textContent = x.message; renderPreview(); }
  }
  function useSheets(sheets, kind, keep = false) {
    const old = keep ? IM.sheets : [], oldSel = $('#im-sheet').value;
    IM.sheets = sheets; IM.kind = kind;
    for (const sh of sheets) {
      const prev = old.find(o => o.name === sh.name && o.userSet);
      if (prev) { sh.head = prev.head; sh.map = [...prev.map]; sh.userSet = true; }      // keep what you picked while you edit the text
      else guessSheet(sh, IM.notesMap || sh.lineMap ? !sh.lineMap : looksLikeHeader(sh.rows[0] || []));
    }
    const multi = sheets.length > 1;
    $('#im-sheet-w').hidden = !multi;
    $('#im-sheet-w').firstChild.textContent = kind === 'lines' ? 'Show' : 'Sheet';
    $('#im-sheet').replaceChildren(...(multi ? [el('option', { value: '*' }, kind === 'lines' ? `All entries (${sheets.reduce((a, x) => a + x.rows.length, 0)})` : `All ${sheets.length} sheets (sheet name becomes the group)`)] : []),
      ...sheets.map((s, n) => el('option', { value: String(n) }, `${s.name} (${s.rows.length}${kind === 'lines' ? '' : ' rows'})`)));
    $('#im-sheet').value = keep && [...$('#im-sheet').options].some(o => o.value === oldSel) ? oldSel : multi ? '*' : '0';
    $('#im-head-w').hidden = !!IM.notesMap || kind === 'lines';
    $('#im-textcard').hidden = kind === 'excel';
    $('#im-work').classList.toggle('notext', kind === 'excel');
    if (!keep) { IM.groupFor = new Map(); fillAll(); }
    renderCols();
    if (!keep) {
      $('#im-src').hidden = true; $('#im-work').hidden = false;
      document.body.classList.toggle('wide', kind !== 'excel');
      window.scrollTo(0, 0);
    }
  }
  function guessSheet(sh, head) { sh.head = head; sh.map = sh.lineMap && !head ? [...sh.lineMap] : IM.notesMap ? [...IM.notesMap] : guessMap(sh.rows, head); }
  const chosen = () => $('#im-sheet').value === '*' ? IM.sheets : IM.sheets[+$('#im-sheet').value] ? [IM.sheets[+$('#im-sheet').value]] : [];
  $('#im-sheet').addEventListener('change', renderCols);
  $('#im-head').addEventListener('change', e => { for (const sh of chosen()) { guessSheet(sh, e.target.checked); sh.userSet = true; } renderCols(); });
  /** "Group for all entries": puts every entry in one group. "Keep" leaves groups found in the file (sheet names, a Group column). */
  function fillAll(value) {
    const sel = $('#im-group');
    fillGroupSelect(value === '__keep__' ? '' : value || '', sel);
    const found = IM.sheets.length > 1 && IM.kind === 'excel' || IM.sheets.some(sh => sh.map.includes('group') || sh.map.includes('sub'));
    if (found) { sel.prepend(el('option', { value: '__keep__' }, 'Keep the groups found in the file')); if (!value || value === '__keep__') sel.value = '__keep__'; }
    sel.dataset.prev = sel.value;
  }
  $('#im-group').addEventListener('change', async e => {
    const sel = e.target;
    if (sel.value === '__new__') { const n = await newGroup(null); fillAll(n || sel.dataset.prev); }
    sel.dataset.prev = sel.value;
    IM.groupFor.clear();          // one choice for everything replaces the per-entry choices
    renderPreview();
  });
  const keyOfEntry = i => `${i.title}|${i.user}`;
  /** A group picker for one entry in the list. */
  function rowGroup(i) {
    const sel = el('select', { class: 'imgrp', 'aria-label': `Group for ${i.title}`, onclick: e => e.stopPropagation() });
    fillGroupSelect(i.group, sel);
    for (const o of sel.options) if (parentOf(o.value)) o.textContent = labelOf(o.value);   // “Personal › Bank” reads better in a small box
    sel.addEventListener('change', async () => {
      let v = sel.value;
      if (v === '__new__') { v = await newGroup(null) || i.group; }
      IM.groupFor.set(keyOfEntry(i), v || '');
      renderPreview();
    });
    return sel;
  }
  const letter = i => (i >= 26 ? String.fromCharCode(64 + Math.floor(i / 26)) : '') + String.fromCharCode(65 + (i % 26));
  function renderCols() {
    if (IM.sheets.length) fillAll($('#im-group').value);
    const shs = chosen(), multi = shs.length > 1, out = [];
    $('#im-head').checked = shs.length > 0 && shs.every(sh => sh.head);
    let n = 0;
    for (const sh of shs) {
      const rows = sh.rows, head = sh.head ? rows[0] : null, body = sh.head ? rows.slice(1) : rows;
      n += body.length;
      const width = Math.max(sh.map.length, ...rows.map(r => r.length));
      const boxes = [];
      for (let i = 0; i < width; i++) {
        const samples = body.map(r => String(r[i] ?? '').trim()).filter(Boolean);
        if (!samples.length && !(head && head[i])) continue;
        const sel = el('select', { 'aria-label': `${sh.name} ${sh.lineMap ? 'line ' + (i + 1) : 'column ' + letter(i)}`, onchange: e => { sh.map[i] = e.target.value; sh.userSet = true; box.classList.toggle('off', !e.target.value); renderPreview(); } }, FIELDS.map(([k, l]) => el('option', { value: k }, l)));
        sel.value = sh.map[i] || '';
        const box = el('div', { class: 'imcol' + (sh.map[i] ? '' : ' off') },
          el('div', { class: 'imh' }, el('b', {}, head && head[i] ? String(head[i]) : sh.lineMap ? `Line ${i + 1}${i === 5 ? '+' : ''}` : `Column ${letter(i)}`), el('small', {}, `${samples.length} filled`)),
          el('code', { class: 'ims' }, samples.slice(0, 3).map(s => s.split('\n')[0].slice(0, 40)).join('\n') || '(empty)'),
          sel);
        boxes.push(box);
      }
      if (multi) out.push(el('div', { class: 'imsheet' }, sh.lineMap ? `${sh.name} · ${body.length}` : `Sheet “${sh.name}” · ${body.length} rows`));
      out.push(...boxes);
    }
    $('#im-cols').replaceChildren(...out);
    $('#im-found').textContent = `${IM.kind === 'excel' ? 'Excel workbook' : IM.kind === 'notes' ? 'Notes' : IM.kind === 'cells' ? 'Pasted cells' : IM.kind === 'lines' ? 'Notes, one value per line' : 'List'}: ${n} ${IM.kind === 'lines' ? 'entr' + (n === 1 ? 'y' : 'ies') : 'row' + (n === 1 ? '' : 's')} found. Check what each ${IM.kind === 'lines' ? 'line' : 'column'} holds. The app has already filled in its best guess.`;
    renderPreview();
  }
  /** Build the entries from the rows and the chosen columns, in the same order as your text. */
  function build() {
    const shs = chosen(), multi = shs.length > 1;
    const all = $('#im-group').value, keepFound = all === '__keep__', defGroup = keepFound || all === '__new__' ? '' : all;
    const out = [];
    for (const sh of shs) {
      const head = sh.head ? sh.rows[0] : [];
      for (const r of sh.head ? sh.rows.slice(1) : sh.rows) {
        const it = { title: '', user: '', pass: '', urls: [], ip: '', notes: [], group: '', sub: '', ids: [], src: r.src, sheet: sh };
        sh.map.forEach((f, i) => {
          const val = String(r[i] ?? '').trim();
          if (!f || !val) return;
          const name = String(head[i] || '').trim();
          if (f === 'url') it.urls.push(...val.split(/[\s,]+/).map(normUrl).filter(Boolean));
          else if (f === 'notes') it.notes.push(sh.head && name && !IM.notesMap ? `${name}: ${val}` : val);
          else if (f === 'id') it.ids.push({ label: name, user: val, pass: '' });
          else if (it[f]) it.notes.push(`${name || f}: ${val}`);
          else it[f] = f === 'pass' ? String(r[i] ?? '') : val;
        });
        if (!it.user && !it.pass && !it.ids.length && !it.urls.length && !it.ip) { if (sh.lineMap && r.src) out.push({ skip: true, src: r.src, raw: r.join(' · ') }); continue; }
        if (!it.user && it.ids.length) { const f = it.ids.shift(); it.user = f.user; it.ulabel = f.label; }
        it.title = it.title || (it.urls[0] ? it.urls[0].replace(/^https?:\/\/(www\.)?/, '').split('/')[0] : '') || it.ip || it.user || 'Imported';
        let g = it.group.split(/[\\/›>]/).map(cleanGroupName).filter(Boolean);
        if (!g.length && multi && !sh.noGroup) g = [cleanGroupName(sh.name)];
        if (it.sub) g = [g[0] || (defGroup ? defGroup.split('/')[0] : 'Imported'), cleanGroupName(it.sub)];
        it.group = keepFound && g.length ? g.slice(0, 2).join('/') : defGroup;
        const own = IM.groupFor.get(keyOfEntry(it));
        if (own !== undefined) { it.group = own; it.own = true; }
        out.push(it);
      }
    }
    if (out.every(i => i.src)) out.sort((a, b) => a.src[0] - b.src[0]);
    return out;
  }
  const sigOf = i => `${i.title}|${i.user}|${i.pass}`;
  function renderPreview() {
    const all = build(), list = all.filter(i => !i.skip);
    IM.list = all;
    const seen = new Set(live().filter(i => !isNote(i)).map(sigOf)), mine = new Set();
    for (const i of list) { i.dup = seen.has(sigOf(i)) ? 'vault' : mine.has(sigOf(i)) ? 'twice' : ''; mine.add(sigOf(i)); }
    const add = list.filter(i => !i.dup).length, dup = list.length - add, noPass = list.filter(i => !i.pass).length, skipped = all.length - list.length;
    $('#im-sum').textContent = !list.length ? 'Nothing to import yet. Set at least one line or column to Password, Username or Website.'
      : `${add} new entr${add === 1 ? 'y' : 'ies'} will be added` + (dup ? `, ${dup} already there will be skipped` : '') + '.' + (noPass ? ` ${noPass} ha${noPass === 1 ? 's' : 've'} no password.` : '') + (skipped ? ` ${skipped} single line${skipped === 1 ? '' : 's'} can't be used.` : '');
    const hasText = !$('#im-textcard').hidden, hasGroup = true;
    let n = 0;
    const cell = (v, cls = '') => el('td', { class: cls }, v || el('span', { class: 'none' }, '—'));
    const rows = all.map(i => {
      if (i.skip) return el('tr', { class: 'skip', title: 'Click to see it in your text', onclick: () => pick(i) }, el('td', { class: 'n' }, ''), el('td', { colspan: hasGroup ? 5 : 4 }, el('span', { class: 'tag warn' }, 'Not used'), ` “${i.raw}” has only one line. Add the missing lines, or put it next to its entry.`));
      const more = [i.ulabel && `${i.ulabel} ID`, ...i.ids.map(x => `${x.label || 'ID'}: ${x.user}`), i.ip && `IP ${i.ip}`, ...i.urls, ...i.notes].filter(Boolean);
      return el('tr', { class: i.dup ? 'dup' : '', title: hasText ? 'Click to see it in your text' : '', onclick: () => pick(i) },
        el('td', { class: 'n' }, String(++n)),
        el('td', { class: 'nm' }, el('b', {}, i.title), i.dup ? el('span', { class: 'tag' }, i.dup === 'vault' ? 'Already in vault' : 'Listed twice') : null),
        cell(i.user), cell(i.pass, 'pw'), el('td', { class: 'grp' + (i.own ? ' own' : '') }, rowGroup(i)),
        el('td', { class: 'more' }, more.length ? more.join(' · ') : '', !i.pass ? el('span', { class: 'tag warn' }, 'No password') : null));
    });
    $('#im-list').replaceChildren(rows.length ? el('table', { class: 'imtable' },
      el('thead', {}, el('tr', {}, el('th', {}, '#'), el('th', {}, 'Name'), el('th', {}, 'Username / ID'), el('th', {}, 'Password'), hasGroup ? el('th', {}, 'Group') : null, el('th', {}, 'Other'))),
      el('tbody', {}, rows)) : '');
    $('#im-go').disabled = add <= 0;
    $('#im-go').textContent = add > 0 ? `Import ${add} entr${add === 1 ? 'y' : 'ies'}` : 'Import';
    markCursor();
  }
  /** Clicking an entry selects its lines in your text (and the other way round). */
  function pick(i) {
    if ($('#im-textcard').hidden || !i.src) return;
    const t = T(), lines = t.value.split('\n');
    const start = lines.slice(0, i.src[0]).reduce((a, l) => a + l.length + 1, 0);
    const end = start + lines.slice(i.src[0], i.src[1] + 1).join('\n').length;
    t.focus({ preventScroll: true }); t.setSelectionRange(start, end);
    const lh = parseFloat(getComputedStyle(t).lineHeight) || 20;
    t.scrollTop = Math.max(0, i.src[0] * lh - t.clientHeight / 3);
    markCursor();
  }
  function markCursor() {
    if ($('#im-textcard').hidden) return;
    const t = T(), line = t.value.slice(0, t.selectionStart).split('\n').length - 1;
    const trs = [...document.querySelectorAll('#im-list tbody tr')];
    let hit = null;
    IM.list.forEach((i, k) => { const on = document.activeElement === t && i.src && line >= i.src[0] && line <= i.src[1]; trs[k]?.classList.toggle('cur', on); if (on) hit = trs[k]; });
    return hit;
  }
  for (const ev of ['click', 'keyup']) T().addEventListener(ev, () => { const tr = markCursor(); if (tr) tr.scrollIntoView({ block: 'nearest' }); });
  $('#im-go').addEventListener('click', async () => {
    const list = build().filter(i => !i.skip), now = Date.now();
    const seen = new Set(live().filter(i => !isNote(i)).map(sigOf));
    let n = 0;
    for (const i of list) {
      if (seen.has(sigOf(i))) continue;
      seen.add(sigOf(i));
      for (const gp of [parentOf(i.group), i.group]) if (gp && !hasGroup(gp)) { S.groups.push(gp); S.gupd = now; }
      S.items.push({ id: b64u(rnd(12)), title: i.title, user: i.user, pass: i.pass, logins: [{ label: i.ulabel || '', user: i.user, pass: '' }, ...i.ids],
        ip: i.ip, url: i.urls[0] || '', urls: i.urls, notes: i.notes.join('\n'), fav: false, group: i.group, created: now, updated: now });
      n++;
    }
    try {
      busy(true, 'Encrypting…'); await persist(); busy(false);
      wipe(); S.view = 'pw'; S.filter = ''; $('#q').value = ''; renderList(); updateBackupUI(); show('app');
      toast(`Imported ${n} entr${n === 1 ? 'y' : 'ies'}. Now delete the original file, because it isn't encrypted.`, 7000);
    } catch (x) { busy(false); toast('Import failed: ' + x.message, 6000); }
  });
  // drop a file anywhere on the import page
  $('#import').addEventListener('dragover', e => e.preventDefault());
  $('#import').addEventListener('drop', e => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) load(f); });
})();
