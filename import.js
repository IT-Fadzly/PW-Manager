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
      const rows = []; let row = [], f = '', q = false;
      for (let i = 0; i < t.length; i++) {
        const c = t[i];
        if (q) { if (c === '"') { if (t[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
        else if (c === '"' && !f.trim()) q = true;
        else if (c === d) { row.push(f); f = ''; }
        else if (c === '\n' || c === '\r') { if (c === '\r' && t[i + 1] === '\n') i++; row.push(f); rows.push(row); row = []; f = ''; }
        else f += c;
      }
      if (f || row.length) { row.push(f); rows.push(row); }
      return rows.map(r => r.map(x => x.trim())).filter(r => r.some(Boolean));
    }
    return t.split(/\r?\n/).filter(l => l.trim()).map(l => l.split(d).map(x => x.trim()));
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
    const fresh = () => (cur = { title: '', user: '', pass: '', url: '', ip: '', notes: [], group: '', ids: [] });
    for (const raw of lines) {
      const l = raw.trim();
      if (!l) { flush(); continue; }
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
    const rows = recs.map(r => [r.title, r.user, r.pass, r.url, r.ip, r.group, r.notes.join('\n'), ...idNames.map(n => r.ids.find(i => i[0] === n)?.[1] || '')]);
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
    const sp = lines.map(l => l.trim().split(/\s{2,}|\s+/));
    if (sp.every(p => p.length === sp[0].length) && sp[0].length >= 2 && sp[0].length <= 5) return { rows: sp, kind: 'table' };
    const r = parseNotes(t);
    if (r) return { rows: r, kind: 'notes' };
    throw new Error('Could not find passwords in this text. Put each entry on its own line like “Name | username | password”, or use “password: …” lines.');
  }

  /** Notes written one value per line. Entries are split at blank lines (split = 'blank') or every N lines.
   *  Entries are grouped by how many lines they have, and each group gets its own column choices. */
  function lineSheets(t, split) {
    const all = t.split(/\r?\n/).map(l => l.trim());
    let blocks = [];
    if (split === 'blank') { let cur = []; for (const l of all) { if (l) cur.push(l); else if (cur.length) { blocks.push(cur); cur = []; } } if (cur.length) blocks.push(cur); }
    else { const ls = all.filter(Boolean), n = +split; for (let i = 0; i < ls.length; i += n) blocks.push(ls.slice(i, i + n)); }
    const by = new Map();
    for (const b of blocks) { const n = Math.min(b.length, 6); if (!by.has(n)) by.set(n, []); by.get(n).push(n < 6 ? b : [...b.slice(0, 5), b.slice(5).join('\n')]); }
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
  function wipe() {
    IM.sheets = []; IM.rows = []; IM.map = []; IM.notesMap = null; IM.raw = '';
    $('#im-paste').value = ''; $('#im-cols').replaceChildren(); $('#im-list').replaceChildren();
    $('#im-map').hidden = $('#im-prev').hidden = true; $('#im-src').hidden = false;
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
    try { IM.raw = t; useResult(readText(t), 'Pasted'); } catch (x) { toast(x.message, 6000); }
  });
  async function load(f) {
    try {
      if (/\.xls$/i.test(f.name)) throw new Error('Old .xls files can\'t be read. In Excel use File › Save As › Excel Workbook (.xlsx) or CSV, or copy the cells and paste them here.');
      if (/\.(xlsx|xlsm)$/i.test(f.name) || /spreadsheetml/.test(f.type)) { busy(true, 'Reading workbook…'); const sh = await readXlsx(await f.arrayBuffer()); busy(false); return useSheets(sh, 'excel'); }
      IM.raw = await f.text();
      useResult(readText(IM.raw, f.name), f.name.replace(/\.\w+$/, ''));
    } catch (x) { busy(false); toast(x.message, 7000); }
  }
  /** Called by app.js when a spreadsheet or CSV is picked through "Import / merge file". */
  window.kvImportFile = f => { open(); return load(f); };
  function useResult(r, name) {
    $('#im-split-w').hidden = r.kind !== 'lines';
    if (r.kind === 'lines') { $('#im-split').value = r.split; return useSheets(r.sheets, 'lines'); }
    useSheets([{ name, rows: r.rows }], r.kind);
  }
  $('#im-split').addEventListener('change', e => { IM.notesMap = null; useSheets(lineSheets(IM.raw || '', e.target.value), 'lines'); });
  function useSheets(sheets, kind) {
    IM.sheets = sheets; IM.kind = kind;
    for (const sh of sheets) guessSheet(sh, IM.notesMap || sh.lineMap ? !sh.lineMap : looksLikeHeader(sh.rows[0] || []));   // each sheet keeps its own columns
    const multi = sheets.length > 1;
    $('#im-sheet-w').hidden = !multi;
    $('#im-sheet-w').firstChild.textContent = kind === 'lines' ? 'Show' : 'Sheet';
    $('#im-sheet').replaceChildren(...(multi ? [el('option', { value: '*' }, kind === 'lines' ? `All entries (${sheets.reduce((a, x) => a + x.rows.length, 0)})` : `All ${sheets.length} sheets (sheet name becomes the group)`)] : []),
      ...sheets.map((s, n) => el('option', { value: String(n) }, `${s.name} (${s.rows.length}${kind === 'lines' ? '' : ' rows'})`)));
    $('#im-sheet').value = multi ? '*' : '0';
    $('#im-head-w').hidden = !!IM.notesMap || kind === 'lines';
    fillGroupSelect('', $('#im-group'));
    renderCols();
    $('#im-src').hidden = true; $('#im-map').hidden = $('#im-prev').hidden = false;
    window.scrollTo(0, 0);
  }
  function guessSheet(sh, head) { sh.head = head; sh.map = sh.lineMap && !head ? [...sh.lineMap] : IM.notesMap ? [...IM.notesMap] : guessMap(sh.rows, head); }
  const chosen = () => $('#im-sheet').value === '*' ? IM.sheets : [IM.sheets[+$('#im-sheet').value]];
  $('#im-sheet').addEventListener('change', renderCols);
  $('#im-head').addEventListener('change', e => { for (const sh of chosen()) guessSheet(sh, e.target.checked); renderCols(); });
  $('#im-group').addEventListener('change', async e => {
    const sel = e.target;
    if (sel.value === '__new__') { const n = await newGroup(null); fillGroupSelect(n || '', sel); }
    renderPreview();
  });
  const letter = i => (i >= 26 ? String.fromCharCode(64 + Math.floor(i / 26)) : '') + String.fromCharCode(65 + (i % 26));
  function renderCols() {
    const shs = chosen(), multi = shs.length > 1, out = [];
    $('#im-head').checked = shs.every(sh => sh.head);
    let n = 0;
    for (const sh of shs) {
      const rows = sh.rows, head = sh.head ? rows[0] : null, body = sh.head ? rows.slice(1) : rows;
      n += body.length;
      const width = Math.max(sh.map.length, ...rows.map(r => r.length));
      const boxes = [];
      for (let i = 0; i < width; i++) {
        const samples = body.map(r => String(r[i] ?? '').trim()).filter(Boolean);
        if (!samples.length && !(head && head[i])) continue;
        const sel = el('select', { 'aria-label': `${sh.name} column ${letter(i)}`, onchange: e => { sh.map[i] = e.target.value; box.classList.toggle('off', !e.target.value); renderPreview(); } }, FIELDS.map(([k, l]) => el('option', { value: k }, l)));
        sel.value = sh.map[i] || '';
        const masked = sh.map[i] === 'pass';
        const box = el('div', { class: 'imcol' + (sh.map[i] ? '' : ' off') },
          el('div', { class: 'imh' }, el('b', {}, head && head[i] ? String(head[i]) : sh.lineMap ? `Line ${i + 1}${i === 5 ? '+' : ''}` : `Column ${letter(i)}`), el('small', {}, `${samples.length} filled`)),
          el('code', { class: 'ims' }, samples.slice(0, 3).map(s => masked ? '•'.repeat(Math.min(10, s.length)) : s.split('\n')[0].slice(0, 40)).join('\n') || '(empty)'),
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
  /** Build the entries from the rows and the chosen columns. */
  function build() {
    const shs = chosen(), multi = shs.length > 1;
    const defGroup = $('#im-group').value === '__new__' ? '' : $('#im-group').value;
    const out = [];
    for (const sh of shs) {
      const head = sh.head ? sh.rows[0] : [];
      for (const r of sh.head ? sh.rows.slice(1) : sh.rows) {
        const it = { title: '', user: '', pass: '', urls: [], ip: '', notes: [], group: '', sub: '', ids: [] };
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
        if (!it.user && !it.pass && !it.ids.length && !it.urls.length && !it.ip) continue;
        if (!it.user && it.ids.length) { const f = it.ids.shift(); it.user = f.user; it.ulabel = f.label; }
        it.title = it.title || (it.urls[0] ? it.urls[0].replace(/^https?:\/\/(www\.)?/, '').split('/')[0] : '') || it.ip || it.user || 'Imported';
        let g = it.group.split(/[\\/›>]/).map(cleanGroupName).filter(Boolean);
        if (!g.length && multi && !sh.noGroup) g = [cleanGroupName(sh.name)];
        if (it.sub) g = [g[0] || (defGroup ? defGroup.split('/')[0] : 'Imported'), cleanGroupName(it.sub)];
        it.group = g.length ? g.slice(0, 2).join('/') : defGroup;
        out.push(it);
      }
    }
    return out;
  }
  function renderPreview() {
    const list = build();
    const seen = new Set(live().filter(i => !isNote(i)).map(i => `${i.title}|${i.user}|${i.pass}`));
    const dup = list.filter(i => seen.has(`${i.title}|${i.user}|${i.pass}`)).length;
    const noPass = list.filter(i => !i.pass).length;
    $('#im-sum').textContent = !list.length ? 'No entries yet. Set at least one column to Password, Username or Website.'
      : `${list.length - dup} new entr${list.length - dup === 1 ? 'y' : 'ies'} will be added` + (dup ? `, ${dup} already in your vault will be skipped` : '') + (noPass ? `. ${noPass} have no password.` : '.');
    $('#im-list').replaceChildren(...list.slice(0, 8).map(i => el('li', { class: 'item' },
      el('div', { class: 'meta' }, el('b', {}, i.title), el('span', {}, [i.group ? labelOf(i.group) : '', i.ulabel ? `${i.ulabel}: ${i.user}` : i.user, i.pass ? '•'.repeat(8) : 'no password', i.ip && 'IP ' + i.ip, i.ids.length ? `+${i.ids.length} more ID${i.ids.length > 1 ? 's' : ''}` : ''].filter(Boolean).join(' · '))))),
      ...(list.length > 8 ? [el('li', { class: 'muted center' }, `…and ${list.length - 8} more`)] : []));
    $('#im-go').disabled = list.length - dup <= 0;
    $('#im-go').textContent = list.length - dup > 0 ? `Import ${list.length - dup} entr${list.length - dup === 1 ? 'y' : 'ies'}` : 'Import';
  }
  $('#im-go').addEventListener('click', async () => {
    const list = build(), now = Date.now();
    const seen = new Set(live().filter(i => !isNote(i)).map(i => `${i.title}|${i.user}|${i.pass}`));
    let n = 0;
    for (const i of list) {
      const sig = `${i.title}|${i.user}|${i.pass}`;
      if (seen.has(sig)) continue;
      seen.add(sig);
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
