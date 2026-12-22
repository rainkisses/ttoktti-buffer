/* 똑띠 버퍼 v2.0 — 크레딧이 막혔을 때 생각난 말을 남기면
 * 클라이언트에서 AES-GCM-256으로 암호화해 Supabase(bridge_messages / bridge-files)에 자동 저장하고,
 * 똑띠가 새벽에 같은 키로 수거해 가는 개인 채팅 버퍼.
 * - 전용 키(secret, base64url 32바이트)는 최초 접속 URL의 #key= 프래그먼트로만 받아 localStorage에 저장
 * - 이 파일에는 secret을 절대 넣지 않는다.
 */
(function () {
  'use strict';

  /* ================= 설정 ================= */
  const CFG = {
    url: 'https://acekvofdqoiahfjkzpod.supabase.co',
    anonKey: 'sb_publishable_-jKVjkM4VVPFne9ag7cY7A_B3AbpA-L',
    bucket: 'bridge-files',
    table: 'bridge_messages',
    maxFile: 52428800,             // 첨부 1개 최대 50MB
    limit: 500,                    // 한 번에 불러오는 말풍선 수
    pollMs: 20000,                 // 새 수거 배지(ack) 확인 주기
    retryMs: 12000,                // 오프라인 대기 재전송 주기
    keyLS: 'ttoktti_buffer_key_v2',
    dataLS: 'ttoktti_buffer_v2',
    themeLS: 'ttoktti_buffer_theme_v2',
    enterLS: 'ttoktti_buffer_enter_v2',
    installLS: 'ttoktti_buffer_install_v2',
    idbName: 'ttoktti-buffer-v2',
    idbStore: 'outbox'
  };

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = function (id) { return document.getElementById(id); };
  const WD = ['일요일', '월요일', '화요일', '수요일', '목요일', '금요일', '토요일'];

  const S = {
    secret: '',
    roomHash: '',
    cryptoKey: null,
    messages: [],
    acks: [],
    pendingFiles: [],          // { tmpId, file, url }
    busy: new Set(),
    blobUrls: new Map(),       // key → objectURL
    memBlobs: new Map(),       // IndexedDB 불가 시 대체
    online: (typeof navigator.onLine === 'boolean') ? navigator.onLine : true,
    dbError: false,
    loaded: false,
    installEvent: null,
    installMode: null,
    installDismissed: false,
    confirmTarget: null,
    lightbox: null,
    theme: 'auto',
    enter: 'newline',
    imgQueue: [],
    imgBusy: false,
    toastTimer: null,
    pollTimer: null,
    retryTimer: null
  };

  /* ================= 유틸 ================= */
  function uuid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, function (x) { return x.toString(16).padStart(2, '0'); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function fmtTime(ts) { const d = new Date(ts); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
  function ymd(ts) { const d = new Date(ts); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
  function full(ts) { return ymd(ts) + ' ' + fmtTime(ts); }
  function dayLabel(ts) { const d = new Date(ts); return d.getFullYear() + '년 ' + (d.getMonth() + 1) + '월 ' + d.getDate() + '일 ' + WD[d.getDay()]; }
  function fmtSize(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + 'B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + 'KB';
    return (n / (1024 * 1024)).toFixed(1) + 'MB';
  }
  function cleanText(raw) {
    return String(raw == null ? '' : raw)
      .replace(/\r\n?/g, '\n')
      .replace(/^[ \t\n]+/, '')
      .replace(/[ \t]+$/gm, '')
      .replace(/\s+$/, '');
  }
  function msgTime(m) { return m.createdAt ? Date.parse(m.createdAt) : m.ts; }

  function toast(text, ms) {
    const el = $('toast');
    el.textContent = text;
    el.hidden = false;
    clearTimeout(S.toastTimer);
    S.toastTimer = setTimeout(function () { el.hidden = true; }, ms || 2200);
  }

  /* ================= base64 / 암호화 ================= */
  function b64urlToBytes(s) {
    let t = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (t.length % 4) t += '=';
    const bin = atob(t);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function b64enc(bytes) {
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < bytes.length; i += CH) s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    return btoa(s);
  }
  function b64dec(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function cat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; }
  async function sha256hex(str) {
    const d = await crypto.subtle.digest('SHA-256', enc.encode(str));
    return Array.from(new Uint8Array(d), function (b) { return b.toString(16).padStart(2, '0'); }).join('');
  }
  async function encryptJson(obj, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, enc.encode(JSON.stringify(obj)));
    return b64enc(cat(iv, new Uint8Array(ct)));
  }
  async function decryptJson(payload, key) {
    const raw = b64dec(payload);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12));
    return JSON.parse(dec.decode(pt));
  }
  async function encryptBytes(bytes, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, bytes);
    return cat(iv, new Uint8Array(ct));
  }
  async function decryptBytes(bytes, key) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12));
    return new Uint8Array(pt);
  }

  function parseSecret(raw) {
    let s = String(raw == null ? '' : raw).trim();
    const m = s.match(/[#&?]key=([A-Za-z0-9_-]{20,})/);
    if (m) s = m[1];
    if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
    try {
      const bytes = b64urlToBytes(s);
      if (bytes.length !== 32) return null;
      return { secret: s, bytes: bytes };
    } catch (e) { return null; }
  }
  async function connect(raw) {
    const p = parseSecret(raw);
    if (!p) return false;
    S.cryptoKey = await crypto.subtle.importKey('raw', p.bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    S.secret = p.secret;
    S.roomHash = await sha256hex('ttoktti-buffer-v2:' + p.secret);
    return true;
  }

  /* ================= Supabase ================= */
  function apiHeaders(extra) {
    const h = { apikey: CFG.anonKey, Authorization: 'Bearer ' + CFG.anonKey };
    if (extra) for (const k in extra) h[k] = extra[k];
    return h;
  }
  async function insertRow(rowObj) {
    const res = await fetch(CFG.url + '/rest/v1/' + CFG.table, {
      method: 'POST',
      headers: apiHeaders({ 'Content-Type': 'application/json', Prefer: 'return=representation' }),
      body: JSON.stringify(rowObj)
    });
    if (!res.ok) throw new Error('DB_' + res.status);
    const out = await res.json();
    return out && out[0];
  }
  async function deleteRow(id) {
    const res = await fetch(CFG.url + '/rest/v1/' + CFG.table + '?id=eq.' + encodeURIComponent(id), {
      method: 'DELETE', headers: apiHeaders()
    });
    if (!res.ok) throw new Error('DB_' + res.status);
    return true;
  }
  async function storagePut(path, blob) {
    return fetch(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, {
      method: 'POST',
      headers: apiHeaders({ 'Content-Type': 'application/octet-stream', 'x-upsert': 'true', 'cache-control': '3600' }),
      body: blob
    });
  }
  async function storageGet(path) {
    return fetch(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, { headers: apiHeaders(), cache: 'no-store' });
  }
  async function storageDel(path) {
    return fetch(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, { method: 'DELETE', headers: apiHeaders() });
  }

  /* ================= IndexedDB (오프라인 첨부 대기) ================= */
  function idbOpen() {
    return new Promise(function (res, rej) {
      if (!window.indexedDB) { rej(new Error('no-idb')); return; }
      const r = indexedDB.open(CFG.idbName, 1);
      r.onupgradeneeded = function () { if (!r.result.objectStoreNames.contains(CFG.idbStore)) r.result.createObjectStore(CFG.idbStore); };
      r.onsuccess = function () { res(r.result); };
      r.onerror = function () { rej(r.error || new Error('idb-open')); };
    });
  }
  async function idbPut(key, blob) {
    try {
      const db = await idbOpen();
      await new Promise(function (res, rej) {
        const tx = db.transaction(CFG.idbStore, 'readwrite');
        tx.objectStore(CFG.idbStore).put(blob, key);
        tx.oncomplete = function () { res(); };
        tx.onerror = function () { rej(tx.error); };
      });
    } catch (e) { S.memBlobs.set(key, blob); }
  }
  async function idbGet(key) {
    if (S.memBlobs.has(key)) return S.memBlobs.get(key);
    try {
      const db = await idbOpen();
      return await new Promise(function (res, rej) {
        const tx = db.transaction(CFG.idbStore, 'readonly');
        const rq = tx.objectStore(CFG.idbStore).get(key);
        rq.onsuccess = function () { res(rq.result || null); };
        rq.onerror = function () { rej(rq.error); };
      });
    } catch (e) { return null; }
  }
  async function idbDel(key) {
    S.memBlobs.delete(key);
    try {
      const db = await idbOpen();
      await new Promise(function (res, rej) {
        const tx = db.transaction(CFG.idbStore, 'readwrite');
        tx.objectStore(CFG.idbStore).delete(key);
        tx.oncomplete = function () { res(); };
        tx.onerror = function () { rej(tx.error); };
      });
    } catch (e) { /* ignore */ }
  }

  /* ================= 로컬 저장 ================= */
  function normalizeMsg(m) {
    const o = {
      localId: String(m.localId || uuid()),
      id: m.id || null,
      kind: (m.kind === 'image' || m.kind === 'file') ? m.kind : 'text',
      text: typeof m.text === 'string' ? m.text : '',
      name: typeof m.name === 'string' ? m.name : '',
      mime: typeof m.mime === 'string' ? m.mime : '',
      size: Number(m.size) || 0,
      ts: Number(m.ts) || Date.now(),
      createdAt: m.createdAt || null,
      filePath: m.filePath || null,
      fileSize: Number(m.fileSize) || 0,
      status: m.status || (m.id ? 'saved' : 'offline')
    };
    if (!o.id && o.status === 'sending') o.status = 'offline';   // 새로고침으로 끊긴 전송은 다시 대기
    if (o.id) o.status = 'saved';
    return o;
  }
  function loadLocalData() {
    try {
      const raw = localStorage.getItem(CFG.dataLS);
      if (!raw) return;
      const d = JSON.parse(raw);
      if (d && Array.isArray(d.messages)) S.messages = d.messages.map(normalizeMsg);
    } catch (e) { /* ignore */ }
    S.messages.sort(function (a, b) { return msgTime(a) - msgTime(b); });
  }
  function persist() {
    try {
      localStorage.setItem(CFG.dataLS, JSON.stringify({ v: 2, messages: S.messages }));
    } catch (e) { /* ignore */ }
  }
  function updateMsg(localId, patch) {
    const m = S.messages.find(function (x) { return x.localId === localId; });
    if (!m) return null;
    for (const k in patch) m[k] = patch[k];
    persist();
    return m;
  }

  /* ================= 수거(ack) ================= */
  function latestAck() {
    let best = null;
    for (const a of S.acks) {
      if (isNaN(a.upto)) continue;
      if (!best || a.upto > best.upto) best = a;
    }
    return best;
  }
  function isCollected(m, ack) {
    return !!(ack && m.createdAt && Date.parse(m.createdAt) <= ack.upto);
  }

  /* ================= 불러오기(pull) ================= */
  async function pull() {
    if (!S.cryptoKey || !S.roomHash) return false;
    if (!navigator.onLine) { S.online = false; updateConn(); return false; }
    try {
      const url = CFG.url + '/rest/v1/' + CFG.table +
        '?select=id,kind,payload,file_path,file_size,created_at&room_hash=eq.' + encodeURIComponent(S.roomHash) +
        '&order=created_at.asc&limit=' + CFG.limit;
      const res = await fetch(url, { headers: apiHeaders(), cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP_' + res.status);
      const rows = await res.json();
      const serverMsgs = [];
      const seen = new Set();
      const acks = [];
      for (const row of rows) {
        let p = null;
        try { p = await decryptJson(row.payload, S.cryptoKey); } catch (e) { continue; }
        if (!p || typeof p !== 'object') continue;
        if (row.kind === 'ack' || p.type === 'collected') {
          const up = Date.parse(p.upto || '');
          if (!isNaN(up)) acks.push({ rowId: row.id, upto: up, uptoIso: p.upto });
          continue;
        }
        const lid = String(p.cid || p.id || row.id);
        if (seen.has(lid)) continue;              // 같은 cid 중복 행은 하나만 표시
        seen.add(lid);
        serverMsgs.push({
          localId: lid,
          id: row.id,
          kind: row.kind === 'image' ? 'image' : (row.kind === 'file' ? 'file' : 'text'),
          text: typeof p.text === 'string' ? p.text : '',
          name: p.name || '', mime: p.mime || '', size: Number(p.size) || 0,
          ts: Number(p.ts) || Date.parse(row.created_at) || Date.now(),
          createdAt: row.created_at,
          filePath: row.file_path || null,
          fileSize: Number(row.file_size) || 0,
          status: 'saved'
        });
      }
      // 아직 서버에 올라가지 못한 로컬 대기 말풍선은 그대로 유지
      const pending = S.messages.filter(function (m) { return !m.id && !seen.has(m.localId); });
      for (const m of pending) { if (m.status === 'sending') m.status = 'offline'; }
      S.messages = serverMsgs.concat(pending);
      S.messages.sort(function (a, b) { return msgTime(a) - msgTime(b); });
      S.acks = acks;
      // 서버에 올라간 첨부는 IndexedDB 대기본 정리
      for (const lid of seen) {
        const m = S.messages.find(function (x) { return x.localId === lid; });
        if (m && m.id && (m.kind === 'image' || m.kind === 'file')) idbDel(lid);
      }
      S.dbError = false;
      S.online = true;
      persist();
      render();
      updateConn();
      return true;
    } catch (e) {
      const msg = String((e && e.message) || '');
      if (/^HTTP_/.test(msg)) S.dbError = true; else S.online = false;
      updateConn();
      return false;
    }
  }

  /* ================= 보내기 ================= */
  async function flushMessage(m) {
    if (!m || m.id || !S.cryptoKey) return;
    if (S.busy.has(m.localId)) return;
    if (!navigator.onLine) { updateMsg(m.localId, { status: 'offline' }); render(); return; }
    S.busy.add(m.localId);
    updateMsg(m.localId, { status: 'sending' });
    render();
    try {
      let filePath = m.filePath || null;
      let fileSize = m.fileSize || 0;
      if (m.kind === 'image' || m.kind === 'file') {
        if (!filePath) {
          const blob = await idbGet(m.localId);
          if (!blob) throw new Error('MISSING_BLOB');
          const buf = new Uint8Array(await blob.arrayBuffer());
          const encBytes = await encryptBytes(buf, S.cryptoKey);
          filePath = S.roomHash + '/' + m.localId + '.enc';
          const up = await storagePut(filePath, new Blob([encBytes], { type: 'application/octet-stream' }));
          if (!up.ok) throw new Error('STORAGE_' + up.status);
          fileSize = encBytes.length;
          updateMsg(m.localId, { filePath: filePath, fileSize: fileSize });
        }
      }
      const pobj = { v: 2, cid: m.localId, type: m.kind, text: m.text || '', ts: m.ts };
      if (m.kind !== 'text') { pobj.name = m.name; pobj.mime = m.mime; pobj.size = m.size; }
      const payload = await encryptJson(pobj, S.cryptoKey);
      const row = { room_hash: S.roomHash, kind: m.kind, payload: payload, file_size: fileSize || 0 };
      if (filePath) row.file_path = filePath;
      const saved = await insertRow(row);
      S.busy.delete(m.localId);
      updateMsg(m.localId, {
        id: saved && saved.id ? saved.id : null,
        createdAt: (saved && saved.created_at) || new Date().toISOString(),
        status: 'saved'
      });
      if (m.kind !== 'text') {
        // 로컬 미리보기 URL을 서버 경로 키로 옮겨 다시 받지 않게 함
        if (m.kind === 'image' && filePath) {
          const localUrl = S.blobUrls.get('local:' + m.localId);
          if (localUrl) {
            S.blobUrls.delete('local:' + m.localId);
            if (!S.blobUrls.has('path:' + filePath)) S.blobUrls.set('path:' + filePath, localUrl);
            else { try { URL.revokeObjectURL(localUrl); } catch (e) {} }
          }
        }
        idbDel(m.localId);
      }
      persist();
      render();
      updateConn();
    } catch (e) {
      S.busy.delete(m.localId);
      const msg = String((e && e.message) || '');
      const offline = !navigator.onLine || /Failed to fetch|NetworkError|Load failed|fetch/i.test(msg);
      updateMsg(m.localId, { status: offline ? 'offline' : 'failed' });
      render();
      updateConn();
      if (!offline) toast('저장하지 못했어요. 말풍선의 ‘다시 시도’를 눌러 주세요.', 3200);
    }
  }

  function retryPending() {
    if (!navigator.onLine) return;
    const list = S.messages.filter(function (m) { return !m.id && m.status === 'offline'; });
    list.forEach(function (m) { flushMessage(m); });
  }

  function sendTextMessage(text) {
    const m = {
      localId: uuid(), id: null, kind: 'text', text: text, name: '', mime: '', size: 0,
      ts: Date.now(), createdAt: null, filePath: null, fileSize: 0,
      status: navigator.onLine ? 'sending' : 'offline'
    };
    S.messages.push(m);
    persist();
    render();
    scrollToBottom();
    updateConn();
    flushMessage(m);
  }

  async function sendFileMessage(file, text) {
    if (file.size > CFG.maxFile) {
      toast('“' + file.name + '”은(는) 50MB를 넘어 첨부할 수 없어요.', 3200);
      return;
    }
    const isImage = /^image\//i.test(file.type || '');
    const m = {
      localId: uuid(), id: null, kind: isImage ? 'image' : 'file', text: text || '',
      name: file.name || (isImage ? '사진' : '파일'),
      mime: file.type || 'application/octet-stream',
      size: file.size || 0,
      ts: Date.now(), createdAt: null, filePath: null, fileSize: 0,
      status: navigator.onLine ? 'sending' : 'offline'
    };
    try {
      await idbPut(m.localId, file);
    } catch (e) { toast('첨부를 준비하지 못했어요.', 2800); return; }
    if (isImage) {
      const url = URL.createObjectURL(file);
      S.blobUrls.set('local:' + m.localId, url);
    }
    S.messages.push(m);
    persist();
    render();
    scrollToBottom();
    updateConn();
    flushMessage(m);
  }

  function send() {
    if (!S.cryptoKey) return;
    const input = $('input');
    const text = cleanText(input.value);
    const files = S.pendingFiles.slice();
    if (!text && !files.length) return;
    input.value = '';
    autosize(input);
    if (files.length) {
      S.pendingFiles = [];
      renderAttachStrip();
      files.forEach(function (pf, i) { sendFileMessage(pf.file, i === 0 ? text : ''); });
    } else {
      sendTextMessage(text);
    }
    updateSendBtn();
  }

  /* ================= 삭제 ================= */
  function askDelete(m) {
    S.confirmTarget = m;
    $('confirmMsg').textContent = (m.kind !== 'text')
      ? '이 말풍선과 저장된 첨부 파일을 삭제할까요? 되돌릴 수 없어요.'
      : '이 말풍선을 삭제할까요? 되돌릴 수 없어요.';
    $('confirmModal').hidden = false;
  }
  async function deleteMessage(m) {
    if (m.id) {
      if (!navigator.onLine) { toast('오프라인에서는 삭제할 수 없어요. 연결되면 다시 시도해 주세요.', 3000); return false; }
      try {
        await deleteRow(m.id);
        if (m.filePath) {
          const d = await storageDel(m.filePath);
          if (!d.ok && d.status !== 404) toast('말풍선은 지웠지만 첨부 파일 정리에 실패했어요.', 3000);
        }
      } catch (e) {
        console.error(e);
        toast('삭제하지 못했어요. 연결을 확인하고 다시 시도해 주세요.', 3000);
        return false;
      }
    } else {
      await idbDel(m.localId);
    }
    const keys = ['local:' + m.localId];
    if (m.filePath) keys.push('path:' + m.filePath);
    keys.forEach(function (k) {
      const u = S.blobUrls.get(k);
      if (u) { try { URL.revokeObjectURL(u); } catch (e) {} S.blobUrls.delete(k); }
    });
    S.messages = S.messages.filter(function (x) { return x.localId !== m.localId; });
    persist();
    render();
    updateConn();
    toast('삭제했어요', 1600);
    return true;
  }

  /* ================= 복사 ================= */
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) { /* fallback */ }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.opacity = '0'; ta.style.top = '0'; ta.style.left = '0';
      document.body.appendChild(ta);
      ta.select(); ta.setSelectionRange(0, text.length);
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) { return false; }
  }
  function showCopyModal(text) {
    $('copyArea').value = text;
    $('copyModal').hidden = false;
    setTimeout(function () { try { $('copyArea').focus(); $('copyArea').select(); } catch (e) {} }, 60);
  }
  function buildAllText() {
    const msgs = S.messages.slice().sort(function (a, b) { return msgTime(a) - msgTime(b); });
    const head = '[똑띠 버퍼] ' + full(Date.now()) + ' (' + msgs.length + '건)';
    const blocks = msgs.map(function (m) {
      let body;
      if (m.kind === 'text') {
        body = m.text.replace(/\n/g, '\n  ');
      } else {
        body = (m.kind === 'image' ? '[사진] ' : '[파일] ') + m.name + (m.size ? ' (' + fmtSize(m.size) + ')' : '') +
          (m.text ? '\n  ' + m.text.replace(/\n/g, '\n  ') : '');
      }
      return '[' + full(msgTime(m)) + '] ' + body;
    });
    return head + '\n\n' + blocks.join('\n\n');
  }
  async function copyAll() {
    if (!S.messages.length) { toast('복사할 말풍선이 없어요.', 1800); return; }
    const text = buildAllText();
    const ok = await copyText(text);
    if (ok) toast('전체 복사했어요 (' + S.messages.length + '건)', 1800);
    else showCopyModal(text);
  }
  async function copyOne(m) {
    let text;
    if (m.kind === 'text') text = m.text;
    else text = (m.kind === 'image' ? '[사진] ' : '[파일] ') + m.name + (m.text ? '\n' + m.text : '');
    const ok = await copyText(text);
    if (ok) toast('복사했어요', 1500); else showCopyModal(text);
  }

  /* ================= 이미지·파일 ================= */
  function blobKeyOf(m) { return m.filePath ? 'path:' + m.filePath : 'local:' + m.localId; }

  function queueImage(m, imgEl, phEl) {
    const key = blobKeyOf(m);
    const cached = S.blobUrls.get(key);
    if (cached) { imgEl.src = cached; imgEl.hidden = false; if (phEl) phEl.remove(); return; }
    if (!m.filePath) { if (phEl) phEl.textContent = '사진을 불러올 수 없어요'; return; }
    S.imgQueue.push({ m: m, key: key, imgEl: imgEl, phEl: phEl });
    runImageQueue();
  }
  async function runImageQueue() {
    if (S.imgBusy) return;
    S.imgBusy = true;
    while (S.imgQueue.length) {
      const job = S.imgQueue.shift();
      try {
        let url = S.blobUrls.get(job.key);
        if (!url) {
          const res = await storageGet(job.m.filePath);
          if (!res.ok) throw new Error('storage ' + res.status);
          const bytes = await decryptBytes(new Uint8Array(await res.arrayBuffer()), S.cryptoKey);
          url = URL.createObjectURL(new Blob([bytes], { type: job.m.mime || 'image/jpeg' }));
          S.blobUrls.set(job.key, url);
        }
        if (job.imgEl.isConnected) { job.imgEl.src = url; job.imgEl.hidden = false; }
        if (job.phEl && job.phEl.isConnected) job.phEl.remove();
      } catch (e) {
        if (job.phEl && job.phEl.isConnected) job.phEl.textContent = '사진을 불러올 수 없어요';
      }
    }
    S.imgBusy = false;
  }
  async function getImageUrl(m) {
    const key = blobKeyOf(m);
    const cached = S.blobUrls.get(key);
    if (cached) return cached;
    if (!m.filePath) return null;
    const res = await storageGet(m.filePath);
    if (!res.ok) throw new Error('storage ' + res.status);
    const bytes = await decryptBytes(new Uint8Array(await res.arrayBuffer()), S.cryptoKey);
    const url = URL.createObjectURL(new Blob([bytes], { type: m.mime || 'image/jpeg' }));
    S.blobUrls.set(key, url);
    return url;
  }
  async function openLightboxFor(m) {
    try {
      const url = await getImageUrl(m);
      if (!url) { toast('사진을 열 수 없어요.', 2000); return; }
      S.lightbox = { url: url, name: m.name || '사진.jpg' };
      $('lbImg').src = url;
      $('lightbox').hidden = false;
    } catch (e) { toast('사진을 열 수 없어요.', 2000); }
  }
  async function downloadMsg(m, btn) {
    const old = btn.textContent;
    btn.textContent = '여는 중…'; btn.disabled = true;
    try {
      let blob;
      if (m.filePath) {
        const cached = S.blobUrls.get(blobKeyOf(m));
        if (cached) {
          blob = await (await fetch(cached)).blob();
        } else {
          const res = await storageGet(m.filePath);
          if (!res.ok) throw new Error('storage ' + res.status);
          const bytes = await decryptBytes(new Uint8Array(await res.arrayBuffer()), S.cryptoKey);
          blob = new Blob([bytes], { type: m.mime || 'application/octet-stream' });
        }
      } else {
        const b = await idbGet(m.localId);
        if (!b) throw new Error('missing');
        blob = b;
      }
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = m.name || 'file';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 60000);
      btn.textContent = '저장됨 ✓';
      setTimeout(function () { if (btn.isConnected) btn.textContent = old; }, 1500);
    } catch (e) {
      console.error(e);
      toast('파일을 열지 못했어요. 잠시 뒤 다시 시도해 주세요.', 2600);
      btn.textContent = old;
    } finally { btn.disabled = false; }
  }

  /* ================= 그리기 ================= */
  function statusInfo(m, ack) {
    if (m.status === 'saved') {
      if (isCollected(m, ack)) return { text: '✓ 수거됨', cls: 'ok' };
      return { text: '저장됨 · 자동 수거 대기', cls: 'wait' };
    }
    if (m.status === 'sending') return { text: '전송 중…', cls: 'sending' };
    if (m.status === 'offline') return { text: '오프라인 대기', cls: 'offline' };
    if (m.status === 'failed') return { text: '저장 실패', cls: 'fail' };
    return { text: '', cls: '' };
  }

  function buildEmpty() {
    const wrap = document.createElement('div');
    wrap.className = 'empty';
    wrap.innerHTML =
      '<span class="avatar avatar-lg" aria-hidden="true">' +
      '<svg viewBox="0 0 512 512" aria-hidden="true">' +
      '<path d="M152 150 H360 V262 H152 V374 H360" fill="none" stroke="#2b7a30" stroke-width="70" stroke-linecap="round" stroke-linejoin="round"/>' +
      '<path d="M152 150 H360 V262 H152 V374 H360" fill="none" stroke="url(#tk-body)" stroke-width="56" stroke-linecap="round" stroke-linejoin="round"/>' +
      '<ellipse cx="215" cy="206" rx="14" ry="17" fill="#143018"/><ellipse cx="297" cy="206" rx="14" ry="17" fill="#143018"/>' +
      '<circle cx="210" cy="199" r="5.2" fill="#fff"/><circle cx="292" cy="199" r="5.2" fill="#fff"/>' +
      '<ellipse cx="184" cy="222" rx="11" ry="6.5" fill="#ff9aa6" opacity=".55"/><ellipse cx="328" cy="222" rx="11" ry="6.5" fill="#ff9aa6" opacity=".55"/>' +
      '<path d="M243 220 Q256 231 269 220" fill="none" stroke="#143018" stroke-width="5" stroke-linecap="round"/>' +
      '</svg></span>' +
      '<p class="e-title">크레딧이 막혔을 때 생각난 말을<br>여기에 남겨 두세요.</p>' +
      '<p class="e-sub">보내는 즉시 암호화되어 저장되고, 똑띠가 새벽에 가져갑니다.</p>';
    return wrap;
  }

  function buildMsgEl(m, ack) {
    const el = document.createElement('div');
    el.className = 'msg';
    el.dataset.id = m.localId;

    const bubble = document.createElement('div');
    bubble.className = 'bubble';

    if (m.kind === 'image') {
      bubble.classList.add('media');
      if (m.text) bubble.classList.add('has-text');
      const btn = document.createElement('button');
      btn.type = 'button'; btn.className = 'img-btn'; btn.dataset.act = 'open';
      btn.setAttribute('aria-label', '사진 크게 보기');
      const img = document.createElement('img');
      img.alt = m.name || '첨부한 사진';
      img.hidden = true;
      img.decoding = 'async';
      const ph = document.createElement('div');
      ph.className = 'img-ph';
      ph.textContent = '사진 불러오는 중…';
      btn.appendChild(img); btn.appendChild(ph);
      bubble.appendChild(btn);
      queueImage(m, img, ph);
    } else if (m.kind === 'file') {
      const chip = document.createElement('div');
      chip.className = 'file-chip';
      const ico = document.createElement('span'); ico.className = 'file-ico'; ico.textContent = '📎'; ico.setAttribute('aria-hidden', 'true');
      const meta = document.createElement('div'); meta.className = 'file-meta';
      const nm = document.createElement('span'); nm.className = 'file-name'; nm.textContent = m.name || '파일';
      const sz = document.createElement('span'); sz.className = 'file-size'; sz.textContent = fmtSize(m.size);
      meta.appendChild(nm); meta.appendChild(sz);
      const dl = document.createElement('button');
      dl.type = 'button'; dl.className = 'file-dl'; dl.dataset.act = 'download'; dl.textContent = '받기';
      chip.appendChild(ico); chip.appendChild(meta); chip.appendChild(dl);
      bubble.appendChild(chip);
    }

    if (m.text) {
      const p = document.createElement('p');
      p.className = 'text';
      p.textContent = m.text;
      bubble.appendChild(p);
    }
    el.appendChild(bubble);

    const meta = document.createElement('div');
    meta.className = 'meta';
    const tm = document.createElement('span');
    tm.className = 'time';
    tm.textContent = fmtTime(msgTime(m));
    meta.appendChild(tm);

    const st = statusInfo(m, ack);
    if (st.text) {
      const s = document.createElement('span');
      s.className = 'st ' + st.cls;
      s.textContent = st.text;
      meta.appendChild(s);
    }
    if (!m.id && m.status === 'failed') {
      const rt = document.createElement('button');
      rt.type = 'button'; rt.className = 'act retry'; rt.dataset.act = 'retry'; rt.textContent = '다시 시도';
      meta.appendChild(rt);
    }
    const cp = document.createElement('button');
    cp.type = 'button'; cp.className = 'act'; cp.dataset.act = 'copy'; cp.textContent = '복사';
    cp.setAttribute('aria-label', '이 말풍선 복사');
    meta.appendChild(cp);

    const del = document.createElement('button');
    del.type = 'button'; del.className = 'act del'; del.dataset.act = 'delete'; del.textContent = '삭제';
    del.setAttribute('aria-label', '이 말풍선 삭제');
    meta.appendChild(del);

    el.appendChild(meta);
    return el;
  }

  function render() {
    const inner = $('chatInner');
    if (!inner) return;
    const ack = latestAck();
    inner.textContent = '';
    const msgs = S.messages.slice().sort(function (a, b) { return msgTime(a) - msgTime(b); });
    if (!msgs.length) {
      inner.appendChild(buildEmpty());
      return;
    }
    let lastDay = '';
    let dividerDone = false;
    msgs.forEach(function (m, i) {
      const t = msgTime(m);
      const day = ymd(t);
      if (day !== lastDay) {
        lastDay = day;
        const sep = document.createElement('div');
        sep.className = 'day-sep';
        sep.textContent = dayLabel(t);
        inner.appendChild(sep);
      }
      inner.appendChild(buildMsgEl(m, ack));
      if (ack && !dividerDone && isCollected(m, ack)) {
        const next = msgs[i + 1];
        if (!next || !isCollected(next, ack)) {
          dividerDone = true;
          const d = document.createElement('div');
          d.className = 'ack-sep';
          d.textContent = '✓ 똑띠가 ' + fmtTime(ack.upto) + '까지 수거했어요';
          inner.appendChild(d);
        }
      }
    });
  }

  function updateConn() {
    const dot = $('connDot');
    const txt = $('connText');
    if (!dot || !txt) return;
    const n = S.messages.length;
    if (!S.online) {
      dot.className = 'dot off';
      txt.textContent = '오프라인 · 연결되면 자동 전송';
    } else if (S.dbError) {
      dot.className = 'dot err';
      txt.textContent = '저장소 연결 확인 필요';
    } else {
      dot.className = 'dot';
      txt.textContent = n + '개 말풍선 · 온라인';
    }
  }

  function scrollToBottom() {
    const chat = $('chat');
    if (!chat) return;
    requestAnimationFrame(function () { chat.scrollTop = chat.scrollHeight; });
  }

  /* ================= 컴포저 ================= */
  function autosize(el) {
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 140) + 'px';
  }
  function updateSendBtn() {
    const input = $('input');
    const has = (cleanText(input.value).length > 0) || S.pendingFiles.length > 0;
    $('btnSend').disabled = !has;
  }
  function addFiles(fileList) {
    const files = Array.from(fileList || []);
    for (const f of files) {
      if (f.size > CFG.maxFile) { toast('“' + f.name + '”은(는) 50MB를 넘어 첨부할 수 없어요.', 3000); continue; }
      const isImage = /^image\//i.test(f.type || '');
      S.pendingFiles.push({ tmpId: uuid(), file: f, url: isImage ? URL.createObjectURL(f) : null });
    }
    renderAttachStrip();
    updateSendBtn();
  }
  function renderAttachStrip() {
    const strip = $('attachStrip');
    strip.textContent = '';
    if (!S.pendingFiles.length) { strip.hidden = true; return; }
    strip.hidden = false;
    S.pendingFiles.forEach(function (pf) {
      const box = document.createElement('div');
      box.className = 'att';
      if (pf.url) {
        const img = document.createElement('img');
        img.className = 'att-thumb'; img.src = pf.url; img.alt = '';
        box.appendChild(img);
      } else {
        const ico = document.createElement('span');
        ico.className = 'att-ico'; ico.textContent = '📎'; ico.setAttribute('aria-hidden', 'true');
        box.appendChild(ico);
      }
      const nm = document.createElement('span');
      nm.className = 'att-name'; nm.textContent = pf.file.name;
      box.appendChild(nm);
      const rm = document.createElement('button');
      rm.type = 'button'; rm.className = 'att-rm'; rm.textContent = '✕';
      rm.setAttribute('aria-label', pf.file.name + ' 첨부 취소');
      rm.addEventListener('click', function () {
        if (pf.url) { try { URL.revokeObjectURL(pf.url); } catch (e) {} }
        S.pendingFiles = S.pendingFiles.filter(function (x) { return x.tmpId !== pf.tmpId; });
        renderAttachStrip();
        updateSendBtn();
      });
      box.appendChild(rm);
      strip.appendChild(box);
    });
  }

  /* ================= 테마·설정 ================= */
  function applyTheme() {
    const sysDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const dark = S.theme === 'dark' || (S.theme !== 'light' && sysDark);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    document.querySelectorAll('#segTheme .seg-btn').forEach(function (b) {
      b.classList.toggle('on', b.dataset.themeOpt === S.theme);
    });
  }
  function applyEnter() {
    document.querySelectorAll('#segEnter .seg-btn').forEach(function (b) {
      b.classList.toggle('on', b.dataset.enterOpt === S.enter);
    });
  }
  function loadSettings() {
    try { S.theme = localStorage.getItem(CFG.themeLS) || 'auto'; } catch (e) { S.theme = 'auto'; }
    if (['auto', 'light', 'dark'].indexOf(S.theme) < 0) S.theme = 'auto';
    try { S.enter = localStorage.getItem(CFG.enterLS) || 'newline'; } catch (e) { S.enter = 'newline'; }
    if (['newline', 'send'].indexOf(S.enter) < 0) S.enter = 'newline';
    try { S.installDismissed = localStorage.getItem(CFG.installLS) === '1'; } catch (e) {}
    applyTheme();
    applyEnter();
    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      if (mq.addEventListener) mq.addEventListener('change', function () { if (S.theme === 'auto') applyTheme(); });
    }
  }

  /* ================= 설치(PWA) 배너 ================= */
  function isStandalone() {
    return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
  }
  function showInstallBanner(mode) {
    const b = $('installBanner');
    if (!b || isStandalone()) return;
    b.dataset.mode = mode;
    if (mode === 'ios') {
      $('installText').textContent = '공유 버튼을 누른 뒤 ‘홈 화면에 추가’를 선택하면 앱처럼 열려요.';
      $('btnInstall').hidden = true;
    } else {
      $('installText').innerHTML = '홈 화면에 <strong>똑띠</strong> 앱으로 설치해 두세요.';
      $('btnInstall').hidden = false;
    }
    b.hidden = false;
  }
  function hideInstallBanner(remember) {
    const b = $('installBanner');
    if (b) b.hidden = true;
    if (remember) { S.installDismissed = true; try { localStorage.setItem(CFG.installLS, '1'); } catch (e) {} }
  }
  function setupInstall() {
    if (isStandalone()) return;
    window.addEventListener('beforeinstallprompt', function (e) {
      e.preventDefault();
      S.installEvent = e;
      S.installMode = 'android';
      if (S.loaded && !S.installDismissed) showInstallBanner('android');
    });
    window.addEventListener('appinstalled', function () { S.installEvent = null; hideInstallBanner(true); });
    const ua = navigator.userAgent || '';
    if (/iphone|ipad|ipod/i.test(ua) && !S.installDismissed) {
      S.installMode = 'ios';
      if (S.loaded) showInstallBanner('ios');
    }
  }

  /* ================= 키 없음 화면 ================= */
  function showGate(errMsg) {
    $('gate').hidden = false;
    $('appbar').hidden = true;
    $('chat').hidden = true;
    $('composer').hidden = true;
    if (errMsg) {
      const e = $('keyErr');
      e.textContent = errMsg;
      e.hidden = false;
    }
  }
  async function saveKeyFromGate() {
    const val = $('keyInput').value.trim();
    const err = $('keyErr');
    err.hidden = true;
    if (!val) { err.textContent = '전용 키를 붙여넣어 주세요.'; err.hidden = false; return; }
    let ok = false;
    try { ok = await connect(val); } catch (e) { ok = false; }
    if (!ok) {
      err.textContent = '키가 올바르지 않아요. 전용 링크의 #key= 뒤 값을 그대로 붙여넣어 주세요.';
      err.hidden = false;
      return;
    }
    try { localStorage.setItem(CFG.keyLS, S.secret); } catch (e) {}
    $('keyInput').value = '';
    enterApp();
  }

  async function enterApp() {
    $('gate').hidden = true;
    $('appbar').hidden = false;
    $('chat').hidden = false;
    $('composer').hidden = false;
    S.loaded = true;
    loadLocalData();
    // 오프라인 대기 중인 첨부 복원 + 미리보기 URL
    for (const m of S.messages) {
      if (!m.id && (m.kind === 'image' || m.kind === 'file')) {
        const blob = await idbGet(m.localId);
        if (blob && m.kind === 'image') {
          const url = URL.createObjectURL(blob);
          S.blobUrls.set('local:' + m.localId, url);
        }
      }
    }
    applyTheme();
    render();
    updateConn();
    scrollToBottom();
    if (S.installMode && !S.installDismissed) showInstallBanner(S.installMode);
    pull().then(function () { scrollToBottom(); });
    startTimers();
  }

  function startTimers() {
    if (!S.pollTimer) S.pollTimer = setInterval(function () { if (!document.hidden) pull(); }, CFG.pollMs);
    if (!S.retryTimer) S.retryTimer = setInterval(function () { retryPending(); }, CFG.retryMs);
  }

  /* ================= 이벤트 ================= */
  function bindEvents() {
    const input = $('input');
    input.addEventListener('input', function () { autosize(input); updateSendBtn(); });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        if (S.enter === 'send') { e.preventDefault(); send(); }
      }
    });
    $('btnSend').addEventListener('click', send);

    $('fileInput').addEventListener('change', function (e) {
      addFiles(e.target.files);
      e.target.value = '';
    });
    // 모바일에서 붙여넣은 이미지·파일도 첨부할 수 있게
    input.addEventListener('paste', function (e) {
      const items = e.clipboardData && e.clipboardData.items;
      if (!items) return;
      const files = [];
      for (const it of items) {
        if (it.kind === 'file') {
          const f = it.getAsFile();
          if (f) files.push(f);
        }
      }
      if (files.length) { e.preventDefault(); addFiles(files); }
    });

    $('chatInner').addEventListener('click', function (e) {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const el = btn.closest('.msg');
      if (!el) return;
      const m = S.messages.find(function (x) { return x.localId === el.dataset.id; });
      if (!m) return;
      const act = btn.dataset.act;
      if (act === 'copy') copyOne(m);
      else if (act === 'delete') askDelete(m);
      else if (act === 'retry') flushMessage(m);
      else if (act === 'open') openLightboxFor(m);
      else if (act === 'download') downloadMsg(m, btn);
    });

    $('btnCopyAll').addEventListener('click', copyAll);
    $('btnSettings').addEventListener('click', function () { $('settingsModal').hidden = false; });

    document.querySelectorAll('#segTheme .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () {
        S.theme = b.dataset.themeOpt;
        try { localStorage.setItem(CFG.themeLS, S.theme); } catch (e) {}
        applyTheme();
      });
    });
    document.querySelectorAll('#segEnter .seg-btn').forEach(function (b) {
      b.addEventListener('click', function () {
        S.enter = b.dataset.enterOpt;
        try { localStorage.setItem(CFG.enterLS, S.enter); } catch (e) {}
        applyEnter();
      });
    });

    document.querySelectorAll('.modal').forEach(function (modal) {
      modal.addEventListener('click', function (e) { if (e.target === modal) modal.hidden = true; });
      modal.querySelectorAll('[data-close]').forEach(function (b) {
        b.addEventListener('click', function () { modal.hidden = true; });
      });
    });

    $('btnConfirmNo').addEventListener('click', function () { $('confirmModal').hidden = true; S.confirmTarget = null; });
    $('btnConfirmYes').addEventListener('click', function () {
      $('confirmModal').hidden = true;
      const m = S.confirmTarget; S.confirmTarget = null;
      if (m) deleteMessage(m);
    });

    $('btnCopySelect').addEventListener('click', function () {
      const ta = $('copyArea'); ta.focus(); ta.select();
      try { document.execCommand('copy'); toast('복사했어요', 1400); } catch (e) {}
    });

    $('btnLbClose').addEventListener('click', function () { $('lightbox').hidden = true; S.lightbox = null; });
    $('lightbox').addEventListener('click', function (e) { if (e.target === $('lightbox')) { $('lightbox').hidden = true; S.lightbox = null; } });
    $('btnLbDownload').addEventListener('click', function () {
      if (!S.lightbox) return;
      const a = document.createElement('a');
      a.href = S.lightbox.url; a.download = S.lightbox.name || 'photo.jpg';
      document.body.appendChild(a); a.click(); a.remove();
      toast('원본 저장을 시작했어요', 1500);
    });

    $('btnKeySave').addEventListener('click', saveKeyFromGate);
    $('keyInput').addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) saveKeyFromGate(); });

    $('btnInstall').addEventListener('click', async function () {
      const ev = S.installEvent;
      if (!ev) { hideInstallBanner(false); return; }
      try { await ev.prompt(); await (ev.userChoice || Promise.resolve()); } catch (e) {}
      S.installEvent = null;
      hideInstallBanner(false);
    });
    $('btnInstallClose').addEventListener('click', function () { hideInstallBanner(true); });

    window.addEventListener('online', function () {
      S.online = true;
      updateConn();
      pull().then(retryPending);
    });
    window.addEventListener('offline', function () {
      S.online = false;
      updateConn();
    });
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden && S.loaded) pull().then(retryPending);
    });
    window.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (!$('lightbox').hidden) { $('lightbox').hidden = true; S.lightbox = null; return; }
      document.querySelectorAll('.modal').forEach(function (m) { m.hidden = true; });
    });
  }

  /* ================= 시작 ================= */
  function readHashKey() {
    const h = location.hash || '';
    if (h.length < 2) return '';
    try {
      const p = new URLSearchParams(h.slice(1));
      return (p.get('key') || '').trim();
    } catch (e) { return ''; }
  }
  function clearHash() {
    try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {}
  }
  function registerSW() {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/ttoktti-buffer/sw.js', { scope: '/ttoktti-buffer/' }).catch(function () {});
    }
  }

  async function boot() {
    loadSettings();
    setupInstall();
    bindEvents();
    registerSW();

    const hashKey = readHashKey();
    if (hashKey) { clearHash(); }
    let secret = '';
    try { secret = localStorage.getItem(CFG.keyLS) || ''; } catch (e) {}

    if (hashKey) {
      let ok = false;
      try { ok = await connect(hashKey); } catch (e) { ok = false; }
      if (ok) {
        try { localStorage.setItem(CFG.keyLS, S.secret); } catch (e) {}
        enterApp();
        return;
      }
      if (!secret) { showGate('링크의 키가 올바르지 않아요. 전용 키를 아래에 붙여넣어 주세요.'); return; }
    }
    if (!secret) { showGate(); return; }
    let ok = false;
    try { ok = await connect(secret); } catch (e) { ok = false; }
    if (!ok) { showGate('저장된 키가 올바르지 않아요. 전용 키를 다시 붙여넣어 주세요.'); return; }
    enterApp();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
