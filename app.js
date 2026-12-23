/* 똑띠 버퍼 v2.2 — 크레딧이 막혔을 때 생각난 말을 남기면
 * 클라이언트에서 AES-GCM-256으로 암호화해 Supabase(bridge_messages / bridge-files)에 자동 저장하고,
 * 똑띠가 새벽에 같은 키로 수거해 가는 개인 채팅 버퍼.
 * - 전용 키(secret, base64url 32바이트)는 최초 접속 URL의 #key= 프래그먼트로만 받아 localStorage에 저장
 * - 이 파일에는 secret을 절대 넣지 않는다.
 * - v2.2: 실패 원인 코드 표시, 25초 타임아웃, 메모리 블롭 보존, 일시 오류 자동 재시도(3초→10초→30초), MISSING_BLOB 사진 다시 선택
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
    fetchTimeoutMs: 25000,         // Supabase 요청 타임아웃(무한 '전송 중…' 방지)
    retryDelays: [3000, 10000, 30000], // 일시 오류 자동 재시도 백오프(3초 → 10초 → 30초)
    maxAutoRetry: 3,               // 자동 재시도 최대 횟수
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
    retryTimer: null,
    retryTimers: new Map()     // localId → 자동 재시도 타이머 id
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

  /* ================= 오류 코드 · 타임아웃 ================= */
  function mkErr(code, detail) {
    const e = new Error(detail ? code + ': ' + detail : code);
    e.tbCode = code;
    e.tbDetail = detail || '';
    return e;
  }
  // 서버 응답에서는 짧은 설명 한 줄만 남긴다. 토큰·키·긴 난수처럼 민감할 수 있는 값과 평문은 싣지 않는다.
  function sanitizeDetail(raw) {
    let s = String(raw == null ? '' : raw).replace(/\s+/g, ' ').trim();
    if (!s) return '';
    try {
      const j = JSON.parse(s);
      if (j && typeof j === 'object') {
        const pick = j.message || j.error_description || j.error || j.msg || j.hint || '';
        if (pick) s = String(pick);
      }
    } catch (e) { /* JSON이 아니면 원문 그대로 다듬어 쓴다 */ }
    s = s.replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, 'Bearer ***')
      .replace(/eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*/g, '***')
      .replace(/sb_[A-Za-z0-9_\-]+/g, '***')
      .replace(/[A-Za-z0-9_\-]{32,}/g, '***')
      .replace(/<[^>]*>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (s.length > 80) s = s.slice(0, 79).trim() + '…';
    return s;
  }
  async function responseDetail(res) {
    try { return sanitizeDetail(await res.text()); } catch (e) { return ''; }
  }
  // 모든 Supabase 요청에 타임아웃을 건다 (기본 25초).
  async function fetchT(url, opts, ms) {
    const ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
    const o = {};
    if (opts) for (const k in opts) o[k] = opts[k];
    if (ctrl) o.signal = ctrl.signal;
    let timedOut = false;
    let timer = null;
    if (ctrl) timer = setTimeout(function () { timedOut = true; try { ctrl.abort(); } catch (e) {} }, ms || CFG.fetchTimeoutMs);
    try {
      return await fetch(url, o);
    } catch (e) {
      if (timedOut || (e && e.name === 'AbortError')) throw mkErr('TIMEOUT');
      throw e;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  function errCodeOf(e) {
    if (e && e.tbCode) return e.tbCode;
    const msg = String((e && e.message) || e || '');
    const m = /^([A-Z][A-Z0-9_]+)(?::|$)/.exec(msg);
    if (m) return m[1];
    if (/Failed to fetch|NetworkError|Load failed|fetch|network/i.test(msg)) return 'NETWORK';
    return 'ERR';
  }
  function errDetailOf(e) {
    if (e && e.tbDetail) return e.tbDetail;
    if (e && !e.tbCode) {
      const msg = String(e.message || '');
      if (/Failed to fetch|NetworkError|Load failed|fetch|network/i.test(msg)) return '';
      return sanitizeDetail(msg);
    }
    return '';
  }
  // 일시 오류(자동 재시도 대상)와 영구 오류(즉시 중단) 구분
  function isTransientCode(code) {
    if (!code) return false;
    if (code === 'TIMEOUT' || code === 'NETWORK' || code === 'ERR') return true;
    const m = /^(?:STORAGE|DB)_(\d{3})$/.exec(code);
    if (!m) return false;
    const st = Number(m[1]);
    return st === 408 || st === 425 || st === 429 || (st >= 500 && st <= 599);
  }

  /* ================= Supabase ================= */
  function apiHeaders(extra) {
    const h = { apikey: CFG.anonKey, Authorization: 'Bearer ' + CFG.anonKey };
    if (extra) for (const k in extra) h[k] = extra[k];
    return h;
  }
  async function insertRow(rowObj) {
    const res = await fetchT(CFG.url + '/rest/v1/' + CFG.table, {
      method: 'POST',
      headers: apiHeaders({ 'Content-Type': 'application/json', Prefer: 'return=representation' }),
      body: JSON.stringify(rowObj)
    });
    if (!res.ok) throw mkErr('DB_' + res.status, await responseDetail(res));
    const out = await res.json();
    return out && out[0];
  }
  async function deleteRow(id) {
    const res = await fetchT(CFG.url + '/rest/v1/' + CFG.table + '?id=eq.' + encodeURIComponent(id), {
      method: 'DELETE', headers: apiHeaders()
    });
    if (!res.ok) throw mkErr('DB_' + res.status, await responseDetail(res));
    return true;
  }
  async function storagePut(path, blob) {
    return fetchT(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, {
      method: 'POST',
      headers: apiHeaders({ 'Content-Type': 'application/octet-stream', 'x-upsert': 'true', 'cache-control': '3600' }),
      body: blob
    });
  }
  async function storageGet(path) {
    return fetchT(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, { headers: apiHeaders(), cache: 'no-store' });
  }
  async function storageDel(path) {
    return fetchT(CFG.url + '/storage/v1/object/' + CFG.bucket + '/' + path, { method: 'DELETE', headers: apiHeaders() });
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
    // IndexedDB와 별개로 메모리(memBlobs)에도 항상 보관한다.
    // 안드로이드가 IndexedDB의 임시 블롭을 비워 버려도 전송·재시도가 이어지도록.
    // 정리는 업로드가 완전히 saved된 뒤(또는 삭제 시) idbDel에서 함께 한다.
    S.memBlobs.set(key, blob);
    try {
      const db = await idbOpen();
      await new Promise(function (res, rej) {
        const tx = db.transaction(CFG.idbStore, 'readwrite');
        tx.objectStore(CFG.idbStore).put(blob, key);
        tx.oncomplete = function () { res(); };
        tx.onerror = function () { rej(tx.error); };
      });
    } catch (e) { /* memBlobs에 남아 있으므로 계속 진행 */ }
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
      status: m.status || (m.id ? 'saved' : 'offline'),
      errCode: typeof m.errCode === 'string' ? m.errCode : '',
      errDetail: typeof m.errDetail === 'string' ? m.errDetail : '',
      retryCount: Number(m.retryCount) || 0,
      nextRetryAt: Number(m.nextRetryAt) || 0
    };
    if (['saved', 'sending', 'offline', 'retrying', 'failed'].indexOf(o.status) < 0) o.status = o.id ? 'saved' : 'offline';
    if (!o.id && o.status === 'sending') o.status = 'offline';   // 새로고침으로 끊긴 전송은 다시 대기
    if (o.id) { o.status = 'saved'; o.errCode = ''; o.errDetail = ''; o.retryCount = 0; o.nextRetryAt = 0; }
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
      const res = await fetchT(url, { headers: apiHeaders(), cache: 'no-store' });
      if (!res.ok) throw mkErr('DB_' + res.status, await responseDetail(res));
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
      for (const m of pending) { if (m.status === 'sending' && !S.busy.has(m.localId)) m.status = 'offline'; }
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
      const code = errCodeOf(e);
      if (/^DB_/.test(code)) S.dbError = true; else S.online = false;
      updateConn();
      return false;
    }
  }

  /* ================= 보내기 ================= */
  function clearRetryTimer(localId) {
    const t = S.retryTimers.get(localId);
    if (t) { clearTimeout(t); S.retryTimers.delete(localId); }
  }
  function setRetryTimer(localId, delay) {
    clearRetryTimer(localId);
    const id = setTimeout(function () {
      S.retryTimers.delete(localId);
      const m = S.messages.find(function (x) { return x.localId === localId; });
      if (!m || m.id) return;
      flushMessage(m);
    }, Math.max(0, delay || 0));
    S.retryTimers.set(localId, id);
  }
  // 일시 오류: 3초 → 10초 → 30초 백오프로 최대 3회 자동 재시도, 그 뒤에는 사용자가 ‘다시 시도’할 때까지 멈춘다.
  function scheduleAutoRetry(m, code, detail) {
    clearRetryTimer(m.localId);
    const used = Number(m.retryCount) || 0;
    if (used >= CFG.maxAutoRetry) {
      updateMsg(m.localId, { status: 'failed', errCode: code, errDetail: detail || '', nextRetryAt: 0 });
      return 'exhausted';
    }
    const attempt = used + 1;
    const delay = CFG.retryDelays[used] || CFG.retryDelays[CFG.retryDelays.length - 1];
    updateMsg(m.localId, {
      status: 'retrying', errCode: code, errDetail: detail || '',
      retryCount: attempt, nextRetryAt: Date.now() + delay
    });
    setRetryTimer(m.localId, delay);
    return 'scheduled';
  }
  // 새로고침·백그라운드 복귀 뒤 남아 있는 자동 재시도 타이머를 되살린다.
  function restoreRetryTimers() {
    const now = Date.now();
    for (const m of S.messages) {
      if (m.id || m.status !== 'retrying' || S.retryTimers.has(m.localId)) continue;
      if (m.nextRetryAt && m.nextRetryAt > now) setRetryTimer(m.localId, m.nextRetryAt - now);
      else setRetryTimer(m.localId, 0);
    }
  }

  async function flushMessage(m, opts) {
    if (!m || m.id || !S.cryptoKey) return false;
    if (S.busy.has(m.localId)) return false;
    if (!navigator.onLine) { updateMsg(m.localId, { status: 'offline' }); render(); return false; }
    const manual = !!(opts && opts.manual);
    clearRetryTimer(m.localId);
    if (manual) {
      // 사용자가 직접 다시 시도하면 자동 재시도 횟수를 새로 센다.
      updateMsg(m.localId, { errCode: '', errDetail: '', retryCount: 0, nextRetryAt: 0 });
    }
    S.busy.add(m.localId);
    updateMsg(m.localId, { status: 'sending' });
    render();
    try {
      let filePath = m.filePath || null;   // Storage 업로드가 이미 끝난 첨부는 그 경로를 그대로 쓴다(재업로드 생략)
      let fileSize = m.fileSize || 0;
      if (m.kind === 'image' || m.kind === 'file') {
        if (!filePath) {
          const blob = await idbGet(m.localId);
          if (!blob) throw mkErr('MISSING_BLOB');
          let buf;
          try { buf = new Uint8Array(await blob.arrayBuffer()); }
          catch (e) { throw mkErr('BLOB_READ'); }
          let encBytes;
          try { encBytes = await encryptBytes(buf, S.cryptoKey); }
          catch (e) { throw mkErr('CRYPTO'); }
          filePath = S.roomHash + '/' + m.localId + '.enc';
          const up = await storagePut(filePath, new Blob([encBytes], { type: 'application/octet-stream' }));
          if (!up.ok) throw mkErr('STORAGE_' + up.status, await responseDetail(up));
          fileSize = encBytes.length;
          updateMsg(m.localId, { filePath: filePath, fileSize: fileSize });
        }
      }
      const pobj = { v: 2, cid: m.localId, type: m.kind, text: m.text || '', ts: m.ts };
      if (m.kind !== 'text') { pobj.name = m.name; pobj.mime = m.mime; pobj.size = m.size; }
      let payload;
      try { payload = await encryptJson(pobj, S.cryptoKey); }
      catch (e) { throw mkErr('CRYPTO'); }
      const row = { room_hash: S.roomHash, kind: m.kind, payload: payload, file_size: fileSize || 0 };
      if (filePath) row.file_path = filePath;
      const saved = await insertRow(row);
      S.busy.delete(m.localId);
      clearRetryTimer(m.localId);
      updateMsg(m.localId, {
        id: saved && saved.id ? saved.id : null,
        createdAt: (saved && saved.created_at) || new Date().toISOString(),
        status: 'saved', errCode: '', errDetail: '', retryCount: 0, nextRetryAt: 0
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
        // 저장이 완전히 끝난 뒤에만 대기 블롭(IndexedDB + memBlobs)을 정리
        idbDel(m.localId);
      }
      persist();
      render();
      updateConn();
      return true;
    } catch (e) {
      S.busy.delete(m.localId);
      const code = errCodeOf(e);
      const detail = errDetailOf(e);
      const transient = isTransientCode(code);
      if (code === 'MISSING_BLOB') {
        // 기기에 남은 첨부 블롭이 없어 자동으로 복구할 수 없다 → 다시 시도 대신 재선택 안내
        clearRetryTimer(m.localId);
        updateMsg(m.localId, { status: 'failed', errCode: code, errDetail: '', nextRetryAt: 0 });
        render(); updateConn();
        toast((m.kind === 'image' ? '사진을 찾을 수 없어요' : '첨부를 찾을 수 없어요') + ' · MISSING_BLOB. ‘' + (m.kind === 'image' ? '사진' : '파일') + ' 다시 선택’을 눌러 주세요.', 3600);
        return false;
      }
      if (transient && !navigator.onLine) {
        clearRetryTimer(m.localId);
        updateMsg(m.localId, { status: 'offline', errCode: code, errDetail: detail, nextRetryAt: 0 });
        render(); updateConn();
        return false;
      }
      if (transient) {
        const r = scheduleAutoRetry(m, code, detail);
        render(); updateConn();
        if (r === 'scheduled') {
          if ((Number(m.retryCount) || 0) === 1) toast('저장 실패 · ' + code + ' — 자동으로 다시 시도합니다 (' + m.retryCount + '/' + CFG.maxAutoRetry + ')', 3400);
        } else {
          toast('저장하지 못했어요 · ' + code + '. 말풍선의 ‘다시 시도’를 눌러 주세요.', 3600);
        }
        return false;
      }
      // 영구 오류(400/401/403/404/409/413, CRYPTO 등): 자동 재시도하지 않고 즉시 멈춘다.
      clearRetryTimer(m.localId);
      updateMsg(m.localId, { status: 'failed', errCode: code, errDetail: detail, nextRetryAt: 0 });
      render(); updateConn();
      toast('저장하지 못했어요 · ' + code + '. 말풍선의 ‘다시 시도’를 눌러 주세요.', 3600);
      return false;
    }
  }

  // 오프라인 대기 말풍선만 주기적으로 재전송
  function retryPending() {
    if (!navigator.onLine) return;
    const list = S.messages.filter(function (m) { return !m.id && m.status === 'offline'; });
    list.forEach(function (m) { flushMessage(m); });
  }

  // 다시 온라인이 되었거나 앱으로 돌아왔을 때: 오프라인 대기·자동 재시도 대기·일시 오류 말풍선을 바로 다시 보낸다.
  function resumePending() {
    if (!navigator.onLine) return;
    for (const m of S.messages) {
      if (m.id || S.busy.has(m.localId)) continue;
      if (m.status === 'offline') {
        flushMessage(m, { manual: true });
      } else if (m.status === 'retrying') {
        clearRetryTimer(m.localId);
        flushMessage(m);
      } else if (m.status === 'failed' && isTransientCode(m.errCode)) {
        flushMessage(m, { manual: true });
      }
    }
  }

  function sendTextMessage(text) {
    const m = {
      localId: uuid(), id: null, kind: 'text', text: text, name: '', mime: '', size: 0,
      ts: Date.now(), createdAt: null, filePath: null, fileSize: 0,
      status: navigator.onLine ? 'sending' : 'offline',
      errCode: '', errDetail: '', retryCount: 0, nextRetryAt: 0
    };
    S.messages.push(m);
    persist();
    render();
    scrollToBottom();
    updateConn();
    flushMessage(m);
  }

  // MIME이 비어 오거나 생뚱한 타입이어도 확장자로 보정해 사진·파일을 가린다.
  function guessMime(name, type) {
    const t = String(type || '').toLowerCase();
    if (/^(image|application|text|audio|video)\//.test(t)) return t;
    const ext = String(name || '').split('.').pop().toLowerCase();
    const map = {
      jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp',
      heic: 'image/heic', heif: 'image/heif', avif: 'image/avif', svg: 'image/svg+xml', txt: 'text/plain', pdf: 'application/pdf'
    };
    return map[ext] || 'application/octet-stream';
  }

  async function sendFileMessage(file, text) {
    if (!file || typeof file.size !== 'number') { toast('파일을 읽지 못했어요. 다시 선택해 주세요.', 2800); return; }
    if (file.size > CFG.maxFile) {
      toast('“' + (file.name || '파일') + '”은(는) 50MB를 넘어 첨부할 수 없어요.', 3200);
      return;
    }
    if (!file.size) { toast('빈 파일은 첨부할 수 없어요.', 2800); return; }
    const mime = guessMime(file.name, file.type);
    const isImage = /^image\//i.test(mime);
    const m = {
      localId: uuid(), id: null, kind: isImage ? 'image' : 'file', text: text || '',
      name: file.name || (isImage ? '사진' : '파일'),
      mime: mime,
      size: file.size || 0,
      ts: Date.now(), createdAt: null, filePath: null, fileSize: 0,
      status: navigator.onLine ? 'sending' : 'offline',
      errCode: '', errDetail: '', retryCount: 0, nextRetryAt: 0
    };
    try {
      await idbPut(m.localId, file);   // IndexedDB와 memBlobs에 함께 보관
    } catch (e) { toast('첨부를 준비하지 못했어요.', 2800); return; }
    if (isImage) {
      try {
        const url = URL.createObjectURL(file);
        S.blobUrls.set('local:' + m.localId, url);
      } catch (e) { /* 미리보기를 못 만들어도 전송은 진행 */ }
    }
    S.messages.push(m);
    persist();
    render();
    scrollToBottom();
    updateConn();
    flushMessage(m);
  }

  // MISSING_BLOB: 기기에서 되살릴 수 없으니 같은 말풍선에 로컬 파일을 다시 골라 붙여 재전송한다.
  function repickBlobFor(m) {
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.style.display = 'none';
    if (m.kind === 'image') inp.accept = 'image/*';
    inp.addEventListener('change', function () {
      const f = inp.files && inp.files[0];
      inp.remove();
      if (f) replaceBlobFor(m, f);
    });
    inp.addEventListener('cancel', function () { inp.remove(); });
    document.body.appendChild(inp);
    inp.click();
  }
  async function replaceBlobFor(m, file) {
    if (!file || typeof file.size !== 'number') { toast('파일을 읽지 못했어요. 다시 선택해 주세요.', 2800); return; }
    if (file.size > CFG.maxFile) { toast('“' + (file.name || '파일') + '”은(는) 50MB를 넘어 첨부할 수 없어요.', 3200); return; }
    if (!file.size) { toast('빈 파일은 첨부할 수 없어요.', 2800); return; }
    const mime = guessMime(file.name, file.type);
    const isImage = m.kind === 'image';
    if (isImage && !/^image\//i.test(mime)) { toast('사진 파일을 선택해 주세요.', 2800); return; }
    const oldKey = 'local:' + m.localId;
    const oldUrl = S.blobUrls.get(oldKey);
    if (oldUrl) { try { URL.revokeObjectURL(oldUrl); } catch (e) {} S.blobUrls.delete(oldKey); }
    try {
      await idbPut(m.localId, file);
    } catch (e) { toast('첨부를 준비하지 못했어요.', 2800); return; }
    if (isImage) {
      try { S.blobUrls.set(oldKey, URL.createObjectURL(file)); } catch (e) {}
    }
    updateMsg(m.localId, {
      name: file.name || (isImage ? '사진' : '파일'),
      mime: mime,
      size: file.size,
      filePath: null, fileSize: 0,
      errCode: '', errDetail: '', retryCount: 0, nextRetryAt: 0,
      status: navigator.onLine ? 'sending' : 'offline'
    });
    render();
    scrollToBottom();
    flushMessage(m, { manual: true });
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
      files.forEach(function (pf, i) { sendFileMessage(pf.file, i === 0 ? text : ''); if (pf.url) { try { URL.revokeObjectURL(pf.url); } catch (e) {} } });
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
    clearRetryTimer(m.localId);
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
    if (cached) { imgEl.src = cached; imgEl.hidden = false; if (phEl) phEl.hidden = true; return; }
    if (!m.filePath) {
      if (phEl) phEl.textContent = (m.errCode === 'MISSING_BLOB') ? '사진을 다시 선택해 주세요' : '사진을 불러올 수 없어요';
      return;
    }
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
        if (job.phEl && job.phEl.isConnected) job.phEl.hidden = true;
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
    if (m.status === 'sending') {
      if (m.retryCount > 0) return { text: '재시도 중 (' + m.retryCount + '/' + CFG.maxAutoRetry + ')…', cls: 'sending' };
      return { text: '전송 중…', cls: 'sending' };
    }
    if (m.status === 'retrying') {
      return { text: '재시도 대기 중 (' + m.retryCount + '/' + CFG.maxAutoRetry + ')…' + (m.errCode ? ' · ' + m.errCode : ''), cls: 'retry' };
    }
    if (m.status === 'offline') return { text: '오프라인 대기', cls: 'offline' };
    if (m.status === 'failed') {
      if (m.errCode === 'MISSING_BLOB' && (m.kind === 'image' || m.kind === 'file')) {
        return { text: (m.kind === 'image' ? '사진' : '파일') + ' 복구 불가 · MISSING_BLOB', cls: 'fail' };
      }
      return { text: '저장 실패' + (m.errCode ? ' · ' + m.errCode : ''), cls: 'fail' };
    }
    return { text: '', cls: '' };
  }

  function buildEmpty() {
    const wrap = document.createElement('div');
    wrap.className = 'empty';
    wrap.innerHTML =
      '<span class="avatar avatar-lg has-img" aria-hidden="true">' +
      '<img src="/ttoktti-buffer/icons/avatar.png?v=2.2" alt="" width="104" height="104"/>' +
      '</span>' +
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
      img.addEventListener('error', function () {
        img.hidden = true;
        ph.hidden = false;
        ph.textContent = '사진을 표시할 수 없어요';
        if (!ph.isConnected) btn.appendChild(ph);
      });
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
      const missing = m.errCode === 'MISSING_BLOB' && (m.kind === 'image' || m.kind === 'file');
      const rt = document.createElement('button');
      rt.type = 'button'; rt.className = 'act retry';
      if (missing) {
        rt.dataset.act = 'repick';
        rt.textContent = m.kind === 'image' ? '사진 다시 선택' : '파일 다시 선택';
      } else {
        rt.dataset.act = 'retry';
        rt.textContent = '다시 시도';
      }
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
    if (!m.id && m.errDetail && (m.status === 'failed' || m.status === 'retrying')) {
      const ed = document.createElement('div');
      ed.className = 'err-detail';
      ed.textContent = m.errDetail;
      el.appendChild(ed);
    }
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
      if (!f || typeof f.size !== 'number') { toast('파일을 읽지 못했어요. 다시 선택해 주세요.', 2800); continue; }
      if (f.size > CFG.maxFile) { toast('“' + (f.name || '파일') + '”은(는) 50MB를 넘어 첨부할 수 없어요.', 3000); continue; }
      if (!f.size) { toast('“' + (f.name || '파일') + '”은(는) 빈 파일이라 첨부할 수 없어요.', 2800); continue; }
      const isImage = /^image\//i.test(guessMime(f.name, f.type));
      let url = null;
      if (isImage) { try { url = URL.createObjectURL(f); } catch (e) { url = null; } }
      S.pendingFiles.push({ tmpId: uuid(), file: f, url: url });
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
        img.addEventListener('error', function () { img.style.visibility = 'hidden'; });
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
    restoreRetryTimers();
    pull().then(function () { restoreRetryTimers(); scrollToBottom(); });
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
      else if (act === 'retry') flushMessage(m, { manual: true });
      else if (act === 'repick') repickBlobFor(m);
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
      pull().then(function () { resumePending(); });
    });
    window.addEventListener('offline', function () {
      S.online = false;
      updateConn();
    });
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden && S.loaded) pull().then(function () { resumePending(); });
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
