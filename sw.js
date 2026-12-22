/* 똑띠(ttoktti-buffer) 서비스 워커 v2.1
 * - 캐시 이름: ttoktti-buffer-v2.1 (이 앱 전용)
 * - 앱 셸은 network-first(cache: 'no-store') → 항상 최신본, 오프라인일 때만 캐시
 * - activate 때 자기 캐시 prefix(ttoktti-buffer-*)만 정리 (다른 앱 캐시는 건드리지 않음)
 */
const VERSION = 'ttoktti-buffer-v2.1';
const PREFIX = 'ttoktti-buffer-';
const BASE = '/ttoktti-buffer/';
const ASSETS = [
  BASE,
  BASE + 'index.html',
  BASE + 'style.css?v=2.1',
  BASE + 'app.js?v=2.1',
  BASE + 'manifest.webmanifest?v=2.1',
  BASE + 'icons/avatar.png?v=2.1',
  BASE + 'icons/icon-192.png?v=2.1',
  BASE + 'icons/icon-512.png?v=2.1',
  BASE + 'icons/icon-maskable-512.png?v=2.1',
  BASE + 'icons/apple-touch-icon.png?v=2.1',
  BASE + 'icons/favicon-32.png?v=2.1'
];

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    try {
      const cache = await caches.open(VERSION);
      await Promise.allSettled(
        ASSETS.map(async (u) => {
          try {
            const res = await fetch(new Request(u, { cache: 'reload' }));
            if (res && res.ok) await cache.put(u, res.clone());
          } catch (e) { /* 한 파일이 실패해도 설치는 계속 */ }
        })
      );
    } catch (e) { /* 오프라인이어도 설치는 계속 */ }
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys.filter((k) => k.startsWith(PREFIX) && k !== VERSION).map((k) => caches.delete(k))
    );
    await self.clients.claim();
  })());
});

function cacheKeyOf(reqUrl) {
  const u = new URL(reqUrl);
  u.search = '';
  u.hash = '';
  return u.href;
}

async function networkFirst(req) {
  const cache = await caches.open(VERSION);
  const key = cacheKeyOf(req.url);
  let res;
  try {
    res = await fetch(req, { cache: 'no-store' });
  } catch (err) {
    const hit = await cache.match(key, { ignoreSearch: true });
    if (hit) return hit;
    if (req.mode === 'navigate') {
      const shell = await cache.match(BASE + 'index.html', { ignoreSearch: true });
      if (shell) return shell;
    }
    return new Response('offline', { status: 503, statusText: 'offline' });
  }
  if (res && res.status === 200) {
    try { await cache.put(key, res.clone()); } catch (err) { /* 캐시 저장 실패해도 응답은 그대로 */ }
  }
  return res;
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;      // Supabase·CDN 등 외부 요청은 그대로 통과
  if (!url.pathname.startsWith(BASE)) return;           // 이 앱 범위 밖 요청은 손대지 않음
  event.respondWith(networkFirst(req));
});
