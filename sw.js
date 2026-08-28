// Service worker mínimo — não faz cache de nada (os dados vêm sempre
// do KV via /api/kv e a autenticação é feita pelo Cloudflare Access,
// então cachear aqui poderia mostrar dado desatualizado ou quebrar o
// login). Serve só para o navegador considerar o app "instalável".
self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', (event) => {
  event.respondWith(fetch(event.request));
});
