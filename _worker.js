export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/api/kv') {
      // GET /api/kv?key=xxx  -> { found, value }
      if (request.method === 'GET') {
        const key = url.searchParams.get('key');
        if (!key) {
          return new Response(JSON.stringify({ error: 'key é obrigatório' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' }
          });
        }
        const value = await env.SAC_KV.get(key);
        return new Response(JSON.stringify({ found: value !== null, value }), {
          headers: { 'Content-Type': 'application/json' }
        });
      }

      // POST /api/kv  body: { key, value } -> { ok: true }
      if (request.method === 'POST') {
        let body;
        try {
          body = await request.json();
        } catch (e) {
          return new Response(JSON.stringify({ error: 'JSON inválido' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' }
          });
        }
        const { key, value } = body || {};
        if (!key) {
          return new Response(JSON.stringify({ error: 'key é obrigatório' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' }
          });
        }
        await env.SAC_KV.put(key, value);
        return new Response(JSON.stringify({ ok: true }), {
          headers: { 'Content-Type': 'application/json' }
        });
      }

      return new Response('Método não suportado', { status: 405 });
    }

    // qualquer outra rota: serve o site estático normalmente
    return env.ASSETS.fetch(request);
  }
};
