/* =====================================================================
   Central de Monitoria SAC · Worker com controle de acesso
   ---------------------------------------------------------------------
   Quem entra é identificado pelo Cloudflare Access (código por e-mail).
   - Gestão (e-mails em ADMIN_EMAILS ou cadastrados como "gestao"):
       vê a central completa (index.html) e usa /api/kv como antes.
   - Colaborador (cadastrado na página "Acessos ao portal"):
       vê só o portal (portal.html) e recebe só os próprios dados,
       já filtrados aqui no servidor. /api/kv fica bloqueado para ele.
   - Quem não está cadastrado vê uma tela de "acesso não liberado".

   Nenhuma chave existente do banco é alterada. A única chave nova é
   "acessos_portal" (o cadastro de quem entra). Contestações enviadas
   pelo portal entram na chave "contestacoes" no mesmo formato que a
   central já usa.

   Variáveis (Settings → Variables and Secrets do Worker):
     TEAM_DOMAIN   ex.: altenburg.cloudflareaccess.com
     POLICY_AUD    o "Application Audience (AUD) Tag" do Access
     ADMIN_EMAILS  e-mails da gestão separados por vírgula
     KV_BINDING    (opcional) nome do binding do KV, se houver mais de um
   ===================================================================== */

const CHAVE_ACESSOS = 'acessos_portal';
const ABAS_PADRAO = ['visao', 'historico', 'feedback', 'plano', 'treinamentos', 'qualidades', 'contestacoes'];
const ABAS_VALIDAS = ['visao', 'historico', 'feedback', 'plano', 'treinamentos', 'qualidades', 'acompanhamento', 'observacoes', 'contestacoes'];
/* mascote: só valores do catálogo do portal (AV_CATALOGO, AV_BICHOS, AV_PETS e AV_CORES_ROUPA no portal.html). Mudou lá, muda aqui. */
const AV_PERMITIDOS = {
  bicho: ['coruja', 'coelho', 'capivara'],
  fone: ['preto', 'branco', 'arco-rose', 'arco-salvia', 'nenhum'],
  cabeca: ['topete', 'laco', 'bone', 'bucket', 'gorro', 'flor', 'mexerica', 'coroa', 'nada'],
  rosto: ['redondo', 'quadrado', 'sol', 'nada'],
  roupa: ['camiseta', 'camisa', 'moletom', 'sueter', 'altenburg', 'nada'],
  pescoco: ['gravata', 'cachecol', 'cracha', 'nada'],
  bolsa: ['transversal', 'ecobag', 'mochila', 'nada'],
  mao: ['xicara', 'livro', 'caderno', 'celular', 'planta', 'nada'],
  pet: ['gato', 'cachorro', 'passarinho', 'nenhum'],
  fundo: ['#F2E1E3', '#DCE5D6', '#DCE7EF', '#E5E0EF', '#EFE7DA', '#ECEAE7', 'bolinhas', 'estrelas'],
  corBicho: ['#B9875E', '#9C9894', '#EDE8E1', '#D9A3AC', '#3B3533', '#F7F2EC', '#E3CDB4', '#B8B3AE', '#8A6048', '#3A3432', '#A97850', '#C49A6C', '#7E5A3E', '#C99A94', '#3E3532'],
  corRoupa: ['#8E5963', '#C98E99', '#6E8B6A', '#4F7480', '#33415C', '#2B2827', '#EDE6DC'],
  corPet: ['#9A9692', '#D98A4E', '#3A3432', '#C8945F', '#F2EDE6', '#7A5236', '#33302E', '#6F9BC4', '#D99AA6', '#7FA67A']
};
const AV_COROA_MEDIA = 95;
/* prazo para contestar: 48 horas úteis, seg. a sex., 9h às 17h no horário de Brasília (UTC-3), a partir das 9h do dia da monitoria */
const PRAZO_CONTESTAR_H = 48;
const FUSO_BR_H = -3;

export default {
  async fetch(request, env, ctx) {
    try {
      return await rotear(request, env, ctx);
    } catch (err) {
      console.error(err);
      return json({ erro: 'Erro interno no servidor.' }, 500);
    }
  }
};

async function rotear(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const kv = acharKV(env);
  if (!kv) return texto('O Worker não encontrou o banco (KV). Confira o binding do KV nas configurações.', 500);

  const email = await validarAccess(request, env);
  if (!email) return paginaAviso('Entre pelo link da central', 'Não foi possível confirmar sua identidade. Abra o link de novo e entre com seu e-mail.', 401);

  const acessos = await lerJSON(kv, CHAVE_ACESSOS, { usuarios: [] });
  const quem = identificar(email, acessos, env);
  if (!quem) return paginaAviso('Acesso ainda não liberado', `O e-mail ${email} não está cadastrado no portal. Fale com a monitoria para liberar o seu acesso.`, 403, true);

  /* ---------- API ---------- */
  if (path === '/api/whoami') {
    const eu = { email, nivel: quem.nivel, colabId: quem.colabId || null, nome: quem.nome || '' };
    /* a gestão não tem pasta: o boneco dela fica numa chave própria, pelo e-mail */
    if (quem.nivel === 'gestao') eu.avatar = avatarValido(await lerJSON(kv, chaveAvatarGestao(email), null));
    return json(eu);
  }

  if (path === '/api/kv' || path === '/api/kv/batch') {
    if (quem.nivel !== 'gestao') return json({ erro: 'Sem permissão.' }, 403);
    return apiKV(request, kv, path);
  }

  if (path === '/api/portal/me' && request.method === 'GET') {
    const alvo = resolverAlvo(quem, url, acessos);
    if (!alvo) return json({ erro: 'Colaborador não encontrado.' }, 404);
    return json(await montarPasta(kv, alvo, quem));
  }

  if (path === '/api/portal/contestacoes' && request.method === 'POST') {
    if (quem.nivel !== 'colaborador') return json({ erro: 'No modo de visualização da gestão não é possível enviar contestações.' }, 403);
    if (!quem.abas.includes('contestacoes')) return json({ erro: 'Contestações não estão liberadas para você.' }, 403);
    return registrarContestacao(request, kv, quem);
  }

  if (path === '/api/portal/avatar' && request.method === 'POST') {
    /* cada pessoa só muda o próprio boneco: colaborador na chave da pasta, gestão na chave do e-mail */
    return quem.nivel === 'gestao' ? salvarAvatar(request, kv, chaveAvatarGestao(email), null) : salvarAvatar(request, kv, 'avatar:' + quem.colabId, quem.colabId);
  }

  if (path.startsWith('/api/')) return json({ erro: 'Rota não encontrada.' }, 404);

  /* ---------- páginas ---------- */
  if (path === '/' || path === '/index.html') {
    return quem.nivel === 'gestao' ? servirAsset(request, env, '/') : servirAsset(request, env, '/portal');
  }
  if (path === '/portal' || path === '/portal.html') return servirAsset(request, env, '/portal');

  return texto('Página não encontrada.', 404);
}

/* =========================== identidade =========================== */
function identificar(email, acessos, env) {
  const admins = String(env.ADMIN_EMAILS || '').toLowerCase().split(/[,;\s]+/).filter(Boolean);
  const u = (acessos.usuarios || []).find(x => String(x.email || '').toLowerCase() === email && x.ativo !== false);
  if (admins.includes(email)) return { email, nivel: 'gestao', nome: u?.nome || email };
  if (!u) return null;
  if (u.nivel === 'gestao') return { email, nivel: 'gestao', nome: u.nome || email };
  if (!u.colabId) return null;
  return { email, nivel: 'colaborador', colabId: u.colabId, abas: abasDe(u) };
}
function abasDe(u) {
  const lista = Array.isArray(u?.abas) ? u.abas : ABAS_PADRAO;
  return lista.filter(a => ABAS_VALIDAS.includes(a));
}
/* gestão pode abrir o portal "como" um colaborador para conferir o que ele vê */
function resolverAlvo(quem, url, acessos) {
  if (quem.nivel === 'colaborador') return { colabId: quem.colabId, abas: quem.abas, preview: false };
  const como = url.searchParams.get('como');
  if (!como) return null;
  const u = (acessos.usuarios || []).find(x => x.colabId === como && x.nivel !== 'gestao');
  return { colabId: como, abas: u ? abasDe(u) : ABAS_PADRAO.slice(), preview: true };
}

/* ======================= Cloudflare Access (JWT) ======================= */
let _certs = null, _certsEm = 0;
async function validarAccess(request, env) {
  const token = request.headers.get('cf-access-jwt-assertion') || lerCookie(request, 'CF_Authorization');
  if (!token || !env.TEAM_DOMAIN || !env.POLICY_AUD) return null;
  const partes = token.split('.');
  if (partes.length !== 3) return null;
  let header, payload;
  try { header = JSON.parse(b64urlTexto(partes[0])); payload = JSON.parse(b64urlTexto(partes[1])); } catch { return null; }
  const dominio = 'https://' + String(env.TEAM_DOMAIN).replace(/^https?:\/\//, '').replace(/\/+$/, '');
  let chave = await chavePublica(dominio, header.kid, false);
  if (!chave) chave = await chavePublica(dominio, header.kid, true);
  if (!chave) return null;
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', chave, b64urlBytes(partes[2]), new TextEncoder().encode(partes[0] + '.' + partes[1]));
  if (!ok) return null;
  const agora = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < agora) return null;
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.POLICY_AUD)) return null;
  if (payload.iss && payload.iss !== dominio) return null;
  return payload.email ? String(payload.email).toLowerCase() : null;
}
async function chavePublica(dominio, kid, forcar) {
  if (forcar || !_certs || Date.now() - _certsEm > 3600_000) {
    const r = await fetch(dominio + '/cdn-cgi/access/certs');
    if (!r.ok) return null;
    _certs = (await r.json()).keys || []; _certsEm = Date.now();
  }
  const jwk = _certs.find(k => k.kid === kid);
  if (!jwk) return null;
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

/* ======================= /api/kv (só gestão) ======================= */
/* Mesmo contrato que a central já usa:
   GET  /api/kv?key=X        → {found, value}
   POST /api/kv {key,value}  → {ok:true}
   POST /api/kv/batch {keys} → {values:{key: string|null}} */
async function apiKV(request, kv, path) {
  if (path === '/api/kv/batch') {
    if (request.method !== 'POST') return json({ erro: 'Método não permitido.' }, 405);
    const { keys } = await request.json();
    if (!Array.isArray(keys)) return json({ erro: 'keys precisa ser uma lista.' }, 400);
    const values = {};
    await Promise.all(keys.map(async k => { values[k] = await kv.get(String(k)); }));
    return json({ values });
  }
  if (request.method === 'GET') {
    const key = new URL(request.url).searchParams.get('key');
    if (!key) return json({ erro: 'Informe a chave.' }, 400);
    const value = await kv.get(key);
    return json({ found: value !== null, value });
  }
  if (request.method === 'POST') {
    const { key, value } = await request.json();
    if (!key || typeof value !== 'string') return json({ erro: 'Envie key e value (texto).' }, 400);
    await kv.put(String(key), value);
    return json({ ok: true });
  }
  return json({ erro: 'Método não permitido.' }, 405);
}

/* ======================= pasta do colaborador ======================= */
async function montarPasta(kv, alvo, quem) {
  const id = alvo.colabId, abas = alvo.abas, tem = a => abas.includes(a);
  const team = await lerJSON(kv, 'team', []);
  const c = (Array.isArray(team) ? team : []).find(x => x.id === id);
  if (!c) return { erro: 'Pasta não encontrada.' };

  const [tickets, meta, metaQ, comp, avatar] = await Promise.all([
    lerJSON(kv, 'tickets:' + id, []), lerJSON(kv, 'meta:' + id, { alvo: 95 }),
    lerJSON(kv, 'meta_qualidade', { nota: 95 }), lerJSON(kv, 'config_competencia', null),
    lerJSON(kv, 'avatar:' + id, null)
  ]);

  const out = {
    preview: alvo.preview,
    pessoa: { id: c.id, nome: c.name, cargo: c.role || '', unidade: c.unidade || '', foto: c.photo || '', avatar: avatarValido(avatar) },
    abas,
    regraCompetencia: comp?.regra || 'mesmo',
    metaPessoal: Number(meta?.alvo) || Number(metaQ?.nota) || 95,
    monitorias: (Array.isArray(tickets) ? tickets : []).map(t => ({
      id: t.id, data: t.data, competencia: t.competencia || '', canal: t.canal || '', categoria: t.categoria || '',
      nota: Number(t.nota) || 0, notaOriginal: t.notaOriginal ?? null, contestada: !!t.contestada,
      reinc: !!t.reinc, motivo: t.motivo || '', fortes: t.fortes || '', detratores: t.detratores || '', feedback: t.feedback || ''
    }))
  };

  const tarefas = [];
  if (tem('feedback')) tarefas.push(lerJSON(kv, 'feedbackmonths:' + id, []).then(m => {
    out.feedbacks = (Array.isArray(m) ? m : []).filter(x => x && x.status === 'Concluído').map(x => {
      const ct = x.content || {};
      return { mes: x.key, titulo: x.title || x.key, contexto: ct.contexto || '', fortes: ct.fortes || '', atencao: ct.atencao || '',
        explicacao: ct.explicacao || '', plano: ct.plano || '', proximos: ct.proximos || '', compromissos: ct.compromissos || '' };
    });
  }));
  if (tem('plano')) tarefas.push(lerJSON(kv, 'plano:' + id, []).then(p => {
    out.plano = (Array.isArray(p) ? p : []).map(x => ({
      id: x.id, titulo: x.titulo || x.text || 'Ação', descricao: x.descricao || '', prazo: x.prazo || '',
      status: x.status || (x.done ? 'done' : 'todo'), identificamos: x.identificamos || '', atencao: x.atencao || '',
      indicador: x.indicador || '', conteudo: x.conteudo || '',
      checklist: Array.isArray(x.checklist) ? x.checklist.map(k => ({ texto: k.text || '', feito: !!k.done })) : []
    }));
  }));
  if (tem('treinamentos') || tem('visao')) tarefas.push(lerJSON(kv, 'treinamentos:' + id, {}).then(t => { out.treinamentos = t && typeof t === 'object' ? t : {}; }));
  if (tem('qualidades')) tarefas.push(Promise.all([lerJSON(kv, 'qualidades_manual:' + id, {}), lerJSON(kv, 'elogios_manual', [])]).then(([m, el]) => {
    const mm = m || {};
    out.qualidades = { manual: { resumo: mm.resumo || '', recorrentes: mm.recorrentes || '', momentos: mm.momentos || '', elogios: mm.elogios || '' }, elogios: (Array.isArray(el) ? el : []).filter(e => e.colaboradorId === id).map(e => ({ texto: e.texto || '', data: e.data || '', tipo: e.tipo || '' })) };
  }));
  if (tem('acompanhamento')) tarefas.push(lerJSON(kv, 'acomp:' + id, []).then(a => { out.acompanhamento = (Array.isArray(a) ? a : []).map(x => ({ data: x.data, texto: x.texto })); }));
  if (tem('observacoes')) tarefas.push(Promise.all([lerJSON(kv, 'obs:' + id, {}), lerJSON(kv, 'ultimofeedback:' + id, null)]).then(([o, u]) => {
    out.observacoes = { monitora: o?.monitora || '', coordenacao: o?.elisa || '', ultimo1x1: u ? { data: u.data || '', resumo: u.resumo || '' } : null };
  }));
  if (tem('contestacoes')) tarefas.push(lerJSON(kv, 'contestacoes', []).then(cs => {
    out.contestacoes = (Array.isArray(cs) ? cs : []).filter(r => r && r.colabId === id).map(contestacaoParaColab);
  }));
  await Promise.all(tarefas);
  if (!tem('treinamentos') && !tem('visao')) delete out.treinamentos;
  return out;
}

/* o colaborador vê o que enviou e, depois que a resposta foi enviada, a decisão */
function contestacaoParaColab(r) {
  const texto = r.textoColab ?? r.justificativa ?? '';
  const tipo = r.decisaoTipo || (r.status === 'Aprovada' ? 'procedente' : r.status === 'Reprovada' ? 'improcedente' : 'pendente');
  const respondida = !!r.respondidaEm;
  const o = { id: r.id, ticketId: r.ticketId || '', ticketData: r.ticketData || '', notaOriginal: r.originalNote ?? null,
    texto, enviadaEm: r.createdAt || '', pelo: r.origem === 'portal' ? 'portal' : 'monitoria', situacao: respondida ? 'respondida' : 'analise' };
  if (respondida) {
    o.decisao = tipo; o.respondidaEm = r.respondidaEm; o.resposta = r.resposta ?? r.decisao ?? '';
    const nova = r.novaNota ?? r.newNote;
    if ((tipo === 'procedente' || tipo === 'parcial') && nova != null) o.novaNota = Number(nova);
  }
  return o;
}

async function registrarContestacao(request, kv, quem) {
  let body;
  try { body = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
  const ticketId = String(body.ticketId || '').trim();
  const texto = String(body.texto || '').trim();
  if (!ticketId) return json({ erro: 'Escolha a monitoria que você quer contestar.' }, 400);
  if (texto.length < 15) return json({ erro: 'Explique o seu ponto em pelo menos 15 caracteres.' }, 400);
  if (texto.length > 4000) return json({ erro: 'O texto pode ter até 4000 caracteres.' }, 400);

  const tickets = await lerJSON(kv, 'tickets:' + quem.colabId, []);
  const t = (Array.isArray(tickets) ? tickets : []).find(x => String(x.id) === ticketId);
  if (!t) return json({ erro: 'Essa monitoria não está na sua pasta.' }, 400);
  const prazo = prazoContestar(t.data);
  if (prazo && Date.now() > prazo.getTime()) return json({ erro: 'O prazo de 48 horas úteis para contestar esta monitoria terminou.' }, 400);

  const team = await lerJSON(kv, 'team', []);
  const c = (Array.isArray(team) ? team : []).find(x => x.id === quem.colabId);
  const lista = await lerJSON(kv, 'contestacoes', []);
  const records = Array.isArray(lista) ? lista : [];
  if (records.some(r => r.colabId === quem.colabId && String(r.ticketId) === ticketId && !r.respondidaEm))
    return json({ erro: 'Já existe uma contestação em análise para essa monitoria.' }, 409);

  const r = {
    id: 'pt' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    colabId: quem.colabId, ticketId: t.id, ticketData: t.data || '',
    originalNote: t.notaOriginal ?? (Number(t.nota) || 0), novaNota: null,
    textoColab: texto, resumo: '', pontos: [], revisado: '',
    decisaoTipo: 'pendente', status: 'Pendente', resposta: '',
    createdAt: new Date().toISOString(),
    criadoPor: c?.name || quem.email, origem: 'portal', enviadoPor: quem.email
  };
  records.push(r);
  await kv.put('contestacoes', JSON.stringify(records));
  return json({ ok: true, contestacao: contestacaoParaColab(r) });
}

/* =========================== boneco =========================== */
function avatarValido(a) {
  if (!a || typeof a !== 'object') return null;
  const out = {};
  for (const [k, ok] of Object.entries(AV_PERMITIDOS)) if (ok.includes(String(a[k]))) out[k] = String(a[k]);
  out.mostrar = a.mostrar === 'foto' ? 'foto' : 'boneco';
  return out.bicho ? out : null;
}
/* coroa: só para quem já teve um mês com média de 95 ou mais (a gestão sempre pode) */
async function coroaLiberada(kv, colabId) {
  const tickets = await lerJSON(kv, 'tickets:' + colabId, []);
  const meses = {};
  for (const t of (Array.isArray(tickets) ? tickets : [])) {
    const k = String(t.competencia || t.data || '').slice(0, 7);
    if (k) (meses[k] = meses[k] || []).push(Number(t.nota) || 0);
  }
  return Object.values(meses).some(l => l.length && l.reduce((x, y) => x + y, 0) / l.length >= AV_COROA_MEDIA);
}
function chaveAvatarGestao(email) { return 'avatar_gestao:' + String(email || '').toLowerCase(); }
async function salvarAvatar(request, kv, chave, colabId) {
  let body;
  try { body = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
  const av = avatarValido(body && body.avatar);
  if (!av) return json({ erro: 'Mascote inválido.' }, 400);
  if (av.cabeca === 'coroa' && colabId && !(await coroaLiberada(kv, colabId)))
    return json({ erro: 'A coroa é liberada quando você fecha um mês com média de 95 ou mais.' }, 403);
  await kv.put(chave, JSON.stringify(av));
  return json({ ok: true, avatar: av });
}

/* =========================== prazo =========================== */
/* devolve o instante (UTC) em que acaba o prazo para contestar uma monitoria da data 'AAAA-MM-DD' */
function prazoContestar(data) {
  const m = String(data || '').match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!m) return null;
  /* trabalha num "relógio de Brasília": datas UTC deslocadas do fuso */
  let dia = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  let resta = PRAZO_CONTESTAR_H;
  for (let i = 0; i < 90; i++) {
    const sem = dia.getUTCDay();
    if (sem !== 0 && sem !== 6) {
      if (resta <= 8) return new Date(dia.getTime() + (9 + resta - FUSO_BR_H) * 3600e3);
      resta -= 8;
    }
    dia = new Date(dia.getTime() + 86400e3);
  }
  return null;
}

/* =========================== utilidades =========================== */
function acharKV(env) {
  if (env.KV_BINDING && env[env.KV_BINDING]) return env[env.KV_BINDING];
  for (const v of Object.values(env)) {
    if (v && typeof v.get === 'function' && typeof v.put === 'function' && typeof v.list === 'function' && typeof v.getWithMetadata === 'function') return v;
  }
  return null;
}
async function lerJSON(kv, key, padrao) {
  const raw = await kv.get(key);
  if (raw === null || raw === undefined) return padrao;
  try { return JSON.parse(raw); } catch { return padrao; }
}
async function servirAsset(request, env, caminho) {
  if (!env.ASSETS) return texto('O Worker não encontrou os arquivos do site (binding ASSETS).', 500);
  const res = await env.ASSETS.fetch(new Request(new URL(caminho, request.url), { headers: request.headers }));
  const h = new Headers(res.headers);
  h.set('Cache-Control', 'no-store');
  h.set('X-Frame-Options', 'DENY');
  h.set('Referrer-Policy', 'same-origin');
  return new Response(res.body, { status: res.status, headers: h });
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
}
function texto(msg, status) { return new Response(msg, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }); }
function lerCookie(request, nome) {
  const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + nome + '=([^;]+)'));
  return m ? m[1] : null;
}
function b64urlBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlTexto(s) { return new TextDecoder().decode(b64urlBytes(s)); }
function escHTML(s) { return String(s ?? '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m])); }
function paginaAviso(titulo, msg, status, comSair) {
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escHTML(titulo)}</title><style>
:root{color-scheme:light dark;--bg:#F4F1EC;--card:#fff;--ink:#231C19;--soft:rgba(60,50,45,.62);--tint:#84592B}
@media(prefers-color-scheme:dark){:root{--bg:#121010;--card:#1F1C1A;--ink:#F5EFEA;--soft:rgba(235,225,215,.62);--tint:#D9A066}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;padding:24px}
main{background:var(--card);border-radius:22px;padding:32px;max-width:440px;box-shadow:0 10px 30px -18px rgba(40,30,25,.3)}
h1{font-size:22px;margin:0 0 8px}p{margin:0 0 20px;color:var(--soft)}a{color:var(--tint);font-weight:600}
</style></head><body><main><h1>${escHTML(titulo)}</h1><p>${escHTML(msg)}</p>${comSair ? '<a href="/cdn-cgi/access/logout">Entrar com outro e-mail</a>' : ''}</main></body></html>`;
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}
