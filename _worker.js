/* =====================================================================
   Central de Monitoria SAC · Worker com controle de acesso
   ---------------------------------------------------------------------
   Quem entra é identificado pelo Cloudflare Access (código por e-mail).
   - Gestão (e-mails em ADMIN_EMAILS ou cadastrados como "gestao"):
       vê a central completa (index.html) e usa /api/kv como antes.
   - Colaborador (cadastrado na página "Acessos ao portal"):
       vê só o portal (portal.html) e recebe só os próprios dados,
       já filtrados aqui no servidor. /api/kv fica bloqueado para ele.
   - Avaliador (cadastrado como "avaliador" em Acessos ao portal):
       vê só a página /avaliar, onde registra monitorias de UMA pasta.
       Não lê nada da central: só a lista das monitorias que ele mesmo fez.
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
     EXPORT_CLIENT_ID (opcional) Client ID do token de serviço que pode ler
                   /api/export/monitorias. Sem ela, essa rota fica desligada.
   ===================================================================== */

const CHAVE_ACESSOS = 'acessos_portal';
const ABAS_PADRAO = ['visao', 'historico', 'feedback', 'plano', 'treinamentos', 'qualidades', 'contestacoes'];
const ABAS_VALIDAS = ['visao', 'historico', 'feedback', 'plano', 'treinamentos', 'qualidades', 'acompanhamento', 'observacoes', 'contestacoes'];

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

  /* exportação só de leitura para outro sistema (token de serviço do Access, sem e-mail) */
  if (path === '/api/export/monitorias') return exportarMonitorias(request, env, kv, url);

  const email = await validarAccess(request, env);
  if (!email) return paginaAviso('Entre pelo link da central', 'Não foi possível confirmar sua identidade. Abra o link de novo e entre com seu e-mail.', 401);

  const acessos = await lerJSON(kv, CHAVE_ACESSOS, { usuarios: [] });
  const quem = identificar(email, acessos, env);
  if (!quem) return paginaAviso('Acesso ainda não liberado', `O e-mail ${email} não está cadastrado no portal. Fale com a monitoria para liberar o seu acesso.`, 403, true);

  /* ---------- API ---------- */
  if (path === '/api/whoami') return json({ email, nivel: quem.nivel, colabId: quem.colabId || null, avaliaColabId: quem.avaliaColabId || null });

  if (path === '/api/kv' || path === '/api/kv/batch') {
    if (quem.nivel !== 'gestao') return json({ erro: 'Sem permissão.' }, 403);
    return apiKV(request, kv, path);
  }

  if (path === '/api/portal/me' && request.method === 'GET') {
    // "Visão da gestão" (/portal?gestao=1): a página pede sem "como", então olhamos o endereço de onde veio o pedido
    try { const ref = new URL(request.headers.get('referer') || ''); if (ref.searchParams.get('gestao') === '1' && !url.searchParams.get('como')) url.searchParams.set('gestao', '1'); } catch {}
    const alvo = resolverAlvo(quem, url, acessos);
    if (!alvo) return json({ erro: 'Colaborador não encontrado.' }, 404);
    const pasta = await montarPasta(kv, alvo, quem);
    if (quem.avaliaColabId && pasta && !pasta.erro) {
      const team = await lerJSON(kv, 'team', []);
      const p = (Array.isArray(team) ? team : []).find(x => x.id === quem.avaliaColabId);
      if (p) pasta.avalia = { id: p.id, nome: p.name };
      pasta.temPortal = quem.nivel === 'colaborador';
    }
    if (alvo.visao) pasta.visao = alvo.visao;
    if (quem.nivel === 'gestao' && !alvo.preview) pasta.gestao = true;
    return json(pasta);
  }

  if (path === '/api/portal/contestacoes' && request.method === 'POST') {
    if (!(quem.nivel === 'colaborador' || (quem.nivel === 'gestao' && quem.colabId))) return json({ erro: 'No modo de visualização da gestão não é possível enviar contestações.' }, 403);
    if (!quem.abas.includes('contestacoes')) return json({ erro: 'Contestações não estão liberadas para você.' }, 403);
    return registrarContestacao(request, kv, quem);
  }

  /* a pessoa troca a própria foto pelo portal (só na própria pasta) */
  if (path === '/api/portal/foto' && request.method === 'POST') {
    if (!quem.colabId) return json({ erro: 'Só dá para trocar a foto na sua própria pasta. Entre no portal com o seu próprio acesso.' }, 403);
    let body; try { body = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
    const foto = String(body && body.foto || '');
    if (!/^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\s]+$/.test(foto)) return json({ erro: 'Escolha um arquivo de imagem (JPG ou PNG).' }, 400);
    if (foto.length > 400000) return json({ erro: 'A foto ficou grande demais. Tente outra imagem.' }, 413);
    const team = await lerJSON(kv, 'team', []);
    const lista = Array.isArray(team) ? team : [];
    const c = lista.find(x => x && x.id === quem.colabId);
    if (!c) return json({ erro: 'Pasta não encontrada.' }, 404);
    c.photo = foto; c.fotoEm = new Date().toISOString();
    await kv.put('team', JSON.stringify(lista));
    return json({ ok: true, foto });
  }

  /* a colaboradora conta no plano de ação o que fez (só na própria pasta) */
  if (path === '/api/portal/plano-relato' && request.method === 'POST') {
    if (!(quem.nivel === 'colaborador' || (quem.nivel === 'gestao' && quem.colabId))) return json({ erro: 'No modo de visualização da gestão não é possível escrever no plano.' }, 403);
    if (!(quem.abas || []).includes('plano')) return json({ erro: 'O plano de ação não está liberado para você.' }, 403);
    return registrarRelatoPlano(request, kv, quem);
  }

  if (path.startsWith('/api/avaliador/')) {
    if (!quem.avaliaColabId) return json({ erro: 'Sem permissão.' }, 403);
    if (path === '/api/avaliador/me' && request.method === 'GET') { const r = await avaliadorMe(kv, quem); return json(r, r.erro ? 404 : 200); }
    if (path === '/api/avaliador/monitoria' && request.method === 'POST') return avaliadorSalvar(request, kv, quem);
    if (path === '/api/avaliador/excluir' && request.method === 'POST') return avaliadorExcluir(request, kv, quem);
    if (path === '/api/avaliador/contestacao' && request.method === 'POST') return avaliadorResponderContestacao(request, kv, quem);
  }

  if (path.startsWith('/api/')) return json({ erro: 'Rota não encontrada.' }, 404);

  /* ---------- páginas ---------- */
  if (quem.nivel === 'avaliador') {
    if (path === '/portal' || path === '/portal.html') return servirAsset(request, env, '/portal');
    if (path === '/' || path === '/index.html' || path === '/avaliar' || path === '/avaliar.html') return servirAsset(request, env, '/avaliar');
    return texto('Página não encontrada.', 404);
  }
  if ((path === '/avaliar' || path === '/avaliar.html') && quem.avaliaColabId) return servirAsset(request, env, '/avaliar');
  if (path === '/' || path === '/index.html') {
    return quem.nivel === 'gestao' ? servirAsset(request, env, '/') : servirAsset(request, env, '/portal');
  }
  if (path === '/portal' || path === '/portal.html') return servirAsset(request, env, '/portal');

  return texto('Página não encontrada.', 404);
}

/* =========================== identidade =========================== */
function identificar(email, acessos, env) {
  const admins = String(env.ADMIN_EMAILS || '').toLowerCase().split(/[,;\s]+/).filter(Boolean);
  // A mesma pessoa pode ter dois cadastros: a própria pasta (colaborador) e uma pasta que ela avalia (avaliador).
  const us = (acessos.usuarios || []).filter(x => String(x.email || '').toLowerCase() === email && x.ativo !== false);
  const g = us.find(x => x.nivel === 'gestao');
  const col = us.find(x => (x.nivel || 'colaborador') === 'colaborador' && x.colabId);
  const av = us.find(x => x.nivel === 'avaliador' && x.colabId);
  // gestão também pode ter a própria pasta (aberta em /portal, como qualquer colaborador)
  const propria = col ? { colabId: col.colabId, abas: abasDe(col) } : {};
  if (admins.includes(email)) return { email, nivel: 'gestao', nome: us[0]?.nome || email, ...propria };
  if (g) return { email, nivel: 'gestao', nome: g.nome || email, ...propria };
  if (col) return { email, nivel: 'colaborador', colabId: col.colabId, abas: abasDe(col), avaliaColabId: av ? av.colabId : null, nome: col.nome || av?.nome || email };
  if (av) return { email, nivel: 'avaliador', colabId: av.colabId, avaliaColabId: av.colabId, nome: av.nome || email };
  return null;
}
function abasDe(u) {
  const lista = Array.isArray(u?.abas) ? u.abas : ABAS_PADRAO;
  return lista.filter(a => ABAS_VALIDAS.includes(a));
}
/* gestão pode abrir o portal "como" um colaborador para conferir o que ele vê */
function resolverAlvo(quem, url, acessos) {
  const como = url.searchParams.get('como');
  const abasDaPasta = id => { const u = (acessos.usuarios || []).find(x => x.colabId === id && (x.nivel || 'colaborador') === 'colaborador'); const a = u ? abasDe(u) : ABAS_PADRAO.slice(); return a.includes('contestacoes') ? a : [...a, 'contestacoes']; };
  // avaliador: só leitura da pasta que ele avalia (notas, monitorias e contestações)
  if (quem.avaliaColabId && (quem.nivel === 'avaliador' || como === quem.avaliaColabId))
    return { colabId: quem.avaliaColabId, abas: abasDaPasta(quem.avaliaColabId), preview: true, visao: 'avaliador' };
  if (quem.nivel === 'colaborador') return { colabId: quem.colabId, abas: quem.abas, preview: false };
  if (quem.nivel !== 'gestao') return null;
  if (!como) return quem.colabId && !url.searchParams.get('gestao') ? { colabId: quem.colabId, abas: quem.abas, preview: false } : null;
  const u = (acessos.usuarios || []).find(x => x.colabId === como && (x.nivel || 'colaborador') === 'colaborador');
  return { colabId: como, abas: u ? abasDe(u) : ABAS_PADRAO.slice(), preview: true };
}

/* ======================= Cloudflare Access (JWT) ======================= */
let _certs = null, _certsEm = 0;
async function validarAccess(request, env) {
  const payload = await lerTokenAccess(request, env);
  return payload && payload.email ? String(payload.email).toLowerCase() : null;
}
/* confere o token do Access e devolve o conteúdo dele (ou null se não for válido) */
async function lerTokenAccess(request, env) {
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
  return payload;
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
// O que foi pontuado no formulário, para o colaborador entender a nota.
// Só passa os itens (pontos e "não se aplica"), as falhas críticas e as observações.
function avaliacaoParaPortal(av) {
  if (!av || typeof av !== 'object' || !av.itens || typeof av.itens !== 'object') return null;
  const itens = {};
  for (const [k, v] of Object.entries(av.itens).slice(0, 60)) {
    if (!v || typeof v !== 'object') continue;
    itens[String(k).slice(0, 10)] = { p: Number(v.p) || 0, na: !!v.na };
  }
  const falhas = (Array.isArray(av.falhas) ? av.falhas : []).slice(0, 20).map(x => String(x).slice(0, 200));
  const obs = {};
  for (const [k, v] of Object.entries(av.obs && typeof av.obs === 'object' ? av.obs : {}).slice(0, 20)) {
    const s = String(v || '').trim();
    if (s) obs[String(k).slice(0, 40)] = s.slice(0, 4000);
  }
  const nf = Number(av.notaFormulario);
  return { modelo: String(av.modelo || ''), itens, falhas, obs, notaFormulario: Number.isFinite(nf) ? nf : null };
}

async function montarPasta(kv, alvo, quem) {
  const id = alvo.colabId, abas = alvo.abas, tem = a => abas.includes(a);
  const team = await lerJSON(kv, 'team', []);
  const c = (Array.isArray(team) ? team : []).find(x => x.id === id);
  if (!c) return { erro: 'Pasta não encontrada.' };

  const [tickets, meta, metaQ, comp] = await Promise.all([
    lerJSON(kv, 'tickets:' + id, []), lerJSON(kv, 'meta:' + id, { alvo: 95 }),
    lerJSON(kv, 'meta_qualidade', { nota: 95 }), lerJSON(kv, 'config_competencia', null)
  ]);

  const out = {
    preview: alvo.preview,
    pessoa: { id: c.id, nome: c.name, cargo: c.role || '', unidade: c.unidade || '', foto: c.photo || '' },
    abas,
    regraCompetencia: comp?.regra || 'mesmo',
    metaPessoal: Number(meta?.alvo) || Number(metaQ?.nota) || 95,
    monitorias: (Array.isArray(tickets) ? tickets : []).filter(t => t && !t.aguardandoEntrega).map(t => ({
      id: t.id, data: t.data, competencia: t.competencia || '', canal: t.canal || '', categoria: t.categoria || '',
      nota: Number(t.nota) || 0, notaOriginal: t.notaOriginal ?? null, contestada: !!t.contestada,
      reinc: !!t.reinc, foraDaMedia: !!t.foraDaMedia, entregueEm: t.entregueEm || '', motivo: t.motivo || '',
      minha: !!(quem && quem.avaliaColabId === c.id && t.avaliadoPor && String(t.avaliadoPor.email || '').toLowerCase() === String(quem.email || '').toLowerCase()), fortes: t.fortes || '', detratores: t.detratores || '', feedback: t.feedback || '',
      avaliacao: avaliacaoParaPortal(t.avaliacao)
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
  /* slides da conversa de feedback: só a versão publicada (sem a fala da monitora) e as anotações,
     a partir da data da conversa e se a monitoria deixou marcado para aparecer no portal */
  if (tem('feedback')) tarefas.push(lerJSON(kv, 'slidesfeedback:' + id, {}).then(sf => {
    const hoje = new Date(Date.now() - 3 * 3600 * 1000).toISOString().slice(0, 10);
    out.slidesFeedback = Object.entries(sf && typeof sf === 'object' && !Array.isArray(sf) ? sf : {})
      .filter(([m, d]) => d && typeof d === 'object' && d.portal !== false && d.publicado && Array.isArray(d.publicado.slides) && d.publicado.slides.length && (!d.conversa || String(d.conversa) <= hoje))
      .map(([m, d]) => ({
        mes: String(m).slice(0, 7), conversa: String(d.conversa || '').slice(0, 10),
        slides: d.publicado.slides.slice(0, 20).map(x => ({ nome: String(x && x.nome || '').slice(0, 60), html: String(x && x.html || '') })),
        anotacoes: String(d.anotacoes || ''), anotadoEm: String(d.anotadoEm || '')
      }))
      .sort((a, b) => b.mes.localeCompare(a.mes));
  }));
  if (tem('plano')) tarefas.push(Promise.all([lerJSON(kv, 'plano:' + id, []), lerJSON(kv, 'plano_relatos:' + id, []), lerJSON(kv, 'tickets:' + id, [])]).then(([p, rel, tks]) => {
    const tickets = (Array.isArray(tks) ? tks : []).filter(t => t && !t.aguardandoEntrega);
    /* evolução de cada ação desde o começo do plano, olhando as monitorias */
    const progresso = x => {
      if (!x.inicio) return null;
      const compT = t => (t.competencia && /^\d{4}-\d{2}$/.test(t.competencia)) ? t.competencia : String(t.data || '').slice(0, 7);
      const depois = t => t.dataAtendimento ? String(t.dataAtendimento) >= x.inicio : x.janela ? compT(t) >= x.janela : String(t.data || '') >= x.inicio;
      const desde = tickets.filter(depois).sort((a, b) => String(a.data).localeCompare(String(b.data)));
      let lista = [];
      if (x.item) desde.forEach(t => { const v = t.avaliacao && t.avaliacao.itens && t.avaliacao.itens[x.item]; if (!v || v.na) return; lista.push({ id: t.id, data: t.data, ok: (Number(v.p) || 0) >= (Number(x.itemMax) || 0) }); });
      else if (x.tipo === 'falha') desde.forEach(t => { if (!t.avaliacao) return; lista.push({ id: t.id, data: t.data, ok: !(t.avaliacao.falhas || []).length }); });
      else if (x.tipo === 'reinc') desde.forEach(t => lista.push({ id: t.id, data: t.data, ok: !t.reinc }));
      else return null;
      return { n: lista.length, ok: lista.filter(y => y.ok).length, lista: lista.slice(-10) };
    };
    out.plano = (Array.isArray(p) ? p : []).map(x => ({
      id: x.id, titulo: x.titulo || x.text || 'Ação', descricao: x.descricao || '', prazo: x.prazo || '',
      status: x.status || (x.done ? 'done' : 'todo'), identificamos: x.identificamos || '', atencao: x.atencao || '',
      indicador: x.indicador || '', conteudo: x.conteudo || '',
      item: x.item || '', tipo: x.tipo || '', inicio: x.inicio || '', baseline: typeof x.baseline === 'number' ? x.baseline : null,
      grav: x.grav || '', erroRepetido: !!x.erroRepetido, apoio: x.apoio || '', checagem: x.checagem || '', janela: x.janela || '',
      meta: x.meta || '', lembrete: x.lembrete && x.lembrete.data ? { data: String(x.lembrete.data).slice(0, 10), texto: '' } : null, observacoes: '',
      progresso: progresso(x),
      checklist: Array.isArray(x.checklist) ? x.checklist.map(k => ({ texto: k.text || '', feito: !!k.done })) : []
    }));
    const ids = new Set(out.plano.map(x => x.id));
    out.planoRelatos = (Array.isArray(rel) ? rel : []).filter(r => r && ids.has(r.planoId)).map(r => ({
      id: String(r.id || ''), planoId: String(r.planoId), autor: r.autor === 'gestao' ? 'gestao' : 'colaborador',
      nome: String(r.nome || '').slice(0, 80), texto: String(r.texto || '').slice(0, 2000), data: String(r.data || '')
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
  if (tem('contestacoes')) tarefas.push(Promise.all([lerJSON(kv, 'contestacoes', []), quem && quem.avaliaColabId === id ? lerJSON(kv, 'tickets:' + id, []) : Promise.resolve(null)]).then(([cs, tks]) => {
    const meus = new Set((Array.isArray(tks) ? tks : []).filter(t => t && t.avaliadoPor && String(t.avaliadoPor.email || '').toLowerCase() === String(quem.email || '').toLowerCase()).map(t => String(t.id)));
    out.contestacoes = (Array.isArray(cs) ? cs : []).filter(r => r && r.colabId === id).map(r => { const o = contestacaoParaColab(r); if (meus.size && meus.has(String(r.ticketId))) { o.minhaMonitoria = true; o.podeResponder = !r.respondidaEm; } return o; });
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
    o.decisao = tipo; o.respondidaEm = r.respondidaEm; o.resposta = r.resposta ?? r.decisao ?? ''; if (r.respondidoPor && r.respondidoPor.nome) o.respondidoPor = String(r.respondidoPor.nome).slice(0, 80);
    const nova = r.novaNota ?? r.newNote;
    if ((tipo === 'procedente' || tipo === 'parcial') && nova != null) o.novaNota = Number(nova);
  }
  return o;
}

async function registrarRelatoPlano(request, kv, quem) {
  let corpo = {}; try { corpo = await request.json(); } catch {}
  const planoId = String(corpo.planoId || ''), texto = String(corpo.texto || '').trim().slice(0, 2000);
  if (!planoId || !texto) return json({ erro: 'Escreva o que você fez antes de enviar.' }, 400);
  const id = quem.colabId;
  const plano = await lerJSON(kv, 'plano:' + id, []);
  if (!(Array.isArray(plano) ? plano : []).some(x => x && x.id === planoId)) return json({ erro: 'Essa ação não está mais no seu plano.' }, 404);
  const chave = 'plano_relatos:' + id;
  const lista = await lerJSON(kv, chave, []);
  const rel = Array.isArray(lista) ? lista : [];
  const novo = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7), planoId, autor: 'colaborador', nome: String(quem.nome || '').slice(0, 80), texto, data: new Date().toISOString() };
  rel.push(novo);
  await kv.put(chave, JSON.stringify(rel));
  return json({ ok: true, relato: novo });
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
  if (!t || t.aguardandoEntrega) return json({ erro: 'Essa monitoria não está na sua pasta.' }, 400);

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

/* ======================= avaliador responde contestações das monitorias que ele fez ======================= */
async function avaliadorResponderContestacao(request, kv, quem) {
  let body; try { body = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
  const id = String(body.id || ''), decisao = String(body.decisao || ''), resposta = String(body.resposta || '').trim().slice(0, 4000);
  if (!['procedente', 'parcial', 'improcedente'].includes(decisao)) return json({ erro: 'Escolha a decisão.' }, 400);
  if (resposta.length < 10) return json({ erro: 'Escreva a resposta para a pessoa (pelo menos 10 caracteres).' }, 400);
  const lista = await lerJSON(kv, 'contestacoes', []);
  const records = Array.isArray(lista) ? lista : [];
  const r = records.find(x => x && x.id === id);
  if (!r || r.colabId !== quem.avaliaColabId) return json({ erro: 'Contestação não encontrada nesta pasta.' }, 404);
  if (r.respondidaEm) return json({ erro: 'Essa contestação já foi respondida.' }, 409);
  const tickets = await lerJSON(kv, 'tickets:' + r.colabId, []);
  const ts = Array.isArray(tickets) ? tickets : [];
  const t = ts.find(x => String(x.id) === String(r.ticketId));
  if (!t) return json({ erro: 'A monitoria contestada não está mais na pasta.' }, 404);
  if (!t.avaliadoPor || String(t.avaliadoPor.email || '').toLowerCase() !== String(quem.email || '').toLowerCase())
    return json({ erro: 'Você só pode responder contestações das monitorias que você fez.' }, 403);
  const agora = new Date().toISOString();
  if (decisao === 'procedente' || decisao === 'parcial') {
    const nn = Number(String(body.novaNota ?? '').replace(',', '.'));
    if (!Number.isFinite(nn) || nn < 0 || nn > 100) return json({ erro: 'Informe a nova nota (0 a 100).' }, 400);
    t.notaOriginal = t.notaOriginal ?? (Number(r.originalNote) || Number(t.nota) || 0); t.nota = Math.round(nn * 10) / 10; t.contestada = true;
    r.novaNota = t.nota;
  } else if (t.contestada) { t.nota = t.notaOriginal ?? t.nota; delete t.contestada; r.novaNota = null; }
  r.decisaoTipo = decisao; r.status = decisao === 'improcedente' ? 'Reprovada' : 'Aprovada'; r.aplicada = true;
  r.resposta = resposta; r.decididaEm = agora; r.respondidaEm = agora;
  r.respondidoPor = { email: quem.email, nome: quem.nome || quem.email };
  await kv.put('tickets:' + r.colabId, JSON.stringify(ts));
  await kv.put('contestacoes', JSON.stringify(records));
  return json({ ok: true, contestacao: contestacaoParaColab(r) });
}

/* ======================= avaliador (só faz monitorias de uma pasta) ======================= */
// Critérios do formulário (iguais aos da central): a nota é recalculada aqui, não vem do navegador.
const FORM_SAC = {"modelo": "sac-v1", "blocos": [{"k": "abertura", "t": "Abertura", "max": 10, "itens": [{"k": "1.1", "p": 4, "curto": "Apresentou-se de forma imediata (3s para ligação e 1min para WPP).", "txt": "Apresentou-se de forma imediata (3s para ligação e 1min para WPP)."}, {"k": "1.2", "p": 3, "curto": "Realizou a saudação inicial (usou o padrão SAC).", "txt": "Realizou a saudação inicial (usou o padrão SAC)."}, {"k": "1.3", "p": 3, "curto": "Voz (boa entonação, dicção e falou pausadamente) e uso correto do aparelho (fone e microfone devidamente ajustados).", "txt": "Voz (boa entonação, dicção e falou pausadamente) e uso correto do aparelho (fone e microfone devidamente ajustados).", "soVoz": true}], "falhas": ["Ligação caiu e não retornou."]}, {"k": "sondagem", "t": "Sondagem/Investigação", "max": 25, "itens": [{"k": "2.1", "p": 10, "curto": "Escutou com atenção o problema do cliente (escuta ativa e sem interrupções).", "txt": "Escutou com atenção o problema do cliente (escuta ativa e sem interrupções)."}, {"k": "2.2", "p": 15, "curto": "Buscou através de perguntas o maior número de informações, visando chegar à resolução (ex: CPF/CNPJ, nº de pedido, nº NF,  confirmou contato ativo e e-mail do cliente e informações necessárias para procedimentos específicos).", "txt": "Buscou através de perguntas o maior número de informações, visando chegar à resolução (ex: CPF/CNPJ, nº de pedido, nº NF,  confirmou contato ativo e e-mail do cliente e informações necessárias para procedimentos específicos)."}], "falhas": ["Não realizar perguntas investigativas."]}, {"k": "comunicacao", "t": "Comunicação", "max": 15, "itens": [{"k": "3.2", "p": 5, "curto": "Demonstrou cordialidade, empatia e acolhimento durante o atendimento (manteve tom respeitoso; adaptou a comunicação ao contexto do cliente).", "txt": "Demonstrou cordialidade, empatia e acolhimento durante o atendimento (manteve tom respeitoso; adaptou a comunicação ao contexto do cliente)."}, {"k": "3.3", "p": 10, "curto": "Manteve padrão adequado de comunicação (utilizou linguagem clara, objetiva e profissional; sem erros ortográficos, gramaticais ou de concordância; utilizou pontuação adequada; evitou vícios de linguagem, gerundismo, gírias, muletas de fala, regionalismos e abreviações inadequadas; apresentou informações de forma clara e organizada; não encaminhou mensagens extensas no WhatsApp). Explicações fáceis de compreender; não utilizou termos internos sem explicação; não gerou dúvidas adicionais no cliente", "txt": "Manteve padrão adequado de comunicação (utilizou linguagem clara, objetiva e profissional; sem erros ortográficos, gramaticais ou de concordância; utilizou pontuação adequada; evitou vícios de linguagem, gerundismo, gírias, muletas de fala, regionalismos e abreviações inadequadas; apresentou informações de forma clara e organizada; não encaminhou mensagens extensas no WhatsApp). Explicações fáceis de compreender; não utilizou termos internos sem explicação; não gerou dúvidas adicionais no cliente"}], "falhas": []}, {"k": "solucao", "t": "Solução", "max": 40, "itens": [{"k": "4.1", "p": 8, "curto": "Abriu/ajustou e preencheu corretamente todas as informações necessárias no ticket (título padrão, categorias, descrição completa, nome da transportadora, informações adicionais e anexos encaminhados diretamente ou ao bot).", "txt": "Abriu/ajustou e preencheu corretamente todas as informações necessárias no ticket (título padrão, categorias, descrição completa, nome da transportadora, informações adicionais e anexos encaminhados diretamente ou ao bot)."}, {"k": "4.2", "p": 8, "curto": "Documentou no ticket, de forma clara e detalhada, todas as tratativas realizadas com o cliente, assim como a resolução (resumo do ocorrido, registro de e-mails, resumo de conversas no WhatsApp, resumo da chamada, tentativas de contato e resumo da resolução).", "txt": "Documentou no ticket, de forma clara e detalhada, todas as tratativas realizadas com o cliente, assim como a resolução (resumo do ocorrido, registro de e-mails, resumo de conversas no WhatsApp, resumo da chamada, tentativas de contato e resumo da resolução)."}, {"k": "4.3", "p": 8, "curto": "Transferência em excesso ou de forma equivocada entre as áreas, sem a resolução do caso (contabilização do SLA).", "txt": "Transferência em excesso ou de forma equivocada entre as áreas, sem a resolução do caso (contabilização do SLA)."}, {"k": "4.4", "p": 10, "curto": "A solução apresentada está correta (resolveu conforme procedimento ITA e desejo do cliente).", "txt": "A solução apresentada está correta (resolveu conforme procedimento ITA e desejo do cliente)."}, {"k": "4.5", "p": 6, "curto": "O cliente conseguiu compreender o processo e a resolução.", "txt": "O cliente conseguiu compreender o processo e a resolução."}], "falhas": ["Não atender pelo canal em que o cliente entrou em contato.", "Falta de informações críticas no ticket (ex.: NF, Pedido, contato do cliente)", "Solução incorreta.", "Envio de brinde sem autorização da Elisa.", "Ausência do retorno", "Deixar de abrir o ticket, inclusive de elogio.", "Rispidez ou xingamentos.", "Não informou o canal de atendimento."]}, {"k": "fechamento", "t": "Fechamento", "max": 10, "itens": [{"k": "5.1", "p": 3, "curto": "Check out do que foi falado com o cliente (confirmou as informações, o que foi falado, o processo a ser feito e se essa é a tratativa que mais agrada o cliente).", "txt": "Check out do que foi falado com o cliente (confirmou as informações, o que foi falado, o processo a ser feito e se essa é a tratativa que mais agrada o cliente)."}, {"k": "5.2", "p": 7, "curto": "Ao final do atendimento, enviou para a pesquisa de satisfação.", "txt": "Ao final do atendimento, enviou para a pesquisa de satisfação."}], "falhas": ["Não enviar para pesquisa."]}]};
const CANAIS = ['Voz', 'Ticket', 'E-mail', 'Chat'];
const txtLim = (v, n) => String(v ?? '').slice(0, n);

async function pastaDoAvaliador(kv, quem) {
  const team = await lerJSON(kv, 'team', []);
  const c = (Array.isArray(team) ? team : []).find(x => x.id === quem.avaliaColabId);
  return { team, c };
}
function minhas(lista, quem) {
  return (Array.isArray(lista) ? lista : []).filter(t => t && t.avaliadoPor && String(t.avaliadoPor.email).toLowerCase() === quem.email)
    .sort((a, b) => String(b.data).localeCompare(String(a.data)));
}
async function avaliadorMe(kv, quem) {
  const { c } = await pastaDoAvaliador(kv, quem);
  if (!c) return { erro: 'A pasta que você avalia não foi encontrada. Fale com a monitoria.' };
  const lista = await lerJSON(kv, 'tickets:' + c.id, []);
  const categorias = [...new Set((Array.isArray(lista) ? lista : []).map(t => String(t.categoria || '').trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'pt-BR'));
  return { pessoa: { id: c.id, nome: c.name }, avaliador: { email: quem.email, nome: quem.nome }, temPortal: quem.nivel === 'colaborador', categorias, monitorias: minhas(lista, quem) };
}
function avaliacaoLimpa(av) {
  const itens = {}, falhasValidas = FORM_SAC.blocos.flatMap(b => b.falhas), obs = {};
  FORM_SAC.blocos.forEach(b => b.itens.forEach(i => {
    const v = av?.itens?.[i.k] || {};
    const p = Math.round(Math.max(0, Math.min(i.p, Number(v.p) || 0)) * 10) / 10;
    itens[i.k] = { p: v.na ? i.p : p, na: !!v.na };
  }));
  const falhas = [...new Set((Array.isArray(av?.falhas) ? av.falhas : []).map(String))].filter(x => falhasValidas.includes(x));
  FORM_SAC.blocos.forEach(b => { const s = String(av?.obs?.[b.k] || '').trim(); if (s) obs[b.k] = s.slice(0, 4000); });
  let total = 0;
  FORM_SAC.blocos.forEach(b => {
    let s = 0; b.itens.forEach(i => { s += itens[i.k].na ? i.p : itens[i.k].p; });
    if (falhas.some(x => b.falhas.includes(x))) s = 0;
    total += s;
  });
  total = Math.round(total * 10) / 10;
  return { modelo: FORM_SAC.modelo, itens, falhas, obs, notaFormulario: total };
}
async function avaliadorSalvar(request, kv, quem) {
  let corpo; try { corpo = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
  const m = corpo?.monitoria || {};
  const id = txtLim(m.id, 40).trim();
  if (!/^[\w.\-#/]{1,40}$/.test(id)) return json({ erro: 'Número de ticket inválido.' }, 400);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(m.data || ''))) return json({ erro: 'Data inválida.' }, 400);
  const canal = CANAIS.includes(m.canal) ? m.canal : 'Voz';
  const { team, c } = await pastaDoAvaliador(kv, quem);
  if (!c) return json({ erro: 'A pasta que você avalia não foi encontrada.' }, 404);
  const chave = 'tickets:' + c.id;
  const lista = await lerJSON(kv, chave, []);
  const tickets = Array.isArray(lista) ? lista : [];
  const idOrig = corpo.idOriginal ? String(corpo.idOriginal) : null;
  const meu = t => t?.avaliadoPor && String(t.avaliadoPor.email).toLowerCase() === quem.email;
  let base = {};
  if (idOrig) {
    const atual = tickets.find(t => String(t.id) === idOrig);
    if (!atual || !meu(atual)) return json({ erro: 'Você só pode editar monitorias que você mesmo fez.' }, 403);
    base = atual;
  }
  const outro = tickets.find(t => String(t.id) === id && String(t.id) !== idOrig);
  if (outro) return json({ erro: `Já existe uma monitoria do ticket #${id} nessa pasta.` }, 409);
  const avaliacao = avaliacaoLimpa(m.avaliacao);
  const agora = new Date().toISOString();
  const novo = Object.assign({}, base, {
    id, data: m.data, canal, categoria: txtLim(m.categoria, 120).trim(),
    nota: base.contestada ? (Number(base.nota) || 0) : avaliacao.notaFormulario,
    reinc: !!m.reinc, motivo: m.reinc ? txtLim(m.motivo, 2000).trim() : '',
    feedback: txtLim(m.feedback, 3000000).trim(), fortes: txtLim(m.fortes, 5000).trim(), detratores: txtLim(m.detratores, 5000).trim(),
    avaliacao, avaliadoPor: { email: quem.email, nome: quem.nome || quem.email },
    criadoEm: base.criadoEm || agora, atualizadoEm: agora, origem: 'avaliador'
  });
  if (/^\d{4}-\d{2}$/.test(String(m.competencia || '')) && m.competencia !== m.data.slice(0, 7)) novo.competencia = m.competencia; else delete novo.competencia;
  const final = tickets.filter(t => String(t.id) !== (idOrig || id));
  final.push(novo);
  final.sort((a, b) => String(b.data).localeCompare(String(a.data)));
  await kv.put(chave, JSON.stringify(final));
  if (!c.hasTickets) { c.hasTickets = true; await kv.put('team', JSON.stringify(team)); }
  return json({ ok: true, nota: novo.nota, monitorias: minhas(final, quem) });
}
async function avaliadorExcluir(request, kv, quem) {
  let corpo; try { corpo = await request.json(); } catch { return json({ erro: 'Dados inválidos.' }, 400); }
  const { c } = await pastaDoAvaliador(kv, quem);
  if (!c) return json({ erro: 'A pasta que você avalia não foi encontrada.' }, 404);
  const chave = 'tickets:' + c.id;
  const tickets = await lerJSON(kv, chave, []);
  const lista = Array.isArray(tickets) ? tickets : [];
  const alvo = lista.find(t => String(t.id) === String(corpo?.id));
  if (!alvo || !(alvo.avaliadoPor && String(alvo.avaliadoPor.email).toLowerCase() === quem.email)) return json({ erro: 'Você só pode excluir monitorias que você mesmo fez.' }, 403);
  const final = lista.filter(t => t !== alvo);
  await kv.put(chave, JSON.stringify(final));
  return json({ ok: true, monitorias: minhas(final, quem) });
}

/* ======================= exportação de monitorias (só leitura) ======================= */
/* GET /api/export/monitorias?de=AAAA-MM&ate=AAAA-MM  (sem parâmetros = tudo)
   Usada pelo app de Onboarding SAC para mostrar as notas nos Indicadores da gestão.
   - Só aceita o token de serviço do Access cujo Client ID está em EXPORT_CLIENT_ID.
     Pessoa logada (qualquer perfil) recebe 403. Sem EXPORT_CLIENT_ID, a rota fica desligada (404).
   - Só leitura: não grava nada no banco.
   - Só sai o resumo de cada monitoria (data, competência, canal, categoria, nota, contestação,
     reincidência e motivo). Feedback, pontos fortes, detratores e avaliação item a item NÃO saem. */
async function exportarMonitorias(request, env, kv, url) {
  const clientId = String(env.EXPORT_CLIENT_ID || '').trim();
  if (!clientId) return json({ erro: 'Rota não encontrada.' }, 404);
  if (request.method !== 'GET') return json({ erro: 'Método não permitido.' }, 405);
  const token = await lerTokenAccess(request, env);
  if (!token) return json({ erro: 'Não autenticado.' }, 401);
  if (token.email || String(token.common_name || '') !== clientId) return json({ erro: 'Sem permissão.' }, 403);

  const de = url.searchParams.get('de') || '', ate = url.searchParams.get('ate') || '';
  const mesOk = m => !m || /^\d{4}-(0[1-9]|1[0-2])$/.test(m);
  if (!mesOk(de) || !mesOk(ate)) return json({ erro: 'Use de/ate no formato AAAA-MM.' }, 400);

  const [team, metaQ, comp] = await Promise.all([
    lerJSON(kv, 'team', []), lerJSON(kv, 'meta_qualidade', { nota: 95 }), lerJSON(kv, 'config_competencia', null)
  ]);
  // mesma regra do portal: a competência gravada na monitoria vale; sem ela, o mês da data (ou o anterior)
  const regra = comp?.regra === 'anterior' ? 'anterior' : 'mesmo';
  const competenciaDe = t => {
    if (t.competencia) return String(t.competencia).slice(0, 7);
    const m = String(t.data || '').slice(0, 7);
    if (!/^\d{4}-\d{2}$/.test(m)) return m;
    return regra === 'anterior' ? mesAnterior(m) : m;
  };

  const pessoas = (Array.isArray(team) ? team : []).filter(p => p && p.id);
  const listas = await Promise.all(pessoas.map(p => lerJSON(kv, 'tickets:' + p.id, [])));
  const monitorias = [];
  pessoas.forEach((p, i) => {
    (Array.isArray(listas[i]) ? listas[i] : []).forEach(t => {
      if (!t) return;
      const c = competenciaDe(t);
      if ((de && c < de) || (ate && c > ate)) return;
      monitorias.push({
        pessoaId: p.id, id: t.id, data: t.data || '', competencia: c, canal: t.canal || '', categoria: t.categoria || '',
        nota: Number(t.nota) || 0, notaOriginal: t.notaOriginal ?? null, contestada: !!t.contestada,
        reincidencia: !!t.reinc, motivo: t.motivo || ''
      });
    });
  });
  monitorias.sort((a, b) => String(b.data).localeCompare(String(a.data)));

  return json({
    geradoEm: new Date().toISOString(),
    regraCompetencia: regra,
    metaEquipe: Number(metaQ?.nota) || 95,
    pessoas: pessoas.map(p => ({ id: p.id, nome: p.name || p.id, unidade: p.unidade || '' })),
    monitorias
  });
}
function mesAnterior(m) {
  const [y, mm] = m.split('-').map(Number);
  const d = new Date(y, mm - 2, 1);
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0');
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
