import { efiModes, efiTxid, efiTxidValid, efiCreateCharge, efiGetCharge } from './efi-pix.mjs';

const json = (body, status = 200) => Response.json(body, {
  status,
  headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
});
const err = (message, status = 400) => json({ ok: false, error: message }, status);
const safe = (v, n = 200) => String(v ?? '').trim().slice(0, n);
const parseMeta = g => { try { return JSON.parse(g?.metadata || '{}') || {}; } catch { return {}; } };
const cents = v => Math.round(Number(v || 0) * 100);
const fmtBitrate = v => {
  const s = String(v ?? '').trim();
  if (!s) return '';
  const n = parseFloat(s.replace(/,/g, '.').replace(/[^\d.-]/g, ''));
  return Number.isFinite(n) ? String(Number(n.toFixed(2))) : s;
};
const directImg = v => typeof v === 'string' && v.length <= 1024 && /^https:\/\/.+\.(?:jpe?g|png|webp|gif|avif)(?:\?.*)?$/i.test(v);
const sourceGallery = (m, sourceId) => {
  const map = m?.source_gallery_urls;
  const arr = map && typeof map === 'object' && !Array.isArray(map) && Object.hasOwn(map, sourceId) ? map[sourceId] : null;
  return Array.isArray(arr) ? [...new Set(arr.filter(directImg))].slice(0, 6) : [];
};
const cpfValid = raw => {
  const c = String(raw || '').replace(/\D/g, '');
  if (!/^\d{11}$/.test(c) || /^(\d)\1{10}$/.test(c)) return false;
  for (let t = 9; t < 11; t++) {
    let s = 0;
    for (let i = 0; i < t; i++) s += Number(c[i]) * (t + 1 - i);
    const d = (s * 10) % 11;
    if ((d === 10 ? 0 : d) !== Number(c[t])) return false;
  }
  return true;
};

async function sha256Hex(v) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(v || '')));
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
}

async function authorize(request, env) {
  const expected = safe(env.BOT_API_KEY, 512);
  if (!expected) return { ok: false, status: 503, error: 'BOT_API_KEY não configurada no Worker.' };
  const auth = request.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) return { ok: false, status: 401, error: 'Token ausente.' };
  const [a, b] = await Promise.all([sha256Hex(token), sha256Hex(expected)]);
  if (a !== b) return { ok: false, status: 401, error: 'Token inválido.' };
  return { ok: true };
}

function itemTitle(g, ev) {
  if (g.sport === 'motor') {
    const base = [g.competition, g.phase || g.home].filter(Boolean).join(' — ');
    return ev?.name ? `${base} (${ev.name})` : base;
  }
  if (g.sport === 'multisport') return [g.phase || g.home, g.competition].filter(Boolean).join(' — ');
  const scored = g.home_goals != null && g.away_goals != null;
  const mid = scored ? ` ${g.home_goals} x ${g.away_goals} ` : ' x ';
  return `${g.home || ''}${g.away ? mid + g.away : ''}${g.competition ? ' — ' + g.competition : ''}`.trim();
}

function resolvePriceCents(m, sourceId, mpDefaults) {
  const sp = m?.source_prices?.[sourceId];
  if (Number.isSafeInteger(sp) && sp > 0) return sp;
  if (Number.isSafeInteger(m?.price_cents) && m.price_cents > 0) return m.price_cents;
  const base = Number(mpDefaults?.base_amount || 0);
  const fee = Number(mpDefaults?.fee_percent || 0);
  const gross = fee >= 0 && fee < 100 ? base / (1 - fee / 100) : base;
  return Math.max(0, cents(gross));
}

function formatSourceRow(r, mpDefaults) {
  const m = parseMeta(r);
  const ev = m.source_events?.[r.source_id] || {};
  return {
    public_id: r.public_id,
    source_id: r.source_id,
    game_id: r.game_id,
    sport: r.sport,
    title: itemTitle(r, ev),
    date: ev.date || r.date || '',
    competition: r.competition || '',
    phase: r.phase || '',
    event_name: ev.name || '',
    event_country: ev.country || '',
    station: r.station || '',
    origin: r.origin || '',
    commentary: r.commentary || '',
    quality: r.quality || '',
    audio: r.audio || '',
    bitrate: fmtBitrate(r.bitrate),
    duration: r.duration || '',
    file_size: r.file_size ?? null,
    notes: r.notes || '',
    available: !!r.active,
    price_cents: resolvePriceCents(m, r.source_id, mpDefaults),
    images: sourceGallery(m, r.source_id)
  };
}

export async function botApiRoutes(request, env, helpers) {
  const u = new URL(request.url);
  const path = u.pathname;
  const method = request.method;
  const isBotHost = u.hostname === 'api.arthurdimas.com.br';
  if (!isBotHost && !path.startsWith('/v1/')) return null;

  if (path === '/v1/health' && method === 'GET') {
    const efiCfg = await helpers.setting(env.DB, 'efi', { enabled: false, mode: 'sandbox' });
    return json({
      ok: true,
      service: 'arquivosdimas-bot-api',
      efi_enabled: efiCfg.enabled === true,
      efi_mode: efiModes.includes(efiCfg.mode) ? efiCfg.mode : 'sandbox',
      timestamp: new Date().toISOString()
    });
  }

  if (!path.startsWith('/v1/')) return err('Endpoint não encontrado.', 404);
  if (!['GET', 'POST'].includes(method)) return err('Método não permitido.', 405);

  const auth = await authorize(request, env);
  if (!auth.ok) return err(auth.error, auth.status);

  const db = env.DB;
  const mpDefaults = await helpers.setting(db, 'mp', { base_amount: 0, fee_percent: 0 });

  // GET /v1/catalog/search?q=&sport=&page=&limit=
  if (path === '/v1/catalog/search' && method === 'GET') {
    const q = safe(u.searchParams.get('q'), 150);
    const sport = safe(u.searchParams.get('sport'), 30);
    const page = Math.max(1, Math.min(1000, Number(u.searchParams.get('page')) || 1));
    const limit = Math.max(1, Math.min(50, Number(u.searchParams.get('limit')) || 10));
    const where = ['s.active=1', 's.public_id IS NOT NULL'];
    const args = [];
    if (['football', 'multisport', 'motor'].includes(sport)) {
      where.push('g.sport=?');
      args.push(sport);
    }
    if (q) {
      where.push("(g.home||' '||g.away||' '||g.competition||' '||g.date||' '||s.station LIKE ? OR s.public_id=CAST(? AS INTEGER))");
      args.push('%' + q + '%', /^\d+$/.test(q) ? q : '0');
    }
    const clause = where.join(' AND ');
    const countRow = await db.prepare(`SELECT count(*) AS n FROM owner_catalog_sources s JOIN owner_catalog_games g ON g.id=s.game_id WHERE ${clause}`).bind(...args).first();
    const total = countRow?.n || 0;
    const rows = (await db.prepare(
      `SELECT g.id AS game_id,g.sport,g.date,g.home,g.away,g.competition,g.phase,g.home_goals,g.away_goals,g.metadata,
              s.id AS source_id,s.public_id,s.station,s.origin,s.commentary,s.quality,s.audio,s.bitrate,s.duration,s.file_size,s.notes,s.active
       FROM owner_catalog_sources s JOIN owner_catalog_games g ON g.id=s.game_id
       WHERE ${clause} ORDER BY g.date DESC, s.public_id DESC LIMIT ? OFFSET ?`
    ).bind(...args, limit, (page - 1) * limit).all()).results || [];
    return json({
      ok: true,
      items: rows.map(r => formatSourceRow(r, mpDefaults)),
      pagination: { page, limit, total, total_pages: Math.max(1, Math.ceil(total / limit)) }
    });
  }

  // GET /v1/catalog/items/:publicId
  const itemMatch = path.match(/^\/v1\/catalog\/items\/(\d{1,9})$/);
  if (itemMatch && method === 'GET') {
    const pubId = Number(itemMatch[1]);
    const row = await db.prepare(
      `SELECT g.id AS game_id,g.sport,g.date,g.home,g.away,g.competition,g.phase,g.home_goals,g.away_goals,g.metadata,
              s.id AS source_id,s.public_id,s.station,s.origin,s.commentary,s.quality,s.audio,s.bitrate,s.duration,s.file_size,s.notes,s.active
       FROM owner_catalog_sources s JOIN owner_catalog_games g ON g.id=s.game_id
       WHERE s.public_id=?`
    ).bind(pubId).first();
    if (!row) return err('Item não encontrado.', 404);
    return json({ ok: true, item: formatSourceRow(row, mpDefaults) });
  }

  // POST /v1/orders
  if (path === '/v1/orders' && method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return err('JSON inválido.', 400); }
    const tgUserId = safe(body?.telegram_user_id, 64);
    const tgUsername = safe(body?.telegram_username, 120);
    const rawItems = Array.isArray(body?.items) ? [...new Set(body.items.map(Number).filter(n => Number.isSafeInteger(n) && n > 0))] : [];
    if (!tgUserId) return err('Informe telegram_user_id.');
    if (!rawItems.length || rawItems.length > 30) return err('Informe entre 1 e 30 public_id válidos em items.');

    const placeholders = rawItems.map(() => '?').join(',');
    const found = (await db.prepare(
      `SELECT g.id AS game_id,g.sport,g.date,g.home,g.away,g.competition,g.phase,g.home_goals,g.away_goals,g.metadata,
              s.id AS source_id,s.public_id,s.station,s.origin,s.commentary,s.quality,s.audio,s.bitrate,s.duration,s.file_size,s.notes,s.active,s.private_url
       FROM owner_catalog_sources s JOIN owner_catalog_games g ON g.id=s.game_id
       WHERE s.public_id IN (${placeholders})`
    ).bind(...rawItems).all()).results || [];

    if (found.length !== rawItems.length) return err('Um ou mais itens não foram encontrados.', 404);
    if (found.some(r => !r.active)) return err('Um ou mais itens estão indisponíveis.', 409);

    let totalCents = 0;
    const orderItems = found.map(r => {
      const info = formatSourceRow(r, mpDefaults);
      totalCents += info.price_cents;
      return {
        public_id: info.public_id,
        source_id: info.source_id,
        game_id: info.game_id,
        sport: info.sport,
        title: info.title,
        station: info.station,
        quality: info.quality,
        price_cents: info.price_cents,
        link: r.private_url || ''
      };
    });
    if (totalCents <= 0) return err('Valor total inválido para o pedido.', 409);

    const orderId = 'ORD-' + crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const order = {
      id: orderId,
      source: 'telegram',
      status: 'ready',
      paymentAccessGranted: false,
      paymentExternal: false,
      paymentAmount: Number((totalCents / 100).toFixed(2)),
      paymentDiscount: 0,
      user: { name: tgUsername || ('Telegram ' + tgUserId), email: '', telegram_user_id: tgUserId, telegram_username: tgUsername },
      items: orderItems,
      createdAt: nowIso,
      updatedAt: nowIso
    };
    await db.prepare('INSERT INTO owner_orders(id,data) VALUES(?,?)').bind(orderId, JSON.stringify(order)).run();
    return json({
      ok: true,
      order_id: orderId,
      status: 'ready',
      total_cents: totalCents,
      total_amount: order.paymentAmount,
      items: orderItems.map(({ link, ...pub }) => pub)
    }, 201);
  }

  // POST /v1/payments/pix
  if (path === '/v1/payments/pix' && method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return err('JSON inválido.', 400); }
    const orderId = safe(body?.order_id, 80);
    const cpf = String(body?.cpf || '').replace(/\D/g, '');
    const payerName = safe(body?.name, 120) || 'Cliente Telegram';
    if (!/^ORD-[a-f0-9-]{36}$/i.test(orderId)) return err('order_id inválido.');
    if (!cpfValid(cpf)) return err('Informe um CPF válido.');

    const efiCfg = await helpers.setting(db, 'efi', { enabled: false, mode: 'sandbox' });
    if (!efiCfg.enabled) return err('Efí Bank não está ativo.', 503);
    const cred = await helpers.readPaymentCredentials(env, 'efi');
    if (!cred.client_id || !cred.client_secret || !cred.pix_key) return err('Credenciais da Efí incompletas.', 503);

    const row = await db.prepare('SELECT id,data FROM owner_orders WHERE id=?').bind(orderId).first();
    if (!row) return err('Pedido não encontrado.', 404);
    const o = JSON.parse(row.data);
    if (o.source !== 'telegram') return err('Este pedido não pertence à API do bot.', 403);
    if (o.payment && ['approved', 'test_approved'].includes(o.payment.status)) return err('Este pedido já foi pago.', 409);

    const amountCents = cents(o.paymentAmount);
    if (!Number.isSafeInteger(amountCents) || amountCents <= 0) return err('Valor do pedido inválido.', 409);

    const mode = efiModes.includes(efiCfg.mode) ? efiCfg.mode : 'sandbox';
    const txid = efiTxid();
    const attempt = crypto.randomUUID();
    const startedAt = Date.now();
    const expiresAt = new Date(startedAt + 3600000).toISOString();
    const quote = { amount: Number((amountCents / 100).toFixed(2)), currency: 'BRL' };

    const next = {
      ...o,
      updatedAt: new Date().toISOString(),
      payment: { provider: 'efi', mode, efiTxid: txid, attempt, status: 'creating', startedAt, quote, expiresAt, live: false }
    };
    const lock = await db.prepare('UPDATE owner_orders SET data=? WHERE id=? AND data=?').bind(JSON.stringify(next), orderId, row.data).run();
    if (!lock.meta.changes) return err('Pedido alterado. Tente novamente.', 409);

    try {
      const charge = await efiCreateCharge(env, cred, mode, {
        txid, amountCents, cpf, name: payerName, expiresInSec: 3600, description: 'Pedido ' + orderId
      });
      await helpers.updatePayment(db, orderId, attempt, x => {
        x.payment.status = 'pending';
        x.payment.efiTxid = charge.txid;
        x.payment.pixCopyPaste = charge.pixCopyPaste;
        x.payment.pixQrBase64 = charge.pixQrBase64;
      });
      return json({
        ok: true,
        order_id: orderId,
        provider: 'efi',
        mode,
        txid: charge.txid,
        status: 'pending',
        amount_cents: amountCents,
        amount: quote.amount,
        expires_at: expiresAt,
        pix_copy_paste: charge.pixCopyPaste,
        pix_qr_base64: charge.pixQrBase64
      });
    } catch (e) {
      await helpers.updatePayment(db, orderId, attempt, x => { x.payment.status = 'cancelled'; }).catch(() => {});
      return err(e?.message || 'Falha ao gerar cobrança Pix na Efí.', 502);
    }
  }

  // GET /v1/payments/:txid
  const payMatch = path.match(/^\/v1\/payments\/([a-zA-Z0-9]{26,35})$/);
  if (payMatch && method === 'GET') {
    const txid = payMatch[1];
    if (!efiTxidValid(txid)) return err('txid inválido.');
    const row = await db.prepare(
      "SELECT id,data FROM owner_orders WHERE json_extract(data,'$.payment.provider')='efi' AND json_extract(data,'$.payment.efiTxid')=?"
    ).bind(txid).first();
    if (!row) return err('Cobrança não encontrada.', 404);
    let o = JSON.parse(row.data);

    if (o.payment?.status === 'pending') {
      try {
        const efiCfg = await helpers.setting(db, 'efi', { enabled: false, mode: 'sandbox' });
        const cred = await helpers.readPaymentCredentials(env, 'efi');
        const mode = o.payment.mode || efiCfg.mode || 'sandbox';
        const cob = await efiGetCharge(env, cred, mode, txid);
        o = await helpers.syncEfi(env, o, cob);
      } catch { /* mantém último estado do D1 */ }
    }

    const paid = ['approved', 'test_approved'].includes(o.payment?.status) || o.paymentAccessGranted === true;
    return json({
      ok: true,
      order_id: o.id,
      txid,
      provider: 'efi',
      mode: o.payment?.mode || 'sandbox',
      status: o.payment?.status || 'unknown',
      paid,
      paid_at: o.payment?.paidAt || null,
      expires_at: o.payment?.expiresAt || null,
      amount: o.payment?.quote?.amount ?? o.paymentAmount,
      downloads: paid ? (o.items || []).map(it => ({
        public_id: it.public_id,
        title: it.title,
        station: it.station,
        download_url: it.link || ''
      })) : []
    });
  }

  return err('Endpoint não encontrado.', 404);
}
