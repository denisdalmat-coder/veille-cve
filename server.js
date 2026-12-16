import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { config, ROOT } from './src/config.js';
import { getSetting, openDb, parseJson, setSetting } from './src/db.js';
import {
  addNote, bulkUpdate, cveDetail, importAssets, loadAssets, loadEnriched, meta, refreshPriorities, storeAssets, updateTracking,
} from './src/repository.js';
import { HttpError, dashboardFor, exportCsv, listPage } from './src/shared/model.js';
import {
  digestTick, evaluateRules, listAlertEvents, listChannels, listRules, publicChannel, saveChannel, saveRule, sendDigest, sendTo, testChannel,
} from './src/alerts/engine.js';
import { SOURCES, runSync, syncState } from './src/ingest/sync.js';
import { clearDemo, fictionalIds, initDb, isBlank, seedDemo } from './src/seed.js';
import { DEFAULT_SLA_DAYS } from './src/shared/scoring.js';
import { NEWS_URL, isNews, newest } from './src/shared/news.js';
import { SOC_URL, analyze, cleanInfra, isSoc } from './src/shared/soc.js';
import { applyRows, infraOf, legacyRows, rowsOf } from './src/shared/infra.js';
import { cleanWatch, dropChannel, publicWatch, rebase, runReminder, runWatch, saveWatch, socSummary } from './src/shared/soc-watch.js';
import { saveFollow } from './src/shared/soc-follow.js';
import { cleanTool, saveTool } from './src/shared/soc-ticket.js';
import { visitState } from './src/shared/visit.js';

const db = openDb(config.dbPath);
if (!initDb(db)) refreshPriorities(db);

/* ------------------------------------------------------------------ */
/* Utilitaires HTTP                                                     */
/* ------------------------------------------------------------------ */

const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cross-origin-opener-policy': 'same-origin',
};

function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body) || typeof body === 'string';
  const payload = isBuf ? body : JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': isBuf ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

async function readJson(req) {
  if (!/application\/json/.test(req.headers['content-type'] ?? '')) throw new HttpError(415, 'Content-Type application/json requis');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2_000_000) throw new HttpError(413, 'Corps de requête trop volumineux');
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { throw new HttpError(400, 'JSON invalide'); }
}

/** Protection CSRF : les requêtes modifiantes doivent venir de la même origine. */
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  let host;
  try { host = new URL(origin).host; } catch { throw new HttpError(403, 'Origine invalide'); }
  if (host !== req.headers.host) throw new HttpError(403, 'Origine non autorisée');
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.ico': 'image/x-icon' };
const STATIC_ROOTS = { '/shared/': path.join(ROOT, 'src', 'shared'), '/': path.join(ROOT, 'public') };

function serveStatic(req, res, pathname) {
  const prefix = pathname.startsWith('/shared/') ? '/shared/' : '/';
  const base = STATIC_ROOTS[prefix];
  const rel = decodeURIComponent(pathname.slice(prefix.length)) || 'index.html';
  const file = path.resolve(base, rel);
  if (!file.startsWith(base + path.sep) && file !== base) return send(res, 403, 'Interdit');
  fs.readFile(file, (err, buf) => {
    if (err) return send(res, 404, 'Introuvable');
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': MIME[path.extname(file)] ?? 'application/octet-stream', 'cache-control': 'no-cache' });
    res.end(buf);
  });
}

/* ------------------------------------------------------------------ */
/* Routes API                                                           */
/* ------------------------------------------------------------------ */

const routes = [];
const route = (method, pattern, handler) => routes.push({ method, re: new RegExp(`^${pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`), handler });

route('GET', '/api/health', () => ({ status: 'ok', time: new Date().toISOString() }));
route('GET', '/api/meta', () => ({ ...meta(db), blank: isBlank(db), auto_sync: config.autoSync, sync_running: syncState().running }));

// Démonstration : chargée à la demande, seulement dans une base vide, et retirée sans toucher au reste
let seeding = false;
route('POST', '/api/demo', async () => {
  if (seeding || !isBlank(db)) throw new HttpError(409, 'La démonstration ne se charge que dans une application vide');
  if (listChannels(db).some((c) => c.enabled && c.type !== 'log')) throw new HttpError(409, "Désactivez d'abord vos canaux d'alerte : ils recevraient les fausses alertes de la démonstration");
  seeding = true;
  try { return await seedDemo(db, { quiet: true }); } finally { seeding = false; }
});
route('DELETE', '/api/demo', () => { clearDemo(db); refreshPriorities(db); return { demo: false }; });
// La météo et les indicateurs décrivent tout le cycle de vie : le filtre de statut ne s'applique qu'à la liste.
let newsCache = null;
let newsAt = 0;
route('GET', '/api/news', async () => {
  if (!newsCache) { try { newsCache = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'actualite.json'), 'utf8')); } catch { /* pas de relevé local */ } }
  if (Date.now() - newsAt > 3600000) {
    newsAt = Date.now() - 3300000; // en cas d'échec, nouvel essai dans cinq minutes
    try {
      const res = await fetch(NEWS_URL, { signal: AbortSignal.timeout(15000) });
      if (res.ok) { newsCache = newest(await res.json(), newsCache); newsAt = Date.now(); }
    } catch { /* hors connexion : dernier relevé connu */ }
  }
  if (!isNews(newsCache)) throw new HttpError(503, 'aucun relevé disponible, vérifiez la connexion Internet');
  return newsCache;
});
let fluxCache = null;
let fluxAt = 0;
/** Failles récentes à croiser avec l'infrastructure décrite ; celle-ci reste dans la base du serveur. */
async function loadFlux({ online = true } = {}) {
  if (!fluxCache) { try { fluxCache = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'flux-soc.json'), 'utf8')); } catch { /* pas de relevé local */ } }
  if (online && Date.now() - fluxAt > 3600000) {
    fluxAt = Date.now() - 3300000;
    try {
      const res = await fetch(SOC_URL, { signal: AbortSignal.timeout(15000) });
      const d = res.ok ? await res.json() : null;
      if (isSoc(d)) { if (!isSoc(fluxCache) || d.generated_at > fluxCache.generated_at) fluxCache = d; fluxAt = Date.now(); }
    } catch { /* hors connexion : dernier relevé connu */ }
  }
  if (!isSoc(fluxCache)) throw new HttpError(503, 'aucun relevé disponible, vérifiez la connexion Internet');
  return fluxCache;
}
const socSaved = () => cleanInfra(getSetting(db, 'soc_infra') ?? {});
const saveSoc = ({ controls, done, follow }) => setSetting(db, 'soc_infra', { controls, done, follow, shared: true });
const socRows = () => rowsOf(loadAssets(db), fictionalIds(db));
const socInfra = () => infraOf(socRows(), socSaved());
const socWatch = () => cleanWatch(getSetting(db, 'soc_watch'));
const setWatch = (w) => setSetting(db, 'soc_watch', w);
/** Équipements, protections et suivi réunis. Ce que le changement fait apparaître n'est pas notifié. */
async function changeInfra(change) {
  const flux = await loadFlux({ online: false }).catch(() => null);
  const before = socInfra();
  const out = change();
  if (flux) setWatch(rebase(flux, before, socInfra(), socWatch()));
  return out;
}
/** Jusqu'à la version 1.5, l'analyse SOC avait sa propre liste : elle rejoint l'inventaire. */
async function migrateInfra() {
  const raw = getSetting(db, 'soc_infra');
  if (!raw || raw.shared) return;
  const old = cleanInfra(raw);
  const { save } = applyRows(loadAssets(db), legacyRows(old, socRows()));
  await changeInfra(() => { storeAssets(db, save); saveSoc(old); });
}
let watching = null;
/** Compare le dernier relevé au précédent et prévient les canaux choisis. Un seul passage à la fois. */
function checkSoc() {
  watching ??= (async () => {
    if (!socInfra()) return { created: 0 };
    const flux = await loadFlux();
    const pass = { flux, infra: socInfra(), load: socWatch, store: setWatch, send: (ids, events, kind) => sendTo(db, ids, events, kind) };
    return { ...await runWatch(pass), ...await runReminder({ ...pass, hour: config.digestHour }) };
  })().finally(() => { watching = null; });
  return watching;
}
let syncQueued = false;
/** Cherche les failles des nouveaux équipements, après la mise à jour en cours s'il y en a une. */
async function syncSoon() {
  if (syncQueued) return;
  syncQueued = true;
  while (syncState().running) await new Promise((ok) => { setTimeout(ok, 1000); });
  syncQueued = false;
  await runSync(db).catch((e) => console.error('[sync]', e));
}
const socState = () => ({ infra: socInfra(), rows: socRows(), controls: socSaved().controls, tool: cleanTool(getSetting(db, 'ticket_tool')), demo: Boolean(getSetting(db, 'demo')) });
route('GET', '/api/soc', async () => ({ flux: await loadFlux(), ...socState(), watch: publicWatch(socWatch()) }));
route('PUT', '/api/soc', async ({ req }) => {
  const body = await readJson(req);
  if (!Array.isArray(body.rows)) throw new HttpError(400, 'Description invalide');
  await changeInfra(() => {
    clearDemo(db); // de vrais équipements : les fictifs n'ont plus lieu d'être
    const { save, removed } = applyRows(loadAssets(db), body.rows, body.removed);
    storeAssets(db, save, removed);
    saveSoc({ ...socSaved(), controls: cleanInfra({ controls: body.controls }).controls });
  });
  refreshPriorities(db);
  if (config.autoSync) syncSoon();
  return socState();
});
route('PUT', '/api/soc/done', async ({ req }) => {
  const { ids, done } = await readJson(req);
  const s = socSaved();
  for (const id of Array.isArray(ids) ? ids : []) { if (done) s.done[id] = new Date().toISOString().slice(0, 10); else delete s.done[id]; }
  saveSoc(cleanInfra(s));
  return { infra: socInfra() };
});
/** Outil de tickets : son adresse seulement, jamais de compte ni de clé. */
route('PUT', '/api/soc/ticket-tool', async ({ req }) => {
  const tool = saveTool(await readJson(req));
  setSetting(db, 'ticket_tool', tool);
  return { tool };
});
/** Responsable, échéance, risque accepté, numéro de ticket. */
route('PUT', '/api/soc/follow', async ({ req }) => {
  const body = await readJson(req);
  const flux = await loadFlux();
  if (!socInfra()) throw new HttpError(409, "Décrivez d'abord votre infrastructure.");
  const s = socSaved();
  saveSoc({ ...s, follow: saveFollow(s.follow, analyze(flux, socInfra()), body) });
  return { infra: socInfra() };
});
route('GET', '/api/soc/summary', async () => socSummary(await loadFlux(), socInfra(), socWatch()));
/** État comparé par l'accueil à la visite précédente. */
route('GET', '/api/visit', async () => visitState({ items: loadEnriched(db), assets: loadAssets(db), keywords: getSetting(db, 'watch_keywords'), demo: getSetting(db, 'demo'), flux: await loadFlux().catch(() => null), infra: socInfra() }));
route('PUT', '/api/soc/watch', async ({ req }) => {
  const w = saveWatch(socWatch(), await readJson(req), listChannels(db));
  setWatch(w);
  return publicWatch(w);
});
route('GET', '/api/dashboard', ({ url }) => dashboardFor(loadEnriched(db), loadAssets(db), url.searchParams));

route('GET', '/api/cves', ({ url }) => listPage(loadEnriched(db), url.searchParams));

// Traitement groupé (statut, assignation, note) de plusieurs CVE
route('PATCH', '/api/cves', async ({ req }) => {
  const r = bulkUpdate(db, await readJson(req));
  const items = refreshPriorities(db);
  evaluateRules(db, { items }).catch((e) => console.error('[alertes]', e));
  return r;
});

route('GET', '/api/cves/export.csv', ({ url, res }) => {
  send(res, 200, exportCsv(loadEnriched(db), url.searchParams), {
    'content-type': 'text/csv; charset=utf-8',
    'content-disposition': `attachment; filename="veille-cve-${new Date().toISOString().slice(0, 10)}.csv"`,
  });
});

route('GET', '/api/cves/:id', ({ params }) => {
  const d = cveDetail(db, params.id);
  if (!d) throw new HttpError(404, 'CVE inconnue');
  return d;
});

route('PATCH', '/api/cves/:id', async ({ params, req }) => {
  updateTracking(db, params.id, await readJson(req));
  const items = refreshPriorities(db);
  evaluateRules(db, { items }).catch((e) => console.error('[alertes]', e));
  return cveDetail(db, params.id);
});

route('POST', '/api/cves/:id/notes', async ({ params, req }) => {
  addNote(db, params.id, await readJson(req));
  return cveDetail(db, params.id);
});

route('GET', '/api/assets', () => loadAssets(db));
route('POST', '/api/assets/import', async ({ req }) => {
  const body = await readJson(req);
  const r = await changeInfra(() => importAssets(db, body));
  refreshPriorities(db);
  if (config.autoSync) syncSoon();
  return r;
});

route('GET', '/api/rules', () => listRules(db));
route('POST', '/api/rules', async ({ req }) => ({ id: saveRule(db, await readJson(req)) }));
route('PUT', '/api/rules/:id', async ({ params, req }) => ({ id: saveRule(db, await readJson(req), Number(params.id)) }));
route('DELETE', '/api/rules/:id', ({ params }) => {
  if (!db.prepare('DELETE FROM alert_rule WHERE id = ?').run(Number(params.id)).changes) throw new HttpError(404, 'Règle inconnue');
  return { deleted: true };
});

route('GET', '/api/channels', () => listChannels(db).map(publicChannel));
route('POST', '/api/channels', async ({ req }) => ({ id: saveChannel(db, await readJson(req)) }));
route('PUT', '/api/channels/:id', async ({ params, req }) => ({ id: saveChannel(db, await readJson(req), Number(params.id)) }));
route('DELETE', '/api/channels/:id', ({ params }) => {
  const id = Number(params.id);
  if (!db.prepare('DELETE FROM channel WHERE id = ?').run(id).changes) throw new HttpError(404, 'Canal inconnu');
  setWatch(dropChannel(socWatch(), id));
  for (const r of listRules(db)) {
    if (r.channel_ids.includes(id)) db.prepare('UPDATE alert_rule SET channel_ids = ? WHERE id = ?').run(JSON.stringify(r.channel_ids.filter((c) => c !== id)), r.id);
  }
  return { deleted: true };
});
route('POST', '/api/channels/:id/test', ({ params }) => testChannel(db, params.id));

route('GET', '/api/alerts', ({ url }) => {
  const events = listAlertEvents(db, Math.min(Number(url.searchParams.get('limit')) || 200, 1000));
  return { pending_digest: db.prepare(`SELECT COUNT(*) AS n FROM alert_event WHERE status = 'pending_digest'`).get().n, last_digest: getSetting(db, 'last_digest_date'), events };
});
route('POST', '/api/alerts/evaluate', async () => {
  const r = await evaluateRules(db, { items: refreshPriorities(db) });
  return { ...r, soc: (await checkSoc().catch(() => ({ created: 0 }))).created };
});
route('POST', '/api/alerts/digest', () => sendDigest(db));

route('GET', '/api/sources', () => ({
  sources: Object.entries(SOURCES).map(([key, s]) => {
    const last = db.prepare('SELECT * FROM ingestion_run WHERE source = ? ORDER BY id DESC LIMIT 1').get(key);
    return { key, ...s, last: last ? { ...last, stats: parseJson(last.stats, {}) } : null };
  }),
  runs: db.prepare('SELECT * FROM ingestion_run ORDER BY id DESC LIMIT 30').all().map((r) => ({ ...r, stats: parseJson(r.stats, {}) })),
  sync: syncState(),
  auto_sync: config.autoSync ? config.syncIntervalMin : 0,
  nvd_api_key: Boolean(config.nvdApiKey),
  smtp_configured: Boolean(config.smtp.host),
  digest_hour: config.digestHour,
  watch_keywords: getSetting(db, 'watch_keywords'),
  sla_days: getSetting(db, 'sla_days'),
}));

route('POST', '/api/sync', async ({ req }) => {
  const body = await readJson(req);
  const sources = (Array.isArray(body.sources) ? body.sources : ['kev', 'nvd', 'epss']).filter((s) => s in SOURCES);
  if (syncState().running) throw new HttpError(409, 'Une synchronisation est déjà en cours');
  runSync(db, sources).catch((e) => console.error('[sync]', e));
  return { started: true, sources };
});

route('PUT', '/api/settings', async ({ req }) => {
  const body = await readJson(req);
  if (Array.isArray(body.watch_keywords)) {
    setSetting(db, 'watch_keywords', body.watch_keywords.map((k) => String(k).trim().slice(0, 60)).filter(Boolean).slice(0, 100));
  }
  if (body.sla_days && typeof body.sla_days === 'object') {
    const sla = { ...DEFAULT_SLA_DAYS };
    for (const k of Object.keys(sla)) {
      const v = Number(body.sla_days[k]);
      if (Number.isInteger(v) && v > 0 && v <= 3650) sla[k] = v;
    }
    setSetting(db, 'sla_days', sla);
  }
  return { watch_keywords: getSetting(db, 'watch_keywords'), sla_days: getSetting(db, 'sla_days') };
});

/* ------------------------------------------------------------------ */
/* Serveur                                                              */
/* ------------------------------------------------------------------ */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`);
  try {
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Méthode non autorisée');
      return serveStatic(req, res, url.pathname);
    }
    if (req.method !== 'GET') checkOrigin(req);
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = url.pathname.match(r.re);
      if (!m) continue;
      const params = Object.fromEntries(Object.entries(m.groups ?? {}).map(([k, v]) => [k, decodeURIComponent(v)]));
      const out = await r.handler({ req, res, url, params });
      if (!res.headersSent) send(res, 200, out);
      return;
    }
    send(res, 404, { error: 'Route inconnue' });
  } catch (err) {
    const status = err.status ?? 500;
    if (status >= 500) console.error(err);
    if (!res.headersSent) send(res, status, { error: status >= 500 ? 'Erreur interne' : err.message });
  }
});

await migrateInfra();
server.listen(config.port, config.host, () => {
  console.log(`Veille CVE · météo des menaces → http://${config.host === '0.0.0.0' ? 'localhost' : config.host}:${config.port}`);
  console.log(`Base : ${config.dbPath}${config.autoSync ? ` · synchronisation auto toutes les ${config.syncIntervalMin} min` : ' · synchronisation auto désactivée (AUTO_SYNC=0)'}`);
});

// Planificateur : digest quotidien + synchronisation périodique optionnelle
setInterval(() => digestTick(db, config.digestHour).catch((e) => console.error('[digest]', e)), 60_000).unref();
if (config.autoSync) {
  const tick = () => !isBlank(db) && runSync(db).catch((e) => console.error('[sync]', e));
  setTimeout(tick, 5_000).unref();
  setInterval(tick, config.syncIntervalMin * 60_000).unref();
  const watch = () => checkSoc().catch((e) => console.error('[soc]', e));
  setTimeout(watch, 15_000).unref();
  setInterval(watch, 30 * 60_000).unref();
}

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { server.close(); db.close(); process.exit(0); });
}
