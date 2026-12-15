/**
 * Mode autonome : reproduit l'API du serveur dans le navigateur, sans rien installer.
 * Les données sont conservées dans le localStorage de ce navigateur ; les formules et les règles
 * sont celles du serveur (src/shared). Le jeu de démonstration est fourni par globalThis.VEILLE_DATASET.
 */
import {
  CRITICALITY, DEFAULT_SLA_DAYS, EXPOSURES, STATUS_LABEL, TIER_RANK, computePriority, computeSsvc, contextFromAssets,
} from '/shared/scoring.js';
import {
  DAY, HttpError, RESOLVED, STATUS_KEYS, TEST_EVENT, buildMeta, clean, dashboardFor, enrichRow, eventPayload, exportCsv,
  listPage, matchRule, normalizeChannel, parseAssetsCsv, publicChannel, publicItem, statusOf, validateRule,
} from '/shared/model.js';
import { assetMatchesCpe, assetMatchesName, matchesKeywords } from '/shared/matcher.js';
import {
  NVD_API, NVD_MAX_WINDOW_DAYS, kevRecord, nvdDate, parseNvdVulnerability, refreshableFields,
} from '/shared/nvd-parse.js';
import { deliver } from './notify.js';

const KEY = 'veille-cve:v1';
// Le site cisa.gov refuse les appels depuis une page web : on lit le miroir GitHub officiel de la CISA.
const KEV_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const EPSS_API = 'https://api.first.org/data/v1/epss';
const SOURCES = {
  kev: { label: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', frequency: 'Quotidienne (jours ouvrés)' },
  nvd: { label: 'NVD API 2.0', url: 'https://nvd.nist.gov/developers/vulnerabilities', frequency: 'Toutes les 2 h (incrémental)' },
  epss: { label: 'FIRST EPSS', url: 'https://www.first.org/epss/', frequency: 'Quotidienne' },
};

const nowIso = () => new Date().toISOString();
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

/* ------------------------------------------------------------------ */
/* Stockage                                                             */
/* ------------------------------------------------------------------ */

let db = null;

const defaultSettings = () => ({ sla_days: { ...DEFAULT_SLA_DAYS }, watch_keywords: [], last_digest_date: null, demo: false, auto_sync: false, desktop: false });
const emptyDb = () => ({
  version: 1, assets: [], cves: {}, tracking: {}, links: {}, activity: [], channels: [], rules: [], events: [], runs: [], settings: defaultSettings(), seq: {},
});

function save() {
  try {
    localStorage.setItem(KEY, JSON.stringify(db));
  } catch {
    throw new HttpError(507, 'Enregistrement impossible : stockage du navigateur plein ou désactivé. Téléchargez une sauvegarde depuis « Sources & inventaire ».');
  }
}

const nextId = (k) => { db.seq[k] = (db.seq[k] ?? 0) + 1; return db.seq[k]; };

function logActivity(cve_id, kind, author, body, created_at = nowIso(), extra = {}) {
  db.activity.push({ id: nextId('activity'), cve_id, kind, author, body, from_status: null, to_status: null, created_at, ...extra });
}

function upsertCve(data) {
  const patch = Object.fromEntries(Object.entries(data).filter(([, v]) => v !== undefined));
  const now = nowIso();
  if (db.cves[data.id]) { Object.assign(db.cves[data.id], patch, { updated_at: now }); return; }
  db.cves[data.id] = { exploit_sources: [], affected: [], refs: [], ...patch, title: patch.title || data.id, ingested_at: now, updated_at: now };
}

function linkAssets(cveId, assets, matchedBy) {
  const links = (db.links[cveId] ??= {});
  return assets.filter((a) => {
    const id = typeof a === 'string' ? a : a.id;
    if (links[id]) return false;
    links[id] = matchedBy;
    return true;
  });
}

function ensureTracking(cveId, { assets = [], matchedBy = 'manual', detectedAt = nowIso(), note } = {}) {
  const created = !db.tracking[cveId];
  if (created) {
    db.tracking[cveId] = { status: 'new', assignee: null, detected_at: detectedAt, status_changed_at: null, resolved_at: null, exposure_override: null, criticality_override: null };
  }
  linkAssets(cveId, assets, matchedBy);
  if (created && note) logActivity(cveId, 'ingest', 'ingestion', note, detectedAt);
}

function linkedAssets(id) {
  const links = db.links[id] ?? {};
  return db.assets.filter((a) => links[a.id]).map((a) => ({ ...a, matched_by: links[a.id] }));
}

const enriched = () => Object.keys(db.tracking).filter((id) => db.cves[id])
  .map((id) => enrichRow({ ...db.cves[id], ...db.tracking[id] }, linkedAssets(id), db.settings.sla_days));

const sortedAssets = () => [...db.assets].sort((a, b) => a.perimeter.localeCompare(b.perimeter) || a.name.localeCompare(b.name));

/* ------------------------------------------------------------------ */
/* Jeu de démonstration (mêmes règles de datation que src/seed.js)      */
/* ------------------------------------------------------------------ */

async function seed() {
  const data = globalThis.VEILLE_DATASET;
  db = emptyDb();
  if (!data) { save(); return; }
  const now = Date.now();
  const at = (daysAgo, hour, minute) => {
    const d = new Date(now - daysAgo * DAY);
    d.setHours(hour, minute, 0, 0);
    return new Date(Math.min(d.getTime(), now)).toISOString();
  };
  db.assets = data.assets.map((a) => ({ version: null, cpe: null, owner: null, ...a }));
  for (const c of data.cves) {
    upsertCve({
      id: c.id, title: c.title, description: c.description, vendor: c.vendor, product: c.product, cwe: c.cwe ?? null,
      published_at: c.published, modified_at: c.published,
      cvss31_score: c.cvss31?.score ?? null, cvss31_vector: c.cvss31?.vector ?? null,
      cvss40_score: c.cvss40?.score ?? null, cvss40_vector: c.cvss40?.vector ?? null, cvss_source: "jeu d'exemple",
      epss_score: c.epss?.[0] ?? null, epss_percentile: c.epss?.[1] ?? null, epss_date: 'instantané illustratif',
      kev: Boolean(c.kev), kev_date_added: c.kev?.added ?? null, kev_due_date: c.kev?.due ?? null, kev_ransomware: Boolean(c.kev?.ransomware),
      exploited: Boolean(c.kev || c.exploited), exploit_sources: c.exploitSources ?? (c.kev ? ['CISA KEV'] : []), poc_public: Boolean(c.poc),
      affected: c.affected ?? [], remediation: c.remediation ?? null, mitigation: c.mitigation ?? null, refs: c.refs ?? [], source: 'sample',
    });
    const t = c.tracking;
    ensureTracking(c.id, {
      assets: c.assets, matchedBy: 'inventaire', detectedAt: at(t.detected, 9, 15),
      note: `Détectée par le scanner de vulnérabilités sur ${c.assets.length} actif(s) de l'inventaire.`,
    });
    const tr = db.tracking[c.id];
    const author = t.assignee ?? 'analyste';
    const change = (from, to, when) => logActivity(c.id, 'status', author, `Statut : ${STATUS_LABEL[from]} → ${STATUS_LABEL[to]}`, when, { from_status: from, to_status: to });
    let current = 'new';
    if (t.status !== 'new') {
      const startedDays = t.resolved != null ? Math.min(t.detected - 1, t.resolved) : t.detected - 1;
      const started = at(Math.max(startedDays, 0), 11, 0);
      if (t.status !== 'not_applicable') { change('new', 'in_progress', started); current = 'in_progress'; }
      if (t.status === 'in_progress') {
        tr.status_changed_at = started;
      } else {
        const resolved = at(t.resolved ?? 0, 16, 45);
        change(current, t.status, resolved);
        tr.status_changed_at = resolved;
        tr.resolved_at = resolved;
      }
      tr.status = t.status;
    }
    if (t.assignee) tr.assignee = t.assignee;
    for (const n of t.notes ?? []) logActivity(c.id, 'note', n.author, n.body, at(n.d, 14, 20));
  }
  const ids = {};
  for (const ch of data.channels) {
    ids[ch.key] = nextId('channel');
    db.channels.push({ id: ids[ch.key], name: ch.name, type: ch.type, enabled: ch.enabled, config: ch.config ?? {}, created_at: nowIso() });
  }
  for (const r of data.rules) {
    db.rules.push({ id: nextId('rule'), name: r.name, enabled: true, match: r.match, conditions: r.conditions, mode: r.mode, channel_ids: r.channels.map((k) => ids[k]).filter(Boolean), created_at: nowIso(), updated_at: nowIso() });
  }
  db.settings.watch_keywords = data.settings?.watch_keywords ?? [];
  db.settings.demo = true;
  await evaluateRules({ quiet: true });
  // Les alertes de démonstration sont datées de la détection de la CVE.
  const alertDate = (id) => new Date(Date.parse(db.tracking[id].detected_at) + 4 * 60000).toISOString();
  for (const e of db.events) { e.created_at = alertDate(e.cve_id); if (e.delivered_at) e.delivered_at = e.created_at; }
  for (const a of db.activity) if (a.kind === 'alert') a.created_at = alertDate(a.cve_id);
  save();
}

/* ------------------------------------------------------------------ */
/* Alertes                                                              */
/* ------------------------------------------------------------------ */

async function evaluateRules({ quiet = false } = {}) {
  const items = enriched();
  const stats = { created: 0, realtime: 0, digest: 0 };
  for (const rule of db.rules.filter((r) => r.enabled)) {
    const batch = [];
    for (const item of items) {
      const { matched, reasons } = matchRule(rule, item);
      if (!matched) continue;
      const previous = db.events.filter((e) => e.rule_id === rule.id && e.cve_id === item.id).map((e) => TIER_RANK[e.tier] ?? 0);
      if (previous.length && Math.max(...previous) >= TIER_RANK[item.tier]) continue;
      const now = nowIso();
      const digest = rule.mode === 'digest';
      const ev = {
        id: nextId('event'), rule_id: rule.id, cve_id: item.id, tier: item.tier, priority: item.priority, reasons, mode: rule.mode,
        status: digest ? 'pending_digest' : 'failed', delivery: [], created_at: now, delivered_at: null,
      };
      db.events.push(ev);
      logActivity(item.id, 'alert', "moteur d'alertes", `Alerte « ${rule.name} »${previous.length ? ' (escalade)' : ''} — ${digest ? 'ajoutée au digest' : 'temps réel'} : ${reasons.join(' ; ')}`, now);
      stats.created++;
      batch.push({ ev, payload: eventPayload(item, rule, reasons) });
    }
    if (!batch.length) continue;
    if (rule.mode === 'digest') { stats.digest += batch.length; continue; }
    stats.realtime += batch.length;
    for (const g of batch.length > 3 ? [batch] : batch.map((b) => [b])) {
      const results = [];
      for (const id of rule.channel_ids) {
        const ch = db.channels.find((c) => c.id === id);
        if (!ch) continue;
        results.push(quiet && ch.type === 'log'
          ? { channel_id: ch.id, channel: ch.name, type: ch.type, status: 'sent' }
          : await deliver(ch, g.map((b) => b.payload), 'realtime', { desktop: db.settings.desktop }));
      }
      for (const b of g) Object.assign(b.ev, { status: statusOf(results), delivery: results, delivered_at: nowIso() });
    }
  }
  return stats;
}

async function sendDigest() {
  const pending = db.events.filter((e) => e.status === 'pending_digest').sort((a, b) => b.priority - a.priority);
  const items = new Map(enriched().map((i) => [i.id, i]));
  const perChannel = new Map();
  for (const e of pending) {
    const rule = db.rules.find((r) => r.id === e.rule_id);
    const item = items.get(e.cve_id);
    if (!rule || !item) continue;
    for (const cid of rule.channel_ids) {
      if (!perChannel.has(cid)) perChannel.set(cid, new Map());
      if (!perChannel.get(cid).has(e.cve_id)) perChannel.get(cid).set(e.cve_id, eventPayload(item, rule, e.reasons));
    }
  }
  const results = new Map();
  for (const [cid, events] of perChannel) {
    const ch = db.channels.find((c) => c.id === cid);
    if (ch) results.set(cid, await deliver(ch, [...events.values()], 'digest', { interactive: true, desktop: db.settings.desktop }));
  }
  for (const e of pending) {
    const own = (db.rules.find((r) => r.id === e.rule_id)?.channel_ids ?? []).map((id) => results.get(id)).filter(Boolean);
    Object.assign(e, { status: statusOf(own), delivery: own, delivered_at: nowIso() });
  }
  db.settings.last_digest_date = nowIso().slice(0, 10);
  save();
  return { alerts: pending.length, channels: results.size, results: [...results.values()] };
}

/* ------------------------------------------------------------------ */
/* Suivi des CVE                                                        */
/* ------------------------------------------------------------------ */

function cveDetail(id) {
  const item = enriched().find((i) => i.id === id);
  if (!item) throw new HttpError(404, 'CVE inconnue');
  const r = item._raw;
  const assets = linkedAssets(id).sort((a, b) => b.criticality - a.criticality || a.name.localeCompare(b.name));
  const ctx = contextFromAssets(assets, { exposure: r.exposure_override, criticality: r.criticality_override });
  const { refs, ingested_at, updated_at, ...raw } = r;
  return {
    ...raw,
    ...publicItem(item),
    references: refs ?? [],
    breakdown: computePriority(r, ctx),
    ssvc_detail: computeSsvc(r, ctx),
    assets: assets.map((a) => ({ ...a, exposure_label: EXPOSURES[a.exposure]?.label, criticality_label: CRITICALITY[a.criticality]?.label })),
    activity: db.activity.filter((a) => a.cve_id === id).sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id),
    alerts: db.events.filter((e) => e.cve_id === id).map((e) => ({ ...e, rule_name: db.rules.find((x) => x.id === e.rule_id)?.name })),
  };
}

function validateTracking(id, body) {
  if (!db.tracking[id]) throw new HttpError(404, `CVE inconnue : ${id}`);
  if (body.status !== undefined && !STATUS_KEYS.has(body.status)) throw new HttpError(400, 'Statut invalide');
  if (body.exposure_override && !EXPOSURES[body.exposure_override]) throw new HttpError(400, 'Exposition invalide');
  if (body.criticality_override && !CRITICALITY[Number(body.criticality_override)]) throw new HttpError(400, 'Criticité invalide');
}

function applyTracking(id, body) {
  const cur = db.tracking[id];
  const author = clean(body.author, 80) || 'analyste';
  const now = nowIso();
  if (body.status !== undefined && body.status !== cur.status) {
    logActivity(id, 'status', author, `Statut : ${STATUS_LABEL[cur.status]} → ${STATUS_LABEL[body.status]}`, now, { from_status: cur.status, to_status: body.status });
    cur.resolved_at = RESOLVED.has(body.status) ? (RESOLVED.has(cur.status) ? cur.resolved_at : now) : null;
    cur.status = body.status;
    cur.status_changed_at = now;
  }
  if (body.assignee !== undefined && body.assignee !== null) {
    const assignee = clean(body.assignee, 80) || null;
    if (assignee !== cur.assignee) {
      cur.assignee = assignee;
      logActivity(id, 'assign', author, assignee ? `Assignée à ${assignee}` : 'Assignation retirée', now);
    }
  }
  if (body.exposure_override !== undefined) cur.exposure_override = body.exposure_override || null;
  if (body.criticality_override !== undefined) cur.criticality_override = body.criticality_override ? Number(body.criticality_override) : null;
  const note = clean(body.note, 4000);
  if (note) logActivity(id, 'note', author, note, now);
}

function importAssets({ csv, mode = 'merge' }) {
  const { assets, errors } = parseAssetsCsv(csv);
  if (!assets.length) throw new HttpError(400, errors[0] ?? 'Aucun actif valide');
  const ids = new Set(assets.map((a) => a.id));
  const kept = db.assets.filter((a) => !ids.has(a.id));
  const removed = mode === 'replace' ? kept.length : 0;
  db.assets = mode === 'replace' ? assets : [...kept, ...assets];
  if (mode === 'replace') for (const links of Object.values(db.links)) for (const a of kept) delete links[a.id];
  let linked = 0;
  for (const id of Object.keys(db.tracking)) {
    const c = db.cves[id];
    linked += linkAssets(id, assets.filter((a) => assetMatchesName(a, c.vendor, c.product)), 'import-inventaire').length;
  }
  save();
  return { imported: assets.length, removed, linked, errors };
}

/* ------------------------------------------------------------------ */
/* Synchronisation NVD / KEV / EPSS                                     */
/* ------------------------------------------------------------------ */

let running = null;

async function fetchJson(url) {
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await sleep(8000 * attempt);
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(90000) });
      if (res.ok) return await res.json();
      last = new Error(`HTTP ${res.status}`);
      if (res.status !== 403 && res.status !== 429 && res.status < 500) break;
    } catch (err) { last = err; }
  }
  throw new Error(`${new URL(url).host} : ${last.message}`);
}

const names = (assets) => assets.map((a) => `${a.name} ${a.version ?? ''}`.trim()).join(', ');

async function syncKev() {
  const data = await fetchJson(KEV_URL);
  const since = new Date(Date.now() - 30 * DAY).toISOString().slice(0, 10);
  const stats = { catalog: data.vulnerabilities.length, updated: 0, imported: 0, catalog_version: data.catalogVersion };
  const fresh = [];
  for (const v of data.vulnerabilities) {
    const rec = kevRecord(v);
    if (db.tracking[rec.id]) {
      const { id, kev, exploited, kev_date_added, kev_due_date, kev_ransomware } = rec;
      upsertCve({ id, kev, exploited, kev_date_added, kev_due_date, kev_ransomware, exploit_sources: [...new Set([...(db.cves[id].exploit_sources ?? []), 'CISA KEV'])] });
      stats.updated++;
      continue;
    }
    if (v.dateAdded < since) continue;
    const matched = db.assets.filter((a) => assetMatchesName(a, v.vendorProject, v.product));
    const kw = matchesKeywords(`${v.vendorProject} ${v.product} ${v.vulnerabilityName} ${v.shortDescription}`, db.settings.watch_keywords);
    if (!matched.length && !kw) continue;
    upsertCve(rec);
    ensureTracking(rec.id, {
      assets: matched, matchedBy: 'kev-produit',
      note: matched.length
        ? `Importée depuis CISA KEV : produit ${v.vendorProject} ${v.product} présent dans l'inventaire (version à confirmer).`
        : `Importée depuis CISA KEV : mot-clé surveillé « ${kw} ».`,
    });
    fresh.push(rec.id);
    stats.imported++;
  }
  return { stats, fresh };
}

async function enrichFromNvd(ids) {
  for (const id of ids.slice(0, 20)) {
    const v = (await fetchJson(`${NVD_API}?cveId=${encodeURIComponent(id)}`)).vulnerabilities?.[0];
    if (v) {
      const { title, remediation, ...rest } = parseNvdVulnerability(v).record; // titre et action requise issus de KEV conservés
      upsertCve(rest);
    }
    await sleep(6500);
  }
}

async function syncNvd() {
  const end = new Date();
  const lastOk = db.runs.filter((r) => r.source === 'nvd' && r.status === 'success').map((r) => r.started_at).sort().pop();
  let start = lastOk ? new Date(lastOk) : new Date(end.getTime() - 7 * DAY);
  const min = new Date(end.getTime() - NVD_MAX_WINDOW_DAYS * DAY);
  if (start < min) start = min;
  const assets = db.assets.filter((a) => a.cpe);
  const stats = { window_start: start.toISOString(), window_end: end.toISOString(), scanned: 0, updated: 0, imported: 0, linked: 0, pages: 0 };
  for (let index = 0; ; index += 2000) {
    const qs = new URLSearchParams({ lastModStartDate: nvdDate(start), lastModEndDate: nvdDate(end), resultsPerPage: '2000', startIndex: String(index) });
    const data = await fetchJson(`${NVD_API}?${qs}`);
    stats.pages++;
    for (const v of data.vulnerabilities ?? []) {
      stats.scanned++;
      const { record, cpeMatches, rejected } = parseNvdVulnerability(v);
      if (rejected) continue;
      const matched = assets.filter((a) => assetMatchesCpe(a, cpeMatches));
      const cur = db.cves[record.id];
      if (cur && db.tracking[record.id]) {
        if (cur.source === 'nvd') upsertCve(record);
        else {
          const patch = refreshableFields(record);
          for (const k of ['vendor', 'product', 'cwe']) if (!cur[k] && record[k]) patch[k] = record[k];
          if (!cur.affected?.length && record.affected.length) patch.affected = record.affected;
          upsertCve(patch);
        }
        const linked = linkAssets(record.id, matched, 'cpe');
        if (linked.length) { logActivity(record.id, 'ingest', 'ingestion', `Rattachée par rapprochement CPE (analyse NVD) : ${names(linked)}.`); stats.linked++; }
        stats.updated++;
        continue;
      }
      const kw = matched.length ? null : matchesKeywords(`${record.title} ${record.description}`, db.settings.watch_keywords);
      if (!matched.length && !kw) continue;
      upsertCve(record);
      ensureTracking(record.id, { assets: matched, matchedBy: 'cpe', note: matched.length ? `Détectée par rapprochement CPE (NVD) : ${names(matched)}.` : `Détectée par mot-clé surveillé « ${kw} » (NVD).` });
      stats.imported++;
    }
    if (index + 2000 >= (data.totalResults ?? 0)) break;
    await sleep(6500); // limite NVD sans clé : 5 requêtes / 30 s
  }
  return { stats };
}

async function syncEpss() {
  const ids = Object.keys(db.tracking).filter((id) => /^CVE-\d{4}-\d+$/.test(id));
  const stats = { requested: ids.length, updated: 0, missing: 0 };
  for (let i = 0; i < ids.length; i += 100) {
    const batch = ids.slice(i, i + 100);
    const rows = (await fetchJson(`${EPSS_API}?cve=${batch.join(',')}&limit=100`)).data ?? [];
    for (const r of rows) upsertCve({ id: r.cve, epss_score: Number(r.epss), epss_percentile: Number(r.percentile), epss_date: r.date });
    stats.updated += rows.length;
    stats.missing += batch.length - rows.length;
  }
  return { stats };
}

async function runSource(source, fn) {
  const run = { id: nextId('run'), source, started_at: nowIso(), finished_at: null, status: 'running', stats: {}, error: null };
  db.runs.push(run);
  let out = {};
  try {
    out = await fn();
    Object.assign(run, { status: 'success', stats: out.stats });
  } catch (err) {
    Object.assign(run, { status: 'error', error: String(err.message ?? err).slice(0, 500) });
  }
  run.finished_at = nowIso();
  db.runs = db.runs.slice(-60);
  save();
  return out;
}

async function runSync(sources) {
  running = { started_at: nowIso(), sources };
  try {
    if (sources.includes('kev')) {
      const { fresh = [] } = await runSource('kev', syncKev);
      if (fresh.length && sources.includes('nvd')) await enrichFromNvd(fresh).catch((e) => console.warn('[sync] enrichissement NVD', e));
    }
    if (sources.includes('nvd')) await runSource('nvd', syncNvd);
    if (sources.includes('epss')) await runSource('epss', syncEpss);
    await evaluateRules();
    save();
  } finally { running = null; }
}

/* ------------------------------------------------------------------ */
/* Sauvegarde                                                           */
/* ------------------------------------------------------------------ */

function restore(data) {
  const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
  const ok = isObj(data) && data.version === 1
    && ['assets', 'activity', 'channels', 'rules', 'events', 'runs'].every((k) => Array.isArray(data[k]))
    && ['cves', 'tracking', 'links', 'settings', 'seq'].every((k) => isObj(data[k]))
    && data.assets.every((a) => a.id && a.name && a.perimeter && EXPOSURES[a.exposure] && CRITICALITY[a.criticality])
    && Object.entries(data.tracking).every(([id, t]) => isObj(data.cves[id]) && data.cves[id].id === id && STATUS_KEYS.has(t.status) && !Number.isNaN(Date.parse(t.detected_at)));
  if (!ok) throw new HttpError(400, "Ce fichier n'est pas une sauvegarde Veille CVE valide");
  const previous = db;
  db = { ...data, settings: { ...defaultSettings(), ...data.settings } };
  try { enriched(); save(); } catch (err) { db = previous; throw err; }
  return { restored: Object.keys(db.tracking).length };
}

/* ------------------------------------------------------------------ */
/* Routes (mêmes chemins que server.js)                                 */
/* ------------------------------------------------------------------ */

const routes = [];
const route = (method, pattern, handler) => routes.push({ method, re: new RegExp(`^${pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`), handler });
const find = (list, id, label) => {
  const x = list.find((i) => i.id === Number(id));
  if (!x) throw new HttpError(404, `${label} inconnu(e)`);
  return x;
};

route('GET', '/api/meta', () => {
  const last = {};
  for (const r of db.runs) if (r.status === 'success') last[r.source] = r.finished_at;
  return buildMeta(enriched(), sortedAssets(), {
    mode: 'local', sla_days: db.settings.sla_days, demo: db.settings.demo, sources: Object.entries(last).map(([source, last_success]) => ({ source, last_success })),
  });
});
route('GET', '/api/dashboard', ({ sp }) => dashboardFor(enriched(), db.assets, sp));
route('GET', '/api/cves', ({ sp }) => listPage(enriched(), sp));
route('GET', '/api/cves/export.csv', ({ sp }) => exportCsv(enriched(), sp));
route('GET', '/api/cves/:id', ({ params }) => cveDetail(params.id));
route('PATCH', '/api/cves', async ({ body }) => {
  const ids = [...new Set(body.ids ?? [])];
  if (!ids.length) throw new HttpError(400, 'Aucune CVE sélectionnée');
  const patch = { author: body.author, note: body.note, assignee: body.assignee ?? undefined, status: body.status || undefined };
  for (const id of ids) validateTracking(id, patch);
  for (const id of ids) applyTracking(id, patch);
  await evaluateRules();
  save();
  return { updated: ids.length };
});
route('PATCH', '/api/cves/:id', async ({ params, body }) => {
  validateTracking(params.id, body);
  applyTracking(params.id, body);
  await evaluateRules();
  save();
  return cveDetail(params.id);
});
route('POST', '/api/assets/import', ({ body }) => importAssets(body));

route('GET', '/api/rules', () => db.rules);
const saveRule = ({ params, body }) => {
  const r = { ...validateRule(body), updated_at: nowIso() };
  const cur = params.id ? find(db.rules, params.id, 'Règle') : null;
  if (cur) Object.assign(cur, r);
  else db.rules.push({ id: nextId('rule'), created_at: nowIso(), ...r });
  save();
  return { id: cur?.id ?? db.seq.rule };
};
route('POST', '/api/rules', saveRule);
route('PUT', '/api/rules/:id', saveRule);
route('DELETE', '/api/rules/:id', ({ params }) => {
  const r = find(db.rules, params.id, 'Règle');
  db.rules = db.rules.filter((x) => x !== r);
  db.events = db.events.filter((e) => e.rule_id !== r.id);
  save();
  return { deleted: true };
});

route('GET', '/api/channels', () => db.channels.map(publicChannel));
const saveChannel = ({ params, body }) => {
  const cur = params.id ? find(db.channels, params.id, 'Canal') : null;
  const ch = normalizeChannel(body, cur?.config);
  if (cur) Object.assign(cur, ch);
  else db.channels.push({ id: nextId('channel'), created_at: nowIso(), ...ch });
  save();
  return { id: cur?.id ?? db.seq.channel };
};
route('POST', '/api/channels', saveChannel);
route('PUT', '/api/channels/:id', saveChannel);
route('DELETE', '/api/channels/:id', ({ params }) => {
  const ch = find(db.channels, params.id, 'Canal');
  db.channels = db.channels.filter((x) => x !== ch);
  for (const r of db.rules) r.channel_ids = r.channel_ids.filter((id) => id !== ch.id);
  save();
  return { deleted: true };
});
route('POST', '/api/channels/:id/test', ({ params }) => deliver({ ...find(db.channels, params.id, 'Canal'), enabled: true }, [TEST_EVENT], 'realtime', { interactive: true, desktop: db.settings.desktop }));

route('GET', '/api/alerts', ({ sp }) => ({
  pending_digest: db.events.filter((e) => e.status === 'pending_digest').length,
  last_digest: db.settings.last_digest_date,
  events: [...db.events].sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id).slice(0, Number(sp.get('limit')) || 200)
    .map((e) => ({ ...e, rule_name: db.rules.find((r) => r.id === e.rule_id)?.name ?? '—', cve_title: db.cves[e.cve_id]?.title ?? '' })),
}));
route('POST', '/api/alerts/evaluate', async () => { const r = await evaluateRules(); save(); return r; });
route('POST', '/api/alerts/digest', () => sendDigest());

route('GET', '/api/sources', () => ({
  mode: 'local',
  sources: Object.entries(SOURCES).map(([key, s]) => ({ key, ...s, last: db.runs.filter((r) => r.source === key).pop() ?? null })),
  runs: [...db.runs].reverse().slice(0, 30),
  sync: { running: Boolean(running), started_at: running?.started_at ?? null, sources: running?.sources ?? [] },
  auto_sync: db.settings.auto_sync,
  desktop: db.settings.desktop,
  storage_kb: Math.round((localStorage.getItem(KEY)?.length ?? 0) / 1024),
  watch_keywords: db.settings.watch_keywords,
  sla_days: db.settings.sla_days,
}));
route('POST', '/api/sync', ({ body }) => {
  if (running) throw new HttpError(409, 'Une synchronisation est déjà en cours');
  const sources = (body.sources ?? Object.keys(SOURCES)).filter((s) => s in SOURCES);
  runSync(sources).catch((e) => console.error('[sync]', e));
  return { started: true, sources };
});
route('PUT', '/api/settings', ({ body }) => {
  if (Array.isArray(body.watch_keywords)) db.settings.watch_keywords = body.watch_keywords.map((k) => String(k).trim().slice(0, 60)).filter(Boolean).slice(0, 100);
  for (const k of Object.keys(DEFAULT_SLA_DAYS)) {
    const v = Number(body.sla_days?.[k]);
    if (Number.isInteger(v) && v > 0 && v <= 3650) db.settings.sla_days[k] = v;
  }
  for (const k of ['auto_sync', 'desktop']) if (typeof body[k] === 'boolean') db.settings[k] = body[k];
  save();
  return db.settings;
});
route('GET', '/api/backup', () => db);
const idle = () => { if (running) throw new HttpError(409, 'Attendez la fin de la synchronisation en cours'); };
route('POST', '/api/restore', ({ body }) => { idle(); return restore(body); });
route('POST', '/api/reset', async ({ body }) => {
  idle();
  if (body.mode === 'demo') { await seed(); return { reset: 'demo' }; }
  // Base vide : les règles, canaux et paramètres sont conservés
  const { rules, channels, settings, seq } = db;
  db = { ...emptyDb(), rules, channels, settings: { ...settings, demo: false, last_digest_date: null }, seq };
  save();
  return { reset: 'empty' };
});

/* ------------------------------------------------------------------ */
/* Démarrage                                                            */
/* ------------------------------------------------------------------ */

async function start() {
  let raw = null;
  try { raw = localStorage.getItem(KEY); } catch { /* stockage désactivé : save() le signalera */ }
  if (raw) {
    try {
      db = JSON.parse(raw);
      if (db.version !== 1) throw new Error('version');
    } catch {
      localStorage.setItem(`${KEY}:illisible`, raw); // copie conservée avant de repartir de la démo
      db = null;
    }
  }
  if (!db) await seed();
  for (const r of db.runs) if (r.status === 'running') Object.assign(r, { status: 'error', error: 'Page fermée pendant la synchronisation', finished_at: nowIso() });
  const tick = () => {
    if (!db.settings.auto_sync || running) return;
    const last = Math.max(0, ...db.runs.map((r) => Date.parse(r.started_at)));
    if (Date.now() - last > 2 * 3600000) runSync(Object.keys(SOURCES)).catch((e) => console.error('[sync]', e));
  };
  setTimeout(tick, 5000);
  setInterval(tick, 60000);
}

const ready = start();

globalThis.VEILLE_BACKEND = {
  async request(path, { method = 'GET', body } = {}) {
    await ready;
    const url = new URL(path, 'http://local');
    for (const r of routes) {
      const m = r.method === method && url.pathname.match(r.re);
      if (!m) continue;
      const params = Object.fromEntries(Object.entries(m.groups ?? {}).map(([k, v]) => [k, decodeURIComponent(v)]));
      const out = await r.handler({ params, sp: url.searchParams, body: structuredClone(body ?? {}) });
      return structuredClone(out);
    }
    throw new HttpError(404, 'Route inconnue');
  },
};
