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
import {
  PC_PERIMETER, fixedVersion, highestVersion, identifySoftware, normalizeScan, nvdAnyVersion, nvdQueries, pcIndicators, pcMatch,
} from '/shared/pc.js';
import { NEWS_URL, isNews, newest } from '/shared/news.js';
import { SOC_URL, analyze, cleanInfra, isSoc } from '/shared/soc.js';
import { applyRows, infraOf, legacyRows, rowsOf } from '/shared/infra.js';
import { cleanWatch, dropChannel, publicWatch, rebase, runReminder, runWatch, saveWatch, socSummary } from '/shared/soc-watch.js';
import { saveFollow } from '/shared/soc-follow.js';
import { cleanTool, saveTool } from '/shared/soc-ticket.js';
import { visitState } from '/shared/visit.js';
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

const defaultSettings = () => ({ sla_days: { ...DEFAULT_SLA_DAYS }, watch_keywords: [], last_digest_date: null, demo: false, auto_sync: true, desktop: false, defaults: 2 });
const emptyDb = () => ({
  version: 1, assets: [], cves: {}, tracking: {}, links: {}, activity: [], channels: [], rules: [], events: [], runs: [], settings: defaultSettings(), seq: {}, pc: null,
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

/** Règles d'alerte et canaux proposés au départ ; seul le journal local est actif. */
function installDefaults() {
  const data = globalThis.VEILLE_DATASET;
  if (!data || db.channels.length || db.rules.length) return;
  const ids = {};
  for (const ch of data.channels) {
    ids[ch.key] = nextId('channel');
    db.channels.push({ id: ids[ch.key], name: ch.name, type: ch.type, enabled: ch.enabled, config: ch.config ?? {}, created_at: nowIso() });
  }
  for (const r of data.rules) {
    db.rules.push({ id: nextId('rule'), name: r.name, enabled: true, match: r.match, conditions: r.conditions, mode: r.mode, channel_ids: r.channels.map((k) => ids[k]).filter(Boolean), created_at: nowIso(), updated_at: nowIso() });
  }
}

/** Rien n'est encore renseigné : l'accueil propose par où commencer, et il n'y a aucune faille à chercher. */
const isBlank = () => !db.settings.demo && !db.pc?.scan && !db.assets.length && !db.settings.watch_keywords.length && !Object.keys(db.tracking).length;

async function seed(base = emptyDb()) {
  const data = globalThis.VEILLE_DATASET;
  db = base;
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
  installDefaults();
  db.settings.watch_keywords = data.settings?.watch_keywords ?? [];
  db.settings.demo = true;
  await evaluateRules({ quiet: true });
  // Les alertes de démonstration sont datées de la détection de la CVE.
  const alertDate = (id) => new Date(Date.parse(db.tracking[id].detected_at) + 4 * 60000).toISOString();
  for (const e of db.events) { e.created_at = alertDate(e.cve_id); if (e.delivered_at) e.delivered_at = e.created_at; }
  for (const a of db.activity) if (a.kind === 'alert') a.created_at = alertDate(a.cve_id);
  save();
}

/**
 * Retire les équipements fictifs et les failles suivies à cause d'eux ou des mots-clés de la démonstration.
 * Le reste est conservé, ainsi que les failles importées dont l'utilisateur s'est occupé.
 */
function clearDemo() {
  const data = globalThis.VEILLE_DATASET;
  if (!db.settings.demo || !data) { db.settings.demo = false; return; }
  const fake = new Set(data.assets.map((a) => a.id));
  db.assets = db.assets.filter((a) => !fake.has(a.id));
  const sameWords = JSON.stringify(db.settings.watch_keywords) === JSON.stringify(data.settings?.watch_keywords ?? []);
  const suspects = Object.keys(db.tracking).filter((id) => { const l = Object.keys(db.links[id] ?? {}); return l.length ? l.some((a) => fake.has(a)) : sameWords; });
  for (const links of Object.values(db.links)) for (const id of fake) delete links[id];
  const untouched = (id) => db.cves[id]?.source === 'sample' || (db.tracking[id].status === 'new' && !db.tracking[id].assignee);
  const gone = new Set(suspects.filter((id) => !Object.keys(db.links[id] ?? {}).length && untouched(id)));
  for (const id of gone) { delete db.cves[id]; delete db.tracking[id]; delete db.links[id]; }
  db.activity = db.activity.filter((a) => !gone.has(a.cve_id));
  db.events = db.events.filter((e) => !gone.has(e.cve_id));
  if (sameWords) db.settings.watch_keywords = [];
  db.runs = []; // la première vraie recherche couvre toute sa période
  db.settings.demo = false;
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

const isPc = (a) => a.id.startsWith('pc:');

function importAssets({ csv, mode = 'merge' }) {
  const { assets, errors } = parseAssetsCsv(csv);
  if (!assets.length) throw new HttpError(400, errors[0] ?? 'Aucun actif valide');
  const ids = new Set(assets.map((a) => a.id));
  const others = db.assets.filter((a) => !ids.has(a.id));
  const pc = others.filter(isPc); // les logiciels de ce PC viennent de l'analyse, pas du fichier
  const kept = others.filter((a) => !isPc(a));
  const removed = mode === 'replace' ? kept.length : 0;
  db.assets = mode === 'replace' ? [...pc, ...assets] : [...others, ...assets];
  if (mode === 'replace') for (const links of Object.values(db.links)) for (const a of kept) delete links[a.id];
  return { imported: assets.length, removed, linked: linkByName(assets), errors };
}

const linkByName = (assets) => Object.keys(db.tracking).reduce((n, id) => n + linkAssets(id, assets.filter((a) => assetMatchesName(a, db.cves[id].vendor, db.cves[id].product)), 'import-inventaire').length, 0);

/** Écrit des équipements et en supprime d'autres (formulaire de l'analyse SOC). */
function storeAssets(assets, removed = []) {
  const replaced = new Set([...assets.map((a) => a.id), ...removed]);
  db.assets = [...db.assets.filter((a) => !replaced.has(a.id)), ...assets];
  for (const links of Object.values(db.links)) for (const id of removed) delete links[id];
  linkByName(assets);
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

let nvdNext = 0;
/** Appels NVD espacés de 6,5 s, toutes tâches confondues (limite sans clé : 5 requêtes / 30 s). */
async function nvd(params) {
  const at = Math.max(Date.now(), nvdNext);
  nvdNext = at + 6500;
  await sleep(at - Date.now());
  return fetchJson(`${NVD_API}?${new URLSearchParams(params)}`);
}

/** Met à jour une CVE déjà suivie sans écraser une fiche rédigée localement ou issue de KEV. */
function mergeNvd(record) {
  const cur = db.cves[record.id];
  if (!cur || cur.source === 'nvd') { upsertCve(record); return; }
  const patch = refreshableFields(record);
  for (const k of ['vendor', 'product', 'cwe']) if (!cur[k] && record[k]) patch[k] = record[k];
  if (!cur.affected?.length && record.affected.length) patch.affected = record.affected;
  upsertCve(patch);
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
    // KEV ne donne pas de version : les logiciels de ce PC, eux, sont comparés version par version avec NVD
    const matched = db.assets.filter((a) => !isPc(a) && assetMatchesName(a, v.vendorProject, v.product));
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
    const v = (await nvd({ cveId: id })).vulnerabilities?.[0];
    if (v) {
      const { title, remediation, ...rest } = parseNvdVulnerability(v).record; // titre et action requise issus de KEV conservés
      upsertCve(rest);
    }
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
    const data = await nvd({ lastModStartDate: nvdDate(start), lastModEndDate: nvdDate(end), resultsPerPage: '2000', startIndex: String(index) });
    stats.pages++;
    for (const v of data.vulnerabilities ?? []) {
      stats.scanned++;
      const { record, cpeMatches, rejected } = parseNvdVulnerability(v);
      if (rejected) continue;
      const matched = assets.filter((a) => (isPc(a) ? pcMatch(a, cpeMatches, record.published_at) === 'yes' : assetMatchesCpe(a, cpeMatches)));
      if (db.cves[record.id] && db.tracking[record.id]) {
        mergeNvd(record);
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
/* Analyse de ce PC (relevé fourni par pc/agent.ps1)                    */
/* ------------------------------------------------------------------ */

const PC_MAX_CVES = 30; // CVE suivies par logiciel ; au-delà, le total est affiché et la mise à jour les corrige toutes
const PC_FRESH = 20 * 3600000;
let pcRun = null;
let pcError = null;

/** Agent local : présent seulement quand la page est servie par Lancer-Veille-CVE.cmd. */
async function agent(path, method = 'GET') {
  if (location.protocol !== 'http:' || location.hostname !== 'localhost') return null;
  try {
    const res = await fetch(`/local/${path}`, { method, headers: { 'x-veille': '1' }, signal: AbortSignal.timeout(15000) });
    return res.ok ? await res.json() : null;
  } catch { return null; }
}

const productKey = (id) => id.split(':').slice(1, 3).join(':').replace(/windows_.*/, 'windows');

function closeIfGone(cveId) {
  const t = db.tracking[cveId];
  if (!t || Object.keys(db.links[cveId] ?? {}).length || RESOLVED.has(t.status)) return;
  const now = nowIso();
  logActivity(cveId, 'status', 'analyse du PC', `Statut : ${STATUS_LABEL[t.status]} → ${STATUS_LABEL.fixed}. La version vulnérable n'est plus installée sur ce PC.`, now, { from_status: t.status, to_status: 'fixed' });
  Object.assign(t, { status: 'fixed', status_changed_at: now, resolved_at: now, auto_fixed: true });
}

function track(asset, item, { record, fixed }) {
  const { id } = record;
  if (!record.remediation && fixed) record.remediation = `Mettre à jour ${item.label} vers la version ${fixed} ou une version plus récente.`;
  record.description = record.description.slice(0, 1500);
  record.refs = record.refs.slice(0, 8);
  mergeNvd(record);
  ensureTracking(id, { assets: [asset], matchedBy: 'pc', note: `Détectée par l'analyse de ce PC : ${item.label} ${item.shown}.` });
  const t = db.tracking[id];
  if (t.auto_fixed && t.status === 'fixed') {
    logActivity(id, 'status', 'analyse du PC', `Statut : ${STATUS_LABEL.fixed} → ${STATUS_LABEL.new}. Une version vulnérable est de nouveau installée.`, nowIso(), { from_status: 'fixed', to_status: 'new' });
    Object.assign(t, { status: 'new', status_changed_at: nowIso(), resolved_at: null, auto_fixed: false });
  }
}

async function checkProduct(item) {
  const matches = new Map();
  const vague = new Set();
  let seen = 0;
  for (const query of nvdQueries(item)) {
    for (let index = 0; ; index += 2000) {
      const data = await nvd({ ...query, resultsPerPage: '2000', startIndex: String(index) });
      const total = data.totalResults ?? 0;
      seen += total;
      for (const v of data.vulnerabilities ?? []) {
        const { record, cpeMatches, rejected } = parseNvdVulnerability(v);
        const m = rejected ? 'no' : pcMatch(item, cpeMatches, record.published_at);
        if (m === 'vague') vague.add(record.id);
        if (m === 'yes') matches.set(record.id, { record, fixed: fixedVersion(item, cpeMatches) });
      }
      if (index + 2000 >= total) break;
    }
  }
  const found = [...matches.values()];
  // Aucun résultat : produit sans faille connue, ou produit absent de NVD ? On ne confond pas les deux.
  const key = productKey(item.id);
  if (seen) db.pc.known[key] = true;
  else if (!db.pc.known[key]) db.pc.known[key] = (await nvd(nvdAnyVersion(item))).totalResults > 0;

  const asset = db.assets.find((a) => a.id === item.id);
  const ctx = contextFromAssets([asset]);
  found.sort((a, b) => computePriority(b.record, ctx).score - computePriority(a.record, ctx).score);
  for (const f of found.slice(0, PC_MAX_CVES)) track(asset, item, f);
  const ids = new Set(found.map((f) => f.record.id));
  for (const [cveId, links] of Object.entries(db.links)) {
    if (links[item.id] && !ids.has(cveId)) { delete links[item.id]; closeIfGone(cveId); }
  }
  db.pc.checks[item.id] = { at: nowIso(), total: found.length, ids: [...ids], vague: vague.size, known: db.pc.known[key], fix: highestVersion(found.map((f) => f.fixed)), error: null };
}

async function analyzePc(force) {
  const { tracked } = identifySoftware(db.pc.scan);
  const ids = new Set(tracked.map((t) => t.id));
  db.assets = [...db.assets.filter((a) => !isPc(a)), ...tracked.map((t) => ({
    id: t.id, name: `${t.label} ${t.shown}`, vendor: t.vendor, product: t.product.replace(/_/g, ' ').replace(/\\/g, ''), version: t.version, cpe: t.cpe,
    perimeter: PC_PERIMETER, exposure: 'internal', criticality: 2, owner: null,
  }))];
  for (const id of Object.keys(db.pc.checks)) if (!ids.has(id)) delete db.pc.checks[id];
  const todo = tracked.filter((t) => {
    const c = db.pc.checks[t.id];
    return force || !c || c.error || Date.now() - Date.parse(c.at) > PC_FRESH;
  });
  Object.assign(pcRun, { phase: 'nvd', done: 0, total: todo.length });
  for (const item of todo) {
    pcRun.current = item.label;
    try { await checkProduct(item); } catch (err) {
      db.pc.checks[item.id] = { ...db.pc.checks[item.id], at: nowIso(), error: String(err.message ?? err).slice(0, 200) };
    }
    pcRun.done++;
    save();
  }
  // Versions remplacées ou désinstallées : on clôt, sauf si la nouvelle version n'a pas pu être vérifiée
  const failed = new Set(tracked.filter((t) => db.pc.checks[t.id]?.error).map((t) => productKey(t.id)));
  for (const [cveId, links] of Object.entries(db.links)) {
    for (const id of Object.keys(links)) {
      if (id.startsWith('pc:') && !ids.has(id) && !failed.has(productKey(id))) { delete links[id]; closeIfGone(cveId); }
    }
  }
  pcRun.phase = 'epss';
  if (Object.keys(db.tracking).length) await runSource('epss', syncEpss);
  await evaluateRules();
  save();
}

async function runPc({ scan = null, force = false } = {}) {
  pcRun = { phase: 'scan', started_at: nowIso() };
  pcError = null;
  try {
    if (!scan) {
      if (!await agent('scan', 'POST')) throw new Error("L'agent local ne répond plus. Relancez Lancer-Veille-CVE.cmd.");
      let st;
      do { await sleep(2000); st = await agent('status'); } while (st?.scanning);
      if (!st || st.error) throw new Error(st?.error ?? "L'agent local ne répond plus. Relancez Lancer-Veille-CVE.cmd.");
      scan = normalizeScan(await agent('scan'));
      if (!scan) throw new Error("Le relevé de ce PC est illisible.");
    }
    while (running) await sleep(1000);
    if (db.settings.demo) clearDemo();
    db.pc = { checks: {}, known: {}, ...db.pc, scan };
    await analyzePc(force);
  } catch (err) {
    pcError = String(err.message ?? err);
  } finally { pcRun = null; }
}

async function pcState() {
  const a = await agent('status');
  const out = { agent: a, run: pcRun, error: pcError, auto: Boolean(db.pc?.auto), demo: db.settings.demo, scan: null };
  if (!db.pc?.scan) return out;
  const { scan } = db.pc;
  const { tracked, untracked, unknown } = identifySoftware(scan);
  const items = enriched();
  const known = new Set(); // une faille commune à deux logiciels ne compte qu'une fois
  const software = tracked.map((t) => {
    const open = items.filter((i) => i.open && i.assets.some((x) => x.id === t.id)).sort((x, y) => y.priority - x.priority);
    const { ids = [], ...check } = db.pc.checks[t.id] ?? {};
    if (open.length) for (const id of ids) known.add(id);
    return {
      id: t.id, label: t.label, version: t.shown, os: Boolean(t.os), ...check,
      open: open.length, exploited: open.filter((i) => i.exploited).length, worst: open[0] ? { id: open[0].id, tier: open[0].tier, priority: open[0].priority } : null,
      tiers: Object.fromEntries(Object.keys(TIER_RANK).map((k) => [k, open.filter((i) => i.tier === k).length])),
    };
  }).sort((x, y) => (y.worst?.priority ?? -1) - (x.worst?.priority ?? -1) || x.label.localeCompare(y.label));
  const win = tracked.find((t) => t.os);
  return {
    ...out, software, cves: known.size, exploited: items.filter((i) => i.open && i.exploited && i.assets.some(isPc)).length, untracked, unknown, indicators: pcIndicators(scan),
    scan: { scanned_at: scan.scanned_at, host: scan.host, os: win ? `${win.label}, version ${scan.os.build}.${scan.os.ubr}` : `Windows, version ${scan.os.build}.${scan.os.ubr}` },
    weather: dashboardFor(items, db.assets, new URLSearchParams()).perimeters.find((p) => p.perimeter === PC_PERIMETER) ?? null,
  };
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
  const scan = data.pc?.scan ? normalizeScan(data.pc.scan) : null;
  db = { ...data, pc: scan ? { auto: Boolean(data.pc.auto), checks: data.pc.checks ?? {}, known: data.pc.known ?? {}, scan } : null, settings: { ...defaultSettings(), ...data.settings } };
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
    mode: 'local', auto_sync: db.settings.auto_sync, sync_running: Boolean(running), sla_days: db.settings.sla_days, demo: db.settings.demo, blank: isBlank(), sources: Object.entries(last).map(([source, last_success]) => ({ source, last_success })),
  });
});
// Démonstration : chargée à la demande, seulement dans une application vide, et retirée sans toucher au reste
route('POST', '/api/demo', async () => {
  idle();
  if (!isBlank()) throw new HttpError(409, 'La démonstration ne se charge que dans une application vide');
  if (db.channels.some((c) => c.enabled && c.type !== 'log')) throw new HttpError(409, "Désactivez d'abord vos canaux d'alerte : ils recevraient les fausses alertes de la démonstration");
  const { rules, channels, settings, seq } = db;
  await seed({ ...emptyDb(), rules, channels, settings, seq });
  return { demo: true };
});
route('DELETE', '/api/demo', () => { clearDemo(); save(); return { demo: false }; });
let newsCache = null;
let newsAt = 0;
/** Actualité mondiale et française : relevé quotidien publié avec le projet, à défaut celui fourni avec l'application. */
route('GET', '/api/news', async () => {
  newsCache ??= globalThis.VEILLE_NEWS ?? null;
  if (Date.now() - newsAt > 3600000) {
    newsAt = Date.now() - 3300000; // en cas d'échec, nouvel essai dans cinq minutes
    try {
      const res = await fetch(NEWS_URL, { signal: AbortSignal.timeout(15000) });
      if (res.ok) { newsCache = newest(await res.json(), newsCache); newsAt = Date.now(); }
    } catch { /* hors connexion : le dernier relevé connu reste affiché, daté */ }
  }
  if (!isNews(newsCache)) throw new HttpError(503, 'aucun relevé disponible, vérifiez la connexion Internet');
  return newsCache;
});
let fluxCache = null;
let fluxAt = 0;
/** Failles récentes à croiser avec l'infrastructure décrite ; celle-ci reste dans ce navigateur. */
async function loadFlux({ online = true } = {}) {
  fluxCache ??= globalThis.VEILLE_SOC ?? null;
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
const socSaved = () => cleanInfra(db.settings.soc_infra ?? {});
const saveSoc = ({ controls, done, follow }) => { db.settings.soc_infra = { controls, done, follow, shared: true }; };
const socRows = () => rowsOf(sortedAssets(), new Set(db.settings.demo ? globalThis.VEILLE_DATASET?.assets.map((a) => a.id) : []));
const socInfra = () => infraOf(socRows(), socSaved());
const socWatch = () => cleanWatch(db.settings.soc_watch);
const setWatch = (w) => { db.settings.soc_watch = w; save(); };
/** Équipements, protections et suivi réunis. Ce que le changement fait apparaître n'est pas notifié. */
async function changeInfra(change) {
  const flux = await loadFlux({ online: false }).catch(() => null);
  const before = socInfra();
  const out = change();
  if (flux) setWatch(rebase(flux, before, socInfra(), socWatch()));
  save();
  return out;
}
/** Jusqu'à la version 1.5, l'analyse SOC avait sa propre liste : elle rejoint l'inventaire. */
async function migrateInfra() {
  const raw = db.settings.soc_infra;
  if (!raw || raw.shared) return;
  const old = cleanInfra(raw);
  const { save: list } = applyRows(db.assets, legacyRows(old, socRows()));
  await changeInfra(() => { storeAssets(list); saveSoc(old); });
}
let watching = null;
let watchedAt = 0;
/** Compare le dernier relevé au précédent et prévient les canaux choisis. Un seul passage à la fois. */
function checkSoc() {
  watchedAt = Date.now();
  watching ??= (async () => {
    if (!socInfra()) return { created: 0 };
    const flux = await loadFlux();
    const pass = {
      flux, infra: socInfra(), load: socWatch, store: setWatch,
      send: async (ids, events, kind) => {
        const results = [];
        for (const ch of db.channels.filter((c) => ids.includes(c.id))) results.push(await deliver(ch, events, kind, { desktop: db.settings.desktop }));
        return results;
      },
    };
    return { ...await runWatch(pass), ...await runReminder(pass) };
  })().finally(() => { watching = null; });
  return watching;
}
let syncQueued = false;
/** Cherche les failles des nouveaux équipements, après la mise à jour en cours s'il y en a une. */
async function syncSoon() {
  if (syncQueued) return;
  syncQueued = true;
  while (running || pcRun) await sleep(1000);
  syncQueued = false;
  await runSync(Object.keys(SOURCES)).catch((e) => console.error('[sync]', e));
}
const socState = () => ({ infra: socInfra(), rows: socRows(), controls: socSaved().controls, tool: cleanTool(db.settings.ticket_tool), demo: db.settings.demo });
route('GET', '/api/soc', async () => ({ flux: await loadFlux(), ...socState(), watch: publicWatch(socWatch()) }));
route('PUT', '/api/soc', async ({ body }) => {
  if (!Array.isArray(body.rows)) throw new HttpError(400, 'Description invalide');
  await changeInfra(() => {
    clearDemo(); // de vrais équipements : les fictifs n'ont plus lieu d'être
    const { save: list, removed } = applyRows(db.assets, body.rows, body.removed);
    storeAssets(list, removed);
    saveSoc({ ...socSaved(), controls: cleanInfra({ controls: body.controls }).controls });
  });
  if (db.settings.auto_sync) syncSoon();
  return socState();
});
route('PUT', '/api/soc/done', ({ body }) => {
  const s = socSaved();
  for (const id of Array.isArray(body.ids) ? body.ids : []) { if (body.done) s.done[id] = nowIso().slice(0, 10); else delete s.done[id]; }
  saveSoc(cleanInfra(s));
  save();
  return { infra: socInfra() };
});
/** Outil de tickets : son adresse seulement, jamais de compte ni de clé. */
route('PUT', '/api/soc/ticket-tool', ({ body }) => {
  db.settings.ticket_tool = saveTool(body);
  save();
  return { tool: db.settings.ticket_tool };
});
/** Responsable, échéance, risque accepté, numéro de ticket. */
route('PUT', '/api/soc/follow', async ({ body }) => {
  const flux = await loadFlux();
  if (!socInfra()) throw new HttpError(409, "Décrivez d'abord votre infrastructure.");
  const s = socSaved();
  saveSoc({ ...s, follow: saveFollow(s.follow, analyze(flux, socInfra()), body) });
  save();
  return { infra: socInfra() };
});
route('GET', '/api/soc/summary', async () => socSummary(await loadFlux(), socInfra(), socWatch()));
/** État comparé par l'accueil à la visite précédente. */
route('GET', '/api/visit', async () => visitState({ items: enriched(), assets: db.assets, keywords: db.settings.watch_keywords, demo: db.settings.demo, flux: await loadFlux().catch(() => null), infra: socInfra() }));
route('PUT', '/api/soc/watch', ({ body }) => {
  const w = saveWatch(socWatch(), body, db.channels);
  setWatch(w);
  return publicWatch(w);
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
route('GET', '/api/pc', () => pcState());
const pcIdle = () => { if (pcRun) throw new HttpError(409, 'Une analyse est déjà en cours'); };
route('POST', '/api/pc/scan', async ({ body }) => {
  pcIdle();
  if (!await agent('status')) throw new HttpError(503, "Ouvrez l'application avec Lancer-Veille-CVE.cmd pour analyser ce PC.");
  pcIdle();
  db.pc = { checks: {}, known: {}, scan: null, ...db.pc, auto: true }; // l'accord donné vaut pour les analyses quotidiennes
  save();
  runPc({ force: Boolean(body.force) });
  return { started: true };
});
route('POST', '/api/pc/import', ({ body }) => {
  pcIdle();
  const scan = normalizeScan(body);
  if (!scan) throw new HttpError(400, "Ce fichier n'est pas une analyse de PC produite par Veille CVE");
  runPc({ scan });
  return { started: true };
});
route('PUT', '/api/pc', async ({ body }) => {
  if (typeof body.auto === 'boolean' && db.pc) { db.pc.auto = body.auto; save(); }
  if (typeof body.autostart === 'boolean' && !await agent(`autostart/${body.autostart ? 'on' : 'off'}`, 'POST')) {
    throw new HttpError(503, "Windows a refusé de modifier le démarrage automatique.");
  }
  return pcState();
});
route('POST', '/api/assets/import', async ({ body }) => {
  const r = await changeInfra(() => importAssets(body));
  if (db.settings.auto_sync) syncSoon();
  return r;
});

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
  db.settings.soc_watch = dropChannel(socWatch(), ch.id);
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
route('POST', '/api/alerts/evaluate', async () => {
  const r = await evaluateRules();
  save();
  return { ...r, soc: (await checkSoc().catch(() => ({ created: 0 }))).created };
});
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
  if (running || pcRun) throw new HttpError(409, 'Une mise à jour est déjà en cours');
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
const idle = () => { if (running || pcRun) throw new HttpError(409, 'Attendez la fin de la mise à jour en cours'); };
route('POST', '/api/restore', async ({ body }) => { idle(); const r = restore(body); await migrateInfra(); return r; });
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
      localStorage.setItem(`${KEY}:illisible`, raw); // copie conservée avant de repartir d'une application vide
      db = null;
    }
  }
  if (!db) {
    db = emptyDb();
    installDefaults();
    save();
  }
  if (db.settings.defaults !== 2) Object.assign(db.settings, { auto_sync: true, defaults: 2 }); // mise à jour automatique activée par défaut
  await migrateInfra();
  for (const r of db.runs) if (r.status === 'running') Object.assign(r, { status: 'error', error: 'Page fermée pendant la synchronisation', finished_at: nowIso() });
  // Plusieurs fenêtres ouvertes : une seule travaille en arrière-plan, les autres relisent ses résultats
  let leader = !globalThis.navigator?.locks;
  globalThis.navigator?.locks?.request('veille-cve', () => { leader = true; return new Promise(() => {}); }).catch(() => { leader = true; });
  globalThis.addEventListener?.('storage', (e) => {
    if (e.key === KEY && e.newValue && !running && !pcRun) { try { db = JSON.parse(e.newValue); } catch { /* écriture incomplète : ignorée */ } }
  });
  const tick = async () => {
    if (leader && db.settings.auto_sync && Date.now() - watchedAt > 30 * 60000) await checkSoc().catch((e) => console.warn('[soc]', e));
    if (!leader || running || pcRun || isBlank()) return;
    const last = Math.max(0, ...db.runs.filter((r) => r.source !== 'epss').map((r) => Date.parse(r.started_at)));
    if (db.settings.auto_sync && Date.now() - last > 2 * 3600000) { await runSync(Object.keys(SOURCES)); return; }
    if (db.pc?.auto && Date.now() - Date.parse(db.pc.scan?.scanned_at ?? 0) > 24 * 3600000 && await agent('status') && !running && !pcRun) await runPc();
  };
  const safeTick = () => tick().catch((e) => console.error('[auto]', e));
  setTimeout(safeTick, 3000);
  setInterval(safeTick, 60000);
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
