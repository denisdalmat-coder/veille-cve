/**
 * Logique métier pure (sans base de données), partagée par le serveur Node.js et le mode autonome
 * (navigateur) : enrichissement des CVE, filtres, tri, tableau de bord, règles d'alerte, messages,
 * export CSV et import d'inventaire.
 */
import {
  CRITICALITY, EXPOSURES, OPEN_STATUSES, SSVC_LABEL, SSVC_RANK, STATUSES, STATUS_LABEL, TIERS, TIER_LABEL,
  computePriority, computeSsvc, computeWeather, contextFromAssets, cvssSeverity, slaDueDate,
} from './scoring.js';

export const DAY = 86400000;
export const STATUS_KEYS = new Set(STATUSES.map((s) => s.key));
export const RESOLVED = new Set(['mitigated', 'fixed', 'not_applicable']);

export class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export const clean = (s, max) => (s == null ? null : String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, max));

/* ------------------------------------------------------------------ */
/* Enrichissement : score de priorité, SSVC, SLA, contexte              */
/* ------------------------------------------------------------------ */

/**
 * @param r      ligne CVE fusionnée avec son suivi (status, assignee, detected_at, resolved_at, overrides…)
 * @param linked actifs rattachés
 */
export function enrichRow(r, linked, sla, now = Date.now()) {
  const ctx = contextFromAssets(linked, { exposure: r.exposure_override, criticality: r.criticality_override });
  const p = computePriority(r, ctx);
  const ssvc = computeSsvc(r, ctx);
  const slaDue = slaDueDate(r.detected_at, p.tier, sla);
  const open = OPEN_STATUSES.includes(r.status);
  return {
    id: r.id,
    title: r.title,
    description: r.description,
    vendor: r.vendor,
    product: r.product,
    cwe: r.cwe,
    published_at: r.published_at,
    cvss31_score: r.cvss31_score,
    cvss40_score: r.cvss40_score,
    cvss: p.cvss?.score ?? null,
    cvss_version: p.cvss?.version ?? null,
    cvss_severity: cvssSeverity(p.cvss?.score),
    epss_score: r.epss_score,
    epss_percentile: r.epss_percentile,
    kev: Boolean(r.kev),
    kev_ransomware: Boolean(r.kev_ransomware),
    exploited: p.exploited,
    poc_public: Boolean(r.poc_public),
    status: r.status,
    assignee: r.assignee,
    detected_at: r.detected_at,
    resolved_at: r.resolved_at,
    sla_due_at: slaDue,
    open,
    overdue: open && slaDue != null && Date.parse(slaDue) < now,
    exposure: ctx.exposure,
    criticality: ctx.criticality,
    assets: linked.map((a) => ({ id: a.id, name: a.name, perimeter: a.perimeter, exposure: a.exposure, criticality: a.criticality })),
    priority: p.score,
    tier: p.tier,
    ssvc: ssvc.decision,
    _raw: r,
  };
}

/* ------------------------------------------------------------------ */
/* Filtres et tri                                                       */
/* ------------------------------------------------------------------ */

const list = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : []);
const num = (v) => (v === undefined || v === null || v === '' || Number.isNaN(Number(v)) ? null : Number(v));
const day = (v) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);

export function parseFilters(params) {
  const g = (k) => params.get(k);
  return {
    q: (g('q') || '').trim().toLowerCase(),
    tier: list(g('tier')),
    status: list(g('status')),
    ssvc: list(g('ssvc')),
    exploited: g('exploited') || '',
    exposure: list(g('exposure')),
    vendor: g('vendor') || '',
    product: g('product') || '',
    asset: g('asset') || '',
    perimeter: g('perimeter') || '',
    cvss_min: num(g('cvss_min')),
    cvss_max: num(g('cvss_max')),
    epss_min: num(g('epss_min')),
    published_from: day(g('published_from')),
    published_to: day(g('published_to')),
    detected_from: day(g('detected_from')),
    detected_to: day(g('detected_to')),
    detected_within: num(g('detected_within')),
    overdue: g('overdue') === 'yes',
  };
}

export function applyFilters(items, f, now = Date.now()) {
  const vendor = (f.vendor ?? '').toLowerCase();
  const product = (f.product ?? '').toLowerCase();
  return items.filter((i) => {
    if (f.q) {
      const hay = `${i.id} ${i.title} ${i.description ?? ''} ${i.vendor ?? ''} ${i.product ?? ''} ${i.cwe ?? ''} ${i.assignee ?? ''} ${i.assets.map((a) => a.name).join(' ')}`.toLowerCase();
      if (!f.q.split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    if (f.tier?.length && !f.tier.includes(i.tier)) return false;
    if (f.status?.length && !f.status.includes(i.status)) return false;
    if (f.ssvc?.length && !f.ssvc.includes(i.ssvc)) return false;
    if (f.exploited === 'yes' && !i.exploited) return false;
    if (f.exploited === 'no' && i.exploited) return false;
    if (f.exposure?.length && !f.exposure.includes(i.exposure ?? 'unknown')) return false;
    if (vendor && (i.vendor ?? '').toLowerCase() !== vendor) return false;
    if (product && (i.product ?? '').toLowerCase() !== product) return false;
    if (f.asset && !i.assets.some((a) => a.id === f.asset)) return false;
    if (f.perimeter && !i.assets.some((a) => a.perimeter === f.perimeter)) return false;
    if (f.cvss_min != null && !(i.cvss != null && i.cvss >= f.cvss_min)) return false;
    if (f.cvss_max != null && !(i.cvss != null && i.cvss <= f.cvss_max)) return false;
    if (f.epss_min != null && f.epss_min > 0 && !(i.epss_score != null && i.epss_score >= f.epss_min)) return false;
    const pub = (i.published_at ?? '').slice(0, 10);
    if (f.published_from && pub < f.published_from) return false;
    if (f.published_to && pub > f.published_to) return false;
    const det = (i.detected_at ?? '').slice(0, 10);
    if (f.detected_from && det < f.detected_from) return false;
    if (f.detected_to && det > f.detected_to) return false;
    if (f.detected_within && Date.parse(i.detected_at) < now - f.detected_within * DAY) return false;
    if (f.overdue && !i.overdue) return false;
    return true;
  });
}

const STATUS_ORDER = Object.fromEntries(STATUSES.map((s, idx) => [s.key, idx]));
// Tri par priorité : d'abord le risque encore présent (ouvertes, puis mitigées), puis le score.
const RISK_RANK = { new: 2, in_progress: 2, mitigated: 1 };
const SORTERS = {
  priority: (i) => (RISK_RANK[i.status] ?? 0) * 1e6 + i.priority * 1000 + (i.cvss ?? 0) * 10 + (i.epss_score ?? 0),
  cvss: (i) => i.cvss ?? -1,
  epss: (i) => i.epss_score ?? -1,
  ssvc: (i) => (RISK_RANK[i.status] ?? 0) * 1e6 + (SSVC_RANK[i.ssvc] ?? 0) * 1000 + i.priority,
  published: (i) => i.published_at ?? '',
  detected: (i) => i.detected_at ?? '',
  sla: (i) => i.sla_due_at ?? '',
  id: (i) => i.id,
  status: (i) => STATUS_ORDER[i.status] ?? 9,
  vendor: (i) => `${i.vendor} ${i.product}`.toLowerCase(),
};

export function sortItems(items, sort = 'priority', dir = 'desc') {
  const key = SORTERS[sort] ?? SORTERS.priority;
  const sign = dir === 'asc' ? 1 : -1;
  return [...items].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    if (ka < kb) return -1 * sign;
    if (ka > kb) return 1 * sign;
    return a.id < b.id ? 1 : -1;
  });
}

export function publicItem(i) {
  const { _raw, description, ...rest } = i;
  return rest;
}

/** Page de la liste des CVE (filtres, tri, pagination) à partir des paramètres d'URL. */
export function listPage(items, sp) {
  const sorted = sortItems(applyFilters(items, parseFilters(sp)), sp.get('sort') || 'priority', sp.get('dir') || 'desc');
  const pageSize = Math.min(Math.max(Number(sp.get('page_size')) || 25, 1), 500);
  const page = Math.max(Number(sp.get('page')) || 1, 1);
  return { total: sorted.length, page, page_size: pageSize, items: sorted.slice((page - 1) * pageSize, page * pageSize).map(publicItem) };
}

/* ------------------------------------------------------------------ */
/* Tableau de bord : météo, KPIs, tendances                             */
/* ------------------------------------------------------------------ */

function weatherEntries(items) {
  return items.map((i) => ({ id: i.id, priority: i.priority, status: i.status, overdue: i.overdue }));
}

/** Météo par périmètre : la priorité est recalculée avec le seul contexte des actifs du périmètre. */
function perimeterWeather(items, assets) {
  const perimeters = [...new Set(assets.map((a) => a.perimeter))];
  return perimeters.map((perimeter) => {
    const entries = [];
    for (const i of items) {
      const scoped = i.assets.filter((a) => a.perimeter === perimeter);
      if (!scoped.length) continue;
      const p = computePriority(i._raw, contextFromAssets(scoped));
      entries.push({ id: i.id, priority: p.score, status: i.status, overdue: i.overdue });
    }
    const w = computeWeather(entries, { topN: 1 });
    return {
      perimeter,
      assets: assets.filter((a) => a.perimeter === perimeter).length,
      open: entries.filter((e) => OPEN_STATUSES.includes(e.status)).length,
      index: w.index,
      level: w.level,
      top: w.contributors[0]?.id ?? null,
    };
  }).sort((a, b) => b.index - a.index);
}

function weatherTrend(items, now, days = 90) {
  const out = [];
  for (let k = days - 1; k >= 0; k--) {
    const end = now - k * DAY;
    const entries = [];
    for (const i of items) {
      if (Date.parse(i.detected_at) > end) continue;
      const resolved = i.resolved_at && Date.parse(i.resolved_at) <= end;
      const status = resolved ? i.status : 'new';
      const overdue = !resolved && i.sla_due_at && Date.parse(i.sla_due_at) < end;
      entries.push({ id: i.id, priority: i.priority, status, overdue });
    }
    const w = computeWeather(entries, { topN: 0 });
    out.push({
      date: new Date(end).toISOString().slice(0, 10),
      index: w.index,
      level: w.level,
      open: entries.filter((e) => OPEN_STATUSES.includes(e.status)).length,
    });
  }
  return out;
}

function weeklyDetections(items, now, weeks = 12) {
  const buckets = [];
  for (let k = weeks - 1; k >= 0; k--) {
    const end = now - k * 7 * DAY;
    const start = end - 7 * DAY;
    const b = { start: new Date(start).toISOString().slice(0, 10), end: new Date(end).toISOString().slice(0, 10), critical: 0, high: 0, medium: 0, low: 0, resolved: 0 };
    for (const i of items) {
      const d = Date.parse(i.detected_at);
      if (d > start && d <= end) b[i.tier]++;
      const r = i.resolved_at ? Date.parse(i.resolved_at) : NaN;
      if (r > start && r <= end) b.resolved++;
    }
    buckets.push(b);
  }
  return buckets;
}

function kpis(items, now) {
  const open = items.filter((i) => i.open);
  const within = (iso, from, to = now) => { const t = Date.parse(iso); return t > from && t <= to; };
  const resolved90 = items.filter((i) => ['fixed', 'mitigated'].includes(i.status) && i.resolved_at && within(i.resolved_at, now - 90 * DAY));
  const days = (i) => (Date.parse(i.resolved_at) - Date.parse(i.detected_at)) / DAY;
  const avg = (arr) => (arr.length ? arr.reduce((s, x) => s + x, 0) / arr.length : null);
  const mttrByTier = Object.fromEntries(TIERS.map((t) => {
    const sel = resolved90.filter((i) => i.tier === t.key);
    return [t.key, { days: avg(sel.map(days)), count: sel.length }];
  }));
  return {
    open_total: open.length,
    open_critical: open.filter((i) => i.tier === 'critical').length,
    open_high: open.filter((i) => i.tier === 'high').length,
    exploited_open: open.filter((i) => i.exploited).length,
    kev_open: open.filter((i) => i.kev).length,
    ssvc_act_open: open.filter((i) => i.ssvc === 'act').length,
    ssvc_attend_open: open.filter((i) => i.ssvc === 'attend').length,
    new_7d: items.filter((i) => within(i.detected_at, now - 7 * DAY)).length,
    new_prev_7d: items.filter((i) => within(i.detected_at, now - 14 * DAY, now - 7 * DAY)).length,
    new_30d: items.filter((i) => within(i.detected_at, now - 30 * DAY)).length,
    new_prev_30d: items.filter((i) => within(i.detected_at, now - 60 * DAY, now - 30 * DAY)).length,
    overdue: open.filter((i) => i.overdue).length,
    mitigated: items.filter((i) => i.status === 'mitigated').length,
    mttr_days: avg(resolved90.map(days)),
    mttr_count: resolved90.length,
    mttr_by_tier: mttrByTier,
    sla_compliance: open.length ? Math.round((1 - open.filter((i) => i.overdue).length / open.length) * 100) : 100,
    total: items.length,
  };
}

/**
 * @param items          CVE du périmètre filtré (météo, KPIs, graphiques)
 * @param perimeterItems CVE filtrées sans le filtre périmètre/actif, pour que les tuiles
 *                       de périmètre restent comparables entre elles quand on en sélectionne une
 */
export function buildDashboard(items, assets, now = Date.now(), perimeterItems = items) {
  const w = computeWeather(weatherEntries(items), { topN: 5 });
  const byId = new Map(items.map((i) => [i.id, i]));
  const trend = weatherTrend(items, now);
  const vendors = new Map();
  for (const i of items.filter((x) => x.open)) {
    const k = (i.vendor || 'Inconnu').toLowerCase(); // « fortinet » (CPE) et « Fortinet » (KEV) : même éditeur
    const v = vendors.get(k) ?? { vendor: i.vendor || 'Inconnu', open: 0, critical: 0, exploited: 0 };
    if (v.vendor === v.vendor.toLowerCase() && i.vendor && i.vendor !== i.vendor.toLowerCase()) v.vendor = i.vendor;
    v.open++;
    if (i.tier === 'critical') v.critical++;
    if (i.exploited) v.exploited++;
    vendors.set(k, v);
  }
  return {
    generated_at: new Date(now).toISOString(),
    weather: {
      ...w,
      previous_7d: trend.length > 7 ? trend[trend.length - 8].index : null,
      contributors: w.contributors.map((c) => {
        const i = byId.get(c.id);
        return { ...c, title: i?.title, tier: i?.tier, priority: i?.priority, exploited: i?.exploited, exposure: i?.exposure, status: i?.status, ssvc: i?.ssvc };
      }),
    },
    perimeters: perimeterWeather(perimeterItems, assets),
    kpis: kpis(items, now),
    trend,
    weekly: weeklyDetections(items, now),
    top_vendors: [...vendors.values()].sort((a, b) => b.open - a.open || b.critical - a.critical).slice(0, 8),
  };
}

/** Réponse de /api/dashboard : le filtre de statut ne s'applique qu'à la liste. */
export function dashboardFor(all, assets, sp, now = Date.now()) {
  const f = { ...parseFilters(sp), status: [] };
  return buildDashboard(applyFilters(all, f, now), assets, now, applyFilters(all, { ...f, perimeter: '', asset: '' }, now));
}

export function buildMeta(items, assets, extra = {}) {
  const vendors = {};
  const names = {};
  for (const i of items) {
    if (!i.vendor) continue;
    const k = i.vendor.toLowerCase();
    if (!names[k] || (names[k] === names[k].toLowerCase() && i.vendor !== k)) names[k] = i.vendor;
    (vendors[k] ??= new Set()).add(i.product);
  }
  const openByAsset = {};
  for (const i of items) if (i.open) for (const a of i.assets) openByAsset[a.id] = (openByAsset[a.id] ?? 0) + 1;
  return {
    tiers: TIERS.map(({ key, label, min }) => ({ key, label, min })),
    statuses: STATUSES.map(({ key, label, open }) => ({ key, label, open })),
    exposures: Object.entries(EXPOSURES).map(([key, v]) => ({ key, label: v.label })),
    criticality: Object.entries(CRITICALITY).map(([key, v]) => ({ key: Number(key), label: v.label })),
    vendors: Object.entries(vendors).sort(([a], [b]) => a.localeCompare(b)).map(([k, products]) => ({ vendor: names[k], products: [...new Set([...products].filter(Boolean))].sort() })),
    perimeters: [...new Set(assets.map((a) => a.perimeter))],
    assets: assets.map(({ id, name, perimeter, vendor, product, version, cpe, exposure, criticality, owner }) => ({ id, name, perimeter, vendor, product, version, cpe, exposure, criticality, owner, open_count: openByAsset[id] ?? 0 })),
    ...extra,
  };
}

/* ------------------------------------------------------------------ */
/* Export CSV                                                           */
/* ------------------------------------------------------------------ */

export const csvCell = (v) => {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // neutralise l'injection de formules (CSV injection)
  return /[";\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function toCsv(items) {
  const cols = [
    ['CVE', (i) => i.id], ['Titre', (i) => i.title], ['Éditeur', (i) => i.vendor], ['Produit', (i) => i.product],
    ['Priorité', (i) => i.priority], ['Niveau', (i) => TIER_LABEL[i.tier]], ['SSVC (CISA)', (i) => SSVC_LABEL[i.ssvc]],
    ['CVSS', (i) => i.cvss], ['Version CVSS', (i) => i.cvss_version],
    ['EPSS', (i) => i.epss_score], ['Percentile EPSS', (i) => i.epss_percentile], ['KEV', (i) => (i.kev ? 'oui' : 'non')],
    ['Exploitée', (i) => (i.exploited ? 'oui' : 'non')], ['Exposition', (i) => EXPOSURES[i.exposure]?.label ?? 'Inconnue'],
    ['Impact métier', (i) => CRITICALITY[i.criticality]?.label ?? 'Inconnu'], ['Statut', (i) => STATUS_LABEL[i.status]],
    ['Assigné', (i) => i.assignee], ['Publiée', (i) => i.published_at?.slice(0, 10)], ['Détectée', (i) => i.detected_at?.slice(0, 10)],
    ['Échéance SLA', (i) => i.sla_due_at?.slice(0, 10)], ['Hors SLA', (i) => (i.overdue ? 'oui' : 'non')],
    ['Actifs', (i) => i.assets.map((a) => a.name).join(', ')],
  ];
  const lines = [cols.map(([h]) => csvCell(h)).join(';')];
  for (const i of items) lines.push(cols.map(([, f]) => csvCell(f(i))).join(';'));
  return '﻿' + lines.join('\r\n');
}

export function exportCsv(items, sp) {
  return toCsv(sortItems(applyFilters(items, parseFilters(sp)), sp.get('sort') || 'priority', sp.get('dir') || 'desc'));
}

/* ------------------------------------------------------------------ */
/* Import d'inventaire (CSV)                                            */
/* ------------------------------------------------------------------ */

export const ASSET_CSV_HEADER = 'id;name;vendor;product;version;cpe;perimeter;exposure;criticality;owner';
export const ASSET_CSV_EXAMPLE = `${ASSET_CSV_HEADER}
fw-01;Pare-feu Internet;Fortinet;FortiOS;7.4.3;cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*;Périmètre Internet;external;4;Équipe réseau
srv-ad-01;Contrôleur de domaine;Microsoft;Windows Server 2022;;cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*;Datacenter;internal;4;Équipe systèmes`;

const EXPOSURE_ALIASES = { external: 'external', externe: 'external', internet: 'external', internal: 'internal', interne: 'internal', isolated: 'isolated', 'isolé': 'isolated', isole: 'isolated' };
const CRITICALITY_ALIASES = { vital: 4, vitale: 4, critique: 4, important: 3, importante: 3, 'modéré': 2, modere: 2, 'modérée': 2, faible: 1 };

function splitCsvLine(line, sep) {
  const out = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') quoted = false; else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === sep) { out.push(cur); cur = ''; } else cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

/**
 * Lit un inventaire CSV (séparateur ; ou ,) avec en-tête. Colonnes reconnues :
 * id, name/nom, vendor/editeur, product/produit, version, cpe, perimeter/perimetre, exposure/exposition,
 * criticality/criticite (1-4 ou libellé), owner/responsable.
 * @returns {{ assets: object[], errors: string[] }}
 */
export function parseAssetsCsv(text) {
  const lines = String(text ?? '').replace(/^﻿/, '').split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return { assets: [], errors: ['Fichier vide ou sans ligne de données (en-tête attendu en première ligne).'] };
  const sep = (lines[0].match(/;/g) ?? []).length >= (lines[0].match(/,/g) ?? []).length ? ';' : ',';
  const norm = (h) => h.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z]/g, '');
  const alias = { id: 'id', identifiant: 'id', name: 'name', nom: 'name', vendor: 'vendor', editeur: 'vendor', product: 'product', produit: 'product', version: 'version', cpe: 'cpe', perimeter: 'perimeter', perimetre: 'perimeter', exposure: 'exposure', exposition: 'exposure', criticality: 'criticality', criticite: 'criticality', owner: 'owner', responsable: 'owner', proprietaire: 'owner' };
  const header = splitCsvLine(lines[0], sep).map((h) => alias[norm(h)] ?? null);
  for (const req of ['name', 'vendor', 'product', 'perimeter']) {
    if (!header.includes(req)) return { assets: [], errors: [`Colonne obligatoire manquante : ${req}. En-tête attendu : ${ASSET_CSV_HEADER}`] };
  }
  const assets = [];
  const errors = [];
  const seen = new Set();
  lines.slice(1).forEach((line, idx) => {
    const cells = splitCsvLine(line, sep);
    const row = {};
    header.forEach((k, i) => { if (k) row[k] = cells[i] ?? ''; });
    const n = idx + 2;
    const name = clean(row.name, 120);
    const vendor = clean(row.vendor, 80);
    const product = clean(row.product, 120);
    const perimeter = clean(row.perimeter, 80);
    if (!name || !vendor || !product || !perimeter) { errors.push(`Ligne ${n} ignorée : nom, éditeur, produit et périmètre sont obligatoires.`); return; }
    const exposure = EXPOSURE_ALIASES[String(row.exposure ?? '').trim().toLowerCase()] ?? 'internal';
    const critRaw = String(row.criticality ?? '').trim().toLowerCase();
    const criticality = /^[1-4]$/.test(critRaw) ? Number(critRaw) : CRITICALITY_ALIASES[critRaw] ?? 2;
    const cpe = clean(row.cpe, 200) || null;
    if (cpe && !cpe.startsWith('cpe:2.3:')) errors.push(`Ligne ${n} : CPE « ${cpe} » ignoré (format cpe:2.3:… attendu).`);
    let id = clean(row.id, 60) || `${vendor}-${name}`.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
    if (seen.has(id)) id = `${id}-${n}`;
    seen.add(id);
    assets.push({
      id, name, vendor, product, version: clean(row.version, 60) || null, cpe: cpe?.startsWith('cpe:2.3:') ? cpe : null,
      perimeter, exposure, criticality, owner: clean(row.owner, 80) || null,
    });
  });
  return { assets, errors };
}

/* ------------------------------------------------------------------ */
/* Règles d'alerte                                                      */
/* ------------------------------------------------------------------ */

export const CONDITION_KEYS = ['min_cvss', 'min_epss', 'min_priority', 'tiers', 'ssvc', 'exploited', 'kev', 'ransomware', 'exposure', 'keywords', 'vendors', 'perimeters'];

export function matchRule(rule, item) {
  const c = rule.conditions ?? {};
  const statuses = c.statuses?.length ? c.statuses : OPEN_STATUSES;
  if (!statuses.includes(item.status)) return { matched: false, reasons: [] };

  const checks = [];
  const add = (ok, reason) => checks.push({ ok: Boolean(ok), reason });
  if (c.min_cvss != null && c.min_cvss !== '') add(item.cvss != null && item.cvss >= c.min_cvss, `CVSS ${item.cvss} ≥ ${c.min_cvss}`);
  if (c.min_epss != null && c.min_epss !== '') add(item.epss_score != null && item.epss_score >= c.min_epss, `EPSS ${((item.epss_score ?? 0) * 100).toFixed(1)} % ≥ ${(c.min_epss * 100).toFixed(1)} %`);
  if (c.min_priority != null && c.min_priority !== '') add(item.priority >= c.min_priority, `Priorité ${item.priority} ≥ ${c.min_priority}`);
  if (c.tiers?.length) add(c.tiers.includes(item.tier), `Niveau ${TIER_LABEL[item.tier]}`);
  if (c.ssvc?.length) add(c.ssvc.includes(item.ssvc), `Décision SSVC ${SSVC_LABEL[item.ssvc]}`);
  if (c.exploited) add(item.exploited, item.kev ? 'Exploitation active (CISA KEV)' : 'Exploitation active');
  if (c.kev) add(item.kev, 'Présente dans le catalogue CISA KEV');
  if (c.ransomware) add(item.kev_ransomware, 'Exploitée par des rançongiciels');
  if (c.exposure?.length) add(c.exposure.includes(item.exposure), `Exposition ${EXPOSURES[item.exposure]?.label ?? 'inconnue'}`);
  if (c.keywords?.length) {
    const hay = `${item.id} ${item.title} ${item.description ?? ''} ${item.vendor ?? ''} ${item.product ?? ''} ${item.assets.map((a) => a.name).join(' ')}`.toLowerCase();
    const hit = c.keywords.find((k) => k && hay.includes(String(k).toLowerCase()));
    add(hit, `Mot-clé surveillé « ${hit} »`);
  }
  if (c.vendors?.length) {
    const hit = c.vendors.find((v) => v.toLowerCase() === (item.vendor ?? '').toLowerCase());
    add(hit, `Éditeur surveillé ${hit}`);
  }
  if (c.perimeters?.length) {
    const hit = item.assets.find((a) => c.perimeters.includes(a.perimeter));
    add(hit, `Périmètre ${hit?.perimeter}`);
  }
  if (!checks.length) return { matched: false, reasons: [] };
  const matched = rule.match === 'all' ? checks.every((x) => x.ok) : checks.some((x) => x.ok);
  return { matched, reasons: checks.filter((x) => x.ok).map((x) => x.reason) };
}

export function validateRule(body) {
  const name = String(body.name ?? '').trim().slice(0, 120);
  if (!name) throw new HttpError(400, 'Nom de règle requis');
  if (!['any', 'all'].includes(body.match ?? 'any')) throw new HttpError(400, 'match doit valoir any ou all');
  if (!['realtime', 'digest'].includes(body.mode ?? 'realtime')) throw new HttpError(400, 'mode doit valoir realtime ou digest');
  const c = body.conditions ?? {};
  const conditions = {};
  for (const k of ['min_cvss', 'min_epss', 'min_priority']) {
    if (c[k] !== undefined && c[k] !== null && c[k] !== '') {
      const v = Number(c[k]);
      if (Number.isNaN(v)) throw new HttpError(400, `${k} invalide`);
      conditions[k] = v;
    }
  }
  for (const k of ['exploited', 'kev', 'ransomware']) if (c[k]) conditions[k] = true;
  for (const k of ['tiers', 'ssvc', 'exposure', 'keywords', 'vendors', 'perimeters', 'statuses']) {
    if (Array.isArray(c[k]) && c[k].length) conditions[k] = c[k].map((x) => String(x).trim().slice(0, 80)).filter(Boolean);
  }
  if (!CONDITION_KEYS.some((k) => k in conditions)) throw new HttpError(400, 'Au moins une condition est requise');
  const channel_ids = Array.isArray(body.channel_ids) ? body.channel_ids.map(Number).filter(Number.isInteger) : [];
  return { name, enabled: body.enabled !== false, match: body.match ?? 'any', mode: body.mode ?? 'realtime', conditions, channel_ids };
}

export const CHANNEL_TYPES = ['log', 'webhook', 'slack', 'teams', 'email'];

/** Valide un canal ; `old` = configuration actuelle (les secrets non ressaisis sont conservés). */
export function normalizeChannel(body, old = {}) {
  const name = String(body.name ?? '').trim().slice(0, 120);
  if (!name) throw new HttpError(400, 'Nom de canal requis');
  if (!CHANNEL_TYPES.includes(body.type)) throw new HttpError(400, 'Type de canal invalide');
  const cfg = {};
  const input = body.config ?? {};
  if (['webhook', 'slack', 'teams'].includes(body.type)) {
    const url = input.url || old.url;
    try {
      const u = new URL(url);
      if (!['https:', 'http:'].includes(u.protocol)) throw new Error();
    } catch { throw new HttpError(400, 'URL de webhook invalide'); }
    cfg.url = url;
  }
  if (body.type === 'webhook') {
    const secret = input.secret === '••••••' ? old.secret : input.secret;
    if (secret) cfg.secret = String(secret);
  }
  if (body.type === 'email') {
    const to = String(input.to ?? '').split(',').map((s) => s.trim()).filter((s) => /^[^@\s]+@[^@\s]+$/.test(s));
    if (!to.length) throw new HttpError(400, 'Au moins un destinataire e-mail valide est requis');
    cfg.to = to.join(', ');
  }
  return { name, type: body.type, enabled: body.enabled !== false, config: cfg };
}

/** Masque les secrets avant de renvoyer un canal à l'interface. */
export function publicChannel(c) {
  const cfg = { ...c.config };
  if (cfg.secret) cfg.secret = '••••••';
  if (cfg.url) {
    // L'URL d'un webhook Slack/Teams vaut secret : seul l'hôte est renvoyé à l'interface.
    try { const u = new URL(cfg.url); cfg.url_display = `${u.protocol}//${u.host}/…`; } catch { cfg.url_display = 'URL invalide'; }
    delete cfg.url;
  }
  return { ...c, config: cfg };
}

export function eventPayload(item, rule, reasons) {
  return {
    cve_id: item.id, title: item.title, tier: item.tier, priority: item.priority, ssvc: item.ssvc, cvss: item.cvss,
    epss: item.epss_score, exploited: item.exploited, kev: item.kev, exposure: item.exposure,
    vendor: item.vendor, product: item.product, assets: item.assets.map((a) => a.name),
    rule_id: rule.id, rule_name: rule.name, reasons,
  };
}

export function statusOf(results) {
  const real = results.filter((r) => r.status !== 'skipped');
  if (!real.length) return 'no_channel';
  if (real.every((r) => r.status === 'sent')) return 'sent';
  if (real.some((r) => r.status === 'sent')) return 'partial';
  return 'failed';
}

export const TEST_EVENT = Object.freeze({
  cve_id: 'CVE-0000-TEST', title: 'Message de test du système de veille CVE', tier: 'high', priority: 72, ssvc: 'attend', cvss: 8.1,
  epss: 0.12, exploited: false, kev: false, exposure: 'internal', assets: ['actif-de-test'],
  rule_name: 'Test manuel', reasons: ['Vérification de la configuration du canal'],
});

/* ------------------------------------------------------------------ */
/* Mise en forme des notifications                                      */
/* ------------------------------------------------------------------ */

const ICON = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵' };
const escHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function eventLine(e) {
  const flags = [e.exploited ? (e.kev ? 'EXPLOITÉE (KEV)' : 'EXPLOITÉE') : null, e.exposure === 'external' ? 'exposée Internet' : null, e.ssvc ? `SSVC ${SSVC_LABEL[e.ssvc]}` : null].filter(Boolean);
  return `${ICON[e.tier] ?? ''} ${e.cve_id} · ${TIER_LABEL[e.tier]} (${e.priority}/100) · CVSS ${e.cvss ?? 'n/a'} · EPSS ${e.epss != null ? (e.epss * 100).toFixed(1) + ' %' : 'n/a'}${flags.length ? ' · ' + flags.join(' · ') : ''}`;
}

/** « Rappel : 2 alertes en retard et 1 risque à réexaminer » */
function reminderHead(events) {
  const count = (kinds, one, many) => { const n = events.filter((e) => kinds.includes(e.reminder?.kind)).length; return n ? `${n} ${n > 1 ? many : one}` : null; };
  const parts = [
    count(['late'], 'alerte en retard', 'alertes en retard'), count(['ended', 'worse'], 'risque à réexaminer', 'risques à réexaminer'),
    count(['ending'], 'risque accepté bientôt à son terme', 'risques acceptés bientôt à leur terme'),
  ].filter(Boolean);
  return `Rappel : ${parts.length > 1 ? `${parts.slice(0, -1).join(', ')} et ${parts.at(-1)}` : parts[0]}`;
}

export function formatMessage(events, { kind = 'realtime', baseUrl = '' } = {}) {
  const worst = events.reduce((m, e) => Math.max(m, e.priority), 0);
  const head = kind === 'reminder' ? reminderHead(events) : events.length === 1
    ? `${ICON[events[0].tier] ?? ''} [${TIER_LABEL[events[0].tier]}] ${events[0].cve_id} — ${events[0].title}`
    : kind === 'digest'
      ? `Digest quotidien veille CVE : ${events.length} alerte(s), priorité max ${worst}/100`
      : `${events.length} nouvelles alertes CVE (priorité max ${worst}/100)`;
  const link = (e) => (baseUrl ? e.soc ? `${baseUrl}#v=soc` : `${baseUrl}#cve=${encodeURIComponent(e.cve_id)}` : `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(e.cve_id)}`);

  const text = [head, '', ...events.map((e) => [
    eventLine(e),
    `   ${e.title}`,
    `   Règle : ${e.rule_name} — ${e.reasons.join(' ; ')}`,
    e.assets?.length ? `   Actifs : ${e.assets.join(', ')}` : null,
    `   ${link(e)}`,
  ].filter(Boolean).join('\n'))].join('\n');

  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#191919">
<h2 style="font-size:16px;margin:0 0 12px">${escHtml(head)}</h2>
<table cellpadding="6" style="border-collapse:collapse;width:100%">
<tr style="background:#f3f3f3;text-align:left"><th>CVE</th><th>Niveau</th><th>SSVC</th><th>CVSS</th><th>EPSS</th><th>Exploitée</th><th>Exposition</th><th>Règle / raisons</th></tr>
${events.map((e) => `<tr style="border-top:1px solid #e7e7e7"><td><a href="${escHtml(link(e))}">${escHtml(e.cve_id)}</a><br><small>${escHtml(e.title)}</small></td><td>${escHtml(TIER_LABEL[e.tier])} (${e.priority})</td><td>${escHtml(SSVC_LABEL[e.ssvc] ?? '—')}</td><td>${escHtml(e.cvss ?? 'n/a')}</td><td>${e.epss != null ? (e.epss * 100).toFixed(1) + ' %' : 'n/a'}</td><td>${e.exploited ? (e.kev ? 'Oui (KEV)' : 'Oui') : 'Non'}</td><td>${escHtml(EXPOSURES[e.exposure]?.label ?? 'Inconnue')}</td><td>${escHtml(e.rule_name)}<br><small>${escHtml(e.reasons.join(' ; '))}</small></td></tr>`).join('\n')}
</table></div>`;

  return { subject: head, text, html, link };
}

export function slackPayload(events, msg) {
  return {
    text: msg.subject,
    blocks: [
      { type: 'header', text: { type: 'plain_text', text: msg.subject.slice(0, 150) } },
      ...events.slice(0, 20).map((e) => ({
        type: 'section',
        text: { type: 'mrkdwn', text: `*<${msg.link(e)}|${e.cve_id}>* — ${e.title}\n${eventLine(e)}\n_Règle : ${e.rule_name} — ${e.reasons.join(' ; ')}_` },
      })),
    ],
  };
}

export function teamsPayload(events, msg) {
  const card = {
    type: 'AdaptiveCard', version: '1.4', $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
    body: [
      { type: 'TextBlock', size: 'Medium', weight: 'Bolder', wrap: true, text: msg.subject },
      ...events.slice(0, 20).map((e) => ({
        type: 'Container', separator: true,
        items: [
          { type: 'TextBlock', wrap: true, weight: 'Bolder', text: `[${e.cve_id}](${msg.link(e)}) — ${e.title}` },
          { type: 'TextBlock', wrap: true, spacing: 'Small', text: eventLine(e) },
          { type: 'TextBlock', wrap: true, spacing: 'Small', isSubtle: true, text: `Règle : ${e.rule_name} — ${e.reasons.join(' ; ')}` },
        ],
      })),
    ],
  };
  return { type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: card }] };
}

export function webhookPayload(events, msg, kind) {
  return {
    type: { digest: 'cve.digest', reminder: 'cve.reminder' }[kind] ?? 'cve.alert',
    sent_at: new Date().toISOString(),
    summary: msg.subject,
    alerts: events.map((e) => ({ ...e, url: msg.link(e) })),
  };
}
