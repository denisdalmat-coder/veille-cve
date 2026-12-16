import { getSetting, nowIso, parseJson, tx } from './db.js';
import {
  CRITICALITY, EXPOSURES, STATUS_LABEL, computePriority, computeSsvc, contextFromAssets,
} from './shared/scoring.js';
import {
  HttpError, RESOLVED, STATUS_KEYS, buildDashboard, buildMeta, clean, enrichRow, parseAssetsCsv, publicItem,
} from './shared/model.js';
import { assetMatchesName } from './shared/matcher.js';

// Fonctions pures réexportées (API historique du module, utilisée par les tests)
export { HttpError, applyFilters, parseFilters, publicItem, sortItems, toCsv } from './shared/model.js';

/* ------------------------------------------------------------------ */
/* Chargement et enrichissement (score de priorité, SSVC, SLA)          */
/* ------------------------------------------------------------------ */

export function loadAssets(db) {
  return db.prepare('SELECT * FROM asset ORDER BY perimeter, name').all();
}

export function loadEnriched(db, now = Date.now()) {
  const assets = new Map(loadAssets(db).map((a) => [a.id, a]));
  const links = new Map();
  for (const l of db.prepare('SELECT cve_id, asset_id FROM cve_asset').all()) {
    if (!links.has(l.cve_id)) links.set(l.cve_id, []);
    const a = assets.get(l.asset_id);
    if (a) links.get(l.cve_id).push(a);
  }
  const sla = getSetting(db, 'sla_days');
  const rows = db.prepare(`
    SELECT c.*, t.status, t.assignee, t.detected_at, t.resolved_at, t.status_changed_at,
           t.exposure_override, t.criticality_override
    FROM cve c JOIN tracking t ON t.cve_id = c.id`).all();
  return rows.map((r) => enrichRow(r, links.get(r.id) ?? [], sla, now));
}

/** Persiste le score calculé (utile pour les consommateurs SQL : SIEM, BI, exports). */
export function refreshPriorities(db) {
  const items = loadEnriched(db);
  const upd = db.prepare('UPDATE tracking SET priority_score = ?, priority_tier = ? WHERE cve_id = ?');
  tx(db, () => { for (const i of items) upd.run(i.priority, i.tier, i.id); });
  return items;
}

export function dashboard(db, items, now = Date.now(), perimeterItems = items) {
  return buildDashboard(items, loadAssets(db), now, perimeterItems);
}

/* ------------------------------------------------------------------ */
/* Détail, suivi, notes                                                 */
/* ------------------------------------------------------------------ */

export function cveDetail(db, id) {
  const items = loadEnriched(db);
  const item = items.find((i) => i.id === id);
  if (!item) return null;
  const r = item._raw;
  const assetRows = db.prepare(`
    SELECT a.*, ca.matched_by FROM cve_asset ca JOIN asset a ON a.id = ca.asset_id
    WHERE ca.cve_id = ? ORDER BY a.criticality DESC, a.name`).all(id);
  const ctx = contextFromAssets(assetRows, { exposure: r.exposure_override, criticality: r.criticality_override });
  return {
    ...publicItem(item),
    description: r.description,
    cvss31_vector: r.cvss31_vector,
    cvss40_vector: r.cvss40_vector,
    cvss_source: r.cvss_source,
    epss_date: r.epss_date,
    kev_date_added: r.kev_date_added,
    kev_due_date: r.kev_due_date,
    exploit_sources: parseJson(r.exploit_sources, []),
    affected: parseJson(r.affected, []),
    remediation: r.remediation,
    mitigation: r.mitigation,
    references: parseJson(r.refs, []),
    source: r.source,
    modified_at: r.modified_at,
    status_changed_at: r.status_changed_at,
    exposure_override: r.exposure_override,
    criticality_override: r.criticality_override,
    breakdown: computePriority(r, ctx),
    ssvc_detail: computeSsvc(r, ctx),
    assets: assetRows.map((a) => ({ ...a, exposure_label: EXPOSURES[a.exposure]?.label, criticality_label: CRITICALITY[a.criticality]?.label })),
    activity: db.prepare('SELECT * FROM activity WHERE cve_id = ? ORDER BY created_at DESC, id DESC').all(id),
    alerts: db.prepare(`
      SELECT e.id, e.tier, e.priority, e.reasons, e.mode, e.status, e.created_at, e.delivered_at, r.name AS rule_name
      FROM alert_event e JOIN alert_rule r ON r.id = e.rule_id WHERE e.cve_id = ? ORDER BY e.created_at DESC`).all(id)
      .map((e) => ({ ...e, reasons: parseJson(e.reasons, []) })),
  };
}

function applyTracking(db, id, body, author, now) {
  const cur = db.prepare('SELECT * FROM tracking WHERE cve_id = ?').get(id);
  if (!cur) throw new HttpError(404, `CVE inconnue : ${id}`);
  if (body.status !== undefined && body.status !== cur.status) {
    if (!STATUS_KEYS.has(body.status)) throw new HttpError(400, 'Statut invalide');
    const resolvedAt = RESOLVED.has(body.status) ? (RESOLVED.has(cur.status) ? cur.resolved_at : now) : null;
    db.prepare('UPDATE tracking SET status = ?, status_changed_at = ?, resolved_at = ? WHERE cve_id = ?')
      .run(body.status, now, resolvedAt, id);
    db.prepare('INSERT INTO activity(cve_id, kind, author, body, from_status, to_status, created_at) VALUES (?,?,?,?,?,?,?)')
      .run(id, 'status', author, `Statut : ${STATUS_LABEL[cur.status]} → ${STATUS_LABEL[body.status]}`, cur.status, body.status, now);
  }
  if (body.assignee !== undefined) {
    const assignee = clean(body.assignee, 80) || null;
    if (assignee !== cur.assignee) {
      db.prepare('UPDATE tracking SET assignee = ? WHERE cve_id = ?').run(assignee, id);
      db.prepare('INSERT INTO activity(cve_id, kind, author, body, created_at) VALUES (?,?,?,?,?)')
        .run(id, 'assign', author, assignee ? `Assignée à ${assignee}` : 'Assignation retirée', now);
    }
  }
  if (body.exposure_override !== undefined) {
    const v = body.exposure_override || null;
    if (v && !EXPOSURES[v]) throw new HttpError(400, 'Exposition invalide');
    db.prepare('UPDATE tracking SET exposure_override = ? WHERE cve_id = ?').run(v, id);
  }
  if (body.criticality_override !== undefined) {
    const v = body.criticality_override ? Number(body.criticality_override) : null;
    if (v && !CRITICALITY[v]) throw new HttpError(400, 'Criticité invalide');
    db.prepare('UPDATE tracking SET criticality_override = ? WHERE cve_id = ?').run(v, id);
  }
  if (body.note) addNote(db, id, { author, body: body.note }, false);
}

export function updateTracking(db, id, body) {
  const author = clean(body.author, 80) || 'analyste';
  tx(db, () => applyTracking(db, id, body, author, nowIso()));
}

/** Traitement groupé : statut, assignation et/ou note appliqués à plusieurs CVE en une transaction. */
export function bulkUpdate(db, body) {
  const ids = Array.isArray(body.ids) ? [...new Set(body.ids.map(String))].slice(0, 500) : [];
  if (!ids.length) throw new HttpError(400, 'Aucune CVE sélectionnée');
  const patch = {};
  if (body.status) patch.status = body.status;
  if (body.assignee !== undefined && body.assignee !== null) patch.assignee = body.assignee;
  if (body.note) patch.note = body.note;
  if (!Object.keys(patch).length) throw new HttpError(400, 'Rien à appliquer');
  const author = clean(body.author, 80) || 'analyste';
  const now = nowIso();
  tx(db, () => { for (const id of ids) applyTracking(db, id, patch, author, now); });
  return { updated: ids.length };
}

export function addNote(db, id, { author, body }, check = true) {
  if (check && !db.prepare('SELECT 1 FROM tracking WHERE cve_id = ?').get(id)) throw new HttpError(404, 'CVE inconnue');
  const text = clean(body, 4000);
  if (!text) throw new HttpError(400, 'Note vide');
  db.prepare('INSERT INTO activity(cve_id, kind, author, body, created_at) VALUES (?,?,?,?,?)')
    .run(id, 'note', clean(author, 80) || 'analyste', text, nowIso());
}

/* ------------------------------------------------------------------ */
/* Inventaire                                                           */
/* ------------------------------------------------------------------ */

/**
 * Importe un inventaire CSV. mode « merge » : ajoute / met à jour par identifiant ;
 * « replace » : supprime les actifs absents du fichier (et leurs rattachements).
 * Les CVE déjà suivies sont rapprochées par nom éditeur/produit ; les nouvelles CVE le seront
 * à la prochaine synchronisation (CPE).
 */
export function importAssets(db, { csv, mode = 'merge' } = {}) {
  const { assets, errors } = parseAssetsCsv(csv);
  if (!assets.length) throw new HttpError(400, errors[0] ?? 'Aucun actif valide');
  const removed = mode === 'replace' ? loadAssets(db).filter((a) => !assets.some((x) => x.id === a.id)).map((a) => a.id) : [];
  return { imported: assets.length, removed: removed.length, linked: storeAssets(db, assets, removed), errors };
}

/** Écrit des équipements, en supprime d'autres, et rattache les nouveaux aux CVE déjà suivies (par nom). */
export function storeAssets(db, assets, removed = []) {
  const ins = db.prepare(`INSERT INTO asset(id, name, vendor, product, version, cpe, perimeter, exposure, criticality, owner)
    VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, vendor=excluded.vendor, product=excluded.product,
    version=excluded.version, cpe=excluded.cpe, perimeter=excluded.perimeter, exposure=excluded.exposure, criticality=excluded.criticality, owner=excluded.owner`);
  let linked = 0;
  tx(db, () => {
    for (const id of removed) {
      db.prepare('DELETE FROM cve_asset WHERE asset_id = ?').run(id);
      db.prepare('DELETE FROM asset WHERE id = ?').run(id);
    }
    for (const a of assets) ins.run(a.id, a.name, a.vendor, a.product, a.version, a.cpe, a.perimeter, a.exposure, a.criticality, a.owner);
    const link = db.prepare(`INSERT OR IGNORE INTO cve_asset(cve_id, asset_id, matched_by) VALUES (?, ?, 'import-inventaire')`);
    for (const c of db.prepare('SELECT c.id, c.vendor, c.product FROM cve c JOIN tracking t ON t.cve_id = c.id').all()) {
      for (const a of assets) if (assetMatchesName(a, c.vendor, c.product)) linked += link.run(c.id, a.id).changes;
    }
  });
  return linked;
}

/* ------------------------------------------------------------------ */
/* Métadonnées pour les filtres                                         */
/* ------------------------------------------------------------------ */

export function meta(db) {
  return buildMeta(loadEnriched(db), loadAssets(db), {
    mode: 'server',
    sla_days: getSetting(db, 'sla_days'),
    demo: getSetting(db, 'demo'),
    sources: db.prepare(`SELECT source, MAX(finished_at) AS last_success FROM ingestion_run WHERE status = 'success' GROUP BY source`).all(),
  });
}
