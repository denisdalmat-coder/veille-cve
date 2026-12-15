import { nowIso } from '../db.js';

const FIELDS = [
  'title', 'description', 'vendor', 'product', 'cwe', 'published_at', 'modified_at',
  'cvss31_score', 'cvss31_vector', 'cvss40_score', 'cvss40_vector', 'cvss_source',
  'epss_score', 'epss_percentile', 'epss_date',
  'kev', 'kev_date_added', 'kev_due_date', 'kev_ransomware', 'exploited', 'exploit_sources', 'poc_public',
  'affected', 'remediation', 'mitigation', 'refs', 'source',
];
const JSON_FIELDS = new Set(['exploit_sources', 'affected', 'refs']);
const BOOL_FIELDS = new Set(['kev', 'kev_ransomware', 'exploited', 'poc_public']);

function encode(k, v) {
  if (JSON_FIELDS.has(k)) return JSON.stringify(v ?? []);
  if (BOOL_FIELDS.has(k)) return v ? 1 : 0;
  return v ?? null;
}

/**
 * Insère ou met à jour la « connaissance » d'une CVE. Seuls les champs fournis (≠ undefined)
 * sont modifiés : l'ingestion n'écrase jamais l'état de suivi (table tracking).
 * @returns {boolean} true si la CVE vient d'être créée
 */
export function upsertCve(db, data) {
  const now = nowIso();
  const exists = db.prepare('SELECT 1 FROM cve WHERE id = ?').get(data.id);
  const keys = FIELDS.filter((k) => data[k] !== undefined);
  if (exists) {
    if (!keys.length) return false;
    db.prepare(`UPDATE cve SET ${keys.map((k) => `${k} = ?`).join(', ')}, updated_at = ? WHERE id = ?`)
      .run(...keys.map((k) => encode(k, data[k])), now, data.id);
    return false;
  }
  const row = { ...data, title: data.title || data.id };
  const insertKeys = FIELDS.filter((k) => row[k] !== undefined);
  const cols = ['id', ...insertKeys, 'ingested_at', 'updated_at'];
  db.prepare(`INSERT INTO cve(${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`)
    .run(row.id, ...insertKeys.map((k) => encode(k, row[k])), now, now);
  return true;
}

/** Crée l'entrée de suivi (statut Nouveau) si absente, et rattache les actifs concernés. */
export function ensureTracking(db, cveId, { assets = [], matchedBy = 'manual', detectedAt = nowIso(), note } = {}) {
  const created = db.prepare('INSERT OR IGNORE INTO tracking(cve_id, status, detected_at) VALUES (?, ?, ?)')
    .run(cveId, 'new', detectedAt).changes > 0;
  linkAssets(db, cveId, assets, matchedBy);
  if (created && note) {
    db.prepare('INSERT INTO activity(cve_id, kind, author, body, created_at) VALUES (?,?,?,?,?)')
      .run(cveId, 'ingest', 'ingestion', note, detectedAt);
  }
  return created;
}

/** Rattache des actifs à une CVE ; renvoie ceux qui ne l'étaient pas encore. */
export function linkAssets(db, cveId, assets, matchedBy = 'manual') {
  const link = db.prepare('INSERT OR IGNORE INTO cve_asset(cve_id, asset_id, matched_by) VALUES (?, ?, ?)');
  return assets.filter((a) => link.run(cveId, typeof a === 'string' ? a : a.id, matchedBy).changes > 0);
}

export const trackedIds =(db) => new Set(db.prepare('SELECT cve_id FROM tracking').all().map((r) => r.cve_id));
