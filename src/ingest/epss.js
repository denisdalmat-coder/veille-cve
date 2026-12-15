import { tx } from '../db.js';
import { fetchJson, sleep } from './http.js';
import { upsertCve } from './store.js';

export const EPSS_API = 'https://api.first.org/data/v1/epss';
const BATCH = 100;

/**
 * FIRST EPSS (Exploit Prediction Scoring System), publié quotidiennement.
 * Interroge l'API par lots de 100 CVE suivies. Pour un volume important, préférer le fichier
 * CSV quotidien complet (≈ 300 000 lignes, voir https://www.first.org/epss/data_stats).
 */
export async function syncEpss(db) {
  const ids = db.prepare('SELECT cve_id FROM tracking').all().map((r) => r.cve_id).filter((id) => /^CVE-\d{4}-\d+$/.test(id));
  const stats = { requested: ids.length, updated: 0, missing: 0 };
  for (let i = 0; i < ids.length; i += BATCH) {
    const batch = ids.slice(i, i + BATCH);
    const url = `${EPSS_API}?cve=${batch.join(',')}&limit=${BATCH}`;
    const data = await fetchJson(url);
    const rows = data.data ?? [];
    tx(db, () => {
      for (const r of rows) {
        upsertCve(db, { id: r.cve, epss_score: Number(r.epss), epss_percentile: Number(r.percentile), epss_date: r.date });
        stats.updated++;
      }
    });
    stats.missing += batch.length - rows.length;
    if (i + BATCH < ids.length) await sleep(500);
  }
  return stats;
}
