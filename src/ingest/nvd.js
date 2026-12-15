import { config } from '../config.js';
import { getSetting, nowIso, tx } from '../db.js';
import { loadAssets } from '../repository.js';
import { fetchJson, sleep } from './http.js';
import { assetMatchesCpe, matchesKeywords } from './matcher.js';
import { ensureTracking, linkAssets, trackedIds, upsertCve } from './store.js';
import { NVD_API, NVD_MAX_WINDOW_DAYS as MAX_WINDOW_DAYS, nvdDate, parseNvdVulnerability, refreshableFields } from '../shared/nvd-parse.js';

export { NVD_API, displayVendor, vendorFromCna, parseNvdVulnerability } from '../shared/nvd-parse.js';
const PAGE = 2000;
/**
 * NVD API 2.0 — synchronisation incrémentale par date de dernière modification.
 * Sans clé : 5 requêtes / 30 s (pause 6,5 s) ; avec NVD_API_KEY : 50 / 30 s.
 */
export async function syncNvd(db, { since } = {}) {
  const end = new Date();
  const lastOk = db.prepare(`SELECT MAX(started_at) AS t FROM ingestion_run WHERE source = 'nvd' AND status = 'success'`).get()?.t;
  let start = since ? new Date(since) : lastOk ? new Date(lastOk) : new Date(end.getTime() - config.nvdLookbackDays * 86400000);
  const minStart = new Date(end.getTime() - MAX_WINDOW_DAYS * 86400000);
  if (start < minStart) start = minStart;

  const headers = config.nvdApiKey ? { apiKey: config.nvdApiKey } : {};
  const pause = config.nvdApiKey ? 700 : 6500;
  const assets = loadAssets(db).filter((a) => a.cpe);
  const keywords = getSetting(db, 'watch_keywords') ?? [];
  const tracked = trackedIds(db);
  const stats = { window_start: start.toISOString(), window_end: end.toISOString(), scanned: 0, updated: 0, imported: 0, linked: 0, pages: 0 };
  const currentRow = db.prepare('SELECT source, vendor, product, cwe, affected FROM cve WHERE id = ?');
  const logActivity = db.prepare('INSERT INTO activity(cve_id, kind, author, body, created_at) VALUES (?,?,?,?,?)');

  for (let startIndex = 0; ; startIndex += PAGE) {
    const qs = new URLSearchParams({
      lastModStartDate: nvdDate(start), lastModEndDate: nvdDate(end), resultsPerPage: String(PAGE), startIndex: String(startIndex),
    });
    const data = await fetchJson(`${NVD_API}?${qs}`, { headers });
    stats.pages++;
    const vulns = data.vulnerabilities ?? [];
    tx(db, () => {
      for (const v of vulns) {
        stats.scanned++;
        const { record, cpeMatches, rejected } = parseNvdVulnerability(v);
        if (rejected) continue;
        if (tracked.has(record.id)) {
          const cur = currentRow.get(record.id);
          if (cur?.source === 'nvd') {
            upsertCve(db, record); // fiche issue du NVD : rafraîchie intégralement
          } else {
            // Fiche rédigée localement ou issue de KEV : on rafraîchit scores et exploitation,
            // et on ne complète que les champs encore vides (titre, remédiation, liens conservés)
            const patch = refreshableFields(record);
            for (const k of ['vendor', 'product', 'cwe']) if (!cur?.[k] && record[k]) patch[k] = record[k];
            if ((!cur?.affected || cur.affected === '[]') && record.affected.length) patch.affected = record.affected;
            upsertCve(db, patch);
          }
          // Analyse NVD arrivée après coup (ajout des CPE) : rattachement aux actifs concernés
          const linked = linkAssets(db, record.id, assets.filter((a) => assetMatchesCpe(a, cpeMatches)), 'cpe');
          if (linked.length) {
            logActivity.run(record.id, 'ingest', 'ingestion',
              `Rattachée par rapprochement CPE (analyse NVD) : ${linked.map((a) => `${a.name} ${a.version ?? ''}`.trim()).join(', ')}.`, nowIso());
            stats.linked++;
          }
          stats.updated++;
          continue;
        }
        const matched = assets.filter((a) => assetMatchesCpe(a, cpeMatches));
        const kw = matched.length ? null : matchesKeywords(`${record.title} ${record.description}`, keywords);
        if (!matched.length && !kw) continue;
        upsertCve(db, record);
        ensureTracking(db, record.id, {
          assets: matched,
          matchedBy: 'cpe',
          note: matched.length
            ? `Détectée par rapprochement CPE (NVD) : ${matched.map((a) => `${a.name} ${a.version ?? ''}`.trim()).join(', ')}.`
            : `Détectée par mot-clé surveillé « ${kw} » (NVD).`,
        });
        tracked.add(record.id);
        stats.imported++;
      }
    });
    if (startIndex + PAGE >= (data.totalResults ?? 0)) break;
    await sleep(pause);
  }
  return stats;
}

/** Enrichit une liste de CVE (ex. importées depuis KEV) avec leur fiche NVD complète. */
export async function enrichFromNvd(db, ids, { max = 20 } = {}) {
  const headers = config.nvdApiKey ? { apiKey: config.nvdApiKey } : {};
  const pause = config.nvdApiKey ? 700 : 6500;
  let done = 0;
  for (const id of ids.slice(0, max)) {
    const data = await fetchJson(`${NVD_API}?cveId=${encodeURIComponent(id)}`, { headers });
    const v = data.vulnerabilities?.[0];
    if (v) {
      const { record } = parseNvdVulnerability(v);
      const { title, remediation, ...rest } = record; // garder le titre et l'action requise issus de KEV
      upsertCve(db, rest);
      done++;
    }
    await sleep(pause);
  }
  return done;
}
