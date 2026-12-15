import { getSetting, parseJson, tx } from '../db.js';
import { loadAssets } from '../repository.js';
import { fetchJson } from './http.js';
import { assetMatchesName, matchesKeywords } from './matcher.js';
import { ensureTracking, trackedIds, upsertCve } from './store.js';
import { kevRecord } from '../shared/nvd-parse.js';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const IMPORT_DAYS = Number(process.env.KEV_IMPORT_DAYS ?? 30);

/**
 * CISA Known Exploited Vulnerabilities (mis à jour les jours ouvrés, ~1 500 entrées).
 *  1. Marque « exploitée » les CVE déjà suivies présentes dans le catalogue.
 *  2. Importe les entrées récentes (KEV_IMPORT_DAYS) qui correspondent à l'inventaire
 *     (éditeur/produit) ou aux mots-clés surveillés : ce sont les urgences à vérifier.
 */
export async function syncKev(db) {
  const data = await fetchJson(KEV_URL);
  const entries = data.vulnerabilities ?? [];
  const tracked = trackedIds(db);
  const assets = loadAssets(db);
  const keywords = getSetting(db, 'watch_keywords') ?? [];
  const since = new Date(Date.now() - IMPORT_DAYS * 86400000).toISOString().slice(0, 10);
  const stats = { catalog: entries.length, updated: 0, imported: 0, catalog_version: data.catalogVersion };

  tx(db, () => {
    for (const v of entries) {
      const ransomware = v.knownRansomwareCampaignUse === 'Known';
      const kevFields = {
        id: v.cveID, kev: true, exploited: true, kev_date_added: v.dateAdded, kev_due_date: v.dueDate, kev_ransomware: ransomware,
      };
      if (tracked.has(v.cveID)) {
        const row = db.prepare('SELECT exploit_sources FROM cve WHERE id = ?').get(v.cveID);
        const sources = new Set(parseJson(row?.exploit_sources, []));
        sources.add('CISA KEV');
        upsertCve(db, { ...kevFields, exploit_sources: [...sources] });
        stats.updated++;
        continue;
      }
      if (v.dateAdded < since) continue;
      const matched = assets.filter((a) => assetMatchesName(a, v.vendorProject, v.product));
      const kw = matchesKeywords(`${v.vendorProject} ${v.product} ${v.vulnerabilityName} ${v.shortDescription}`, keywords);
      if (!matched.length && !kw) continue;
      upsertCve(db, kevRecord(v));
      ensureTracking(db, v.cveID, {
        assets: matched,
        matchedBy: 'kev-produit',
        note: matched.length
          ? `Importée depuis CISA KEV : produit ${v.vendorProject} ${v.product} présent dans l'inventaire (version à confirmer).`
          : `Importée depuis CISA KEV : mot-clé surveillé « ${kw} ».`,
      });
      stats.imported++;
    }
  });
  return stats;
}
