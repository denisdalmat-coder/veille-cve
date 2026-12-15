import { nowIso } from '../db.js';
import { refreshPriorities } from '../repository.js';
import { evaluateRules } from '../alerts/engine.js';
import { syncKev } from './kev.js';
import { syncEpss } from './epss.js';
import { enrichFromNvd, syncNvd } from './nvd.js';

export const SOURCES = {
  kev: { label: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', frequency: 'Quotidienne (jours ouvrés)' },
  nvd: { label: 'NVD API 2.0', url: 'https://nvd.nist.gov/developers/vulnerabilities', frequency: 'Toutes les 2 h (incrémental)' },
  epss: { label: 'FIRST EPSS', url: 'https://www.first.org/epss/', frequency: 'Quotidienne' },
};

let running = null;
export const syncState = () => ({ running: Boolean(running), started_at: running?.started_at ?? null, sources: running?.sources ?? [] });

async function runSource(db, source, fn) {
  const id = db.prepare('INSERT INTO ingestion_run(source, started_at, status) VALUES (?,?,?)').run(source, nowIso(), 'running').lastInsertRowid;
  try {
    const stats = await fn();
    db.prepare('UPDATE ingestion_run SET status = ?, finished_at = ?, stats = ? WHERE id = ?').run('success', nowIso(), JSON.stringify(stats), id);
    return { source, status: 'success', stats };
  } catch (err) {
    db.prepare('UPDATE ingestion_run SET status = ?, finished_at = ?, error = ? WHERE id = ?').run('error', nowIso(), String(err.message ?? err).slice(0, 500), id);
    return { source, status: 'error', error: String(err.message ?? err) };
  }
}

/**
 * Pipeline : KEV (exploitation) -> NVD (nouvelles CVE + scores) -> EPSS (probabilité)
 *            -> recalcul des priorités -> évaluation des règles d'alerte.
 */
export async function runSync(db, sources = ['kev', 'nvd', 'epss'], log = console.log) {
  if (running) throw new Error('Une synchronisation est déjà en cours');
  running = { started_at: nowIso(), sources };
  const results = [];
  try {
    if (sources.includes('kev')) {
      log('[sync] CISA KEV…');
      const before = new Set(db.prepare(`SELECT id FROM cve WHERE source = 'kev'`).all().map((r) => r.id));
      const r = await runSource(db, 'kev', () => syncKev(db));
      results.push(r);
      const fresh = db.prepare(`SELECT id FROM cve WHERE source = 'kev'`).all().map((x) => x.id).filter((id) => !before.has(id));
      if (fresh.length && sources.includes('nvd')) {
        log(`[sync] enrichissement NVD de ${fresh.length} CVE importée(s) depuis KEV…`);
        await enrichFromNvd(db, fresh).catch((e) => log(`[sync] enrichissement NVD : ${e.message}`));
      }
    }
    if (sources.includes('nvd')) {
      log('[sync] NVD (incrémental)…');
      results.push(await runSource(db, 'nvd', () => syncNvd(db)));
    }
    if (sources.includes('epss')) {
      log('[sync] FIRST EPSS…');
      results.push(await runSource(db, 'epss', () => syncEpss(db)));
    }
    const items = refreshPriorities(db);
    const alerts = await evaluateRules(db, { items });
    log(`[sync] terminé : ${JSON.stringify(results.map(({ source, status, stats, error }) => ({ source, status, ...(stats ?? {}), ...(error ? { error } : {}) })))} · alertes ${JSON.stringify(alerts)}`);
    return { results, alerts };
  } finally {
    running = null;
  }
}
