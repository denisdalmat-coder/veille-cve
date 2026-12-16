import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './config.js';
import { getSetting, nowIso, setSetting, tx } from './db.js';
import { refreshPriorities } from './repository.js';
import { evaluateRules } from './alerts/engine.js';
import { ensureTracking, upsertCve } from './ingest/store.js';
import { STATUS_LABEL } from './shared/scoring.js';

const DAY = 86400000;

const SAMPLE = path.join(ROOT, 'data', 'sample-dataset.json');
const sample = () => JSON.parse(fs.readFileSync(SAMPLE, 'utf8'));

/** Règles d'alerte et canaux proposés au départ ; seul le journal local est actif. */
function installDefaults(db, data = sample()) {
  if (db.prepare('SELECT (SELECT COUNT(*) FROM channel) + (SELECT COUNT(*) FROM alert_rule) AS n').get().n) return;
  const channelIds = {};
  const insChannel = db.prepare('INSERT INTO channel(name, type, enabled, config, created_at) VALUES (?,?,?,?,?)');
  for (const ch of data.channels) {
    channelIds[ch.key] = Number(insChannel.run(ch.name, ch.type, ch.enabled ? 1 : 0, JSON.stringify(ch.config ?? {}), nowIso()).lastInsertRowid);
  }
  const insRule = db.prepare('INSERT INTO alert_rule(name, enabled, match, conditions, mode, channel_ids, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)');
  for (const r of data.rules) {
    insRule.run(r.name, 1, r.match, JSON.stringify(r.conditions), r.mode, JSON.stringify(r.channels.map((k) => channelIds[k]).filter(Boolean)), nowIso(), nowIso());
  }
}

/** Premier lancement : règles et canaux proposés, aucune donnée. Renvoie vrai si la base vient d'être préparée. */
export function initDb(db) {
  if (db.prepare("SELECT 1 FROM setting WHERE key = 'demo'").get() || db.prepare('SELECT 1 FROM cve LIMIT 1').get()) return false;
  tx(db, () => { installDefaults(db); setSetting(db, 'demo', false); });
  return true;
}

/** Rien n'est encore renseigné : l'accueil propose par où commencer, et il n'y a aucune faille à chercher. */
export const isBlank = (db) => !getSetting(db, 'demo') && !getSetting(db, 'watch_keywords')?.length
  && !db.prepare('SELECT 1 FROM asset LIMIT 1').get() && !db.prepare('SELECT 1 FROM tracking LIMIT 1').get();

/** Équipements fictifs encore présents : l'analyse SOC les ignore. */
export const fictionalIds = (db) => new Set(getSetting(db, 'demo') ? sample().assets.map((a) => a.id) : []);

/**
 * Retire les équipements fictifs et les failles suivies à cause d'eux ou des mots-clés de la démonstration.
 * Le reste est conservé, ainsi que les failles importées dont l'utilisateur s'est occupé.
 */
export function clearDemo(db) {
  if (!getSetting(db, 'demo')) return;
  const data = sample();
  const fake = new Set(data.assets.map((a) => a.id));
  const sameWords = JSON.stringify(getSetting(db, 'watch_keywords')) === JSON.stringify(data.settings?.watch_keywords ?? []);
  const links = new Map();
  for (const l of db.prepare('SELECT cve_id, asset_id FROM cve_asset').all()) links.set(l.cve_id, [...(links.get(l.cve_id) ?? []), l.asset_id]);
  const gone = db.prepare('SELECT c.id, c.source, t.status, t.assignee FROM cve c JOIN tracking t ON t.cve_id = c.id').all()
    .filter((c) => (links.get(c.id) ?? []).every((a) => fake.has(a)) && (links.has(c.id) || sameWords) && (c.source === 'sample' || (c.status === 'new' && !c.assignee)));
  tx(db, () => {
    for (const a of data.assets) {
      db.prepare('DELETE FROM cve_asset WHERE asset_id = ?').run(a.id);
      db.prepare('DELETE FROM asset WHERE id = ?').run(a.id);
    }
    for (const c of gone) db.prepare('DELETE FROM cve WHERE id = ?').run(c.id);
    if (sameWords) setSetting(db, 'watch_keywords', []);
    db.exec('DELETE FROM ingestion_run'); // la première vraie recherche couvre toute sa période
    setSetting(db, 'demo', false);
  });
}

/**
 * Charge le jeu de démonstration. Les dates de détection/résolution sont exprimées en
 * « jours avant aujourd'hui » pour que la météo et les tendances restent parlantes
 * quel que soit le jour où on l'ouvre.
 */
export async function seedDemo(db, { file = SAMPLE, quiet = false } = {}) {
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const now = Date.now();
  // Heure fixe (10:30 locale) : les dates simulées ne dépendent pas de l'heure du lancement.
  const at = (daysAgo, hour = 10, minute = 30) => {
    const d = new Date(now - daysAgo * DAY);
    d.setHours(hour, minute, 0, 0);
    return Math.min(d.getTime(), now);
  };
  const iso = (t) => new Date(t).toISOString();

  tx(db, () => {
    const insAsset = db.prepare(`INSERT OR REPLACE INTO asset(id, name, vendor, product, version, cpe, perimeter, exposure, criticality, owner)
                                 VALUES (?,?,?,?,?,?,?,?,?,?)`);
    for (const a of data.assets) {
      insAsset.run(a.id, a.name, a.vendor, a.product, a.version ?? null, a.cpe ?? null, a.perimeter, a.exposure, a.criticality, a.owner ?? null);
    }

    const act = db.prepare('INSERT INTO activity(cve_id, kind, author, body, from_status, to_status, created_at) VALUES (?,?,?,?,?,?,?)');
    for (const c of data.cves) {
      const exploitSources = c.exploitSources ?? (c.kev ? ['CISA KEV'] : []);
      upsertCve(db, {
        id: c.id,
        title: c.title,
        description: c.description,
        vendor: c.vendor,
        product: c.product,
        cwe: c.cwe ?? null,
        published_at: c.published,
        modified_at: c.published,
        cvss31_score: c.cvss31?.score ?? null,
        cvss31_vector: c.cvss31?.vector ?? null,
        cvss40_score: c.cvss40?.score ?? null,
        cvss40_vector: c.cvss40?.vector ?? null,
        cvss_source: 'jeu d\'exemple',
        epss_score: c.epss?.[0] ?? null,
        epss_percentile: c.epss?.[1] ?? null,
        epss_date: 'instantané illustratif',
        kev: Boolean(c.kev),
        kev_date_added: c.kev?.added ?? null,
        kev_due_date: c.kev?.due ?? null,
        kev_ransomware: Boolean(c.kev?.ransomware),
        exploited: Boolean(c.kev || c.exploited),
        exploit_sources: exploitSources,
        poc_public: Boolean(c.poc),
        affected: c.affected ?? [],
        remediation: c.remediation ?? null,
        mitigation: c.mitigation ?? null,
        refs: c.refs ?? [],
        source: 'sample',
      });

      const t = c.tracking;
      const detected = at(t.detected, 9, 15);
      ensureTracking(db, c.id, {
        assets: c.assets,
        matchedBy: 'inventaire',
        detectedAt: iso(detected),
        note: `Détectée par le scanner de vulnérabilités sur ${c.assets.length} actif(s) de l'inventaire.`,
      });

      let current = 'new';
      if (t.status !== 'new') {
        // Prise en charge le lendemain de la détection (ou le jour même pour une résolution rapide)
        const startedDays = t.resolved != null ? Math.min(t.detected - 1, t.resolved) : t.detected - 1;
        const started = at(Math.max(startedDays, 0), 11, 0);
        if (['in_progress', 'mitigated', 'fixed'].includes(t.status)) {
          act.run(c.id, 'status', t.assignee ?? 'analyste', `Statut : ${STATUS_LABEL.new} → ${STATUS_LABEL.in_progress}`, 'new', 'in_progress', iso(started));
          current = 'in_progress';
        }
        if (t.status !== 'in_progress') {
          const resolved = at(t.resolved ?? 0, 16, 45);
          act.run(c.id, 'status', t.assignee ?? 'analyste', `Statut : ${STATUS_LABEL[current]} → ${STATUS_LABEL[t.status]}`, current, t.status, iso(resolved));
          db.prepare('UPDATE tracking SET status = ?, status_changed_at = ?, resolved_at = ? WHERE cve_id = ?')
            .run(t.status, iso(resolved), iso(resolved), c.id);
        } else {
          db.prepare('UPDATE tracking SET status = ?, status_changed_at = ? WHERE cve_id = ?').run('in_progress', iso(started), c.id);
        }
      }
      if (t.assignee) db.prepare('UPDATE tracking SET assignee = ? WHERE cve_id = ?').run(t.assignee, c.id);
      for (const n of t.notes ?? []) act.run(c.id, 'note', n.author, n.body, null, null, iso(at(n.d, 14, 20)));
    }

    installDefaults(db, data);
    setSetting(db, 'watch_keywords', data.settings?.watch_keywords ?? []);
    setSetting(db, 'demo', true);
  });

  const items = refreshPriorities(db);
  const log = console.log;
  if (quiet) console.log = () => {};
  try {
    await evaluateRules(db, { items });
  } finally {
    console.log = log;
  }
  // Historique réaliste : les alertes de démonstration sont datées de la détection de la CVE.
  db.exec(`
    UPDATE alert_event SET
      created_at   = (SELECT strftime('%Y-%m-%dT%H:%M:%fZ', detected_at, '+4 minutes') FROM tracking WHERE cve_id = alert_event.cve_id),
      delivered_at = CASE WHEN delivered_at IS NULL THEN NULL
                     ELSE (SELECT strftime('%Y-%m-%dT%H:%M:%fZ', detected_at, '+4 minutes') FROM tracking WHERE cve_id = alert_event.cve_id) END;
    UPDATE activity SET created_at = (SELECT strftime('%Y-%m-%dT%H:%M:%fZ', detected_at, '+4 minutes') FROM tracking WHERE cve_id = activity.cve_id)
    WHERE kind = 'alert';
  `);
  return { cves: data.cves.length, assets: data.assets.length, rules: data.rules.length, channels: data.channels.length };
}
