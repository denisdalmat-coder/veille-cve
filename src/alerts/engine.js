import { getSetting, nowIso, parseJson, setSetting } from '../db.js';
import { loadEnriched } from '../repository.js';
import { TIER_RANK } from '../shared/scoring.js';
import {
  HttpError, TEST_EVENT, eventPayload, matchRule, normalizeChannel, publicChannel, statusOf, validateRule,
} from '../shared/model.js';
import { deliver } from './channels.js';

/**
 * Moteur d'alertes.
 * Une règle = conditions combinées en « any » (OU) ou « all » (ET), un mode (temps réel / digest)
 * et une liste de canaux. Déduplication : une alerte par (règle, CVE, niveau) ; une nouvelle
 * alerte n'est émise que si le niveau de priorité de la CVE s'aggrave (escalade).
 *
 * Conditions supportées (voir src/shared/model.js) :
 *  min_cvss, min_epss (0-1), min_priority, tiers[], ssvc[], exploited, kev, ransomware,
 *  exposure[], keywords[], vendors[], perimeters[], statuses[] (par défaut : statuts ouverts)
 */
export { matchRule, publicChannel };

/* ------------------------------------------------------------------ */
/* Persistance des règles et canaux                                      */
/* ------------------------------------------------------------------ */

const ruleFromRow = (r) => ({ ...r, enabled: Boolean(r.enabled), conditions: parseJson(r.conditions, {}), channel_ids: parseJson(r.channel_ids, []) });
const channelFromRow = (c) => ({ ...c, enabled: Boolean(c.enabled), config: parseJson(c.config, {}) });

export const listRules = (db) => db.prepare('SELECT * FROM alert_rule ORDER BY id').all().map(ruleFromRow);
export const listChannels = (db) => db.prepare('SELECT * FROM channel ORDER BY id').all().map(channelFromRow);

export function saveRule(db, body, id = null) {
  const r = validateRule(body);
  const now = nowIso();
  if (id) {
    const res = db.prepare('UPDATE alert_rule SET name=?, enabled=?, match=?, conditions=?, mode=?, channel_ids=?, updated_at=? WHERE id=?')
      .run(r.name, r.enabled ? 1 : 0, r.match, JSON.stringify(r.conditions), r.mode, JSON.stringify(r.channel_ids), now, id);
    if (!res.changes) throw new HttpError(404, 'Règle inconnue');
    return Number(id);
  }
  return Number(db.prepare('INSERT INTO alert_rule(name, enabled, match, conditions, mode, channel_ids, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(r.name, r.enabled ? 1 : 0, r.match, JSON.stringify(r.conditions), r.mode, JSON.stringify(r.channel_ids), now, now).lastInsertRowid);
}

export function saveChannel(db, body, id = null) {
  const prev = id ? db.prepare('SELECT config FROM channel WHERE id = ?').get(id) : null;
  if (id && !prev) throw new HttpError(404, 'Canal inconnu');
  const ch = normalizeChannel(body, parseJson(prev?.config, {}));
  if (id) {
    db.prepare('UPDATE channel SET name=?, type=?, enabled=?, config=? WHERE id=?').run(ch.name, ch.type, ch.enabled ? 1 : 0, JSON.stringify(ch.config), id);
    return Number(id);
  }
  return Number(db.prepare('INSERT INTO channel(name, type, enabled, config, created_at) VALUES (?,?,?,?,?)')
    .run(ch.name, ch.type, ch.enabled ? 1 : 0, JSON.stringify(ch.config), nowIso()).lastInsertRowid);
}

/* ------------------------------------------------------------------ */
/* Évaluation et diffusion                                               */
/* ------------------------------------------------------------------ */

async function dispatch(channels, ids, events, kind) {
  const results = [];
  for (const id of ids) {
    const ch = channels.get(id);
    if (ch) results.push(await deliver(ch, events, kind));
  }
  return results;
}

/**
 * Évalue toutes les règles actives sur les CVE suivies et émet les nouvelles alertes.
 * @returns {Promise<{created:number, realtime:number, digest:number}>}
 */
export async function evaluateRules(db, { items = loadEnriched(db) } = {}) {
  const rules = listRules(db).filter((r) => r.enabled);
  const channels = new Map(listChannels(db).map((c) => [c.id, c]));
  const prevTier = db.prepare('SELECT tier FROM alert_event WHERE rule_id = ? AND cve_id = ?');
  const insert = db.prepare(`INSERT OR IGNORE INTO alert_event(rule_id, cve_id, tier, priority, reasons, mode, status, delivery, created_at)
                             VALUES (?,?,?,?,?,?,?,?,?)`);
  const logActivity = db.prepare('INSERT INTO activity(cve_id, kind, author, body, created_at) VALUES (?,?,?,?,?)');
  const updateDelivery = db.prepare('UPDATE alert_event SET status = ?, delivery = ?, delivered_at = ? WHERE id = ?');
  const stats = { created: 0, realtime: 0, digest: 0 };

  for (const rule of rules) {
    const batch = [];
    for (const item of items) {
      const { matched, reasons } = matchRule(rule, item);
      if (!matched) continue;
      const previous = prevTier.all(rule.id, item.id).map((r) => TIER_RANK[r.tier] ?? 0);
      if (previous.length && Math.max(...previous) >= TIER_RANK[item.tier]) continue; // déjà alerté à ce niveau ou plus
      const now = nowIso();
      const status = rule.mode === 'digest' ? 'pending_digest' : 'failed';
      const res = insert.run(rule.id, item.id, item.tier, item.priority, JSON.stringify(reasons), rule.mode, status, '[]', now);
      if (!res.changes) continue;
      const escalation = previous.length ? ' (escalade)' : '';
      logActivity.run(item.id, 'alert', 'moteur d\'alertes',
        `Alerte « ${rule.name} »${escalation} — ${rule.mode === 'digest' ? 'ajoutée au digest' : 'temps réel'} : ${reasons.join(' ; ')}`, now);
      stats.created++;
      batch.push({ id: Number(res.lastInsertRowid), payload: eventPayload(item, rule, reasons) });
    }
    if (!batch.length) continue;
    if (rule.mode === 'digest') { stats.digest += batch.length; continue; }
    stats.realtime += batch.length;
    // Temps réel : une notification par CVE, regroupées au-delà de 3 pour éviter l'inondation.
    const groups = batch.length > 3 ? [batch] : batch.map((b) => [b]);
    for (const g of groups) {
      const results = await dispatch(channels, rule.channel_ids, g.map((b) => b.payload), 'realtime');
      const st = statusOf(results);
      for (const b of g) updateDelivery.run(st, JSON.stringify(results), nowIso(), b.id);
    }
  }
  return stats;
}

/** Diffusion directe, sans règle : utilisée par la surveillance SOC. */
export const sendTo = (db, ids, events, kind = 'realtime') => dispatch(new Map(listChannels(db).map((c) => [c.id, c])), ids, events, kind);

/** Envoie le digest : toutes les alertes en attente, regroupées par canal. */
export async function sendDigest(db) {
  const pending = db.prepare(`
    SELECT e.*, r.name AS rule_name, r.channel_ids FROM alert_event e JOIN alert_rule r ON r.id = e.rule_id
    WHERE e.status = 'pending_digest' ORDER BY e.priority DESC`).all();
  const channels = new Map(listChannels(db).map((c) => [c.id, c]));
  const items = new Map(loadEnriched(db).map((i) => [i.id, i]));
  const perChannel = new Map();
  for (const e of pending) {
    const item = items.get(e.cve_id);
    if (!item) continue;
    const payload = eventPayload(item, { id: e.rule_id, name: e.rule_name }, parseJson(e.reasons, []));
    for (const cid of parseJson(e.channel_ids, [])) {
      if (!perChannel.has(cid)) perChannel.set(cid, { events: [], ids: new Set() });
      const pc = perChannel.get(cid);
      if (!pc.ids.has(e.cve_id)) pc.events.push(payload); // une CVE n'apparaît qu'une fois par digest
      pc.ids.add(e.cve_id);
    }
  }
  const resultsByChannel = new Map();
  for (const [cid, pc] of perChannel) {
    const ch = channels.get(cid);
    if (ch) resultsByChannel.set(cid, await deliver(ch, pc.events, 'digest'));
  }
  const upd = db.prepare('UPDATE alert_event SET status = ?, delivery = ?, delivered_at = ? WHERE id = ?');
  for (const e of pending) {
    const results = parseJson(e.channel_ids, []).map((cid) => resultsByChannel.get(cid)).filter(Boolean);
    upd.run(statusOf(results), JSON.stringify(results), nowIso(), e.id);
  }
  setSetting(db, 'last_digest_date', new Date().toISOString().slice(0, 10));
  return { alerts: pending.length, channels: resultsByChannel.size, results: [...resultsByChannel.values()] };
}

/** À appeler chaque minute : déclenche le digest une fois par jour à l'heure configurée. */
export async function digestTick(db, hour) {
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  if (now.getHours() !== hour || getSetting(db, 'last_digest_date') === today) return null;
  return sendDigest(db);
}

export async function testChannel(db, id) {
  const ch = listChannels(db).find((c) => c.id === Number(id));
  if (!ch) throw new HttpError(404, 'Canal inconnu');
  return deliver({ ...ch, enabled: true }, [TEST_EVENT], 'realtime');
}

export function listAlertEvents(db, limit = 200) {
  return db.prepare(`
    SELECT e.*, r.name AS rule_name, c.title AS cve_title FROM alert_event e
    JOIN alert_rule r ON r.id = e.rule_id JOIN cve c ON c.id = e.cve_id
    ORDER BY e.created_at DESC, e.id DESC LIMIT ?`).all(limit)
    .map((e) => ({ ...e, reasons: parseJson(e.reasons, []), delivery: parseJson(e.delivery, []) }));
}
