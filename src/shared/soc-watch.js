/**
 * Surveillance de l'analyse SOC : résumé pour l'accueil et notification des nouvelles alertes.
 * Module commun au serveur et au navigateur ; chaque mode fournit sa lecture, son écriture et ses canaux.
 *
 * « Nouvelle » = absente du dernier passage, ou passée à une priorité plus haute. Ce qui est déjà affiché
 * quand l'infrastructure est décrite ou modifiée n'est pas notifié : la personne vient de le voir.
 *
 * Rappel : au plus un message par jour. Chaque retard ou fin d'acceptation y figure une fois, puis une fois par semaine.
 */
import { analyze, assetText } from './soc.js';
import { HttpError, statusOf } from './model.js';
import { acceptText, addDays, daysBetween, followText, localDay } from './soc-follow.js';

const RANK = { P3: 1, P2: 2, P1: 3 };
const TIER = { P1: 'critical', P2: 'high', P3: 'medium' };
const rank = (p) => RANK[p] ?? 0;
const MAX_SEEN = 3000;
const MAX_LOG = 20;
const REPEAT = 7; // jours avant de rappeler la même chose
const AHEAD = 7; // jours avant la fin d'une acceptation

/** N'accepte que des valeurs connues : le contenu peut venir d'une sauvegarde importée. `seen` vaut null avant le premier passage. */
export function cleanWatch(raw) {
  const w = raw && typeof raw === 'object' ? raw : {};
  const isId = (id) => /^CVE-\d{4}-\d{4,}$/.test(id);
  const isDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d ?? '');
  return {
    enabled: w.enabled === true,
    remind: w.remind === true,
    reminded_on: isDate(w.reminded_on) ? w.reminded_on : '',
    reminded: Object.fromEntries(Object.entries(w.reminded && typeof w.reminded === 'object' ? w.reminded : {}).filter(([k, d]) => /^[a-z]+:CVE-\d{4}-\d{4,}:[\d-]*$/.test(k) && isDate(d)).slice(-MAX_SEEN)),
    level: w.level === 'P2' ? 'P2' : 'P1',
    channel_ids: [...new Set((Array.isArray(w.channel_ids) ? w.channel_ids : []).map(Number).filter((n) => Number.isInteger(n) && n > 0))],
    seen: w.seen && typeof w.seen === 'object' ? Object.fromEntries(Object.entries(w.seen).filter(([id, p]) => isId(id) && RANK[p]).slice(-MAX_SEEN)) : null,
    log: (Array.isArray(w.log) ? w.log : []).slice(0, MAX_LOG)
      .map((e) => ({ kind: e?.kind === 'reminder' ? 'reminder' : 'alert', at: String(e?.at ?? ''), ids: (Array.isArray(e?.ids) ? e.ids : []).filter(isId), status: String(e?.status ?? ''), channels: (Array.isArray(e?.channels) ? e.channels : []).map(String), error: e?.error ? String(e.error) : null })),
  };
}

/** Priorité de chaque faille qui concerne l'infrastructure, y compris celles regroupées sous une autre, traitées ou acceptées. */
function levelsOf(flux, infra) {
  const out = {};
  if (!infra) return out;
  const r = analyze(flux, infra);
  for (const a of [...r.alerts, ...r.accepted, ...r.done]) for (const x of [a, ...a.also]) out[x.id] = x.priority;
  return out;
}
const merge = (seen, levels) => {
  const out = { ...seen };
  for (const [id, p] of Object.entries(levels)) if (rank(p) > rank(out[id])) out[id] = p;
  return out;
};

/** À appeler quand la description change : ce que le changement fait apparaître à l'écran est considéré comme vu. */
export function rebase(flux, before, after, watch) {
  const was = watch.seen ? levelsOf(flux, before) : {};
  const shown = Object.fromEntries(Object.entries(levelsOf(flux, after)).filter(([id, p]) => rank(p) > rank(was[id])));
  return { ...watch, seen: merge(watch.seen, shown) };
}

/** Alertes à notifier depuis le dernier passage. Le premier passage ne fait que mémoriser l'existant. */
export function planWatch(flux, infra, watch) {
  const seen = merge(watch.seen, levelsOf(flux, infra));
  if (!watch.seen || !watch.enabled) return { seen, fresh: [] };
  const fresh = analyze(flux, infra).alerts.filter((a) => rank(a.priority) >= rank(watch.level) && rank(a.priority) > rank(watch.seen[a.id]));
  return { seen, fresh };
}

/** Même format que les autres alertes : les canaux existants n'ont pas à distinguer l'origine. */
export function socEvent(a) {
  const exposures = a.assets.map((x) => x.exp);
  return {
    cve_id: a.id, title: a.title, tier: TIER[a.priority], priority: a.score.total, ssvc: null, cvss: a.cvss, epss: a.epss,
    exploited: a.exploited, kev: Boolean(a.kev), exposure: ['external', 'internal', 'isolated'].find((e) => exposures.includes(e)) ?? null,
    assets: a.assets.map(assetText),
    rule_name: 'Analyse SOC', reasons: [`${a.priority}. ${a.action}`], soc: { priority: a.priority, sla: a.sla, also: a.also.map((x) => x.id) },
  };
}

/**
 * Un passage de surveillance.
 * @param load  () => surveillance enregistrée ; relue après l'envoi, car elle a pu changer entre-temps
 * @param store (surveillance) => void
 * @param send  (channel_ids, événements) => résultats par canal
 */
export async function runWatch({ flux, infra, load, store, send }) {
  if (!infra) return { created: 0 };
  const before = cleanWatch(load());
  const { seen, fresh } = planWatch(flux, infra, before);
  store({ ...before, seen }); // mémorisé avant l'envoi : deux passages rapprochés n'envoient pas deux fois
  if (!fresh.length) return { created: 0 };
  const results = await send(before.channel_ids, fresh.map(socEvent));
  const status = statusOf(results);
  const now = cleanWatch(load());
  if (status === 'failed') { // rien n'est parti : nouvel essai au prochain passage
    for (const a of fresh) { if (before.seen[a.id]) now.seen[a.id] = before.seen[a.id]; else delete now.seen[a.id]; }
  }
  store({ ...now, log: addLog(now.log, 'alert', fresh, results, status) });
  return { created: fresh.length, status };
}

function addLog(log, kind, alerts, results, status) {
  const entry = {
    kind, at: new Date().toISOString(), ids: alerts.map((a) => a.id), status, channels: results.filter((r) => r.status === 'sent').map((r) => r.channel),
    error: results.find((r) => r.status === 'failed')?.error ?? null,
  };
  const last = log.findIndex((e) => e.kind === kind);
  // L'échec précédent est remplacé par le nouvel essai ; un rappel sans canal actif est aussi retenté
  const retried = kind === 'reminder' ? ['failed', 'no_channel'] : ['failed'];
  return [entry, ...log.filter((e, i) => i !== last || !retried.includes(e.status))].slice(0, MAX_LOG);
}

const days = (n) => `${n} jour${n > 1 ? 's' : ''}`;
/** Ce qui demande une relance aujourd'hui : retards, acceptations finies ou proches de leur fin. */
function remindersOf(flux, infra, today) {
  const r = analyze(flux, infra, today);
  const list = [];
  for (const a of r.alerts) {
    const { back, late, due, accept } = a.follow;
    if (back) list.push({ a, kind: back === 'worse' ? 'worse' : 'ended', date: accept.until, why: `${back === 'worse' ? "La faille s'est aggravée depuis que le risque a été accepté" : "L'acceptation du risque a pris fin"}. ${acceptText(accept)}` });
    else if (late) list.push({ a, kind: 'late', date: due, why: `${days(daysBetween(due, today))} de retard` });
  }
  for (const a of r.accepted) {
    const { accept } = a.follow;
    const left = daysBetween(today, accept.until);
    // Une acceptation courte n'est pas rappelée aussitôt décidée
    const ahead = accept.at ? Math.min(AHEAD, Math.floor(daysBetween(accept.at, accept.until) / 2)) : AHEAD;
    if (left <= ahead) list.push({ a, kind: 'ending', date: accept.until, why: `L'acceptation du risque prend fin ${left ? `dans ${days(left)}` : "aujourd'hui"}. ${acceptText(accept)}` });
  }
  return list;
}

/** Relances à envoyer, et mémoire à garder si l'envoi réussit. */
export function planReminder(flux, infra, watch, today = localDay()) {
  const reminded = {};
  const items = [];
  for (const x of remindersOf(flux, infra, today)) {
    // Le groupe peut changer de tête : une relance faite pour l'une de ses failles compte
    const last = [x.a, ...x.a.also].map((m) => watch.reminded[`${x.kind}:${m.id}:${x.date}`]).filter(Boolean).sort().at(-1);
    const send = !last || addDays(last, REPEAT) <= today;
    reminded[`${x.kind}:${x.a.id}:${x.date}`] = send ? today : last;
    if (send) items.push(x);
  }
  return { items, reminded };
}

export function reminderEvent({ a, kind, date, why }) {
  const follow = followText({ ...a.follow, late: false });
  return { ...socEvent(a), rule_name: 'Rappel SOC', reasons: [why, ...(follow ? [follow] : [])], reminder: { kind, date, owner: a.follow.owner, ticket: a.follow.ticket } };
}

/** Un rappel par jour au plus, à partir de l'heure indiquée. Tant que rien n'est parti, il est retenté au passage suivant. */
export async function runReminder({ flux, infra, load, store, send, hour = 8, now = new Date() }) {
  const before = cleanWatch(load());
  const today = localDay(now);
  if (!infra || !before.remind || before.reminded_on === today || now.getHours() < hour) return { reminded: 0 };
  const { items, reminded } = planReminder(flux, infra, before, today);
  if (!items.length) return { reminded: 0 };
  const results = await send(before.channel_ids, items.map(reminderEvent), 'reminder');
  const status = statusOf(results);
  const after = cleanWatch(load());
  const log = addLog(after.log, 'reminder', items.map((x) => x.a), results, status);
  store({ ...after, log, ...(['sent', 'partial'].includes(status) ? { reminded, reminded_on: today } : {}) });
  return { reminded: items.length, status };
}

export function saveWatch(watch, body, channels) {
  const next = cleanWatch({ ...watch, enabled: body.enabled, remind: body.remind, level: body.level, channel_ids: body.channel_ids });
  next.channel_ids = next.channel_ids.filter((id) => channels.some((c) => c.id === id));
  if ((next.enabled || next.remind) && !next.channel_ids.length) throw new HttpError(400, 'Choisissez au moins un canal.');
  return next;
}
/** Un canal supprimé ne doit plus être visé ; sans canal restant, la notification s'arrête. */
export function dropChannel(watch, id) {
  const channel_ids = watch.channel_ids.filter((c) => c !== id);
  return { ...watch, channel_ids, enabled: watch.enabled && channel_ids.length > 0, remind: watch.remind && channel_ids.length > 0 };
}
export const publicWatch = ({ seen, reminded, reminded_on, ...w }) => w;

/** Ce que l'accueil affiche. */
export function socSummary(flux, infra, watch) {
  if (!infra) return { described: false, watch: publicWatch(watch) };
  const { alerts, accepted } = analyze(flux, infra);
  return {
    described: true, generated_at: flux.generated_at, watch: publicWatch(watch),
    counts: Object.fromEntries(Object.keys(TIER).map((p) => [p, alerts.filter((a) => a.priority === p).length])),
    late: alerts.filter((a) => a.follow.late).length, back: alerts.filter((a) => a.follow.back).length, accepted: accepted.length,
    top: alerts.filter((a) => a.priority === 'P1' || a.follow.late || a.follow.back).slice(0, 3)
      .map((a) => ({ id: a.id, title: a.title, priority: a.priority, total: a.score.total, sla: a.sla, exploited: a.exploited, owner: a.follow.owner, due: a.follow.due, late: a.follow.late, back: a.follow.back, assets: a.assets.map((x) => x.label) })),
  };
}
