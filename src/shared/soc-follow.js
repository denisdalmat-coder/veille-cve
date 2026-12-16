/**
 * Suivi des alertes SOC : responsable, échéance, risque accepté, numéro de ticket.
 * Le suivi est gardé par CVE : il reste attaché à la faille même si le groupe « même correctif » change.
 *
 * Un risque accepté revient dans les alertes à sa date de fin, ou plus tôt si la faille s'aggrave :
 * la décision portait sur le risque connu ce jour-là.
 */
import { HttpError } from './model.js';

const RANK = { P3: 1, P2: 2, P1: 3 };
const MAX_DAYS = 366;
const isDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d ?? '') && !Number.isNaN(Date.parse(`${d}T12:00:00Z`)) && new Date(`${d}T12:00:00Z`).toISOString().startsWith(d);
const short = (s, n) => String(s ?? '').replace(/[\u0000-\u001f<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

/** Date du jour, heure locale : « 2026-12-16 ». */
export function localDay(d = new Date()) {
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}
export const addDays = (day, n) => new Date(Date.parse(`${day}T12:00:00Z`) + n * 86400000).toISOString().slice(0, 10);
export const daysBetween = (from, to) => Math.round((Date.parse(`${to}T12:00:00Z`) - Date.parse(`${from}T12:00:00Z`)) / 86400000);

/** N'accepte que des valeurs connues : le contenu peut venir d'une sauvegarde importée. */
export function cleanFollow(raw) {
  const out = {};
  for (const [id, f] of Object.entries(raw && typeof raw === 'object' ? raw : {}).slice(-3000)) {
    if (!/^CVE-\d{4}-\d{4,}$/.test(id) || !f || typeof f !== 'object') continue;
    const entry = { owner: short(f.owner, 80), due: isDay(f.due) ? f.due : '' };
    if (short(f.ticket, 300)) entry.ticket = short(f.ticket, 300);
    const a = f.accept;
    if (a && isDay(a.until) && RANK[a.level]) {
      entry.accept = { reason: short(a.reason, 500), by: short(a.by, 80), at: isDay(a.at) ? a.at : '', until: a.until, level: a.level, exploited: a.exploited === true };
    }
    if (entry.owner || entry.due || entry.ticket || entry.accept) out[id] = entry;
  }
  return out;
}

/** 'held' : risque accepté, en cours. 'expired' ou 'worse' : l'alerte est revenue. null : jamais accepté. */
export function acceptState(accept, { priority, exploited }, today) {
  if (!accept) return null;
  if (accept.until < today) return 'expired';
  return RANK[priority] > RANK[accept.level] || (exploited && !accept.exploited) ? 'worse' : 'held';
}

const members = (group) => [group, ...group.also];

/** Suivi d'un groupe : celui de n'importe laquelle de ses failles, l'échéance la plus proche l'emporte. */
export function followOf(group, follow, today) {
  const list = members(group).map((x) => ({ f: follow?.[x.id], x })).filter(({ f }) => f);
  const due = list.map(({ f }) => f.due).filter(Boolean).sort()[0] ?? '';
  const states = list.map(({ f, x }) => ({ accept: f.accept, state: acceptState(f.accept, x, today) }));
  const pick = ['worse', 'expired', 'held'].map((s) => states.find((x) => x.state === s)).find(Boolean);
  return {
    owner: list.map(({ f }) => f.owner).find(Boolean) ?? '', ticket: list.map(({ f }) => f.ticket).find(Boolean) ?? '', due, late: Boolean(due) && due < today,
    accept: pick?.accept ?? null, back: pick && pick.state !== 'held' ? pick.state : null,
  };
}

/** Applique une décision à toutes les failles réglées par le même correctif. `analysis` : résultat actuel de l'analyse. */
export function saveFollow(follow, analysis, body, today = localDay()) {
  const group = [...analysis.alerts, ...analysis.accepted, ...analysis.done].find((a) => a.id === body?.id);
  if (!group) throw new HttpError(404, "Cette alerte n'existe plus. Rechargez la page.");
  const next = structuredClone(follow ?? {});
  const each = (change) => { for (const x of members(group)) { next[x.id] ??= { owner: '', due: '' }; change(next[x.id], x); } };
  if (body.action === 'assign') {
    if (body.due && !isDay(body.due)) throw new HttpError(400, "La date d'échéance n'est pas valide.");
    // Désigner quelqu'un, c'est reprendre l'alerte : l'ancienne acceptation n'a plus lieu d'être
    each((f) => { f.owner = short(body.owner, 80); f.due = body.due || ''; delete f.accept; });
  } else if (body.action === 'accept') {
    const reason = short(body.reason, 500);
    const by = short(body.by, 80);
    if (!reason) throw new HttpError(400, 'Indiquez pourquoi le risque est accepté.');
    if (!by) throw new HttpError(400, 'Indiquez qui accepte le risque.');
    if (!isDay(body.until) || body.until <= today) throw new HttpError(400, 'Choisissez une date de fin à venir.');
    if (daysBetween(today, body.until) > MAX_DAYS) throw new HttpError(400, "Un risque s'accepte pour un an au plus.");
    each((f, x) => { f.accept = { reason, by, at: today, until: body.until, level: x.priority, exploited: Boolean(x.exploited) }; });
  } else if (body.action === 'resume') each((f) => { delete f.accept; });
  else if (body.action === 'ticket') each((f) => { f.ticket = short(body.ref, 300); });
  else throw new HttpError(400, 'Action inconnue');
  return cleanFollow(next);
}

const long = (d) => new Date(`${d}T12:00:00`).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });
/** « confiée à Équipe réseau, échéance le 18 décembre 2026 » ; vide sans suivi. */
export function followText({ owner, due, late, ticket }) {
  return [owner && `confiée à ${owner}`, due && `échéance le ${long(due)}${late ? ' (dépassée)' : ''}`, ticket && `ticket ${ticket}`].filter(Boolean).join(', ');
}
export const acceptText = (a) => `Accepté par ${a.by || 'une personne non précisée'}${a.at ? ` le ${long(a.at)}` : ''}, jusqu'au ${long(a.until)}. Motif : ${a.reason || 'non précisé'}`;
