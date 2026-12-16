/**
 * Ce qui a changé entre deux visites : failles nouvelles, aggravées, corrigées ou traitées.
 * Module commun : le serveur et le navigateur fournissent l'état actuel, l'interface garde la photo de la visite précédente.
 *
 * Ce que la personne provoque en modifiant ses équipements n'est pas une nouveauté : une faille n'est annoncée
 * que si elle touche au moins un équipement déjà présent, inchangé, à la visite précédente.
 */
import { TIER_LABEL, TIER_RANK } from './scoring.js';
import { analyze, unitSig } from './soc.js';

const SOC_RANK = { P1: 4, P2: 3, P3: 2 };
const isPc = (id) => id.startsWith('pc:');
const assetSig = (a) => (isPc(a.id) ? 'pc' : `${a.id}|${a.exposure}|${a.criticality}`); // un logiciel mis à jour sur ce PC reste « connu »
const wordsSig = (words) => `mots:${[...(words ?? [])].sort().join('|')}`;

/** État actuel. `flux` null : relevé SOC illisible, ses alertes ne sont pas comparées cette fois. */
export function visitState({ items, assets, keywords, demo, flux, infra }) {
  const cves = items.map((i) => ({
    id: i.id, title: i.title, rank: TIER_RANK[i.tier] ?? 0, level: TIER_LABEL[i.tier], exploited: Boolean(i.exploited), open: i.open,
    on: i.assets.length ? [...new Set(i.assets.map(assetSig))] : [wordsSig(keywords)],
  }));
  const units = infra ? [...Object.entries(infra.techs).flatMap(([key, t]) => t.units.map((u) => unitSig({ ...u, key }))), ...infra.others.map((o) => unitSig({ ...o, key: `${o.vendor} ${o.product}` }))] : [];
  let soc = flux ? [] : null;
  if (flux && infra) {
    const r = analyze(flux, infra);
    for (const [list, open, accepted] of [[r.alerts, true, false], [r.accepted, false, true], [r.done, false, false]]) {
      for (const a of list) {
        for (const x of [a, ...a.also]) {
          soc.push({ id: x.id, head: a.id, title: a.title, rank: SOC_RANK[x.priority], level: x.priority, exploited: Boolean(x.exploited), open, accepted, worse: a.follow.back === 'worse', on: x.units });
        }
      }
    }
  }
  return { demo: Boolean(demo), cves, soc, known: [...new Set([...assets.map(assetSig), wordsSig(keywords), ...units])], controls: JSON.stringify(infra?.controls ?? {}) };
}

/** Photo à conserver. Sans relevé SOC, les alertes de la photo précédente sont gardées. */
export function snapshotOf(state, at, previous = null) {
  const pack = (list) => Object.fromEntries(list.map((x) => [x.id, [x.rank, x.exploited ? 1 : 0, x.open ? 1 : 0, x.level]]));
  return { v: 1, at, demo: state.demo, cves: pack(state.cves), soc: state.soc ? pack(state.soc) : previous?.soc ?? null, known: state.known, controls: state.controls };
}

export const isSnapshot = (s) => Boolean(s && s.v === 1 && Number.isFinite(s.at) && s.cves && typeof s.cves === 'object' && Array.isArray(s.known));

/** @returns {{rows:Array, closed:number}} une ligne par correctif à appliquer, la plus grave d'abord */
export function changesSince(base, state) {
  if (!isSnapshot(base) || base.demo !== state.demo) return { rows: [], closed: 0 };
  const known = new Set(base.known);
  const sameControls = base.controls === state.controls;
  const before = (id) => base.cves[id] ?? base.soc?.[id] ?? null;
  const judge = (x, old, steady) => {
    if (!x.open || !x.on.some((s) => known.has(s))) return null;
    if (!old) return before(x.id) ? null : { kind: 'new' };
    if (!old[2] && !x.worse) return null; // rouverte à la main, ou fin d'un risque accepté
    if (x.exploited && !old[1]) return { kind: 'worse', exploited: true };
    return steady && x.rank > old[0] ? { kind: 'worse', from: old[3] } : null;
  };
  const groups = new Map();
  const covered = new Set();
  for (const x of base.soc && state.soc ? state.soc : []) {
    if (x.open || x.accepted) covered.add(x.id);
    const c = judge(x, base.soc[x.id], sameControls);
    if (!c) continue;
    if (!groups.has(x.head)) groups.set(x.head, []);
    groups.get(x.head).push({ ...x, ...c });
  }
  const order = (a, b) => b.rank - a.rank || Number(b.exploited) - Number(a.exploited) || a.id.localeCompare(b.id);
  const rows = [...groups].map(([head, list]) => {
    const lead = list.find((x) => x.id === head) ?? [...list].sort(order)[0];
    return {
      id: head, soc: true, title: lead.title, kind: list.some((x) => x.kind === 'new') && lead.kind !== 'worse' ? 'new' : 'worse', rank: lead.rank, level: lead.level,
      exploited: list.some((x) => x.exploited), attacked: list.some((x) => x.kind === 'worse' && !x.from), from: lead.from ?? null, others: list.filter((x) => x.id !== head).length, alone: lead.id === head,
    };
  });
  for (const x of state.cves) {
    if (covered.has(x.id)) continue; // déjà montrée par l'analyse SOC
    const c = judge(x, base.cves[x.id], true);
    if (c) rows.push({ id: x.id, soc: false, title: x.title, kind: c.kind, rank: x.rank, level: x.level, exploited: x.exploited, attacked: c.kind === 'worse' && !c.from, from: c.from ?? null, others: 0, alone: true });
  }
  const open = new Set([...state.cves, ...(state.soc ?? [])].filter((x) => x.open).map((x) => x.id));
  const closed = new Set([
    ...state.cves.filter((x) => !x.open && base.cves[x.id]?.[2]),
    ...(base.soc ? state.soc ?? [] : []).filter((x) => !x.open && !x.accepted && base.soc[x.id]?.[2]),
  ].map((x) => x.id).filter((id) => !open.has(id)));
  return { rows: rows.sort(order), closed: closed.size };
}
