/* Accueil : ce qui a changé depuis la dernière visite. La photo de la visite précédente reste dans ce navigateur. */
import { changesSince, isSnapshot, snapshotOf } from '/shared/visit.js';
import { esc } from './charts.js';

const KEY = 'veille.visit';
const BREAK = 30 * 60000; // une pause d'une demi-heure sépare deux visites
const AWAKE = 5 * 60000; // sans geste depuis cinq minutes, on ne suppose pas que l'écran est lu
const SHORT = 5;
const $ = (sel, root = document) => root.querySelector(sel);

let ctx = null; // { api, toast, openCve, openAlert, isHome }
let lastInput = Date.now();
let state = null;
let all = false;
let seq = 0;

function read() {
  try {
    const v = JSON.parse(localStorage.getItem(KEY));
    return { base: isSnapshot(v?.base) ? v.base : null, last: isSnapshot(v?.last) ? v.last : null };
  } catch { return { base: null, last: null }; }
}
function write(v) {
  try { localStorage.setItem(KEY, JSON.stringify(v)); } catch { /* stockage plein ou désactivé : pas de comparaison, le reste fonctionne */ }
}

/** Nouvelle visite : ce qui était affiché à la fin de la précédente devient le point de comparaison. */
function roll(now = Date.now()) {
  const v = read();
  if (v.last && now - v.last.at > BREAK) write({ base: v.last, last: v.last });
}

/** « aujourd'hui à 14:10 », « hier à 18:04 », « le 12 décembre à 09:00 » */
function when(at) {
  const d = new Date(at);
  const midnight = (x) => new Date(x).setHours(0, 0, 0, 0);
  const days = Math.round((midnight(Date.now()) - midnight(at)) / 86400000);
  const hour = d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return `${days === 0 ? "aujourd'hui" : days === 1 ? 'hier' : `le ${d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long' })}`} à ${hour}`;
}

function detail(r) {
  const facts = [r.id];
  if (r.attacked) facts.push('des attaques sont maintenant constatées');
  else if (r.exploited) facts.push('attaques constatées');
  if (r.from) facts.push(`passe de ${r.from} à ${r.level}`);
  if (r.others) facts.push(r.alone ? `${r.others} autre${r.others > 1 ? 's' : ''} réglée${r.others > 1 ? 's' : ''} par le même correctif` : `${r.others} faille${r.others > 1 ? 's' : ''} de plus, même correctif`);
  return facts.join(', ');
}

function render(base) {
  const el = $('#visit');
  const { rows, closed } = changesSince(base, state);
  const done = closed ? `${closed} faille${closed > 1 ? 's' : ''} corrigée${closed > 1 ? 's' : ''} ou traitée${closed > 1 ? 's' : ''}` : '';
  el.hidden = false;
  el.classList.toggle('quiet', !rows.length);
  if (!rows.length) {
    el.innerHTML = `<p><strong>${done || 'Rien de nouveau'}</strong> depuis ${base.marked ? `que vous avez tout marqué comme vu, ${when(base.at)}` : `votre dernière visite, ${when(base.at)}`}.${done ? ' Aucune nouvelle faille ne vous concerne.' : ''}</p>`;
    return;
  }
  const count = (kind, one, many) => { const n = rows.filter((r) => r.kind === kind).length; return n ? `${n} ${n > 1 ? many : one}` : ''; };
  const summary = [count('new', 'nouveauté', 'nouveautés'), count('worse', 'aggravation', 'aggravations')].filter(Boolean).join(' et ');
  const long = rows.length > SHORT + 1; // pas de bouton pour une seule ligne
  const shown = all || !long ? rows : rows.slice(0, SHORT);
  el.innerHTML = `<header class="card-head row"><div><h2>${summary} depuis ${base.marked ? when(base.at) : 'votre dernière visite'}</h2><p class="muted">${base.marked ? '' : `Vous étiez là ${when(base.at)}.`}${done ? ` Entre-temps, ${done}.` : ''}</p></div>
      <button class="btn" type="button" data-visit="seen">Marquer comme vu</button></header>
    <ol class="soc-top visit-rows">${shown.map((r) => `<li><button type="button" data-open="${esc(r.id)}" data-soc-alert="${r.soc}"><span class="visit-kind ${r.kind}">${r.kind === 'new' ? 'Nouvelle' : 'Aggravée'}</span>
      <span><strong>${esc(r.title)}</strong><span class="cell-sub">${esc(detail(r))}</span></span><span class="visit-level">${esc(r.level)}</span></button></li>`).join('')}</ol>
    ${long ? `<button class="link" type="button" data-visit="all">${all ? 'Réduire la liste' : `Voir les ${rows.length - SHORT} autres`}</button>` : ''}`;
}

/** Relit l'état et met à jour l'encart. La photo n'avance que si quelqu'un regarde l'accueil. */
export async function visitHome() {
  const el = $('#visit');
  const mine = ++seq;
  const hide = () => { el.hidden = true; el.innerHTML = ''; };
  if (!ctx.ready()) { hide(); return; }
  const next = await ctx.api('/api/visit').catch(() => null);
  if (mine !== seq) return;
  if (!next) { hide(); return; }
  state = next;
  const now = Date.now();
  let { base, last } = read();
  if ((base ?? last) && (base ?? last).demo !== state.demo) { base = null; last = null; } // démonstration ouverte ou quittée : rien à comparer
  // Le relevé SOC manquait à la photo : elle est complétée dès qu'il est lisible
  if (base && !base.soc && state.soc) base = { ...base, soc: snapshotOf(state, now).soc };
  if (base) render(base); else hide();
  if (ctx.isHome() && document.visibilityState === 'visible' && now - lastInput < AWAKE) last = snapshotOf(state, now, last);
  write({ base, last }); // première visite : pas encore de point de comparaison
}

/** Les données ont été remplacées (sauvegarde restaurée, remise à zéro) : on repart sans comparaison. */
export function forgetVisit() {
  try { localStorage.removeItem(KEY); } catch { /* stockage désactivé */ }
}

export function bindVisit(deps) {
  ctx = deps;
  roll();
  const awake = () => {
    const now = Date.now();
    const back = now - lastInput > BREAK;
    lastInput = now;
    if (back) { roll(now); all = false; visitHome(); }
  };
  for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel']) document.addEventListener(type, awake, { passive: true });
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') awake(); });
  $('#visit').addEventListener('click', (e) => {
    const row = e.target.closest('[data-open]');
    if (row) { if (row.dataset.socAlert === 'true') ctx.openAlert(row.dataset.open); else ctx.openCve(row.dataset.open); return; }
    const act = e.target.closest('[data-visit]')?.dataset.visit;
    if (act === 'all') { all = !all; render(read().base); }
    if (act === 'seen') {
      const last = snapshotOf(state, Date.now(), read().last);
      const snap = { ...last, marked: true };
      write({ base: snap, last });
      all = false;
      render(snap);
      ctx.toast('Nouveautés marquées comme vues.');
    }
  });
}
