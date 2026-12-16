/* Vue « Analyse SOC » : formulaire d'infrastructure, puis alertes P1 à P3 avec action, délai et requête de chasse. */
import {
  CONTROLS, EXAMPLE_INFRA, NOTHING, PRIORITIES, SOC_CRIT, SOC_EXPO, TECH, TECHS, analyze, assetLine, scoreLine, toMarkdown,
} from '/shared/soc.js';
import { rowFor } from '/shared/infra.js';
import { acceptText, addDays, daysBetween, followText, localDay } from '/shared/soc-follow.js';
import { TICKET_TOOLS, createUrl, readRef, ticketText, ticketTitle, ticketUrl } from '/shared/soc-ticket.js';
import { esc } from './charts.js';

const $ = (sel, root = document) => root.querySelector(sel);
const nf = new Intl.NumberFormat('fr-FR');
const plural = (n, one, many = `${one}s`) => `${nf.format(n)} ${n > 1 ? many : one}`;
const day = (d) => (d ? new Date(`${d}T12:00:00`).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long' }) : '');
const link = (url, text) => (/^https:\/\//.test(url ?? '') ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text);
const nvd = (id) => link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, esc(id));
const LEVEL = { P1: 'critical', P2: 'high', P3: 'medium' };
const PARTS = [['exploit', 'Exploitation', 40], ['impact', 'Importance de l\'actif', 25], ['exposure', 'Exposition réseau', 20], ['residual', 'Protections manquantes', 15]];

let ctx = null; // { api, toast, openReport, showView, refreshAll, onUrgent }
let watch = null; // réglages de notification
let focusId = null; // alerte à montrer, choisie depuis l'accueil
let flux = null;
let saved = null; // { infra, rows, controls, tool, demo } : état enregistré
let draft = null; // { rows, removed, controls, touched } en cours de saisie ; null quand les alertes sont affichées
let wantEdit = false; // arrivée depuis l'inventaire, pour modifier la liste
let result = null;
const ui = { filter: '', late: false, owner: '', limit: 10 };
const NOBODY = '-'; // filtre « sans responsable »

/* ------------------------------ Formulaire ------------------------------ */

const options = (list, cur) => Object.entries(list).sort(([a], [b]) => (Number(b) || 0) - (Number(a) || 0)).map(([v, l]) => `<option value="${v}" ${String(v) === String(cur) ? 'selected' : ''}>${esc(l)}</option>`).join('');

const newDraft = () => ({ rows: structuredClone(saved.rows), removed: [], controls: { ...saved.controls }, touched: false });
const has = (key) => draft.rows.some((r) => r.keys.includes(key));
const noVersion = (r) => r.keys.length > 0 && r.keys.every((k) => TECH[k].noVersion);

function rowHtml(r, i) {
  const n = esc(r.name || r.label);
  return `<tr data-row="${i}"><td data-label="Nom"><input name="name" maxlength="120" value="${esc(r.name)}" placeholder="${esc(r.label)}" aria-label="Nom de l'équipement"><span class="cell-sub">${esc(r.label)}</span></td>
    <td data-label="Importance"><select name="crit" aria-label="Importance de ${n}">${options(SOC_CRIT, r.crit)}</select></td>
    <td data-label="Accès réseau"><select name="exp" aria-label="Accès réseau de ${n}">${options(SOC_EXPO, r.exp)}</select></td>
    <td data-label="Version">${noVersion(r) ? '<span class="muted">Non nécessaire</span>' : `<input name="version" maxlength="60" value="${esc(r.version)}" placeholder="Inconnue" aria-label="Version de ${n}">`}</td>
    <td class="soc-row-actions"><button type="button" class="btn ghost small" data-copy="${i}" aria-label="Ajouter un équipement identique à ${n}">Dupliquer</button><button type="button" class="btn ghost small" data-remove="${i}" aria-label="Retirer ${n}">Retirer</button></td></tr>`;
}
function rowsHtml() {
  if (!draft.rows.length) return '<p class="muted">Cochez au moins une technologie ci-dessus.</p>';
  return `<div class="table-wrap"><table class="data-table soc-assets"><thead><tr><th>Équipement</th><th>Importance</th><th>Accès réseau</th><th>Version installée</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${draft.rows.map(rowHtml).join('')}</tbody></table></div>`;
}
function formHtml() {
  const groups = [...new Set(TECHS.map((t) => t.group))];
  return `<form id="soc-form" class="pc-body" autocomplete="off">
    ${saved.demo ? '<p class="stale" role="status">À l\'enregistrement, vos équipements remplaceront ceux de la démonstration, avec leurs failles fictives.</p>' : ''}
    <section class="card">
      <header class="card-head row"><div><h2>1. Ce que vous utilisez</h2><p class="muted">Cette liste est aussi votre inventaire : elle sert à l'accueil, aux alertes et à l'analyse SOC. Pour un grand parc, <a href="#v=sources">importez un fichier CSV</a>.</p></div>
        <div class="actions"><button type="button" class="btn" data-fill>Remplir avec un exemple</button></div></header>
      ${groups.map((g) => `<fieldset class="chips soc-group"><legend>${esc(g)}</legend>${TECHS.filter((t) => t.group === g).map((t) => `<label class="chip"><input type="checkbox" name="tech" value="${t.key}" ${has(t.key) ? 'checked' : ''}>${esc(t.label)}</label>`).join('')}</fieldset>`).join('')}
      <div class="soc-other"><label>Autre éditeur<input id="soc-vendor" maxlength="80" placeholder="ex. Progress"></label><label>Produit<input id="soc-product" maxlength="120" placeholder="ex. MOVEit Transfer"></label><button type="button" class="btn" data-add>Ajouter ce produit</button></div>
    </section>
    <section class="card">
      <header class="card-head"><h2>2. Vos équipements</h2><p class="muted">La version permet d'écarter les failles qui ne vous concernent pas. Sans version, la faille reste affichée « à vérifier ».</p></header>
      <div id="soc-rows">${rowsHtml()}</div>
    </section>
    <section class="card">
      <header class="card-head"><h2>3. Protections en place</h2><p class="muted">Elles font baisser le score, mais jamais sous le seuil urgent pour une faille exploitée, sans compte et accessible depuis Internet</p></header>
      <div class="soc-controls">${Object.entries(CONTROLS).map(([k, l]) => `<label class="checkline"><input type="checkbox" name="control" value="${k}" ${draft.controls[k] ? 'checked' : ''}> ${esc(l)}</label>`).join('')}</div>
    </section>
    <p class="form-error" id="soc-error" role="alert"></p>
    <div class="actions"><button type="submit" class="btn primary">Enregistrer et analyser</button>${saved.infra ? '<button type="button" class="btn ghost" data-cancel>Annuler</button>' : ''}</div>
  </form>`;
}

/* ------------------------------ Alertes ------------------------------ */

/** « dans 2 jours », « 3 jours de retard » */
function dueText(due) {
  const n = daysBetween(localDay(), due);
  return n < 0 ? `${plural(-n, 'jour')} de retard` : n === 0 ? "aujourd'hui" : n === 1 ? 'demain' : `dans ${n} jours`;
}
/** Une alerte acceptée est revenue : dire pourquoi. */
function backHtml({ follow: { back, accept } }) {
  if (!back) return '';
  return `<p class="soc-back"><strong>${back === 'expired' ? `L'acceptation du risque a pris fin le ${day(accept.until)}.` : "La faille s'est aggravée depuis que le risque a été accepté."}</strong> ${esc(acceptText(accept))}</p>`;
}
const ticketHtml = (ref) => {
  const url = ticketUrl(saved.tool, ref);
  const text = esc(/^https?:/i.test(ref) ? ref.replace(/^https?:\/\//i, '') : ref);
  return url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text;
};
function slaHtml(a, done) {
  const { due, late } = a.follow;
  if (due && !done) return `<p class="soc-sla${late ? ' late' : ''}"><small>Échéance le ${day(due)}</small>${dueText(due)}</p>`;
  return `<p class="soc-sla"><small>${a.sla === 'Dès parution' ? 'Correctif à installer' : 'À traiter sous'}</small>${esc(a.sla)}</p>`;
}

function alertHtml(a, done = false) {
  return `<li class="card soc-alert ${a.priority}" data-id="${a.id}">
    <header>
      <div class="soc-score"><strong>${a.priority}</strong><span>${a.score.total}<small>/100</small></span></div>
      <div><h3>${esc(a.title)}</h3>
        <p class="cell-sub">${nvd(a.id)}, publiée le ${day(a.published)}. ${esc(scoreLine(a).replaceAll(' | ', ', ').replaceAll(' : ', ' '))}</p>
        ${a.exploited || a.fr ? `<div class="tags">${a.exploited ? '<span class="tag kev">Attaques constatées</span>' : ''}${a.kev?.ransom ? '<span class="tag ransom">Rançongiciel</span>' : ''}${a.fr ? `<span class="tag">${link(a.fr.url, a.fr.alert ? 'Alerte du CERT-FR' : 'Avis du CERT-FR')}</span>` : ''}</div>` : ''}</div>
      ${slaHtml(a, done)}
    </header>
    ${done ? '' : backHtml(a)}
    <dl class="soc-facts">
      ${a.follow.owner ? `<dt>Suivi</dt><dd>Confiée à <strong>${esc(a.follow.owner)}</strong></dd>` : ''}
      ${a.follow.ticket ? `<dt>Ticket</dt><dd>${ticketHtml(a.follow.ticket)}</dd>` : ''}
      <dt>Chez vous</dt><dd>${esc(assetLine(a))}</dd>
      <dt>Menace</dt><dd>${esc(a.analysis)}</dd>
      <dt>Action</dt><dd><strong>${esc(a.action)}</strong></dd>
      ${a.also.length ? `<dt>Même correctif</dt><dd>Règle aussi ${plural(a.also.length, 'autre faille', 'autres failles')} : ${a.also.slice(0, 5).map((x) => `${nvd(x.id)}${x.exploited ? ' (exploitée)' : ''}`).join(', ')}${a.also.length > 5 ? '…' : ''}</dd>` : ''}
    </dl>
    <details class="more"><summary>Requête de chasse Splunk</summary><p>${esc(a.hunt)}</p><pre class="formula">${esc(a.spl)}</pre><button type="button" class="btn small" data-copy-spl>Copier la requête</button></details>
    <details class="more"><summary>Détail du score</summary><div class="breakdown soc-breakdown">${PARTS.map(([k, l, max]) => `<div class="bd-row"><span>${l}</span><span class="meter"><span style="width:${(a.score.parts[k] / max) * 100}%"></span></span><span class="v">${a.score.parts[k]} sur ${max}</span></div>`).join('')}</div>
      ${a.score.floor ? '<p class="note">Score relevé à 80 : faille exploitée, accessible depuis Internet et sans compte.</p>' : ''}<p class="note" lang="en">${esc(a.text)}</p>${a.ref ? `<p class="note">${link(a.ref, 'Bulletin de référence')}</p>` : ''}</details>
    <div class="actions">${done ? '<button type="button" class="btn small" data-done="off">Remettre à traiter</button>' : `<button type="button" class="btn small" data-follow="assign">${a.follow.owner || a.follow.due ? 'Modifier le suivi' : 'Attribuer'}</button><button type="button" class="btn small" data-follow="ticket">${a.follow.ticket ? 'Modifier le ticket' : 'Créer un ticket'}</button><button type="button" class="btn small" data-follow="accept">Accepter le risque</button><button type="button" class="btn small" data-done="on">Marquer comme traitée</button>`}</div>
  </li>`;
}

function listHtml() {
  const rows = result.alerts.filter((a) => (!ui.filter || a.priority === ui.filter) && (!ui.late || a.follow.late) && (!ui.owner || (ui.owner === NOBODY ? !a.follow.owner : a.follow.owner === ui.owner)));
  if (!result.alerts.length) return `<section class="card"><h2>${NOTHING}</h2><p class="muted">${result.done.length || result.accepted.length ? 'Toutes les alertes ont été traitées, ou leur risque accepté.' : 'Vérifiez que votre description est complète : un produit oublié n\'est pas surveillé.'}</p></section>`;
  if (!rows.length) return '<p class="card muted">Aucune alerte ne correspond à ces filtres.</p>';
  return `<ol class="soc-list">${rows.slice(0, ui.limit).map((a) => alertHtml(a)).join('')}</ol>
    ${rows.length > ui.limit ? `<button type="button" class="btn" data-more>Afficher la suite (${rows.length - ui.limit})</button>` : ''}`;
}

const ownersOf = () => [...new Set(result.alerts.map((a) => a.follow.owner).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'fr'));
/** Filtres de suivi ; inutiles tant que rien n'est attribué. */
function followBar() {
  const owners = ownersOf();
  const late = result.alerts.filter((a) => a.follow.late).length;
  if (ui.owner && ui.owner !== NOBODY && !owners.includes(ui.owner)) ui.owner = '';
  if (!late) ui.late = false;
  if (!owners.length && !result.alerts.some((a) => a.follow.due)) { ui.owner = ''; return ''; }
  return `<div class="soc-bar"><label>Responsable <select name="soc-owner"><option value="">Tous</option><option value="${NOBODY}" ${ui.owner === NOBODY ? 'selected' : ''}>Sans responsable</option>${owners.map((o) => `<option value="${esc(o)}" ${o === ui.owner ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>
    ${late ? `<label class="checkline"><input type="checkbox" name="soc-late" ${ui.late ? 'checked' : ''}> En retard seulement (${late})</label>` : '<span class="muted">Aucune échéance dépassée</span>'}</div>`;
}

function acceptedHtml() {
  if (!result.accepted.length) return '';
  return `<section class="card" id="soc-accepted"><header class="card-head"><h2>${plural(result.accepted.length, 'risque accepté', 'risques acceptés')}</h2><p class="muted">L'alerte revient après la date de fin, ou plus tôt si la faille s'aggrave</p></header>
    <ul class="soc-accepted">${[...result.accepted].sort((a, b) => a.follow.accept.until.localeCompare(b.follow.accept.until)).map((a) => `<li data-id="${a.id}"><div><strong>${a.priority}, ${esc(a.title)}</strong><span class="cell-sub">${nvd(a.id)}${a.also.length ? `, et ${plural(a.also.length, 'autre faille', 'autres failles')} du même correctif` : ''}</span><p>${esc(acceptText(a.follow.accept))}</p>${a.follow.ticket ? `<p>Ticket ${ticketHtml(a.follow.ticket)}</p>` : ''}</div>
      <div class="actions"><button type="button" class="btn small" data-follow="accept">Modifier</button><button type="button" class="btn small" data-follow="resume">Ne plus accepter</button></div></li>`).join('')}</ul></section>`;
}

function droppedHtml() {
  const { dropped: d, elsewhere } = result;
  return `<section class="card"><header class="card-head"><h2>Ce qui a été écarté</h2><p class="muted">Sur ${plural(result.total, 'faille examinée', 'failles examinées')} en détail</p></header>
    <ul class="plain">
      <li><strong>${nf.format(d.outside)}</strong> hors de votre infrastructure</li>
      <li><strong>${nf.format(d.version.length)}</strong> parce que votre version n'est pas touchée${d.version.length ? ` : ${d.version.slice(0, 8).map((x) => `${nvd(x.id)} (${esc(x.label)} ${esc(x.version)})`).join(', ')}${d.version.length > 8 ? '…' : ''}` : ''}</li>
      <li><strong>${nf.format(d.low)}</strong> de risque trop faible (moins de 40 sur 100)</li>
    </ul>
    ${elsewhere.length ? `<h3>Failles exploitées ailleurs, à vérifier</h3><p class="muted">Si vous utilisez l'un de ces produits, ajoutez-le à votre infrastructure</p><ul class="soc-else">${elsewhere.slice(0, 18).map((x) => `<li>${esc(x.name)}<span class="cell-sub">${nvd(x.id)}, ${day(x.date)}</span></li>`).join('')}</ul>` : ''}
  </section>`;
}

function resultHtml() {
  const count = (p) => result.alerts.filter((a) => a.priority === p).length;
  const age = Math.floor((Date.now() - Date.parse(flux.generated_at)) / 86400000);
  return `${age >= 3 ? `<p class="stale" role="status"><strong>Ces données ont ${plural(age, 'jour')}.</strong> La collecte quotidienne n'a pas pu être lue ; le dernier relevé disponible est utilisé.</p>` : ''}
    <div class="soc-counts" role="group" aria-label="Filtrer par priorité">${Object.entries(PRIORITIES).map(([p, { label, min }]) => `<button type="button" class="soc-count" data-filter="${p}" aria-pressed="${ui.filter === p}"><span><i class="dot ${LEVEL[p]}"></i> ${p}, ${label.toLowerCase()}</span><strong>${count(p)}</strong><small>score de ${min} ou plus</small></button>`).join('')}</div>
    ${followBar()}
    <div id="soc-list">${listHtml()}</div>
    ${acceptedHtml()}
    <p class="soc-watch-line">${watchText(watch)} <a href="#v=alerts">${watch?.enabled ? 'Modifier' : 'Être prévenu des nouvelles alertes'}</a></p>
    ${result.done.length ? `<details class="card soc-done"><summary>${plural(result.done.length, 'alerte traitée', 'alertes traitées')}</summary><ol class="soc-list">${result.done.map((a) => alertHtml(a, true)).join('')}</ol></details>` : ''}
    ${droppedHtml()}
    <p class="note">Sources : NVD, CISA KEV, FIRST EPSS, CERT-FR, Microsoft et Ubuntu. Les textes sont rédigés automatiquement : vérifiez le bulletin de l'éditeur avant d'agir. Les requêtes Splunk sont des modèles ; adaptez les index, les champs et les valeurs entre &lt; &gt;.</p>`;
}

function render() {
  const editing = Boolean(draft);
  $('#soc-edit').hidden = editing;
  $('#soc-copy').hidden = editing;
  $('#soc-report').hidden = editing;
  $('#soc-sub').textContent = editing ? 'Décrivez votre infrastructure pour ne garder que les failles qui vous concernent'
    : `${plural(saved.rows.length, 'équipement suivi', 'équipements suivis')}. Failles relevées le ${new Date(flux.generated_at).toLocaleString('fr-FR', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}`;
  if (!editing) result = analyze(flux, saved.infra);
  if (!editing && focusId) { ui.filter = ''; ui.late = false; ui.owner = ''; ui.limit = Math.max(10, result.alerts.findIndex((a) => a.id === focusId) + 1); }
  $('#soc-body').innerHTML = editing ? formHtml() : resultHtml();
  if (editing || !focusId) return;
  const li = $(`#soc-list [data-id="${focusId}"]`);
  focusId = null;
  if (li) { li.tabIndex = -1; li.focus({ preventScroll: true }); li.scrollIntoView({ block: 'start' }); }
}

/* ------------------------------ Accueil ------------------------------ */

const watchText = (w) => (w?.enabled ? `Les nouvelles alertes ${w.level === 'P2' ? 'P1 et P2' : 'P1'}${w.remind ? ' et les rappels sont envoyés' : ' sont envoyées'} à vos canaux.` : w?.remind ? 'Seuls les rappels sont envoyés à vos canaux.' : 'Aucune notification n\'est envoyée pour l\'instant.');

export async function socHome() {
  const s = await ctx.api('/api/soc/summary').catch(() => null);
  const home = $('#soc-home');
  const invite = $('#soc-invite');
  const badge = $('#nav-soc');
  const urgent = s?.described ? s.counts.P1 : 0;
  if (s) ctx.onUrgent(urgent);
  home.hidden = !s?.described;
  invite.hidden = !s || s.described;
  badge.hidden = !urgent;
  badge.textContent = urgent;
  badge.title = plural(urgent, 'alerte P1 à traiter', 'alertes P1 à traiter');
  if (!s) return;
  if (!s.described) {
    invite.innerHTML = '<div><h2>Suivez les failles de votre infrastructure</h2><p>Cochez vos serveurs, équipements et logiciels : seules les failles qui les concernent seront classées et signalées.</p></div><a class="btn" href="#v=soc">Décrire mon infrastructure</a>';
    return;
  }
  const follow = [s.late && `${plural(s.late, 'alerte')} en retard`, s.back && `${plural(s.back, 'risque')} à réexaminer`].filter(Boolean).join(' et ');
  const right = (a) => (a.due ? `<span class="soc-top-sla${a.late ? ' late' : ''}">${a.late ? dueText(a.due) : `Pour ${a.due === localDay() ? "aujourd'hui" : `le ${day(a.due)}`}`}</span>` : `<span class="soc-top-sla">${a.sla === 'Dès parution' ? 'Dès parution' : `Sous ${esc(a.sla)}`}</span>`);
  const rest = [['P2', s.counts.P2], ['P3', s.counts.P3]].filter(([, n]) => n).map(([p, n]) => `${n} ${p}`).join(' et ');
  home.classList.toggle('urgent', urgent > 0);
  home.innerHTML = `<header class="card-head row"><div><h2>${urgent ? `${plural(urgent, 'alerte urgente', 'alertes urgentes')} sur votre infrastructure` : 'Aucune alerte urgente sur votre infrastructure'}</h2>
      ${follow ? `<p class="soc-late">${follow}</p>` : ''}<p class="muted">${rest ? `${urgent ? 'Ensuite' : 'À planifier'} : ${rest}. ` : ''}${watchText(s.watch)}${s.watch.enabled ? '' : ' <a href="#v=alerts">Être prévenu</a>'}</p></div>
      <a class="btn" href="#v=soc">Ouvrir l'analyse SOC</a></header>
    ${s.top.length ? `<ol class="soc-top">${s.top.map((a) => `<li><button type="button" data-soc="${a.id}"><span class="soc-top-p">${a.priority}</span>
      <span><strong>${esc(a.title)}</strong><span class="cell-sub">${esc(a.id)}${a.exploited ? ', attaques constatées' : ''}${a.owner ? `, confiée à ${esc(a.owner)}` : ''}${a.back ? ', risque à réexaminer' : ''}</span></span>
      ${right(a)}</button></li>`).join('')}</ol>` : ''}`;
}

/* ------------------------------ Notifications (page Alertes) ------------------------------ */

const SENT = { sent: 'envoyée', partial: 'envoyée en partie', failed: 'échec, nouvel essai prévu', no_channel: 'non envoyée, aucun canal actif' };

export async function socWatchCard(channels) {
  const el = $('#soc-watch');
  const s = await ctx.api('/api/soc/summary').catch(() => null);
  if (!s) { el.innerHTML = '<h2>Alertes de l\'analyse SOC</h2><p class="muted">Le relevé des failles n\'a pas pu être lu.</p>'; return; }
  const head = '<header class="card-head"><h2>Alertes de l\'analyse SOC</h2><p class="muted">Prévient quand une nouvelle faille urgente touche votre infrastructure, et relance sur ce qui traîne</p></header>';
  if (!s.described) { el.innerHTML = `${head}<p>Décrivez d'abord votre infrastructure.</p><a class="btn" href="#v=soc">Décrire mon infrastructure</a>`; return; }
  const w = s.watch;
  // Sans serveur, un e-mail ne peut partir que d'un clic
  const manual = (c) => globalThis.VEILLE_BACKEND && c.type === 'email';
  el.innerHTML = `${head}<form id="watch-form" class="watch-form">
      <label class="checkline"><input type="checkbox" name="enabled" ${w.enabled ? 'checked' : ''}> Envoyer les nouvelles alertes</label>
      <label>Priorités<select name="level"><option value="P1">P1 seulement</option><option value="P2" ${w.level === 'P2' ? 'selected' : ''}>P1 et P2</option></select></label>
      <label class="checkline wide"><input type="checkbox" name="remind" ${w.remind ? 'checked' : ''}> <span>Envoyer un rappel des retards et des risques acceptés qui prennent fin<span class="cell-sub">Un message par jour au plus, dès 8 h. Chaque alerte y revient une fois par semaine tant qu'elle n'est pas réglée</span></span></label>
      <fieldset><legend>Canaux</legend>${channels.map((c) => `<label class="checkline"><input type="checkbox" name="channel" value="${c.id}" data-active="${c.enabled}" ${manual(c) ? 'disabled' : w.channel_ids.includes(c.id) ? 'checked' : ''}> ${esc(c.name)}${manual(c) ? ' (pas d\'envoi automatique)' : c.enabled ? '' : ' (inactif)'}</label>`).join('') || '<p class="muted">Créez d\'abord un canal ci-dessus.</p>'}</fieldset>
      <p class="form-error" role="alert"></p>
      <button type="submit" class="btn primary">Enregistrer</button>
    </form>
    <p class="note">Le message contient le nom des équipements concernés, leur produit et leur version. Le rappel ajoute le responsable, le ticket et le motif d'acceptation. Le relevé des failles est actualisé deux fois par jour${globalThis.VEILLE_BACKEND ? '. La surveillance fonctionne tant que l\'application est ouverte' : ''}.</p>
    ${w.log.length ? `<h3>Derniers envois</h3><ul class="plain">${w.log.slice(0, 5).map((e) => `<li>${new Date(e.at).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}, ${e.kind === 'reminder' ? 'rappel pour ' : ''}${plural(e.ids.length, 'alerte')} : ${e.ids.slice(0, 4).map(nvd).join(', ')}${e.ids.length > 4 ? '…' : ''}<span class="cell-sub">${esc(SENT[e.status] ?? e.status)}${e.channels.length ? ` à ${esc(e.channels.join(', '))}` : ''}${e.error ? ` (${esc(e.error)})` : ''}</span></li>`).join('')}</ul>` : ''}`;
}

export async function loadSoc() {
  if (draft?.touched) { wantEdit = false; return; } // saisie en cours : ne rien effacer
  try {
    if (!flux) $('#soc-body').innerHTML = '<p class="muted">Chargement des failles…</p>';
    const d = await ctx.api('/api/soc');
    flux = d.flux;
    saved = d;
    watch = d.watch;
    draft = saved.infra && !wantEdit ? null : newDraft();
    wantEdit = false;
    render();
  } catch (err) { $('#soc-body').innerHTML = `<section class="card"><p>L'analyse n'a pas pu être chargée : ${esc(err.message)}</p></section>`; }
}

/* ------------------------------ Actions ------------------------------ */

/** Ouvre la liste en modification depuis une autre page. */
export function editInfra() { wantEdit = true; ctx.showView('soc'); window.scrollTo({ top: 0 }); }
async function copy(text, message) {
  try { await navigator.clipboard.writeText(text); ctx.toast(message); } catch { ctx.toast('Copie refusée par le navigateur. Sélectionnez le texte à la main.'); }
}
const refreshRows = () => {
  draft.touched = true;
  $('#soc-rows').innerHTML = rowsHtml();
  for (const i of document.querySelectorAll('#soc-form [name="tech"]')) i.checked = has(i.value);
};
function dropRows(test) {
  draft.removed.push(...draft.rows.filter((r, i) => test(r, i) && r.id).map((r) => r.id));
  draft.rows = draft.rows.filter((r, i) => !test(r, i));
  refreshRows();
}

function reportHtml() {
  const count = (p) => result.alerts.filter((a) => a.priority === p).length;
  return `<h1>Analyse SOC des vulnérabilités</h1><p>Failles relevées le ${new Date(flux.generated_at).toLocaleString('fr-FR')}</p>
    <dl class="report-kpis by3">${Object.entries(PRIORITIES).map(([p, { label }]) => `<div><dt>${p}, ${label.toLowerCase()}</dt><dd>${count(p)}</dd></div>`).join('')}</dl>
    ${result.alerts.length ? result.alerts.slice(0, 40).map((a) => `<section class="soc-print"><h2>${a.priority}, ${esc(a.id)} : ${esc(a.title)}</h2><p><strong>${a.score.total}/100</strong> (${esc(scoreLine(a))})</p><p><strong>Actifs :</strong> ${esc(assetLine(a))}</p><p><strong>Menace :</strong> ${esc(a.analysis)}</p><p><strong>Action :</strong> ${esc(a.action)}</p>${followText(a.follow) ? `<p><strong>Suivi :</strong> ${esc(followText(a.follow))}</p>` : ''}${a.also.length ? `<p><strong>Même correctif :</strong> ${a.also.map((x) => x.id).join(', ')}</p>` : ''}<p><strong>Chasse :</strong> ${esc(a.hunt)}</p><pre class="formula">${esc(a.spl)}</pre></section>`).join('') : `<p>${NOTHING}</p>`}
    ${result.accepted.length ? `<h2>Risques acceptés</h2>${result.accepted.map((a) => `<p><strong>${a.priority}, ${esc(a.id)} : ${esc(a.title)}</strong><br>${esc(acceptText(a.follow.accept))}</p>`).join('')}` : ''}
    <p class="muted">Score : exploitation sur 40, importance de l'actif sur 25, exposition sur 20, protections manquantes sur 15. Textes rédigés automatiquement à partir de sources publiques.</p>`;
}

/* ------------------------------ Suivi ------------------------------ */

const SLA_DAYS = { '24 h': 1, '48 h': 2, '7 jours': 7, '30 jours': 30 };
let followId = null;
const findAlert = (id) => [...result.alerts, ...result.accepted, ...result.done].find((a) => a.id === id);

async function sendFollow(body, message) {
  saved.infra = (await ctx.api('/api/soc/follow', { method: 'PUT', body })).infra;
  socHome();
  render();
  ctx.toast(message);
  const li = $(`#soc-body [data-id="${body.id}"]`);
  if (li) { li.tabIndex = -1; li.focus({ preventScroll: true }); }
}

/** Choix de l'outil, demandé une seule fois. */
function toolForm(foot) {
  const t = saved.tool ?? { tool: 'glpi', url: '', fill: true };
  return `<h2 id="follow-title" class="full">Votre outil de tickets</h2>
    <p class="full muted">L'application ouvre cet outil, vous validez le ticket vous-même. Elle ne demande ni mot de passe ni clé d'accès.</p>
    <label>Outil<select name="tool">${Object.entries(TICKET_TOOLS).map(([k, x]) => `<option value="${k}" ${k === t.tool ? 'selected' : ''}>${x.label}</option>`).join('')}</select></label>
    <label>Adresse<input name="url" type="url" maxlength="300" value="${esc(t.url)}" placeholder="${TICKET_TOOLS[t.tool].example}"></label>
    <label class="checkline full" data-fill><input type="checkbox" name="fill" ${t.fill ? 'checked' : ''}> Remplir aussi la description</label>
    <p class="full note" data-tool-note></p>${foot}`;
}
function toolNote() {
  const f = $('#follow-form');
  const key = f.tool.value;
  f.url.placeholder = TICKET_TOOLS[key].example;
  f.querySelector('[data-fill]').hidden = !TICKET_TOOLS[key].fills;
  f.querySelector('[data-tool-note]').textContent = TICKET_TOOLS[key].fills
    ? "La description passe par l'adresse de la page : le nom de vos équipements reste alors dans l'historique du navigateur et les journaux du serveur. Décochez pour la coller vous-même."
    : key === 'jira' ? 'Jira ne permet plus de remplir un ticket par un lien. Le texte sera copié, prêt à coller.' : "Le texte sera copié, prêt à coller. Sans adresse, il n'y aura rien à ouvrir.";
}

function ticketForm(a, head, foot) {
  const t = saved.tool;
  const { label, fills, ref } = TICKET_TOOLS[t.tool];
  const name = t.tool === 'other' ? 'votre outil' : label;
  const title = ticketTitle(a);
  const text = ticketText(a);
  const url = createUrl(t, title, text);
  const how = !url ? 'Copiez le titre et la description dans votre outil.'
    : !fills ? `La description est copiée à l'ouverture de ${name}. Créez le ticket, puis collez-la.`
      : t.fill ? `${name} s'ouvre avec le ticket rempli. Une longue description peut être coupée : le texte complet est aussi copié.`
        : `${name} s'ouvre avec le titre rempli. La description est copiée, prête à coller.`;
  return `${head}
    <label class="full">Titre<span class="copy-field"><input name="title" value="${esc(title)}" readonly><button type="button" class="btn" data-copy-field="title">Copier</button></span></label>
    <label class="full">Description<textarea name="text" rows="7" readonly>${esc(text)}</textarea></label>
    <p class="full note">${how}</p>
    <div class="actions full">${url ? `<a class="btn primary" data-start data-open-tool href="${esc(url)}" target="_blank" rel="noopener noreferrer">Ouvrir ${name}</a>` : ''}<button type="button" class="btn" data-copy-field="text">Copier la description</button><button type="button" class="link" data-change-tool>Changer d'outil</button></div>
    <label class="full ticket-ref">Numéro du ticket, une fois créé<input name="ref" value="${esc(a.follow.ticket)}" maxlength="300" placeholder="${ref}, ou l'adresse du ticket" autocomplete="off"></label>
    ${foot('Enregistrer le numéro').replace('btn primary', url ? 'btn' : 'btn primary')}`;
}

/** Le message habituel passerait derrière la fenêtre : la réponse s'affiche sur le bouton. */
async function copyFrom(field, button) {
  const label = button.dataset.label ??= button.textContent;
  let ok = true;
  try { await navigator.clipboard.writeText(field.value); } catch { // serveur interne en http, ou accès refusé
    field.focus();
    field.select();
    ok = document.execCommand('copy');
  }
  button.textContent = ok ? 'Copié' : 'Faites Ctrl+C';
  setTimeout(() => { button.textContent = label; }, 2500);
}

function openFollow(a, action) {
  followId = a.id;
  const today = localDay();
  const { owner, due, accept, back } = a.follow;
  const also = a.also.length ? ` Vaut aussi pour ${a.also.length > 1 ? `les ${a.also.length} autres failles réglées` : "l'autre faille réglée"} par le même correctif.` : '';
  const head = (title) => `<h2 id="follow-title" class="full">${title}</h2><p class="full muted">${esc(a.title)}, ${esc(a.id)}.${also}</p>`;
  const foot = (label) => `<p class="form-error full" role="alert"></p><div class="dialog-actions full"><button type="button" class="btn ghost" data-close>Annuler</button><button type="submit" class="btn primary">${label}</button></div>`;
  const f = $('#follow-form');
  if (action === 'ticket' && !saved.tool) action = 'tool';
  f.dataset.action = action;
  if (action === 'tool') f.innerHTML = toolForm(foot(saved.tool ? 'Enregistrer' : 'Continuer'));
  else if (action === 'ticket') f.innerHTML = ticketForm(a, head(a.follow.ticket ? 'Ticket de l\'alerte' : 'Créer un ticket'), foot);
  else f.innerHTML = action === 'assign'
    ? `${head('Suivi de l\'alerte')}
      <label>Responsable<input name="owner" value="${esc(owner)}" maxlength="80" list="follow-owners" placeholder="Équipe ou personne"></label>
      <datalist id="follow-owners">${ownersOf().map((o) => `<option value="${esc(o)}">`).join('')}</datalist>
      <label>Échéance<input name="due" type="date" value="${due || (owner || !SLA_DAYS[a.sla] ? '' : addDays(today, SLA_DAYS[a.sla]))}"></label>
      <p class="full note">${SLA_DAYS[a.sla] ? `Délai conseillé : ${esc(a.sla)}.` : "Le correctif n'est pas encore paru."}</p>${foot('Enregistrer')}`
    : `${head('Accepter le risque')}
      ${a.exploited ? '<p class="full soc-back"><strong>Des attaques utilisent déjà cette faille.</strong> Préférez un contournement et une date de fin proche.</p>' : ''}
      <label class="full">Motif<textarea name="reason" rows="3" maxlength="500" placeholder="Machine isolée, remplacement prévu en mars…">${esc(accept?.reason ?? '')}</textarea></label>
      <label>Décision prise par<input name="by" maxlength="80" value="${esc(accept?.by ?? '')}" placeholder="Nom ou fonction"></label>
      <label>Jusqu'au<input name="until" type="date" min="${addDays(today, 1)}" max="${addDays(today, 366)}" value="${accept && !back ? accept.until : addDays(today, a.priority === 'P1' ? 30 : 90)}"></label>
      <p class="full note">L'alerte quitte la liste. Elle revient après cette date, ou plus tôt si sa priorité monte ou si des attaques apparaissent.</p>${foot('Accepter le risque')}`;
  if (!$('#follow-dialog').open) $('#follow-dialog').showModal();
  (f.querySelector('[data-start]') ?? f.querySelector('input, textarea, select')).focus();
}

/** Ouvre l'analyse sur une alerte précise. */
export function openAlert(id) { focusId = id; ctx.showView('soc'); }

export function bindSoc(deps) {
  ctx = deps;
  const view = $('#view-soc');
  $('#soc-home').addEventListener('click', (e) => {
    const b = e.target.closest('[data-soc]');
    if (b) openAlert(b.dataset.soc);
  });
  $('#soc-watch').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { enabled: f.enabled.checked, remind: f.remind.checked, level: f.level.value, channel_ids: [...f.querySelectorAll('[name="channel"]:checked')].map((i) => Number(i.value)) };
    try {
      watch = await ctx.api('/api/soc/watch', { method: 'PUT', body });
      $('.form-error', f).textContent = '';
      const active = f.querySelector('[name="channel"][data-active="true"]:checked');
      ctx.toast(!watch.enabled && !watch.remind ? 'Notifications désactivées.' : active ? (watch.remind ? 'Enregistré. Le rappel part au prochain contrôle s\'il y a lieu.' : 'Notifications enregistrées pour les prochaines alertes.') : 'Réglage enregistré, mais rien ne partira : activez d\'abord un des canaux choisis.');
      socHome();
    } catch (err) { $('.form-error', f).textContent = err.message; }
  });
  $('#soc-edit').addEventListener('click', () => { if (!saved) return; draft = newDraft(); render(); window.scrollTo({ top: 0 }); });
  $('#soc-copy').addEventListener('click', () => { if (result) copy(toMarkdown(result.alerts), 'Alertes copiées, prêtes à coller dans un ticket.'); });
  $('#soc-report').addEventListener('click', () => { if (result) ctx.openReport(reportHtml()); });
  $('#follow-form').addEventListener('click', (e) => {
    const f = e.currentTarget;
    const copyField = e.target.closest('[data-copy-field]')?.dataset.copyField;
    if (e.target.closest('[data-close]')) $('#follow-dialog').close();
    else if (copyField) copyFrom(f.elements[copyField], e.target);
    else if (e.target.closest('[data-open-tool]')) copyFrom(f.elements.text, f.querySelector('[data-copy-field="text"]'));
    else if (e.target.closest('[data-change-tool]')) { openFollow(findAlert(followId), 'tool'); toolNote(); }
  });
  $('#follow-form').addEventListener('change', (e) => { if (e.target.name === 'tool') toolNote(); });
  $('#follow-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const { action } = f.dataset;
    // Une date incomplète est vide pour le navigateur : ne pas l'effacer en silence
    if (f.querySelector('[type="date"]')?.validity.badInput) { f.querySelector('.form-error').textContent = 'Complétez la date.'; return; }
    const body = { id: followId, action, ...Object.fromEntries(new FormData(f)) };
    const btn = f.querySelector('[type="submit"]');
    btn.disabled = true;
    try {
      if (action === 'tool') {
        saved.tool = (await ctx.api('/api/soc/ticket-tool', { method: 'PUT', body: { tool: body.tool, url: body.url, fill: f.fill.checked } })).tool;
        render();
        openFollow(findAlert(followId), 'ticket');
        return;
      }
      if (action === 'ticket') {
        const ref = readRef(saved.tool, body.ref);
        await sendFollow({ id: followId, action, ref }, ref ? `Ticket ${ref.slice(0, 40)} noté sur l'alerte.` : `Plus de ticket noté sur ${followId}.`);
        $('#follow-dialog').close();
        return;
      }
      await sendFollow(body, action === 'accept' ? `Risque accepté pour ${followId}.` : `Suivi de ${followId} enregistré.`);
      $('#follow-dialog').close();
    } catch (err) { f.querySelector('.form-error').textContent = err.message; } finally { btn.disabled = false; }
  });
  view.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if ('fill' in b.dataset) {
      for (const key of Object.keys(EXAMPLE_INFRA.techs)) if (!has(key)) draft.rows.push(rowFor(key));
      Object.assign(draft.controls, EXAMPLE_INFRA.controls);
      draft.touched = true;
      render();
    } else if (b.dataset.remove) dropRows((r, i) => i === Number(b.dataset.remove));
    else if (b.dataset.copy) {
      const at = Number(b.dataset.copy);
      const src = draft.rows[at];
      // Un nom propre à la machine ne se copie pas : la nouvelle ligne attend le sien
      draft.rows.splice(at + 1, 0, { ...src, id: null, key: src.key ?? src.keys[0], keys: src.keys.slice(0, 1), label: src.keys.length ? TECH[src.keys[0]].label : src.label, name: '' });
      refreshRows();
      $(`[data-row="${at + 1}"] [name="name"]`).focus();
    } else if ('add' in b.dataset) {
      const vendor = $('#soc-vendor').value.trim();
      const product = $('#soc-product').value.trim();
      if (!vendor || !product) { ctx.toast("Indiquez l'éditeur et le produit."); return; }
      draft.rows.push({ id: null, keys: [], name: `${vendor} ${product}`, vendor, product, label: `${vendor} ${product}`, version: '', crit: 3, exp: 'internal' });
      $('#soc-vendor').value = ''; $('#soc-product').value = '';
      refreshRows();
    } else if ('cancel' in b.dataset) { draft = null; render(); } else if (b.dataset.filter) {
      ui.filter = ui.filter === b.dataset.filter ? '' : b.dataset.filter;
      ui.limit = 10;
      view.querySelectorAll('[data-filter]').forEach((x) => x.setAttribute('aria-pressed', String(x.dataset.filter === ui.filter)));
      $('#soc-list').innerHTML = listHtml();
    } else if ('more' in b.dataset) { ui.limit += 20; $('#soc-list').innerHTML = listHtml(); } else if ('copySpl' in b.dataset) {
      copy(b.parentElement.querySelector('pre').textContent, 'Requête copiée.');
    } else if (b.dataset.follow) {
      const a = findAlert(b.closest('[data-id]').dataset.id);
      if (b.dataset.follow !== 'resume') { openFollow(a, b.dataset.follow); if ($('#follow-form').dataset.action === 'tool') toolNote(); return; }
      try { await sendFollow({ id: a.id, action: 'resume' }, `${a.id} est de nouveau à traiter.`); } catch (err) { ctx.toast(err.message); }
    } else if (b.dataset.done) {
      const { id } = b.closest('[data-id]').dataset;
      const alert = findAlert(id);
      const body = { ids: [id, ...alert.also.map((a) => a.id)], done: b.dataset.done === 'on' };
      try { saved.infra = (await ctx.api('/api/soc/done', { method: 'PUT', body })).infra; socHome(); render(); ctx.toast(b.dataset.done === 'on' ? `${id} marquée comme traitée.` : `${id} remise à traiter.`); } catch (err) { ctx.toast(err.message); }
    }
  });
  view.addEventListener('change', (e) => {
    const { name, value, checked } = e.target;
    if (name === 'soc-owner' || name === 'soc-late') {
      if (name === 'soc-owner') ui.owner = value; else ui.late = checked;
      ui.limit = 10;
      $('#soc-list').innerHTML = listHtml();
      return;
    }
    if (!draft) return;
    if (name === 'tech') {
      if (checked) { draft.rows.push(rowFor(value)); refreshRows(); } else dropRows((r) => r.keys.includes(value));
    } else {
      const row = e.target.closest('[data-row]');
      if (name === 'control') draft.controls[value] = checked;
      else if (row) draft.rows[Number(row.dataset.row)][name] = name === 'crit' ? Number(value) : value.trim();
      draft.touched = true;
    }
  });
  view.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!draft.rows.length) { $('#soc-error').textContent = 'Choisissez au moins une technologie.'; return; }
    const gone = saved.rows.filter((r) => draft.removed.includes(r.id)).map((r) => r.name);
    if (gone.length && !confirm(`Retirer ${plural(gone.length, 'équipement')} de votre inventaire ?\n${gone.slice(0, 8).join('\n')}${gone.length > 8 ? '\n…' : ''}`)) return;
    try {
      const { rows, removed, controls } = draft;
      Object.assign(saved, await ctx.api('/api/soc', { method: 'PUT', body: { rows, removed, controls } }));
      draft = null; ui.filter = ''; ui.limit = 10;
      render();
      window.scrollTo({ top: 0 });
      socHome();
      ctx.refreshAll();
    } catch (err) { $('#soc-error').textContent = err.message; }
  });
}
