/* Vue « Analyse SOC » : formulaire d'infrastructure, puis alertes P1 à P3 avec action, délai et requête de chasse. */
import {
  CONTROLS, EXAMPLE_INFRA, NOTHING, PRIORITIES, SOC_CRIT, SOC_EXPO, TECH, TECHS, analyze, assetLine, cleanInfra, infraFromAssets, scoreLine, toMarkdown,
} from '/shared/soc.js';
import { esc } from './charts.js';

const $ = (sel, root = document) => root.querySelector(sel);
const nf = new Intl.NumberFormat('fr-FR');
const plural = (n, one, many = `${one}s`) => `${nf.format(n)} ${n > 1 ? many : one}`;
const day = (d) => (d ? new Date(`${d}T12:00:00`).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long' }) : '');
const link = (url, text) => (/^https:\/\//.test(url ?? '') ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text);
const nvd = (id) => link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, esc(id));
const LEVEL = { P1: 'critical', P2: 'high', P3: 'medium' };
const PARTS = [['exploit', 'Exploitation', 40], ['impact', 'Importance de l\'actif', 25], ['exposure', 'Exposition réseau', 20], ['residual', 'Protections manquantes', 15]];

let ctx = null; // { api, toast, openReport, getAssets, isDemo, showView }
let watch = null; // réglages de notification
let focusId = null; // alerte à montrer, choisie depuis l'accueil
let flux = null;
let infra = null;
let draft = null; // infrastructure en cours de saisie ; null quand les alertes sont affichées
let result = null;
const ui = { filter: '', limit: 10 };

/* ------------------------------ Formulaire ------------------------------ */

const options = (list, cur) => Object.entries(list).sort(([a], [b]) => (Number(b) || 0) - (Number(a) || 0)).map(([v, l]) => `<option value="${v}" ${String(v) === String(cur) ? 'selected' : ''}>${esc(l)}</option>`).join('');

function assetRow(name, a, tech, key) {
  return `<tr data-row="${esc(key)}"><td data-label="Technologie"><strong>${esc(name)}</strong></td>
    <td data-label="Importance"><select name="crit" aria-label="Importance de ${esc(name)}">${options(SOC_CRIT, a.crit)}</select></td>
    <td data-label="Accès réseau"><select name="exp" aria-label="Accès réseau de ${esc(name)}">${options(SOC_EXPO, a.exp)}</select></td>
    <td data-label="Version">${tech?.noVersion ? '<span class="muted">Non nécessaire</span>' : `<input name="version" maxlength="30" value="${esc(a.version)}" placeholder="Inconnue" aria-label="Version de ${esc(name)}">`}</td>
    <td><button type="button" class="btn ghost small" data-remove="${esc(key)}" aria-label="Retirer ${esc(name)}">Retirer</button></td></tr>`;
}
function rowsHtml() {
  const rows = [...Object.entries(draft.techs).map(([k, a]) => assetRow(TECH[k].label, a, TECH[k], k)), ...draft.others.map((o, i) => assetRow(`${o.vendor} ${o.product}`, o, null, `other:${i}`))];
  if (!rows.length) return '<p class="muted">Cochez au moins une technologie ci-dessus.</p>';
  return `<div class="table-wrap"><table class="data-table soc-assets"><thead><tr><th>Technologie</th><th>Importance</th><th>Accès réseau</th><th>Version installée</th><th><span class="sr-only">Retirer</span></th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}
function formHtml() {
  const groups = [...new Set(TECHS.map((t) => t.group))];
  const own = !ctx.isDemo() && Object.keys(infraFromAssets(ctx.getAssets())).length > 0;
  return `<form id="soc-form" class="pc-body" autocomplete="off">
    <section class="card">
      <header class="card-head row"><div><h2>1. Ce que vous utilisez</h2><p class="muted">Seules les failles de ces produits seront analysées. Votre description reste sur ce poste.</p></div>
        <div class="actions">${own ? '<button type="button" class="btn" data-fill="assets">Reprendre mon inventaire</button>' : ''}<button type="button" class="btn" data-fill="example">Remplir avec un exemple</button></div></header>
      ${groups.map((g) => `<fieldset class="chips soc-group"><legend>${esc(g)}</legend>${TECHS.filter((t) => t.group === g).map((t) => `<label class="chip"><input type="checkbox" name="tech" value="${t.key}" ${draft.techs[t.key] ? 'checked' : ''}>${esc(t.label)}</label>`).join('')}</fieldset>`).join('')}
      <div class="soc-other"><label>Autre éditeur<input id="soc-vendor" maxlength="60" placeholder="ex. Progress"></label><label>Produit<input id="soc-product" maxlength="60" placeholder="ex. MOVEit Transfer"></label><button type="button" class="btn" data-add>Ajouter ce produit</button></div>
    </section>
    <section class="card">
      <header class="card-head"><h2>2. Importance et exposition</h2><p class="muted">La version permet d'écarter les failles qui ne vous concernent pas. Sans version, la faille reste affichée « à vérifier ».</p></header>
      <div id="soc-rows">${rowsHtml()}</div>
    </section>
    <section class="card">
      <header class="card-head"><h2>3. Protections en place</h2><p class="muted">Elles font baisser le score, mais jamais sous le seuil urgent pour une faille exploitée, sans compte et accessible depuis Internet</p></header>
      <div class="soc-controls">${Object.entries(CONTROLS).map(([k, l]) => `<label class="checkline"><input type="checkbox" name="control" value="${k}" ${draft.controls[k] ? 'checked' : ''}> ${esc(l)}</label>`).join('')}</div>
    </section>
    <p class="form-error" id="soc-error" role="alert"></p>
    <div class="actions"><button type="submit" class="btn primary">Enregistrer et analyser</button>${infra ? '<button type="button" class="btn ghost" data-cancel>Annuler</button>' : ''}</div>
  </form>`;
}

/* ------------------------------ Alertes ------------------------------ */

function alertHtml(a, done = false) {
  return `<li class="card soc-alert ${a.priority}" data-id="${a.id}">
    <header>
      <div class="soc-score"><strong>${a.priority}</strong><span>${a.score.total}<small>/100</small></span></div>
      <div><h3>${esc(a.title)}</h3>
        <p class="cell-sub">${nvd(a.id)}, publiée le ${day(a.published)}. ${esc(scoreLine(a).replaceAll(' | ', ', ').replaceAll(' : ', ' '))}</p>
        ${a.exploited || a.fr ? `<div class="tags">${a.exploited ? '<span class="tag kev">Attaques constatées</span>' : ''}${a.kev?.ransom ? '<span class="tag ransom">Rançongiciel</span>' : ''}${a.fr ? `<span class="tag">${link(a.fr.url, a.fr.alert ? 'Alerte du CERT-FR' : 'Avis du CERT-FR')}</span>` : ''}</div>` : ''}</div>
      <p class="soc-sla"><small>${a.sla === 'Dès parution' ? 'Correctif à installer' : 'À traiter sous'}</small>${esc(a.sla)}</p>
    </header>
    <dl class="soc-facts">
      <dt>Chez vous</dt><dd>${esc(assetLine(a))}</dd>
      <dt>Menace</dt><dd>${esc(a.analysis)}</dd>
      <dt>Action</dt><dd><strong>${esc(a.action)}</strong></dd>
      ${a.also.length ? `<dt>Même correctif</dt><dd>Règle aussi ${plural(a.also.length, 'autre faille', 'autres failles')} : ${a.also.slice(0, 5).map((x) => `${nvd(x.id)}${x.exploited ? ' (exploitée)' : ''}`).join(', ')}${a.also.length > 5 ? '…' : ''}</dd>` : ''}
    </dl>
    <details class="more"><summary>Requête de chasse Splunk</summary><p>${esc(a.hunt)}</p><pre class="formula">${esc(a.spl)}</pre><button type="button" class="btn small" data-copy-spl>Copier la requête</button></details>
    <details class="more"><summary>Détail du score</summary><div class="breakdown soc-breakdown">${PARTS.map(([k, l, max]) => `<div class="bd-row"><span>${l}</span><span class="meter"><span style="width:${(a.score.parts[k] / max) * 100}%"></span></span><span class="v">${a.score.parts[k]} sur ${max}</span></div>`).join('')}</div>
      ${a.score.floor ? '<p class="note">Score relevé à 80 : faille exploitée, accessible depuis Internet et sans compte.</p>' : ''}<p class="note" lang="en">${esc(a.text)}</p>${a.ref ? `<p class="note">${link(a.ref, 'Bulletin de référence')}</p>` : ''}</details>
    <div class="actions"><button type="button" class="btn small" data-done="${done ? 'off' : 'on'}">${done ? 'Remettre à traiter' : 'Marquer comme traitée'}</button></div>
  </li>`;
}

function listHtml() {
  const rows = result.alerts.filter((a) => !ui.filter || a.priority === ui.filter);
  if (!result.alerts.length) return `<section class="card"><h2>${NOTHING}</h2><p class="muted">${result.done.length ? 'Toutes les alertes ont été marquées comme traitées.' : 'Vérifiez que votre description est complète : un produit oublié n\'est pas surveillé.'}</p></section>`;
  return `<ol class="soc-list">${rows.slice(0, ui.limit).map((a) => alertHtml(a)).join('')}</ol>
    ${rows.length > ui.limit ? `<button type="button" class="btn" data-more>Afficher la suite (${rows.length - ui.limit})</button>` : ''}`;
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
    <div id="soc-list">${listHtml()}</div>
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
    : `${plural(Object.keys(infra.techs).length + infra.others.length, 'technologie suivie', 'technologies suivies')}. Failles relevées le ${new Date(flux.generated_at).toLocaleString('fr-FR', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}`;
  if (!editing) result = analyze(flux, infra);
  if (!editing && focusId) { ui.filter = ''; ui.limit = Math.max(10, result.alerts.findIndex((a) => a.id === focusId) + 1); }
  $('#soc-body').innerHTML = editing ? formHtml() : resultHtml();
  if (editing || !focusId) return;
  const li = $(`#soc-list [data-id="${focusId}"]`);
  focusId = null;
  if (li) { li.tabIndex = -1; li.focus({ preventScroll: true }); li.scrollIntoView({ block: 'start' }); }
}

/* ------------------------------ Accueil ------------------------------ */

const watchText = (w) => (w?.enabled ? `Les nouvelles alertes ${w.level === 'P2' ? 'P1 et P2' : 'P1'} sont envoyées à vos canaux.` : 'Aucune notification n\'est envoyée pour l\'instant.');

export async function socHome() {
  const s = await ctx.api('/api/soc/summary').catch(() => null);
  const home = $('#soc-home');
  const invite = $('#soc-invite');
  const badge = $('#nav-soc');
  const urgent = s?.described ? s.counts.P1 : 0;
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
  const rest = [['P2', s.counts.P2], ['P3', s.counts.P3]].filter(([, n]) => n).map(([p, n]) => `${n} ${p}`).join(' et ');
  home.classList.toggle('urgent', urgent > 0);
  home.innerHTML = `<header class="card-head row"><div><h2>${urgent ? `${plural(urgent, 'alerte urgente', 'alertes urgentes')} sur votre infrastructure` : 'Aucune alerte urgente sur votre infrastructure'}</h2>
      <p class="muted">${rest ? `${urgent ? 'Ensuite' : 'À planifier'} : ${rest}. ` : ''}${watchText(s.watch)}${s.watch.enabled ? '' : ' <a href="#v=alerts">Être prévenu</a>'}</p></div>
      <a class="btn" href="#v=soc">Ouvrir l'analyse SOC</a></header>
    ${s.top.length ? `<ol class="soc-top">${s.top.map((a) => `<li><button type="button" data-soc="${a.id}"><span class="soc-top-p">${a.priority}</span>
      <span><strong>${esc(a.title)}</strong><span class="cell-sub">${esc(a.id)}${a.exploited ? ', attaques constatées' : ''}</span></span>
      <span class="soc-top-sla">${a.sla === 'Dès parution' ? 'Dès parution' : `Sous ${esc(a.sla)}`}</span></button></li>`).join('')}</ol>` : ''}`;
}

/* ------------------------------ Notifications (page Alertes) ------------------------------ */

const SENT = { sent: 'envoyée', partial: 'envoyée en partie', failed: 'échec, nouvel essai prévu', no_channel: 'non envoyée, aucun canal actif' };

export async function socWatchCard(channels) {
  const el = $('#soc-watch');
  const s = await ctx.api('/api/soc/summary').catch(() => null);
  if (!s) { el.innerHTML = '<h2>Alertes de l\'analyse SOC</h2><p class="muted">Le relevé des failles n\'a pas pu être lu.</p>'; return; }
  const head = '<header class="card-head"><h2>Alertes de l\'analyse SOC</h2><p class="muted">Prévient quand une nouvelle faille urgente touche l\'infrastructure que vous avez décrite</p></header>';
  if (!s.described) { el.innerHTML = `${head}<p>Décrivez d'abord votre infrastructure.</p><a class="btn" href="#v=soc">Décrire mon infrastructure</a>`; return; }
  const w = s.watch;
  // Sans serveur, un e-mail ne peut partir que d'un clic
  const manual = (c) => globalThis.VEILLE_BACKEND && c.type === 'email';
  el.innerHTML = `${head}<form id="watch-form" class="watch-form">
      <label class="checkline"><input type="checkbox" name="enabled" ${w.enabled ? 'checked' : ''}> Envoyer les nouvelles alertes</label>
      <label>Priorités<select name="level"><option value="P1">P1 seulement</option><option value="P2" ${w.level === 'P2' ? 'selected' : ''}>P1 et P2</option></select></label>
      <fieldset><legend>Canaux</legend>${channels.map((c) => `<label class="checkline"><input type="checkbox" name="channel" value="${c.id}" data-active="${c.enabled}" ${manual(c) ? 'disabled' : w.channel_ids.includes(c.id) ? 'checked' : ''}> ${esc(c.name)}${manual(c) ? ' (pas d\'envoi automatique)' : c.enabled ? '' : ' (inactif)'}</label>`).join('') || '<p class="muted">Créez d\'abord un canal ci-dessus.</p>'}</fieldset>
      <p class="form-error" role="alert"></p>
      <button type="submit" class="btn primary">Enregistrer</button>
    </form>
    <p class="note">Le message contient le nom des produits concernés et leur version. Le relevé des failles est actualisé deux fois par jour${globalThis.VEILLE_BACKEND ? '. La surveillance fonctionne tant que l\'application est ouverte' : ''}.</p>
    ${w.log.length ? `<h3>Derniers envois</h3><ul class="plain">${w.log.slice(0, 5).map((e) => `<li>${new Date(e.at).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}, ${plural(e.ids.length, 'alerte')} : ${e.ids.slice(0, 4).map(nvd).join(', ')}${e.ids.length > 4 ? '…' : ''}<span class="cell-sub">${esc(SENT[e.status] ?? e.status)}${e.channels.length ? ` à ${esc(e.channels.join(', '))}` : ''}${e.error ? ` (${esc(e.error)})` : ''}</span></li>`).join('')}</ul>` : ''}`;
}

export async function loadSoc() {
  if (draft && flux) return; // saisie en cours : ne rien effacer
  try {
    if (!flux) $('#soc-body').innerHTML = '<p class="muted">Chargement des failles…</p>';
    const d = await ctx.api('/api/soc');
    flux = d.flux;
    infra = cleanInfra(d.infra);
    watch = d.watch;
    draft = infra ? null : cleanInfra({});
    render();
  } catch (err) { $('#soc-body').innerHTML = `<section class="card"><p>L'analyse n'a pas pu être chargée : ${esc(err.message)}</p></section>`; }
}

/* ------------------------------ Actions ------------------------------ */

async function store(next) {
  infra = cleanInfra((await ctx.api('/api/soc', { method: 'PUT', body: next })).infra);
  socHome();
}
async function copy(text, message) {
  try { await navigator.clipboard.writeText(text); ctx.toast(message); } catch { ctx.toast('Copie refusée par le navigateur. Sélectionnez le texte à la main.'); }
}
const refreshRows = () => { $('#soc-rows').innerHTML = rowsHtml(); };
const entryOf = (key) => (key.startsWith('other:') ? draft.others[Number(key.slice(6))] : draft.techs[key]);

function reportHtml() {
  const count = (p) => result.alerts.filter((a) => a.priority === p).length;
  return `<h1>Analyse SOC des vulnérabilités</h1><p>Failles relevées le ${new Date(flux.generated_at).toLocaleString('fr-FR')}</p>
    <dl class="report-kpis by3">${Object.entries(PRIORITIES).map(([p, { label }]) => `<div><dt>${p}, ${label.toLowerCase()}</dt><dd>${count(p)}</dd></div>`).join('')}</dl>
    ${result.alerts.length ? result.alerts.slice(0, 40).map((a) => `<section class="soc-print"><h2>${a.priority}, ${esc(a.id)} : ${esc(a.title)}</h2><p><strong>${a.score.total}/100</strong> (${esc(scoreLine(a))})</p><p><strong>Actifs :</strong> ${esc(assetLine(a))}</p><p><strong>Menace :</strong> ${esc(a.analysis)}</p><p><strong>Action :</strong> ${esc(a.action)}</p>${a.also.length ? `<p><strong>Même correctif :</strong> ${a.also.map((x) => x.id).join(', ')}</p>` : ''}<p><strong>Chasse :</strong> ${esc(a.hunt)}</p><pre class="formula">${esc(a.spl)}</pre></section>`).join('') : `<p>${NOTHING}</p>`}
    <p class="muted">Score : exploitation sur 40, importance de l'actif sur 25, exposition sur 20, protections manquantes sur 15. Textes rédigés automatiquement à partir de sources publiques.</p>`;
}

export function bindSoc(deps) {
  ctx = deps;
  const view = $('#view-soc');
  $('#soc-home').addEventListener('click', (e) => {
    const b = e.target.closest('[data-soc]');
    if (b) { focusId = b.dataset.soc; ctx.showView('soc'); }
  });
  $('#soc-watch').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { enabled: f.enabled.checked, level: f.level.value, channel_ids: [...f.querySelectorAll('[name="channel"]:checked')].map((i) => Number(i.value)) };
    try {
      watch = await ctx.api('/api/soc/watch', { method: 'PUT', body });
      $('.form-error', f).textContent = '';
      const active = f.querySelector('[name="channel"][data-active="true"]:checked');
      ctx.toast(!watch.enabled ? 'Notifications désactivées.' : active ? 'Notifications enregistrées pour les prochaines alertes.' : 'Réglage enregistré, mais rien ne partira : activez d\'abord un des canaux choisis.');
      socHome();
    } catch (err) { $('.form-error', f).textContent = err.message; }
  });
  $('#soc-edit').addEventListener('click', () => { if (!infra) return; draft = cleanInfra(infra); render(); window.scrollTo({ top: 0 }); });
  $('#soc-copy').addEventListener('click', () => { if (result) copy(toMarkdown(result.alerts), 'Alertes copiées, prêtes à coller dans un ticket.'); });
  $('#soc-report').addEventListener('click', () => { if (result) ctx.openReport(reportHtml()); });
  view.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.fill) {
      const done = draft.done;
      draft = cleanInfra(b.dataset.fill === 'example' ? EXAMPLE_INFRA : { ...draft, techs: { ...draft.techs, ...infraFromAssets(ctx.getAssets()) } });
      draft.done = done;
      render();
    } else if (b.dataset.remove) {
      if (b.dataset.remove.startsWith('other:')) draft.others.splice(Number(b.dataset.remove.slice(6)), 1);
      else { delete draft.techs[b.dataset.remove]; $(`#soc-form input[value="${b.dataset.remove}"]`).checked = false; }
      refreshRows();
    } else if ('add' in b.dataset) {
      const vendor = $('#soc-vendor').value.trim();
      const product = $('#soc-product').value.trim();
      if (!vendor || !product) { ctx.toast("Indiquez l'éditeur et le produit."); return; }
      draft = cleanInfra({ ...draft, others: [...draft.others, { vendor, product }] });
      $('#soc-vendor').value = ''; $('#soc-product').value = '';
      refreshRows();
    } else if ('cancel' in b.dataset) { draft = null; render(); } else if (b.dataset.filter) {
      ui.filter = ui.filter === b.dataset.filter ? '' : b.dataset.filter;
      ui.limit = 10;
      view.querySelectorAll('[data-filter]').forEach((x) => x.setAttribute('aria-pressed', String(x.dataset.filter === ui.filter)));
      $('#soc-list').innerHTML = listHtml();
    } else if ('more' in b.dataset) { ui.limit += 20; $('#soc-list').innerHTML = listHtml(); } else if ('copySpl' in b.dataset) {
      copy(b.parentElement.querySelector('pre').textContent, 'Requête copiée.');
    } else if (b.dataset.done) {
      const { id } = b.closest('[data-id]').dataset;
      const done = { ...infra.done };
      const alert = [...result.alerts, ...result.done].find((a) => a.id === id);
      for (const x of [id, ...alert.also.map((a) => a.id)]) { if (b.dataset.done === 'on') done[x] = new Date().toISOString().slice(0, 10); else delete done[x]; }
      try { await store({ ...infra, done }); render(); ctx.toast(b.dataset.done === 'on' ? `${id} marquée comme traitée.` : `${id} remise à traiter.`); } catch (err) { ctx.toast(err.message); }
    }
  });
  view.addEventListener('change', (e) => {
    const { name, value, checked } = e.target;
    if (!draft) return;
    if (name === 'tech') {
      if (checked) draft.techs[value] = cleanInfra({ techs: { [value]: {} } }).techs[value]; else delete draft.techs[value];
      refreshRows();
    } else if (name === 'control') draft.controls[value] = checked;
    else { const row = e.target.closest('[data-row]'); if (row) entryOf(row.dataset.row)[name] = name === 'crit' ? Number(value) : value; }
  });
  view.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!Object.keys(draft.techs).length && !draft.others.length) { $('#soc-error').textContent = 'Choisissez au moins une technologie.'; return; }
    try { await store(draft); draft = null; ui.filter = ''; ui.limit = 10; render(); window.scrollTo({ top: 0 }); } catch (err) { $('#soc-error').textContent = err.message; }
  });
}
