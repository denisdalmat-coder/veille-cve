/* Vue « Mon PC » : lancement de l'analyse, indicateurs de protection, logiciels vulnérables, automatisation. */
import { TIERS } from '/shared/scoring.js';
import { esc } from './charts.js';

const $ = (sel, root = document) => root.querySelector(sel);
const STATUS = {
  ok: ['Conforme', 'M5 12.5l4.5 4.5L19 7.5'],
  warn: ['À améliorer', 'M12 6v8M12 18v.01'],
  bad: ['À corriger', 'M7 7l10 10M17 7L7 17'],
  unknown: ['Non vérifiable', 'M9 9a3 3 0 1 1 4 2.8c-.7.4-1 1-1 1.7M12 17.5v.01'],
};
const statusIcon = (s) => `<span class="st ${s}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="${STATUS[s][1]}"/></svg><span class="sr-only">${STATUS[s][0]} : </span></span>`;
const plural = (n, one, many = `${one}s`) => `${n} ${n > 1 ? many : one}`;

const PRIVACY = "L'analyse lit la liste des logiciels et les réglages de sécurité, sans rien modifier. Pour trouver les failles, seuls le nom et la version des logiciels reconnus sont demandés à NVD, la base publique américaine. Le nom du PC, votre compte et vos fichiers ne sont jamais envoyés.";

let ctx = null; // { api, toast, openAsset, refreshAll }
let last = null;
let timer;

/** Cadran de 0 à 100, comme un baromètre. */
function gauge(score, label) {
  const R = 52;
  const len = Math.PI * R;
  const angle = -90 + (score ?? 0) * 1.8;
  return `<svg class="gauge" viewBox="0 0 128 78" role="img" aria-label="${esc(label)}">
    <path class="g-track" d="M12 66a52 52 0 0 1 104 0"/>
    ${score ? `<path class="g-fill" d="M12 66a52 52 0 0 1 104 0" stroke-dasharray="${(len * score) / 100} ${len + 10}"/>` : ''}
    <g transform="rotate(${angle} 64 66)"><path class="g-needle" d="M61.5 66L64 26l2.5 40z"/></g><circle class="g-hub" cx="64" cy="66" r="5"/>
  </svg>`;
}

const verdict = (score) => (score >= 90 ? 'Bien protégé' : score >= 70 ? 'Protection correcte, à compléter' : score >= 50 ? 'Protection insuffisante' : 'Peu protégé');

function progressHtml(run) {
  if (!run) return '';
  const nvd = run.phase === 'nvd' && run.total;
  const pct = run.phase === 'scan' ? 8 : run.phase === 'epss' ? 97 : nvd ? 10 + (run.done / run.total) * 85 : 10;
  const text = run.phase === 'scan' ? 'Lecture des logiciels et des réglages de Windows (une minute environ)'
    : run.phase === 'epss' ? 'Calcul des priorités'
      : nvd ? `Recherche des failles connues : ${run.current ?? ''} (${Math.min(run.done + 1, run.total)} sur ${run.total})` : 'Recherche des failles connues';
  return `<section class="card pc-progress" role="status">
    <p><strong>${esc(text)}</strong></p>
    <div class="bar" role="progressbar" aria-label="Avancement de l'analyse" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(pct)}"><span style="width:${pct}%"></span></div>
    <p class="muted">Vous pouvez continuer à utiliser l'application. NVD limite le rythme des questions : comptez environ 15 secondes par logiciel.</p></section>`;
}

function emptyHtml(s) {
  if (s.run) return '';
  const demo = s.demo ? '<p class="muted">Les équipements fictifs de la démonstration seront retirés ; ce que vous avez ajouté est conservé.</p>' : '';
  if (s.agent) {
    return `<section class="card pc-start">
      <h2>Trouvez les logiciels vulnérables de ce PC</h2>
      <p>${PRIVACY}</p>
      <p>L'analyse est ensuite refaite automatiquement une fois par jour, quand l'application est ouverte.</p>${demo}
      <button class="btn primary" type="button" data-act="scan">Analyser ce PC</button></section>`;
  }
  return `<section class="card pc-start">
    <h2>Ouvrez l'application avec le lanceur pour analyser ce PC</h2>
    <p>Une page web ne peut pas lire les logiciels installés. Le lanceur fourni avec l'application le fait pour elle, sans installation ni droits administrateur.</p>
    <ol>
      <li>Téléchargez le <a href="https://github.com/denisdalmat-coder/veille-cve/archive/refs/heads/main.zip">dossier complet (ZIP)</a> et extrayez-le.</li>
      <li>Double-cliquez sur <strong>Lancer-Veille-CVE.cmd</strong>. Si Windows affiche un avertissement, c'est parce que le fichier vient d'Internet et n'est pas signé.</li>
      <li>L'application s'ouvre : revenez sur cette page et lancez l'analyse.</li>
    </ol>
    <p>${PRIVACY}</p>${demo}
    <p class="muted">Vous avez déjà le relevé d'un PC ? <button class="link" type="button" data-act="import">Importer un fichier d'analyse</button></p></section>`;
}

function todoHtml(s) {
  const apps = s.software.filter((a) => a.open).map((a) => ({
    status: a.exploited || a.worst.tier === 'critical' ? 'bad' : 'warn',
    rank: a.worst.priority + (a.exploited ? 100 : 0),
    title: a.os ? 'Installer les mises à jour Windows' : `Mettre à jour ${a.label} ${a.version}`,
    text: `${a.fix ? `Version ${a.fix} ou plus récente. ` : 'NVD ne précise pas de version corrigée : prenez la dernière version de l\'éditeur. '}${plural(a.total > a.open ? a.total : a.open, 'faille connue', 'failles connues')}${a.exploited ? `, dont ${a.exploited} déjà utilisée${a.exploited > 1 ? 's' : ''} par des attaquants` : ''}.`,
    act: `<button class="btn small" type="button" data-asset="${esc(a.id)}">Voir les failles</button>`,
  }));
  const checks = s.indicators.items.filter((i) => i.status === 'bad' || i.status === 'warn').map((i) => ({
    status: i.status, rank: i.status === 'bad' ? 60 + i.weight : i.weight, title: i.label, text: `${i.detail}. ${i.advice ?? ''}`, act: '',
  }));
  const list = [...apps, ...checks].sort((a, b) => b.rank - a.rank);
  if (!list.length) return `<section class="card"><header class="card-head"><h2>À faire</h2></header><p>Rien à corriger parmi ce qui a pu être vérifié.</p></section>`;
  return `<section class="card"><header class="card-head"><h2>À faire</h2><p class="muted">Du plus urgent au moins urgent</p></header>
    <ul class="todo">${list.map((t) => `<li>${statusIcon(t.status)}<div><strong>${esc(t.title)}</strong><p>${esc(t.text)}</p></div>${t.act}</li>`).join('')}</ul></section>`;
}

function softwareState(a) {
  if (a.error) return `${statusIcon('unknown')}<span>Vérification impossible<span class="cell-sub">${esc(a.error)}. Nouvel essai à la prochaine analyse.</span></span>`;
  if (!a.at) return '<span class="muted">En attente de vérification</span>';
  if (a.open) {
    const parts = TIERS.filter((t) => a.tiers[t.key]).map((t) => `<span class="tier-count"><i class="dot ${t.key}"></i>${a.tiers[t.key]} ${esc(t.label.toLowerCase())}${a.tiers[t.key] > 1 ? 's' : ''}</span>`).join('');
    return `<span class="tier-counts">${parts}</span>${a.total > a.open ? `<span class="cell-sub">${a.total} au total, les plus graves sont suivies</span>` : ''}`;
  }
  if (a.known === false) return `${statusIcon('unknown')}<span>Pas encore répertorié par NVD<span class="cell-sub">L'absence de faille ne peut pas être confirmée</span></span>`;
  return a.total ? `${statusIcon('ok')}<span>Failles traitées</span>` : `${statusIcon('ok')}<span>Aucune faille connue pour cette version</span>`;
}

function resultHtml(s) {
  const ind = s.indicators;
  const vulnerable = s.software.filter((a) => a.open);
  const { exploited } = s;
  const checked = s.software.filter((a) => a.at && !a.error && a.known !== false).length;
  const toggle = (name, on, title, text, disabled = false) => `<label class="toggle-row"><span class="switch"><input type="checkbox" data-toggle="${name}" ${on ? 'checked' : ''} ${disabled ? 'disabled' : ''}><span></span></span><span><strong>${title}</strong><span class="cell-sub">${text}</span></span></label>`;
  return `
    <div class="pc-summary">
      <section class="card pc-score">
        ${gauge(ind.score, `Score de protection ${ind.score} sur 100`)}
        <div><h2>Protection de Windows</h2><p class="big">${ind.score ?? '?'}<small> / 100</small></p><p>${ind.score == null ? 'Réglages non vérifiables' : verdict(ind.score)}</p>
          <p class="muted">${plural(ind.ok, 'réglage conforme', 'réglages conformes')}, ${ind.warn + ind.bad} à revoir${ind.unknown ? `, ${plural(ind.unknown, 'non vérifiable', 'non vérifiables')}` : ''}</p></div>
      </section>
      <section class="card pc-vulns">
        <h2>Failles des logiciels</h2>
        <dl>
          <div><dt>Logiciels à mettre à jour</dt><dd>${vulnerable.length}<small> sur ${checked} vérifiés</small></dd></div>
          <div><dt>Failles connues</dt><dd>${s.cves}</dd></div>
          <div class="${exploited ? 'hot' : ''}"><dt>Déjà exploitées</dt><dd>${exploited}</dd></div>
        </dl>
      </section>
    </div>
    ${todoHtml(s)}
    <div class="pc-cols">
      <section class="card">
        <header class="card-head"><h2>Logiciels vérifiés</h2></header>
        <div class="table-wrap"><table class="data-table pc-table"><thead><tr><th>Logiciel</th><th>Résultat</th><th>Corrigé en</th></tr></thead><tbody>
          ${s.software.map((a) => `<tr ${a.open ? `class="clickable" data-asset="${esc(a.id)}" tabindex="0"` : ''}><td><strong>${esc(a.label)}</strong><span class="cell-sub">${esc(a.version)}</span></td><td><div class="soft-state">${softwareState(a)}</div></td><td>${a.open ? esc(a.fix ?? 'Non précisé') : ''}</td></tr>`).join('')}
        </tbody></table></div>
        ${s.software.some((a) => a.vague) ? `<p class="note">${plural(s.software.reduce((n, a) => n + (a.vague ?? 0), 0), 'faille ancienne écartée', 'failles anciennes écartées')} (${s.software.filter((a) => a.vague).map((a) => `${esc(a.label)} ${a.vague}`).join(', ')}) : publiées il y a plus de deux ans, sans version précisée par NVD.</p>` : ''}
        ${s.untracked.map((u) => `<p class="note"><strong>${esc(u.label)} ${esc(u.version ?? '')}</strong> ${esc(u.reason)}</p>`).join('')}
        ${s.unknown.length ? `<details class="more"><summary>${plural(s.unknown.length, 'logiciel non reconnu', 'logiciels non reconnus')}</summary>
          <p class="muted">Ils n'ont pas été comparés à NVD : leur sécurité n'est pas évaluée ici.</p>
          <ul>${s.unknown.map((u) => `<li>${esc(u.name)} <span class="muted">${esc(u.version ?? '')}</span></li>`).join('')}</ul></details>` : ''}
      </section>
      <div class="pc-side">
        <section class="card">
          <header class="card-head"><h2>Réglages de protection</h2></header>
          <ul class="checks-list">${ind.items.map((i) => `<li>${statusIcon(i.status)}<div><strong>${esc(i.label)}</strong><span class="cell-sub">${esc(i.detail)}</span>
            ${i.list.length ? `<details class="more"><summary>Détail</summary><ul>${i.list.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>` : ''}</div></li>`).join('')}</ul>
        </section>
        <section class="card">
          <header class="card-head"><h2>Automatisation</h2><p class="muted">Tout s'arrête quand l'application est fermée</p></header>
          ${toggle('auto', s.auto && s.agent, 'Analyser ce PC chaque jour', s.agent ? 'Les failles corrigées sont clôturées toutes seules' : 'Ouvrez l\'application avec le lanceur pour l\'activer', !s.agent)}
          ${toggle('sync', s.settings.auto_sync, 'Chercher les nouvelles failles toutes les 2 h', 'Sources NVD, CISA et FIRST')}
          ${toggle('desktop', s.settings.desktop, 'M\'avertir sur le bureau', 'Notification à chaque alerte immédiate')}
          ${toggle('autostart', s.agent?.autostart, 'Ouvrir avec Windows', 'Ajoute un raccourci dans votre dossier Démarrage', !s.agent)}
        </section>
      </div>
    </div>`;
}

function render(s) {
  last = s;
  $('#pc-sub').textContent = s.scan ? `${s.scan.host}, ${s.scan.os}. Analysé le ${new Date(s.scan.scanned_at).toLocaleString('fr-FR', { dateStyle: 'long', timeStyle: 'short' })}.` : 'Failles des logiciels installés et réglages de protection de Windows';
  $('#pc-actions').innerHTML = s.scan && !s.run ? `<button class="btn" type="button" data-act="import">Importer une analyse</button>
    ${s.agent ? '<button class="btn primary" type="button" data-act="scan">Relancer l\'analyse</button>' : ''}` : '';
  const error = s.error ? `<p class="card pc-error" role="alert"><strong>L'analyse n'a pas abouti.</strong> ${esc(s.error)}</p>` : '';
  const body = $('#pc-body');
  const opened = new Set([...body.querySelectorAll('details[open] > summary')].map((d) => d.textContent));
  body.innerHTML = error + progressHtml(s.run) + (s.scan ? resultHtml(s) : emptyHtml(s));
  for (const d of body.querySelectorAll('details > summary')) if (opened.has(d.textContent)) d.parentElement.open = true;
}

export async function loadPc() {
  clearTimeout(timer);
  try {
    const wasRunning = Boolean(last?.run);
    const [s, sources] = await Promise.all([ctx.api('/api/pc'), ctx.api('/api/sources')]);
    s.settings = sources;
    const visible = !$('#view-pc').hidden;
    const busy = $('#pc-body').contains(document.activeElement) && s.run && last?.run?.done === s.run.done && last?.run?.phase === s.run.phase;
    if (visible && !busy) render(s); else last = { ...s };
    if (s.run) timer = setTimeout(loadPc, 2000);
    else if (wasRunning) { if (!s.error) ctx.toast('Analyse terminée.'); ctx.refreshAll(); }
  } catch (err) { ctx.toast(`Analyse du PC indisponible : ${err.message}`); }
}

/** Résumé affiché sur l'accueil. */
export async function pcStrip() {
  const el = $('#pc-strip');
  const s = await ctx.api('/api/pc').catch(() => null);
  el.hidden = !s;
  if (!s) return;
  if (!s.scan) {
    el.innerHTML = `<div><h2>Ce PC n'a pas encore été analysé</h2><p>${s.run ? 'Analyse en cours.' : 'Vérifiez ses logiciels et ses réglages de protection en quelques minutes.'}</p></div><a class="btn" href="#v=pc">${s.run ? 'Voir l\'avancement' : 'Analyser ce PC'}</a>`;
    return;
  }
  const n = s.software.filter((a) => a.open).length;
  const hot = s.software.reduce((t, a) => t + a.exploited, 0);
  el.innerHTML = `${gauge(s.indicators.score, `Score de protection ${s.indicators.score} sur 100`)}
    <div><h2>Ce PC : protection ${s.indicators.score ?? '?'} sur 100</h2><p>${n ? `${plural(n, 'logiciel')} à mettre à jour${hot ? `, ${plural(hot, 'faille déjà exploitée', 'failles déjà exploitées')}` : ''}` : 'Aucune faille connue dans les logiciels vérifiés'}</p></div>
    <a class="btn" href="#v=pc">Ouvrir Mon PC</a>`;
}

export function bindPc(deps) {
  ctx = deps;
  const run = async (fn) => { try { await fn(); } catch (err) { ctx.toast(err.message); } loadPc(); };
  const view = $('#view-pc');
  view.addEventListener('click', (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'scan') run(() => ctx.api('/api/pc/scan', { method: 'POST', body: { force: true } }));
    if (act === 'import') $('#pc-file').click();
    const asset = e.target.closest('[data-asset]')?.dataset.asset;
    if (asset) ctx.openAsset(asset);
  });
  view.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('tr[data-asset]')) ctx.openAsset(e.target.dataset.asset); });
  view.addEventListener('change', (e) => {
    const name = e.target.dataset.toggle;
    const on = e.target.checked;
    if (name === 'auto' || name === 'autostart') run(() => ctx.api('/api/pc', { method: 'PUT', body: { [name]: on } }));
    if (name === 'sync') run(() => ctx.api('/api/settings', { method: 'PUT', body: { auto_sync: on } }));
    if (name === 'desktop') {
      run(async () => {
        if (on && await globalThis.Notification?.requestPermission?.() !== 'granted') throw new Error('Le navigateur a refusé les notifications du bureau.');
        await ctx.api('/api/settings', { method: 'PUT', body: { desktop: on } });
      });
    }
  });
  $('#pc-file').addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    run(async () => {
      let data;
      try { data = JSON.parse((await file.text()).replace(/^﻿/, '')); } catch { throw new Error('Fichier illisible : JSON attendu.'); }
      await ctx.api('/api/pc/import', { method: 'POST', body: data });
    });
  });
}
