/* Vue « Actualité » : panorama monde et France, éditeurs, tendances, fil d'actualité, rapport imprimable. */
import { CWE_FR, vendorKey } from '/shared/news.js';
import { columns, esc, stackedColumns } from './charts.js';

const $ = (sel, root = document) => root.querySelector(sel);
const nf = new Intl.NumberFormat('fr-FR');
const nf1 = new Intl.NumberFormat('fr-FR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const num = (n) => (n == null ? '?' : nf.format(n));
const plural = (n, one, many = `${one}s`) => `${num(n)} ${n > 1 ? many : one}`;
const pct = (x) => (x > 0.99 ? '> 99 %' : `${nf.format(Math.round(x * 100))} %`);
const day = (d, opt = { day: 'numeric', month: 'long' }) => (d ? new Date(`${d}T12:00:00`).toLocaleDateString('fr-FR', opt) : '');
const monthLabel = (m, opt = { month: 'short' }) => new Date(`${m}-15T12:00:00`).toLocaleDateString('fr-FR', opt);
const SEV = { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible' };
const SEV_PLURAL = { critical: 'Critiques', high: 'Élevées', medium: 'Moyennes', low: 'Faibles' };
const TYPE = { alerte: 'Alerte CERT-FR', kev: 'Attaques constatées', critical: 'Faille critique', avis: 'Avis CERT-FR' };
const SORTS = {
  world: ['CVE dans le monde', (v) => v.world.n], critical: ['Failles critiques', (v) => v.world.critical], kev: ['Failles exploitées', (v) => v.kev.year * 100 + v.kev.n],
  france: ['Avis CERT-FR', (v) => v.france.alertes * 0.1 + v.france.avis], rise: ['Plus forte hausse', (v) => v.world.n - v.world.prev],
};

let ctx = null; // { api, toast, openDrawer, openReport, getAssets }
let news = null;
const ui = { zone: '', type: '', vendor: '', mine: false, limit: 15, sort: 'world', q: '', all: false };

/** Évolution par rapport à la période précédente ; en dessous de 10 cas, un pourcentage ne voudrait rien dire. */
export function trend(n, prev) {
  if (prev == null) return '';
  const d = n - prev;
  if (!d) return 'stable';
  const sign = d > 0 ? '+' : '−';
  return prev >= 10 ? `${sign}${nf.format(Math.round((Math.abs(d) / prev) * 100))} %` : `${sign}${nf.format(Math.abs(d))}`;
}
const versus = (n, prev) => { const t = trend(n, prev); return t === 'stable' ? 'stable sur un mois' : `${t} sur un mois`; };
const nameOf = (k) => news.names[k] ?? k;
const link = (url, text) => (/^https:\/\//.test(url) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text);
const nvdLink = (id) => link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, esc(id));
const english = (t) => `<span lang="en">${esc(t)}</span>`;
const mine = () => new Set(ctx.getAssets().map((a) => vendorKey(a.vendor)).filter(Boolean));
const vendorBtn = (k) => (news.vendors.some((v) => v.key === k) ? `<button type="button" class="link" data-vendor="${esc(k)}">${esc(nameOf(k))}</button>` : esc(nameOf(k)));

function fact(label, value, sub) { return `<div><dt>${label}</dt><dd>${value}<small>${sub}</small></dd></div>`; }

function panels() {
  const { world: w, france: f } = news;
  return `<div class="zones">
    <section class="card zone">
      <h2>Dans le monde</h2>
      <dl>
        ${fact('Failles publiées', num(w.n), versus(w.n, w.prev))}
        ${fact('Dont critiques', num(w.severity.critical), versus(w.severity.critical, w.critical_prev))}
        ${fact('Attaques constatées', num(w.kev), versus(w.kev, w.kev_prev))}
      </dl>
      <p class="note">${w.ransomware ? `${plural(w.ransomware, 'faille utilisée', 'failles utilisées')} par des rançongiciels. ` : ''}${w.exploit_delay.median == null ? '' : `Sur un an, la moitié des failles récentes ont été signalées comme exploitées ${plural(w.exploit_delay.median, 'jour')} au plus après leur publication.`}</p>
    </section>
    <section class="card zone">
      <h2>En France</h2>
      <dl>
        ${fact('Avis du CERT-FR', num(f.avis), versus(f.avis, f.avis_prev))}
        ${fact('Alertes lancées', num(f.alertes), versus(f.alertes, f.alertes_prev))}
        ${fact('Failles citées', num(f.cves), 'dans ces avis et alertes')}
      </dl>
      <p class="note">Le CERT-FR est le centre de veille de l'État (ANSSI). Ces chiffres comptent ses publications, pas les attaques subies en France.</p>
    </section>
  </div>`;
}

function alertsHtml() {
  const list = news.france.open_alerts;
  const own = mine();
  return `<section class="card">
    <header class="card-head"><h2>Alertes du CERT-FR en cours</h2><p class="muted">Les menaces jugées les plus graves pour la France, à traiter sans attendre</p></header>
    ${list.length ? `<ul class="alert-list">${list.slice(0, 6).map((a) => `<li>
      <div><strong>${link(a.url, esc(a.title))}</strong>${a.vendors.some((k) => own.has(k)) ? ' <span class="tag own">Dans votre inventaire</span>' : ''}
        <p>${esc(a.summary)}</p>
        <span class="cell-sub">Ouverte le ${day(a.date)}${a.updated !== a.date ? `, mise à jour le ${day(a.updated)}` : ''}${a.cves.length ? `. ${a.cves.map(nvdLink).join(', ')}` : ''}</span></div></li>`).join('')}</ul>
      ${list.length > 6 ? `<p class="note">Et ${plural(list.length - 6, 'alerte plus ancienne', 'alertes plus anciennes')}, sur ${link('https://www.cert.ssi.gouv.fr/alerte/', 'le site du CERT-FR')}.</p>` : ''}` : '<p class="muted">Aucune alerte ouverte.</p>'}
  </section>`;
}

function feedRows() {
  const own = mine();
  return news.feed.filter((f) => (!ui.zone || f.zone === ui.zone) && (!ui.type || f.type === ui.type) && (!ui.vendor || f.vendors.includes(ui.vendor)) && (!ui.mine || f.vendors.some((k) => own.has(k))));
}
function feedHtml() {
  const rows = feedRows();
  const own = mine();
  let last = '';
  const items = rows.slice(0, ui.limit).map((f) => {
    const head = f.date === last ? '' : `<li class="feed-day"><h3>${day(f.date, { weekday: 'long', day: 'numeric', month: 'long' })}</h3></li>`;
    last = f.date;
    const facts = [f.cvss != null && `CVSS ${nf1.format(f.cvss)}`, f.epss != null && `risque d'exploitation ${pct(f.epss)}`, f.type === 'avis' && f.n && plural(f.n, 'faille')].filter(Boolean).join(', ');
    return `${head}<li class="feed-item"><span class="kind ${f.type}">${TYPE[f.type]}</span>
      <div><strong>${link(f.url, f.zone === 'fr' ? esc(f.title) : english(f.title))}</strong>
        <span class="cell-sub">${f.vendors.slice(0, 3).map(vendorBtn).join(', ')}${f.vendors.length && (facts || f.type !== 'avis') ? '. ' : ''}${f.type !== 'avis' ? f.cves.slice(0, 3).map(esc).join(', ') : ''}${facts && f.type !== 'avis' ? ', ' : ''}${facts}</span>
        ${(f.type === 'avis' && f.exploited) || f.ransomware || f.vendors.some((k) => own.has(k)) ? `<div class="tags">${f.vendors.some((k) => own.has(k)) ? '<span class="tag own">Dans votre inventaire</span>' : ''}${f.type === 'avis' && f.exploited ? '<span class="tag kev">Contient une faille exploitée</span>' : ''}${f.ransomware ? '<span class="tag ransom">Rançongiciel</span>' : ''}</div>` : ''}</div></li>`;
  }).join('');
  return `${items ? `<ol class="feed">${items}</ol>` : '<p class="muted">Aucune actualité pour ces filtres.</p>'}
    ${rows.length > ui.limit ? `<button type="button" class="btn" data-more>Afficher la suite (${num(rows.length - ui.limit)})</button>` : ''}`;
}
function feedCard() {
  const opts = (list, cur) => list.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? 'selected' : ''}>${esc(l)}</option>`).join('');
  const vendors = [...new Set(news.feed.flatMap((f) => f.vendors))].map((k) => [k, nameOf(k)]).sort((a, b) => a[1].localeCompare(b[1], 'fr'));
  return `<section class="card" id="news-feed-card">
    <header class="card-head"><h2>Fil d'actualité</h2><p class="muted">${news.window.days} derniers jours, du plus récent au plus ancien</p></header>
    <form class="news-filters" id="news-filters">
      <label>Zone<select name="zone">${opts([['', 'Monde et France'], ['world', 'Monde'], ['fr', 'France']], ui.zone)}</select></label>
      <label>Type<select name="type">${opts([['', 'Tous'], ...Object.entries(TYPE)], ui.type)}</select></label>
      <label>Éditeur<select name="vendor">${opts([['', 'Tous'], ...vendors], ui.vendor)}</select></label>
      <label class="chip"><input type="checkbox" name="mine" ${ui.mine ? 'checked' : ''}>Mes éditeurs seulement</label>
    </form>
    <div id="news-feed">${feedHtml()}</div>
  </section>`;
}

function vendorRows() {
  const q = vendorKey(ui.q);
  const f = SORTS[ui.sort][1];
  return news.vendors.filter((v) => !q || v.key.includes(q) || vendorKey(v.name).includes(q)).sort((a, b) => f(b) - f(a) || b.world.n - a.world.n);
}
function vendorTable() {
  const rows = vendorRows();
  const max = Math.max(1, ...news.vendors.map((v) => v.world.n));
  const own = mine();
  return `<div class="table-wrap"><table class="data-table vendor-table"><thead><tr><th>Éditeur</th><th>CVE dans le monde</th><th class="num">Évolution</th><th class="num">Critiques</th><th class="num">Exploitées sur un an</th><th class="num">Avis CERT-FR</th><th class="num">Alertes</th></tr></thead>
    <tbody>${rows.slice(0, ui.all || ui.q ? 200 : 15).map((v) => `<tr class="clickable" data-vendor="${esc(v.key)}" tabindex="0"><td><strong>${esc(v.name)}</strong>${own.has(v.key) ? '<span class="cell-sub">Dans votre inventaire</span>' : ''}</td>
      <td><div class="bar-cell"><span class="b" style="width:${(v.world.n / max) * 100}%"></span><span>${num(v.world.n)}</span></div></td>
      <td class="num">${trend(v.world.n, v.world.prev)}</td><td class="num">${num(v.world.critical)}</td><td class="num">${num(v.kev.year)}</td><td class="num">${num(v.france.avis)}</td><td class="num">${num(v.france.alertes)}</td></tr>`).join('')}</tbody></table></div>
    ${rows.length ? '' : '<p class="muted">Cet éditeur ne figure pas parmi les plus cités du mois.</p>'}
    ${!ui.all && !ui.q && rows.length > 15 ? `<button type="button" class="btn" data-all>Afficher les ${rows.length} éditeurs</button>` : ''}`;
}
function vendorCard() {
  return `<section class="card">
    <header class="card-head"><div><h2>Par éditeur</h2><p class="muted">Cliquez sur un éditeur pour voir ses failles, ses produits et ses avis</p></div></header>
    <form class="news-filters" id="vendor-filters"><label>Rechercher un éditeur<input type="search" name="q" value="${esc(ui.q)}" autocomplete="off"></label>
      <label>Trier par<select name="sort">${Object.entries(SORTS).map(([k, [l]]) => `<option value="${k}" ${k === ui.sort ? 'selected' : ''}>${l}</option>`).join('')}</select></label></form>
    <div id="vendor-table">${vendorTable()}</div>
  </section>`;
}

const meters = (rows, max) => `<ul class="meters">${rows.map((r) => `<li><span>${r.label}</span><span class="val">${r.value}</span><span class="meter"><span style="width:${(r.n / max) * 100}%"></span></span></li>`).join('')}</ul>`;
const cweLabel = (id) => (CWE_FR[id] ? `${esc(CWE_FR[id])} <span class="muted">${esc(id)}</span>` : link(`https://cwe.mitre.org/data/definitions/${id.slice(4)}.html`, esc(id)));

function trendsHtml() {
  const none = news.weeks.reduce((s, w) => s + w.none, 0);
  return `<section class="card">
      <header class="card-head"><h2>Tendance sur douze mois</h2><p class="muted">Mois complets uniquement ; chaque graphique a sa propre échelle</p></header>
      <div class="trio">
        <div><h3>Failles publiées dans le monde</h3><div class="chart small" id="news-m-cves"></div></div>
        <div><h3>Nouvelles failles exploitées</h3><div class="chart small" id="news-m-kev"></div></div>
        <div><h3>Avis du CERT-FR</h3><div class="chart small" id="news-m-avis"></div></div>
      </div>
    </section>
    <div class="duo">
      <section class="card"><header class="card-head"><h2>Gravité des failles publiées</h2><p class="muted">Huit dernières semaines, monde</p>
        <div class="legend">${Object.entries(SEV_PLURAL).map(([k, l]) => `<span><i class="dot ${k}"></i>${l}</span>`).join('')}</div></header>
        <div class="chart" id="news-weeks"></div>${none ? `<p class="note">${plural(none, 'faille sans score CVSS n\'est pas représentée', 'failles sans score CVSS ne sont pas représentées')}.</p>` : ''}</section>
      <section class="card"><header class="card-head"><h2>Risque en forte hausse</h2><p class="muted">Probabilité d'exploitation sous 30 jours (EPSS), comparée à il y a un mois</p></header>
        ${news.risers.length ? `<ul class="riser-list">${news.risers.slice(0, 6).map((r) => `<li><span class="up">${pct(r.epss)}<small>${r.before != null ? `avant : ${pct(r.before)}` : r.recent ? 'nouvelle' : 'avant : < 10 %'}</small></span><div><strong>${english(r.title)}</strong><span class="cell-sub">${r.vendor ? `${esc(r.vendor)}. ` : ''}${nvdLink(r.id)}${r.kev ? ', déjà exploitée' : ''}</span></div></li>`).join('')}</ul>` : '<p class="muted">Aucune hausse marquante.</p>'}</section>
      <section class="card"><header class="card-head"><h2>Types de failles les plus fréquents</h2><p class="muted">Monde, 30 jours, et évolution sur un mois</p></header>
        ${meters(news.cwe.map((c) => ({ label: cweLabel(c.id), n: c.n, value: `${num(c.n)} <small>${trend(c.n, c.prev)}</small>` })), news.cwe[0]?.n ?? 1)}</section>
      <section class="card"><header class="card-head"><h2>Risques cités par le CERT-FR</h2><p class="muted">France, nombre d'avis et d'alertes en 30 jours</p></header>
        ${meters(news.risks.map((r) => ({ label: esc(r.label), n: r.n, value: num(r.n) })), news.risks[0]?.n ?? 1)}</section>
    </div>`;
}

export function drawNews() {
  if (!news || $('#view-news').hidden) return;
  const full = (m) => monthLabel(m.month, { month: 'long', year: 'numeric' });
  for (const [id, key, label] of [['cves', 'cves', 'Failles publiées'], ['kev', 'kev', 'Failles exploitées ajoutées'], ['avis', 'avis', 'Avis du CERT-FR']]) {
    columns($(`#news-m-${id}`), news.months.map((m) => ({ label: monthLabel(m.month), title: full(m), value: m[key] ?? 0 })), { label });
  }
  stackedColumns($('#news-weeks'), news.weeks, { keys: ['critical', 'high', 'medium', 'low'], labels: SEV_PLURAL, totalLabel: 'Total', aria: 'Failles publiées par semaine' });
}

function render() {
  const age = (Date.now() - Date.parse(news.generated_at)) / 3600000;
  $('#news-sub').textContent = `${day(news.window.from)} au ${day(news.window.to, { day: 'numeric', month: 'long', year: 'numeric' })}. Données collectées le ${new Date(news.generated_at).toLocaleString('fr-FR', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}`;
  $('#news-body').innerHTML = `${age > 72 ? `<p class="stale" role="status"><strong>Ces données ont ${plural(Math.floor(age / 24), 'jour')}.</strong> La collecte quotidienne n'a pas pu être lue ; le dernier relevé disponible est affiché.</p>` : ''}
    ${panels()}${alertsHtml()}${feedCard()}${vendorCard()}${trendsHtml()}
    <p class="note">Sources : NVD (NIST), CISA KEV, FIRST EPSS et CERT-FR (ANSSI). Les titres des failles mondiales sont publiés en anglais. Une faille peut concerner plusieurs éditeurs.</p>`;
  drawNews();
}

export async function loadNews() {
  try {
    if (!news) $('#news-body').innerHTML = '<p class="muted">Chargement de l\'actualité…</p>';
    const d = await ctx.api('/api/news');
    if (news?.generated_at === d.generated_at && $('#news-feed')) { drawNews(); return; }
    news = d;
    render();
  } catch (err) { $('#news-body').innerHTML = `<section class="card"><p>L'actualité n'a pas pu être chargée : ${esc(err.message)}</p></section>`; }
}

const cveTable = (list) => `<table class="data-table"><thead><tr><th>Faille</th><th class="num">CVSS</th><th class="num">EPSS</th></tr></thead><tbody>${list.map((c) => `<tr><td><strong>${nvdLink(c.id)}</strong>${c.kev ? ' <span class="tag kev">Exploitée</span>' : ''}<span class="cell-sub">${english(c.title)}</span></td><td class="num">${c.cvss == null ? '?' : `<i class="dot ${c.severity}"></i> ${nf1.format(c.cvss)}<span class="cell-sub">${SEV[c.severity]}</span>`}</td><td class="num">${c.epss == null ? '< 10 %' : pct(c.epss)}</td></tr>`).join('')}</tbody></table>`;

function openVendor(key) {
  const v = news.vendors.find((x) => x.key === key);
  if (!v) return;
  const alerts = news.france.open_alerts.filter((a) => a.vendors.includes(key));
  const assets = ctx.getAssets().filter((a) => vendorKey(a.vendor) === key);
  ctx.openDrawer(`<header class="drawer-head"><div><h1 id="drawer-title">${esc(v.name)}</h1><p class="muted">Situation sur ${news.window.days} jours, monde et France</p></div><button class="icon-btn" id="drawer-close" type="button" aria-label="Fermer">✕</button></header>
    <section class="card zone"><h2>Dans le monde</h2><dl>${fact('Failles publiées', num(v.world.n), versus(v.world.n, v.world.prev))}${fact('Critiques', num(v.world.critical), `et ${plural(v.world.high, 'élevée')}`)}${fact('Exploitées sur un an', num(v.kev.year), `dont ${num(v.kev.n)} ce mois-ci${v.kev.ransomware ? `, ${num(v.kev.ransomware)} par rançongiciel` : ''}`)}</dl></section>
    <section class="card zone"><h2>En France</h2><dl>${fact('Avis du CERT-FR', num(v.france.avis), versus(v.france.avis, v.france.prev))}${fact('Alertes lancées', num(v.france.alertes), `${num(alerts.length)} en cours`)}</dl>
      ${alerts.length ? `<p><strong>Alerte en cours</strong> : ${alerts.map((a) => link(a.url, esc(a.title))).join(' ; ')}</p>` : ''}
      ${v.avis.length ? `<h3>Derniers avis</h3><ul class="plain">${v.avis.map((a) => `<li>${link(a.url, esc(a.title))}<span class="cell-sub">${day(a.date)}, ${plural(a.n, 'faille')}</span></li>`).join('')}</ul>` : '<p class="muted">Aucun avis ce mois-ci.</p>'}</section>
    ${assets.length ? `<section class="card"><h2>Dans votre inventaire</h2><ul class="plain">${assets.slice(0, 12).map((a) => `<li><strong>${esc(a.name)}</strong><span class="cell-sub">${a.open_count ? plural(a.open_count, 'faille ouverte', 'failles ouvertes') : 'Aucune faille ouverte suivie'}</span></li>`).join('')}</ul></section>` : ''}
    ${v.cves.length ? `<section class="card"><h2>Failles à surveiller</h2><p class="muted">Classées par exploitation constatée, risque d'exploitation, puis gravité</p>${cveTable(v.cves)}</section>` : ''}
    ${v.products.length ? `<section class="card"><h2>Produits et types de failles</h2>${meters(v.products.map((p) => ({ label: esc(p.name), n: p.n, value: num(p.n) })), v.products[0].n)}${v.cwe.length ? `<h3>Types les plus fréquents</h3>${meters(v.cwe.map((c) => ({ label: cweLabel(c.id), n: c.n, value: num(c.n) })), v.cwe[0].n)}` : ''}</section>` : ''}`);
}

function reportHtml() {
  const { world: w, france: f } = news;
  const own = mine();
  const own30 = news.feed.filter((x) => x.vendors.some((k) => own.has(k)) && x.type !== 'avis').slice(0, 10);
  const byWorld = [...news.vendors].sort((a, b) => b.world.n - a.world.n).slice(0, 10);
  const byFr = news.vendors.filter((v) => v.france.avis).sort((a, b) => b.france.avis - a.france.avis).slice(0, 10);
  const byKev = news.vendors.filter((v) => v.kev.year).sort((a, b) => b.kev.year - a.kev.year).slice(0, 10);
  const t = (head, rows) => `<table class="data-table"><thead><tr>${head.map((h, i) => `<th${i ? ' class="num"' : ''}>${h}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td${i ? ' class="num"' : ''}>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  const feed = (list) => `<ul class="plain">${list.map((x) => `<li><strong>${x.zone === 'fr' ? esc(x.title) : english(x.title)}</strong><span class="cell-sub">${day(x.date)}, ${TYPE[x.type][0].toLowerCase()}${TYPE[x.type].slice(1)}. ${x.cves.slice(0, 3).map(esc).join(', ')}</span></li>`).join('')}</ul>`;
  return `<h1>Actualité des vulnérabilités</h1>
    <p>Monde et France, du ${day(news.window.from)} au ${day(news.window.to, { day: 'numeric', month: 'long', year: 'numeric' })}</p>
    <dl class="report-kpis by3">
      <div><dt>Failles publiées, monde</dt><dd>${num(w.n)}</dd>${versus(w.n, w.prev)}</div><div><dt>Critiques, monde</dt><dd>${num(w.severity.critical)}</dd>${versus(w.severity.critical, w.critical_prev)}</div><div><dt>Attaques constatées</dt><dd>${num(w.kev)}</dd>${versus(w.kev, w.kev_prev)}</div>
      <div><dt>Avis du CERT-FR</dt><dd>${num(f.avis)}</dd>${versus(f.avis, f.avis_prev)}</div><div><dt>Alertes du CERT-FR</dt><dd>${num(f.alertes)}</dd>${versus(f.alertes, f.alertes_prev)}</div><div><dt>Alertes en cours</dt><dd>${num(f.open_alerts.length)}</dd></div>
    </dl>
    <h2>Alertes en cours en France</h2>${f.open_alerts.length ? `<ul class="plain">${f.open_alerts.slice(0, 8).map((a) => `<li><strong>${esc(a.title)}</strong><span class="cell-sub">Ouverte le ${day(a.date)}. ${a.cves.map(esc).join(', ')}</span><p>${esc(a.summary)}</p></li>`).join('')}</ul>` : '<p>Aucune.</p>'}
    ${own30.length ? `<h2>Ce qui touche vos éditeurs</h2>${feed(own30)}` : ''}
    <h2>Dernières attaques constatées dans le monde</h2>${feed(news.feed.filter((x) => x.type === 'kev').slice(0, 10))}
    <h2>Éditeurs les plus touchés dans le monde</h2>${t(['Éditeur', 'CVE', 'Évolution', 'Critiques', 'Exploitées sur un an'], byWorld.map((v) => [esc(v.name), num(v.world.n), trend(v.world.n, v.world.prev), num(v.world.critical), num(v.kev.year)]))}
    <h2>Éditeurs les plus cités par le CERT-FR</h2>${t(['Éditeur', 'Avis', 'Mois précédent', 'Alertes'], byFr.map((v) => [esc(v.name), num(v.france.avis), num(v.france.prev), num(v.france.alertes)]))}
    <h2>Éditeurs les plus attaqués sur un an</h2>${t(['Éditeur', 'Failles exploitées', 'Dont ce mois-ci', 'Par rançongiciel'], byKev.map((v) => [esc(v.name), num(v.kev.year), num(v.kev.n), num(v.kev.ransomware)]))}
    <h2>Tendance sur douze mois</h2>${t(['Mois', 'Failles publiées', 'Nouvelles exploitées', 'Avis CERT-FR', 'Alertes CERT-FR'], news.months.map((m) => [monthLabel(m.month, { month: 'long', year: 'numeric' }), num(m.cves), num(m.kev), num(m.avis), num(m.alertes)]))}
    <h2>Types de failles les plus fréquents</h2>${t(['Type', 'Nombre', 'Évolution'], news.cwe.map((c) => [cweLabel(c.id), num(c.n), trend(c.n, c.prev)]))}
    <p class="muted">Sources : NVD (NIST), CISA KEV, FIRST EPSS, CERT-FR (ANSSI). Données collectées le ${new Date(news.generated_at).toLocaleString('fr-FR')}. Les chiffres français comptent les publications du CERT-FR, pas les attaques subies en France.</p>`;
}

export function bindNews(deps) {
  ctx = deps;
  const view = $('#view-news');
  $('#btn-news-report').addEventListener('click', () => { if (news) ctx.openReport(reportHtml()); else ctx.toast("L'actualité n'est pas encore chargée."); });
  const refreshFeed = () => { $('#news-feed').innerHTML = feedHtml(); };
  view.addEventListener('click', (e) => {
    const vendor = e.target.closest('[data-vendor]')?.dataset.vendor;
    if (vendor) openVendor(vendor);
    if (e.target.closest('[data-more]')) { ui.limit += 30; refreshFeed(); }
    if (e.target.closest('[data-all]')) { ui.all = true; $('#vendor-table').innerHTML = vendorTable(); }
  });
  view.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('tr[data-vendor]')) openVendor(e.target.dataset.vendor); });
  view.addEventListener('submit', (e) => e.preventDefault());
  view.addEventListener('change', (e) => {
    const { name, value, checked, form } = e.target;
    if (form?.id === 'news-filters') { ui[name] = name === 'mine' ? checked : value; ui.limit = 15; refreshFeed(); }
    if (name === 'sort') { ui.sort = value; $('#vendor-table').innerHTML = vendorTable(); }
  });
  view.addEventListener('input', (e) => { if (e.target.name === 'q') { ui.q = e.target.value; $('#vendor-table').innerHTML = vendorTable(); } });
}
