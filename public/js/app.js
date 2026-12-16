import {
  CRITICALITY, EXPOSURES, OPEN_STATUSES, SSVC_DECISIONS, SSVC_LABEL, STATUSES, STATUS_LABEL, TIERS, TIER_LABEL, WEATHER_LEVELS, WEIGHTS,
} from '/shared/scoring.js';
import { ASSET_CSV_EXAMPLE } from '/shared/model.js';
import { esc, hbars, hideTip, lineChart, stackedColumns, weatherIcon } from './charts.js';
import { bindPc, loadPc, pcStrip } from './pc.js';
import { bindNews, drawNews, loadNews } from './news.js';
import { bindSoc, editInfra, loadSoc, openAlert, socHome, socWatchCard } from './soc.js';
import { bindVisit, forgetVisit, visitHome } from './visit.js';

/* =====================================================================
   État, utilitaires
   ===================================================================== */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const DEFAULT_FILTERS = {
  q: '', tier: [], status: [], exploited: '', detected_within: '', vendor: '', product: '', perimeter: '', asset: '',
  exposure: '', ssvc: '', cvss_min: '', cvss_max: '', epss_min: '', published_from: '', published_to: '', detected_from: '', detected_to: '', overdue: '',
};
const ARRAY_FILTERS = new Set(['tier', 'status']);
const WEATHER_LABEL = Object.fromEntries(WEATHER_LEVELS.map((l) => [l.key, l.label]));
const LEVEL_BY_KEY = Object.fromEntries(WEATHER_LEVELS.map((l) => [l.key, l]));

const state = {
  meta: null,
  filters: structuredClone(DEFAULT_FILTERS),
  sort: 'priority',
  dir: 'desc',
  page: 1,
  pageSize: 25,
  dashboard: null,
  view: 'dashboard',
  detailId: null,
  lastFocus: null,
  selected: new Set(),
  author: localStorage.getItem('veille.author') || '',
};

const nf1 = new Intl.NumberFormat('fr-FR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const fmtScore = (v) => (v == null ? '—' : nf1.format(v));
const fmtPct = (p, d = 1) => (p == null ? '—' : `${new Intl.NumberFormat('fr-FR', { maximumFractionDigits: d, minimumFractionDigits: p * 100 < 10 && d ? d : 0 }).format(p * 100)} %`);
const fmtDate = (iso) => (iso ? new Date(iso.length === 10 ? `${iso}T12:00:00` : iso).toLocaleDateString('fr-FR') : '—');
const fmtDateTime = (iso) => (iso ? new Date(iso).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }) : '—');
const DAY = 86400000;
function relDays(iso) {
  if (!iso) return '—';
  const d = Math.floor((Date.now() - Date.parse(iso)) / DAY);
  if (d <= 0) return "aujourd'hui";
  if (d === 1) return 'hier';
  if (d < 60) return `il y a ${d} j`;
  return `il y a ${Math.round(d / 30)} mois`;
}
function relTime(iso) {
  if (!iso) return 'jamais';
  const min = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (min < 1) return "à l'instant";
  if (min < 60) return `il y a ${min} min`;
  if (min < 48 * 60) return `il y a ${Math.round(min / 60)} h`;
  return `il y a ${Math.round(min / 1440)} j`;
}
const safeUrl = (u) => { try { const x = new URL(u); return ['http:', 'https:'].includes(x.protocol) ? x.href : null; } catch { return null; } };

async function api(path, { method = 'GET', body } = {}) {
  // Mode autonome : l'API est fournie par js/local/backend.js, sans serveur
  if (globalThis.VEILLE_BACKEND) return globalThis.VEILLE_BACKEND.request(path, { method, body });
  const res = await fetch(path, {
    method,
    headers: body !== undefined ? { 'content-type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text();
  if (!res.ok) throw new Error(data?.error ?? `Erreur ${res.status}`);
  return data;
}

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 4200);
}

function download(name, content, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([content], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
const today = () => new Date().toLocaleDateString('sv-SE');

const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const tierBadge = (tier, score) => `<span class="badge ${tier}"><i class="dot ${tier}"></i>${score != null ? `<span class="score">${score}</span>` : ''} ${esc(TIER_LABEL[tier])}</span>`;
const SSVC_FR = Object.fromEntries(SSVC_DECISIONS.map((d) => [d.key, d.fr]));
const ssvcTag = (s) => `<span class="tag ssvc" title="Décision SSVC (CISA) : ${esc(SSVC_FR[s])}">SSVC ${esc(SSVC_LABEL[s])}</span>`;
const statusPill = (s) => `<span class="status-pill ${s}">${esc(STATUS_LABEL[s])}</span>`;

/* =====================================================================
   URL (hash) <-> état : vue, filtres, CVE ouverte
   ===================================================================== */
function filtersToParams(f, { skipStatus = false } = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) {
    if (skipStatus && k === 'status') continue;
    if (Array.isArray(v) ? v.length : v !== '' && v != null) p.set(k, Array.isArray(v) ? v.join(',') : v);
  }
  return p;
}

function writeHash() {
  const p = filtersToParams(state.filters);
  if (state.view !== 'dashboard') p.set('v', state.view);
  if (state.detailId) p.set('cve', state.detailId);
  if (state.sort !== 'priority' || state.dir !== 'desc') p.set('sort', `${state.sort}:${state.dir}`);
  const h = p.toString();
  history.replaceState(null, '', h ? `#${h}` : location.pathname);
}

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  const f = structuredClone(DEFAULT_FILTERS);
  for (const k of Object.keys(f)) {
    if (!p.has(k)) continue;
    f[k] = ARRAY_FILTERS.has(k) ? p.get(k).split(',').filter(Boolean) : p.get(k);
  }
  const [sort, dir] = (p.get('sort') || 'priority:desc').split(':');
  const filtered = Object.entries(f).some(([k, v]) => k !== 'perimeter' && v.length);
  return { view: p.get('v') || (filtered ? 'list' : 'dashboard'), cve: p.get('cve'), filters: f, sort, dir };
}

/* =====================================================================
   Navigation
   ===================================================================== */
function showView(view) {
  state.view = ['dashboard', 'news', 'soc', 'pc', 'list', 'alerts', 'sources', 'method'].includes(view) && (view !== 'pc' || globalThis.VEILLE_BACKEND) ? view : 'dashboard';
  $$('.view').forEach((v) => { v.hidden = v.id !== `view-${state.view}`; });
  $$('.nav a').forEach((a) => {
    if (a.dataset.view === state.view) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  window.scrollTo({ top: 0 });
  if (state.view === 'alerts') loadAlerts();
  if (state.view === 'sources') loadSources();
  if (state.view === 'pc') loadPc();
  if (state.view === 'news') loadNews();
  if (state.view === 'soc') loadSoc();
  if (state.view === 'dashboard') { socHome(); if (state.dashboard) visitHome(); }
  if (state.view === 'dashboard' && state.dashboard) renderCharts(state.dashboard);
  writeHash();
}

/* =====================================================================
   Filtres
   ===================================================================== */
function buildFilterControls() {
  const m = state.meta;
  $('#f-tier').innerHTML = '<legend class="sr-only">Niveau</legend>' + TIERS.map((t) =>
    `<label class="chip"><input type="checkbox" name="tier" value="${t.key}"><i class="dot ${t.key}"></i>${esc(t.label)}</label>`).join('');
  $('#f-status .dropdown-panel').innerHTML = `
    <div class="quick"><button type="button" class="btn small" data-quick="open">Ouvertes</button><button type="button" class="btn small" data-quick="all">Toutes</button></div>
    ${STATUSES.map((s) => `<label><input type="checkbox" name="status" value="${s.key}"> ${statusPill(s.key)}</label>`).join('')}`;
  const form = $('#filters');
  form.vendor.innerHTML = '<option value="">Tous</option>' + m.vendors.map((v) => `<option>${esc(v.vendor)}</option>`).join('');
  form.perimeter.innerHTML = '<option value="">Tous</option>' + m.perimeters.map((p) => `<option>${esc(p)}</option>`).join('');
  form.asset.innerHTML = '<option value="">Tous</option>' + m.assets.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
  form.exposure.innerHTML = '<option value="">Toutes</option>' + m.exposures.map((e) => `<option value="${e.key}">${esc(e.label)}</option>`).join('');
  form.ssvc.innerHTML = '<option value="">Toutes</option>' + SSVC_DECISIONS.map((d) => `<option value="${d.key}">${d.label} — ${esc(d.fr)}</option>`).join('');
  $('#bulk-bar').status.innerHTML = '<option value="">Inchangé</option>' + STATUSES.map((s) => `<option value="${s.key}">${esc(s.label)}</option>`).join('');
  const adv = $('#filters-advanced');
  if (!adv.querySelector('[name="overdue"]')) {
    adv.insertAdjacentHTML('beforeend', '<label class="chip" style="align-self:flex-end"><input type="checkbox" name="overdue" value="yes">Hors SLA uniquement</label>');
  }
}

function updateProductOptions() {
  const form = $('#filters');
  const vendor = state.meta.vendors.find((v) => v.vendor === state.filters.vendor);
  const products = vendor ? vendor.products : [...new Set(state.meta.vendors.flatMap((v) => v.products))].sort();
  form.product.innerHTML = '<option value="">Tous</option>' + products.map((p) => `<option>${esc(p)}</option>`).join('');
  form.product.value = products.includes(state.filters.product) ? state.filters.product : '';
}

function syncFormFromState() {
  const f = state.filters;
  const form = $('#filters');
  form.q.value = f.q;
  $$('input[name="tier"]', form).forEach((i) => { i.checked = f.tier.includes(i.value); });
  $$('input[name="status"]', form).forEach((i) => { i.checked = f.status.includes(i.value); });
  $$('input[name="exploited"]', form).forEach((i) => { i.checked = i.value === f.exploited; });
  $$('input[name="detected_within"]', form).forEach((i) => { i.checked = i.value === String(f.detected_within); });
  for (const k of ['vendor', 'perimeter', 'asset', 'exposure', 'ssvc', 'cvss_min', 'cvss_max', 'epss_min', 'published_from', 'published_to', 'detected_from', 'detected_to']) form[k].value = f[k];
  updateProductOptions();
  form.overdue.checked = f.overdue === 'yes';
  const n = f.status.length;
  $('#f-status summary span').textContent = n === 0 ? 'tous' : n === 2 && OPEN_STATUSES.every((s) => f.status.includes(s)) ? 'ouverts' : n === 1 ? STATUS_LABEL[f.status[0]] : `${n} sélectionnés`;
  const active = Object.entries(f).filter(([k, v]) => (Array.isArray(v) ? v.length : v !== '' && v != null)).length;
  $('#reset-filters').hidden = active === 0;
  $('#filter-count').textContent = active;
  const advancedActive = ['detected_within', 'vendor', 'product', 'perimeter', 'asset', 'exposure', 'ssvc', 'cvss_min', 'cvss_max', 'epss_min', 'published_from', 'published_to', 'detected_from', 'detected_to', 'overdue'].some((k) => f[k] !== '');
  if (advancedActive) { $('#filters-advanced').hidden = false; $('#toggle-advanced').setAttribute('aria-expanded', 'true'); }
}

function readForm() {
  const form = $('#filters');
  const f = structuredClone(DEFAULT_FILTERS);
  f.q = form.q.value.trim();
  f.tier = $$('input[name="tier"]:checked', form).map((i) => i.value);
  f.status = $$('input[name="status"]:checked', form).map((i) => i.value);
  f.exploited = $('input[name="exploited"]:checked', form)?.value ?? '';
  f.detected_within = $('input[name="detected_within"]:checked', form)?.value ?? '';
  for (const k of ['vendor', 'product', 'perimeter', 'asset', 'exposure', 'ssvc', 'cvss_min', 'cvss_max', 'epss_min', 'published_from', 'published_to', 'detected_from', 'detected_to']) f[k] = form[k].value;
  f.overdue = form.overdue.checked ? 'yes' : '';
  return f;
}

function setFilters(patch, { scroll = false } = {}) {
  state.filters = { ...state.filters, ...patch };
  state.page = 1;
  syncFormFromState();
  writeHash();
  refresh();
  if (scroll && state.view !== 'list') showView('list');
}

function bindFilters() {
  const form = $('#filters');
  const onChange = () => {
    const before = state.filters.vendor;
    state.filters = readForm();
    if (before !== state.filters.vendor) { updateProductOptions(); state.filters.product = ''; }
    state.page = 1;
    syncFormFromState();
    writeHash();
    refresh();
  };
  form.addEventListener('submit', (e) => e.preventDefault());
  form.addEventListener('change', (e) => { if (e.target.name !== 'q') onChange(); });
  form.q.addEventListener('input', debounce(onChange, 250));
  $('#f-status .dropdown-panel').addEventListener('click', (e) => {
    const q = e.target.closest('[data-quick]')?.dataset.quick;
    if (!q) return;
    $$('input[name="status"]', form).forEach((i) => { i.checked = q === 'open' && OPEN_STATUSES.includes(i.value); });
    onChange();
  });
  document.addEventListener('click', (e) => { const d = $('#f-status'); if (d.open && !d.contains(e.target)) d.open = false; });
  $('#toggle-advanced').addEventListener('click', (e) => {
    const adv = $('#filters-advanced');
    adv.hidden = !adv.hidden;
    e.currentTarget.setAttribute('aria-expanded', String(!adv.hidden));
  });
  $('#reset-filters').addEventListener('click', () => setFilters(structuredClone(DEFAULT_FILTERS)));
}

/* =====================================================================
   Chargement des données du tableau de bord
   ===================================================================== */
/** L'accueil ne suit que le périmètre ; les autres filtres ne concernent que la liste. */
const scopeParams = () => new URLSearchParams(state.filters.perimeter ? { perimeter: state.filters.perimeter } : {});
let refreshSeq = 0;
async function refresh() {
  const seq = ++refreshSeq;
  const dashParams = scopeParams();
  const listParams = filtersToParams(state.filters);
  listParams.set('sort', state.sort);
  listParams.set('dir', state.dir);
  listParams.set('page', state.page);
  listParams.set('page_size', state.pageSize);
  try {
    const [dash, list] = await Promise.all([api(`/api/dashboard?${dashParams}`), api(`/api/cves?${listParams}`)]);
    if (seq !== refreshSeq) return;
    state.dashboard = dash;
    renderWeather(dash.weather);
    renderKpis(dash.kpis);
    renderPerimeters(dash.perimeters);
    if (state.view === 'dashboard') renderCharts(dash);
    renderTable(list);
    const exportParams = filtersToParams(state.filters);
    exportParams.set('sort', state.sort);
    exportParams.set('dir', state.dir);
    $('#export-csv').href = `/api/cves/export.csv?${exportParams}`;
    const scope = state.filters.perimeter;
    $('#scope-note').textContent = scope ? `Périmètre affiché : ${scope}` : new Date().toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
    $('#scope-clear').hidden = !scope;
    if (state.meta.mode === 'local') pcStrip();
    visitHome();
  } catch (err) {
    toast(`Chargement impossible : ${err.message}`);
  }
}

/* =====================================================================
   Météo, KPIs, périmètres
   ===================================================================== */
/** Niveau affiché : jamais « calme » ou « modérée » tant que l'analyse SOC signale une urgence. L'indice, lui, n'est pas modifié. */
function shownLevel(w) {
  const n = state.filters.perimeter ? 0 : state.socUrgent ?? 0;
  if (!n || !['calm', 'moderate'].includes(w.level)) return { ...LEVEL_BY_KEY[w.level], note: '' };
  return {
    ...LEVEL_BY_KEY.alert, advice: `L'analyse SOC signale ${n > 1 ? `${n} alertes urgentes` : 'une alerte urgente'} sur votre infrastructure : à traiter en premier.`,
    note: "L'indice ne compte que les failles de la page « Vulnérabilités », pas les alertes de l'analyse SOC.",
  };
}
function renderWeather(w) {
  const lvl = shownLevel(w);
  const el = $('#weather');
  el.className = `sky ${lvl.key}`;
  const delta = w.previous_7d == null ? null : w.index - w.previous_7d;
  const deltaText = delta == null ? '' : delta === 0 ? 'Stable depuis 7 jours' : `${delta > 0 ? 'En hausse' : 'En baisse'} de ${Math.abs(delta)} point${Math.abs(delta) > 1 ? 's' : ''} en 7 jours`;
  el.innerHTML = `
    ${weatherIcon(lvl.key)}
    <h2>${esc(lvl.label)}</h2>
    <p class="sky-advice">${esc(lvl.advice)}</p>
    <p class="sky-index"><strong>${w.index}</strong> sur 100<span>${esc(deltaText)}</span></p>
    <div class="scale" aria-hidden="true">
      <div class="scale-bar"><span class="calm"></span><span class="moderate"></span><span class="alert"></span><span class="storm"></span>
        <i class="scale-marker" style="left:${Math.min(100, Math.max(0, w.index))}%"></i></div>
      <div class="scale-labels"><span>Calme</span><span>Modérée</span><span>Alerte forte</span><span>Tempête</span></div>
    </div>
    ${w.capped || lvl.note ? `<p class="sky-note">${esc(lvl.note || w.capped)}</p>` : ''}
    <p class="sky-note"><a href="#v=method">Comprendre l'indice</a></p>`;
  const list = $('#contributors');
  list.innerHTML = w.contributors.length ? `<ol class="contributors">${w.contributors.map((c) => `
    <li><button type="button" data-cve="${esc(c.id)}">
      ${tierBadge(c.tier, c.priority)}
      <span class="c-title"><strong>${esc(c.title)}</strong><span class="cell-sub">${esc(c.id)}${c.exploited ? ', déjà exploitée' : ''}</span></span>
      <span class="c-share" title="Part dans l'indice">${Math.round(c.share * 100)} %</span>
    </button></li>`).join('')}</ol>` : '<p class="muted">Aucune faille ouverte ici.</p>';
  $$('[data-cve]', list).forEach((b) => b.addEventListener('click', () => openDetail(b.dataset.cve)));
}

function kpiTile({ label, value, unit = '', sub = '', onClick, dot }, i) {
  const tag = onClick ? 'button' : 'div';
  return `<${tag} class="kpi" ${onClick ? `type="button" data-kpi="${i}"` : ''}>
    <span class="kpi-label">${dot ? `<i class="dot ${dot}"></i>` : ''}${esc(label)}</span>
    <span class="kpi-value">${value}${unit ? `<small>${unit}</small>` : ''}</span>
    <span class="kpi-sub">${sub}</span></${tag}>`;
}

function deltaText(cur, prev, label) {
  if (prev == null) return '';
  const d = cur - prev;
  if (d === 0) return `Stable ${label}`;
  return `${d > 0 ? '+' : '−'}${Math.abs(d)} ${label}`;
}

function renderKpis(k) {
  const open = { status: [...OPEN_STATUSES] };
  const mttr = k.mttr_days == null ? '—' : nf1.format(k.mttr_days);
  const crit = k.mttr_by_tier?.critical;
  // Chaque chiffre ouvre la liste correspondante, en gardant le périmètre affiché
  const go = (patch) => () => setFilters({ ...structuredClone(DEFAULT_FILTERS), perimeter: state.filters.perimeter, ...patch }, { scroll: true });
  const tiles = [
    { label: 'Critiques ouvertes', dot: 'critical', value: k.open_critical, sub: `sur ${k.open_total} ouvertes`, onClick: go({ ...open, tier: ['critical'] }) },
    { label: 'Déjà exploitées', value: k.exploited_open, sub: 'par des attaquants', onClick: go({ ...open, exploited: 'yes' }) },
    { label: 'En retard', value: k.overdue, sub: 'délai de correction dépassé', onClick: go({ ...open, overdue: 'yes' }) },
    { label: 'Nouvelles, 7 jours', value: k.new_7d, sub: deltaText(k.new_7d, k.new_prev_7d, 'par rapport aux 7 jours précédents'), onClick: go({ detected_within: '7' }) },
    { label: 'Nouvelles, 30 jours', value: k.new_30d, sub: deltaText(k.new_30d, k.new_prev_30d, 'par rapport aux 30 jours précédents'), onClick: go({ detected_within: '30' }) },
    { label: 'Délai moyen de correction', value: mttr, unit: k.mttr_days == null ? '' : ' j', sub: `${k.mttr_count} correction${k.mttr_count > 1 ? 's' : ''} en 90 jours${crit?.days != null ? `, critiques : ${nf1.format(crit.days)} j` : ''}` },
  ];
  const el = $('#kpis');
  el.innerHTML = tiles.map(kpiTile).join('');
  $$('[data-kpi]', el).forEach((b) => b.addEventListener('click', tiles[b.dataset.kpi].onClick));
}

function renderPerimeters(list) {
  $('#perimeters').innerHTML = list.map((p) => `
    <button type="button" class="perimeter ${p.level}" data-perimeter="${esc(p.perimeter)}" aria-pressed="${state.filters.perimeter === p.perimeter}"
      title="${esc(WEATHER_LABEL[p.level])} — indice ${p.index}/100">
      <span class="p-name">${esc(p.perimeter)}</span>
      <span class="p-index">${p.index}<span class="p-level">${esc(WEATHER_LABEL[p.level])}</span></span>
      ${weatherIcon(p.level)}
      <span class="p-sub">${p.open} faille${p.open > 1 ? 's' : ''} ouverte${p.open > 1 ? 's' : ''}, ${p.assets} actif${p.assets > 1 ? 's' : ''}</span>
    </button>`).join('');
  $$('#perimeters .perimeter').forEach((b) => b.addEventListener('click', () => {
    const p = b.dataset.perimeter;
    setFilters({ perimeter: state.filters.perimeter === p ? '' : p });
  }));
}

function renderCharts(d) {
  lineChart($('#chart-trend'), d.trend, {
    levels: WEATHER_LABEL,
    thresholds: [{ value: 75, label: 'Tempête' }, { value: 50, label: 'Alerte' }, { value: 25, label: 'Modérée' }],
  });
  const keys = ['critical', 'high', 'medium', 'low'];
  $('#legend-weekly').innerHTML = keys.map((k) => `<span><i class="dot ${k}"></i>${esc(TIER_LABEL[k])}</span>`).join('');
  stackedColumns($('#chart-weekly'), d.weekly, { keys, labels: TIER_LABEL });
  hbars($('#chart-vendors'), d.top_vendors.map((v) => ({ label: v.vendor, value: v.open, ...v })), {
    ariaLabel: `CVE ouvertes par éditeur : ${d.top_vendors.map((v) => `${v.vendor} ${v.open}`).join(', ')}`,
    tooltip: (r) => `<div class="tt-title">${esc(r.vendor)}</div>
      <div class="tt-row"><span>CVE ouvertes</span><b>${r.open}</b></div>
      <div class="tt-row"><span><i class="dot critical"></i>Critiques</span><b>${r.critical}</b></div>
      <div class="tt-row"><span>Exploitées</span><b>${r.exploited}</b></div>
      <div class="muted">Cliquer pour filtrer</div>`,
    onClick: (r) => setFilters({ vendor: r.vendor === 'Inconnu' ? '' : r.vendor, product: '' }, { scroll: true }),
  });
}

/* =====================================================================
   Tableau des CVE
   ===================================================================== */
function slaCell(i) {
  if (!i.open) return '<span class="muted">—</span>';
  if (!i.sla_due_at) return '—';
  const days = Math.ceil((Date.parse(i.sla_due_at) - Date.now()) / DAY);
  return days < 0
    ? `<span class="sla-late">${-days} j de retard</span><span class="cell-sub">${fmtDate(i.sla_due_at)}</span>`
    : `${days === 0 ? "aujourd'hui" : `dans ${days} j`}<span class="cell-sub">${fmtDate(i.sla_due_at)}</span>`;
}

const SORT_LABEL = {
  priority: 'priorité', cvss: 'CVSS', epss: 'EPSS', ssvc: 'décision SSVC', detected: 'date de détection', published: 'date de publication',
  sla: 'échéance SLA', id: 'identifiant', vendor: 'éditeur', status: 'statut',
};

/** « Redis Redis » et « Citrix Citrix NetScaler » se lisent mal : l'éditeur n'est répété que s'il apporte quelque chose. */
const productName = ({ vendor, product }) => (!vendor || product?.toLowerCase().startsWith(vendor.toLowerCase()) ? product : [vendor, product].filter(Boolean).join(' ')) || 'éditeur inconnu';

function renderTable(list) {
  const tbody = $('#cve-table tbody');
  const ids = new Set(list.items.map((i) => i.id));
  state.selected = new Set([...state.selected].filter((id) => ids.has(id))); // la sélection porte sur la page affichée
  const from = list.total ? (list.page - 1) * list.page_size + 1 : 0;
  const to = Math.min(list.total, list.page * list.page_size);
  const filtered = !$('#reset-filters').hidden;
  $('#table-summary').textContent = `${list.total} vulnérabilité${list.total > 1 ? 's' : ''}${filtered ? ' pour ces filtres' : ' suivies'}, par ${SORT_LABEL[state.sort] ?? state.sort}${state.sort === 'priority' ? ', les ouvertes d\'abord' : ''}`;
  if (!list.items.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${$('#reset-filters').hidden ? `Aucune vulnérabilité suivie pour l'instant.${state.meta.blank ? ' <a href="#v=soc">Décrire mon infrastructure</a>' : ''}` : 'Aucune vulnérabilité ne correspond à ces filtres.'}</td></tr>`;
  } else {
    tbody.innerHTML = list.items.map((i) => `
      <tr data-id="${esc(i.id)}" tabindex="0" class="${i.open ? '' : 'resolved'}">
        <td class="sel"><input type="checkbox" ${state.selected.has(i.id) ? 'checked' : ''} aria-label="Sélectionner ${esc(i.id)}"></td>
        <td class="c-prio">${tierBadge(i.tier, i.priority)}<span class="cell-sub" title="Décision SSVC (CISA) : ${esc(SSVC_FR[i.ssvc])}">SSVC ${esc(SSVC_LABEL[i.ssvc])}</span></td>
        <td class="c-main"><span class="cell-title">${esc(i.title)}</span>
          <span class="cell-sub">${esc(i.id)}, ${esc(productName(i))}${i.assets.length ? `, ${i.assets.length === 1 ? esc(i.assets[0].name) : `${i.assets.length} actifs`}` : ''}${i.assignee ? `, suivi par ${esc(i.assignee)}` : ''}</span>
          ${i.exploited || i.poc_public || i.exposure === 'external' ? `<div class="tags">${i.exploited ? `<span class="tag kev">Exploitée${i.kev ? ' (CISA KEV)' : ''}</span>` : ''}${i.kev_ransomware ? '<span class="tag ransom">Rançongiciel</span>' : ''}${!i.exploited && i.poc_public ? '<span class="tag">Code d\'attaque public</span>' : ''}${i.exposure === 'external' ? '<span class="tag">Exposée à Internet</span>' : ''}</div>` : ''}</td>
        <td class="num c-opt">${fmtScore(i.cvss)}</td>
        <td class="num c-opt">${fmtPct(i.epss_score)}</td>
        <td class="c-status">${statusPill(i.status)}</td>
        <td class="c-opt">${relDays(i.detected_at)}<span class="cell-sub">${fmtDate(i.detected_at)}</span></td>
        <td class="c-sla">${slaCell(i)}</td>
      </tr>`).join('');
  }
  $$('#cve-table th[data-sort]').forEach((th) => {
    th.setAttribute('aria-sort', th.dataset.sort === state.sort ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none');
  });
  updateBulkBar();
  const pages = Math.max(1, Math.ceil(list.total / list.page_size));
  $('#pager').innerHTML = `<span>${from}–${to} sur ${list.total}</span>
    <div class="actions">
      <button class="btn small" type="button" data-page="${list.page - 1}" ${list.page <= 1 ? 'disabled' : ''}>Précédent</button>
      <span>Page ${list.page} / ${pages}</span>
      <button class="btn small" type="button" data-page="${list.page + 1}" ${list.page >= pages ? 'disabled' : ''}>Suivant</button>
    </div>`;
}

function updateBulkBar() {
  const n = state.selected.size;
  const rows = $$('#cve-table tbody tr[data-id]').length;
  $('#bulk-bar').hidden = !n;
  $('#bulk-count').textContent = `${n} CVE sélectionnée${n > 1 ? 's' : ''}`;
  $('#select-all').checked = n > 0 && n === rows;
  $('#select-all').indeterminate = n > 0 && n < rows;
}

function bindBulk() {
  const form = $('#bulk-bar');
  const setAll = (on) => {
    $$('#cve-table tbody tr[data-id]').forEach((tr) => {
      $('.sel input', tr).checked = on;
      if (on) state.selected.add(tr.dataset.id); else state.selected.delete(tr.dataset.id);
    });
    updateBulkBar();
  };
  $('#select-all').addEventListener('change', (e) => setAll(e.target.checked));
  $('#bulk-clear').addEventListener('click', () => setAll(false));
  $('#cve-table tbody').addEventListener('change', (e) => {
    const id = e.target.closest('tr[data-id]')?.dataset.id;
    if (!id) return;
    if (e.target.checked) state.selected.add(id); else state.selected.delete(id);
    updateBulkBar();
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = { ids: [...state.selected], author: state.author || 'analyste' };
    if (form.status.value) body.status = form.status.value;
    if (form.assignee.value.trim()) body.assignee = form.assignee.value.trim();
    if (form.note.value.trim()) body.note = form.note.value.trim();
    if (!body.status && !body.assignee && !body.note) { toast('Choisissez un statut, une personne ou une note à appliquer.'); return; }
    try {
      const r = await api('/api/cves', { method: 'PATCH', body });
      toast(`${r.updated} CVE mise(s) à jour`);
      form.reset();
      state.selected.clear();
      refresh();
    } catch (err) { toast(`Échec : ${err.message}`); }
  });
}

/* =====================================================================
   Rapport de direction (imprimable / PDF)
   ===================================================================== */
function showReport(html) {
  if (html) $('#report').innerHTML = html;
  $('#report-dialog').showModal();
  $('#report-dialog').scrollTop = 0;
}

async function openReport() {
  const params = scopeParams();
  const listParams = new URLSearchParams(params);
  listParams.set('status', OPEN_STATUSES.join(','));
  listParams.set('page_size', '500');
  try {
    const [d, list] = await Promise.all([api(`/api/dashboard?${params}`), api(`/api/cves?${listParams}`)]);
    const lvl = shownLevel(d.weather);
    const k = d.kpis;
    const delta = d.weather.previous_7d == null ? '' : ` (il y a 7 jours : ${d.weather.previous_7d})`;
    const table = (items) => `<table class="data-table"><thead><tr><th>CVE</th><th>Vulnérabilité</th><th>Priorité</th><th>SSVC</th><th>Statut / responsable</th><th>Échéance</th></tr></thead>
      <tbody>${items.map((i) => `<tr><td class="cve-id">${esc(i.id)}</td><td>${esc(i.title)}<span class="cell-sub">${esc(i.assets.map((a) => a.name).join(', ') || 'Aucun actif rattaché')}</span></td>
        <td>${i.priority} · ${esc(TIER_LABEL[i.tier])}</td><td>${esc(SSVC_LABEL[i.ssvc])}</td><td>${esc(STATUS_LABEL[i.status])}<span class="cell-sub">${esc(i.assignee ?? 'Non assignée')}</span></td>
        <td>${fmtDate(i.sla_due_at)}${i.overdue ? '<span class="cell-sub sla-late">Dépassée</span>' : ''}</td></tr>`).join('')}</tbody></table>`;
    const late = list.items.filter((i) => i.overdue);
    $('#report').innerHTML = `
      <p class="muted">Rapport de veille des vulnérabilités · ${fmtDateTime(d.generated_at)}${state.filters.perimeter ? ` · ${esc(state.filters.perimeter)}` : ''}${state.meta.demo ? ' · données de démonstration' : ''}</p>
      <h1>${esc(lvl.label)} — indice ${d.weather.index} / 100</h1>
      <p>${esc(lvl.advice)}${delta}${lvl.note ? ` ${esc(lvl.note)}` : ''}</p>
      <dl class="report-kpis">
        <div><dt>Critiques ouvertes</dt><dd>${k.open_critical}</dd></div><div><dt>Exploitées</dt><dd>${k.exploited_open}</dd></div>
        <div><dt>SSVC Act</dt><dd>${k.ssvc_act_open}</dd></div><div><dt>Hors SLA</dt><dd>${k.overdue}</dd></div>
        <div><dt>Respect du SLA</dt><dd>${k.sla_compliance} %</dd></div><div><dt>MTTR 90 jours</dt><dd>${k.mttr_days == null ? '—' : `${nf1.format(k.mttr_days)} j`}</dd></div>
      </dl>
      <h2>Dix priorités de traitement</h2>${list.items.length ? table(list.items.slice(0, 10)) : '<p>Aucune vulnérabilité ouverte.</p>'}
      ${late.length ? `<h2>Échéances dépassées (${late.length})</h2>${table(late.slice(0, 15))}${late.length > 15 ? `<p class="muted">et ${late.length - 15} autre(s)</p>` : ''}` : ''}
      <h2>Situation par périmètre</h2>
      <table class="data-table"><thead><tr><th>Périmètre</th><th>Météo</th><th>Indice</th><th>CVE ouvertes</th><th>Actifs</th></tr></thead>
        <tbody>${d.perimeters.map((p) => `<tr><td>${esc(p.perimeter)}</td><td>${esc(WEATHER_LABEL[p.level])}</td><td>${p.index}</td><td>${p.open}</td><td>${p.assets}</td></tr>`).join('')}</tbody></table>`;
    showReport();
  } catch (err) { toast(`Rapport impossible : ${err.message}`); }
}

function bindReport() {
  $('#btn-report').addEventListener('click', openReport);
  $('#scope-clear').addEventListener('click', () => setFilters({ perimeter: '' }));
  $('#report-print').addEventListener('click', () => window.print());
  $('#report-close').addEventListener('click', () => $('#report-dialog').close());
  $('#export-csv').addEventListener('click', async (e) => {
    if (!globalThis.VEILLE_BACKEND) return;
    e.preventDefault();
    const params = filtersToParams(state.filters);
    params.set('sort', state.sort);
    params.set('dir', state.dir);
    download(`veille-cve-${today()}.csv`, await api(`/api/cves/export.csv?${params}`), 'text/csv;charset=utf-8');
  });
}

function bindTable() {
  const tbody = $('#cve-table tbody');
  tbody.addEventListener('click', (e) => { if (e.target.closest('.sel')) return; const tr = e.target.closest('tr[data-id]'); if (tr) openDetail(tr.dataset.id); });
  tbody.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.target.closest('.sel')) return;
    const tr = e.target.closest('tr[data-id]');
    if (tr) openDetail(tr.dataset.id);
  });
  $$('#cve-table th[data-sort]').forEach((th) => th.addEventListener('click', () => {
    const key = th.dataset.sort;
    if (state.sort === key) state.dir = state.dir === 'desc' ? 'asc' : 'desc';
    else { state.sort = key; state.dir = ['id', 'vendor', 'sla'].includes(key) ? 'asc' : 'desc'; }
    const opt = `${state.sort}:${state.dir}`;
    $('#sort-select').value = [...$('#sort-select').options].some((o) => o.value === opt) ? opt : '';
    state.page = 1;
    writeHash();
    refresh();
  }));
  $('#sort-select').addEventListener('change', (e) => {
    [state.sort, state.dir] = e.target.value.split(':');
    state.page = 1;
    writeHash();
    refresh();
  });
  $('#pager').addEventListener('click', (e) => {
    const p = e.target.closest('[data-page]');
    if (!p || p.disabled) return;
    state.page = Number(p.dataset.page);
    refresh();
  });
}

/* =====================================================================
   Fiche détaillée d'une CVE
   ===================================================================== */
const FACTOR_LABEL = { severity: 'Sévérité CVSS', threat: 'Menace', exposure: 'Exposition', business: 'Impact métier' };

function breakdownHtml(d) {
  const b = d.breakdown;
  const details = {
    severity: b.cvss ? `CVSS v${b.cvss.version} ${fmtScore(b.cvss.score)} / 10` : 'CVE non scorée : 5,0 retenu par défaut',
    threat: b.threatReason,
    exposure: b.exposure ? EXPOSURES[b.exposure].label : 'Exposition inconnue (0,6)',
    business: b.criticality ? `Criticité ${CRITICALITY[b.criticality].label.toLowerCase()}` : 'Criticité inconnue (0,6)',
  };
  return `<div class="breakdown">
    ${Object.keys(WEIGHTS).map((k) => {
      const max = WEIGHTS[k] * 100;
      const v = b.contributions[k];
      return `<div class="bd-row"><span>${FACTOR_LABEL[k]}</span>
        <span class="meter" role="img" aria-label="${v} sur ${max}"><span style="width:${(v / max) * 100}%"></span></span>
        <span class="v">${nf1.format(v)} / ${max}</span></div>
        <div class="bd-detail">${esc(details[k])}</div>`;
    }).join('')}
    ${b.adjustments.map((a) => `<div class="bd-row"><span>Ajustement</span><span class="muted">${esc(a.label)}</span><span class="v">+${nf1.format(a.delta)}</span></div>`).join('')}
    <div class="bd-total"><span>Score de priorité</span><span>${b.score} / 100 · ${esc(TIER_LABEL[b.tier])}</span></div>
  </div>`;
}

function ssvcHtml(d) {
  const s = d.ssvc_detail;
  const dec = SSVC_DECISIONS.find((x) => x.key === s.decision);
  return `<p><strong>${esc(dec.label)} — ${esc(dec.fr)}.</strong> ${esc(dec.advice)}</p>
    <dl class="facts">
      <dt>Exploitation</dt><dd>${{ active: 'Active', poc: 'Preuve de concept publique', none: 'Aucune connue' }[s.exploitation]}</dd>
      <dt>Automatisable</dt><dd>${s.automatable === 'yes' ? 'Oui' : 'Non'}</dd>
      <dt>Impact technique</dt><dd>${s.technical_impact === 'total' ? 'Total' : 'Partiel'}</dd>
      <dt>Impact sur la mission</dt><dd>${{ high: 'Fort', medium: 'Moyen', low: 'Faible' }[s.mission]}</dd>
    </dl>
    <p class="muted">Arbre CISA Coordinator 2.0.3. Critères techniques : ${esc(s.basis)}.</p>`;
}

function timelineHtml(d) {
  const kindLabel = { note: 'Note', status: 'Statut', alert: 'Alerte', ingest: 'Détection', assign: 'Assignation' };
  if (!d.activity.length) return '<p class="muted">Aucune activité.</p>';
  return `<ul class="timeline">${d.activity.map((a) => `
    <li class="${a.kind}"><i class="tl-icon"></i><div>
      <div class="meta">${esc(kindLabel[a.kind] ?? a.kind)} · ${esc(a.author ?? '')} · ${fmtDateTime(a.created_at)}</div>
      <div class="body">${esc(a.body)}</div></div></li>`).join('')}</ul>`;
}

function renderDetail(d) {
  const links = [
    ['NVD', `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(d.id)}`],
    ['CVE.org', `https://www.cve.org/CVERecord?id=${encodeURIComponent(d.id)}`],
    ['FIRST EPSS', `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(d.id)}`],
    ...(d.kev ? [['CISA KEV', `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=${encodeURIComponent(d.id)}`]] : []),
  ];
  const refs = d.references.map((r) => ({ url: safeUrl(r.url), label: r.label })).filter((r) => r.url);
  const expOpts = `<option value="">Automatique (${esc(EXPOSURES[d.breakdown.exposure]?.label ?? 'inconnue')})</option>` +
    Object.entries(EXPOSURES).map(([k, v]) => `<option value="${k}" ${d.exposure_override === k ? 'selected' : ''}>${esc(v.label)}</option>`).join('');
  const critOpts = '<option value="">Automatique</option>' +
    Object.entries(CRITICALITY).reverse().map(([k, v]) => `<option value="${k}" ${String(d.criticality_override) === k ? 'selected' : ''}>${esc(v.label)}</option>`).join('');

  $('#drawer-content').innerHTML = `
    <div class="drawer-head">
      <div>
        <div class="tags">${tierBadge(d.tier, d.priority)} ${ssvcTag(d.ssvc)}
          ${d.kev ? '<span class="tag kev">CISA KEV</span>' : ''}${d.kev_ransomware ? '<span class="tag ransom">Rançongiciel</span>' : ''}
          ${d.exploited && !d.kev ? '<span class="tag kev">Exploitée</span>' : ''}${d.poc_public ? '<span class="tag">PoC public</span>' : ''}
          ${d.overdue ? '<span class="tag">SLA dépassé</span>' : ''}</div>
        <h1 id="drawer-title"><span class="cve-id">${esc(d.id)}</span> — ${esc(d.title)}</h1>
        <div class="drawer-links">${links.map(([l, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${l} ↗</a>`).join('')}</div>
      </div>
      <button class="icon-btn" type="button" id="drawer-close" aria-label="Fermer la fiche">✕</button>
    </div>

    <section class="card">
      <header class="card-head"><h2>Traitement</h2></header>
      <form class="triage" id="triage-form">
        <label>Statut<select name="status">${STATUSES.map((s) => `<option value="${s.key}" ${s.key === d.status ? 'selected' : ''}>${esc(s.label)}</option>`).join('')}</select></label>
        <label>Assigné à<input name="assignee" value="${esc(d.assignee ?? '')}" maxlength="80" placeholder="Équipe ou personne"></label>
        <label>Exposition (ajustement)<select name="exposure_override">${expOpts}</select></label>
        <label>Impact métier (ajustement)<select name="criticality_override">${critOpts}</select></label>
        <label class="full">Note d'analyse<textarea name="note" rows="3" maxlength="4000" placeholder="Analyse, décision, contournement appliqué, ticket associé…"></textarea></label>
        <label>Votre nom<input name="author" value="${esc(state.author)}" maxlength="80" placeholder="analyste"></label>
        <div class="triage-actions"><button class="btn primary" type="submit">Enregistrer</button></div>
      </form>
      <p class="muted">Détectée ${relDays(d.detected_at)} (${fmtDate(d.detected_at)})${d.open ? ` · échéance SLA ${fmtDate(d.sla_due_at)}` : d.resolved_at ? ` · clôturée le ${fmtDate(d.resolved_at)}` : ''}</p>
    </section>

    <div class="two-col">
      <section class="card"><header class="card-head"><h2>Calcul de la priorité</h2></header>${breakdownHtml(d)}</section>
      <section class="card"><header class="card-head"><h2>Caractéristiques</h2></header>
        <dl class="facts">
          <dt>Éditeur / produit</dt><dd>${esc(d.vendor ?? '—')} · ${esc(d.product ?? '—')}</dd>
          <dt>CVSS v3.1</dt><dd>${fmtScore(d.cvss31_score)}${d.cvss31_vector ? `<br><span class="mono">${esc(d.cvss31_vector)}</span>` : ''}</dd>
          <dt>CVSS v4.0</dt><dd>${fmtScore(d.cvss40_score)}${d.cvss40_vector ? `<br><span class="mono">${esc(d.cvss40_vector)}</span>` : ''}</dd>
          <dt>CWE</dt><dd>${esc(d.cwe ?? '—')}</dd>
          <dt>EPSS</dt><dd>${fmtPct(d.epss_score)}${d.epss_percentile != null ? ` (centile ${Math.round(d.epss_percentile * 100)})` : ''}${d.epss_date ? ` · ${esc(d.epss_date)}` : ''}</dd>
          <dt>Exploitation</dt><dd>${d.exploited ? `Oui${d.exploit_sources.length ? ` — ${esc(d.exploit_sources.join(', '))}` : ''}` : 'Aucune connue'}</dd>
          ${d.kev ? `<dt>CISA KEV</dt><dd>Ajoutée le ${fmtDate(d.kev_date_added)}${d.kev_due_date ? ` · échéance fédérale ${fmtDate(d.kev_due_date)}` : ''}</dd>` : ''}
          <dt>Publiée</dt><dd>${fmtDate(d.published_at)}</dd>
          <dt>Source</dt><dd>${esc({ sample: "Jeu d'exemple", nvd: 'NVD', kev: 'CISA KEV' }[d.source] ?? d.source)}</dd>
        </dl>
      </section>
    </div>

    <section class="card"><header class="card-head"><h2>Décision SSVC</h2></header>${ssvcHtml(d)}</section>

    <section class="card"><header class="card-head"><h2>Description</h2></header><p>${esc(d.description ?? '—')}</p></section>

    <section class="card">
      <header class="card-head"><h2>Versions vulnérables et correctifs</h2></header>
      ${d.affected.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Produit</th><th>Versions vulnérables</th><th>Corrigé en</th></tr></thead>
        <tbody>${d.affected.map((a) => `<tr><td>${esc(a.product)}</td><td>${esc(a.versions)}</td><td>${esc(a.fixed ?? '—')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Non renseigné.</p>'}
      <div class="two-col" style="margin-top:12px">
        <div class="callout"><b>Correctif recommandé</b>${esc(d.remediation ?? 'Consulter l\'avis de l\'éditeur.')}</div>
        <div class="callout warn"><b>Mitigation / contournement</b>${esc(d.mitigation ?? 'Aucune mitigation documentée.')}</div>
      </div>
    </section>

    <section class="card">
      <header class="card-head"><h2>Actifs concernés (${d.assets.length})</h2></header>
      ${d.assets.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Actif</th><th>Version</th><th>Périmètre</th><th>Exposition</th><th>Criticité</th><th>Rapprochement</th></tr></thead>
        <tbody>${d.assets.map((a) => `<tr><td>${esc(a.name)}<span class="cell-sub">${esc(a.owner ?? '')}</span></td><td>${esc(a.version ?? '—')}</td><td>${esc(a.perimeter)}</td>
          <td>${esc(a.exposure_label)}</td><td>${esc(a.criticality_label)}</td><td>${esc(a.matched_by)}</td></tr>`).join('')}</tbody></table></div>`
        : '<p class="muted">Aucun actif rattaché (CVE suivie par mot-clé).</p>'}
    </section>

    ${refs.length ? `<section class="card"><header class="card-head"><h2>Références</h2></header>
      <ul>${refs.map((r) => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.label || r.url)}</a> <span class="muted mono">${esc(new URL(r.url).host)}</span></li>`).join('')}</ul></section>` : ''}

    <section class="card">
      <header class="card-head"><h2>Historique</h2>
        <p class="muted">${d.alerts.length} alerte(s) émise(s) pour cette CVE</p></header>
      ${timelineHtml(d)}
    </section>`;

  $('#drawer-close').addEventListener('click', closeDetail);
  $('#triage-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const author = f.author.value.trim();
    state.author = author;
    localStorage.setItem('veille.author', author);
    const body = {
      status: f.status.value,
      assignee: f.assignee.value,
      exposure_override: f.exposure_override.value || null,
      criticality_override: f.criticality_override.value || null,
      author: author || 'analyste',
    };
    if (f.note.value.trim()) body.note = f.note.value.trim();
    const btn = f.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const updated = await api(`/api/cves/${encodeURIComponent(d.id)}`, { method: 'PATCH', body });
      renderDetail(updated);
      toast(`${d.id} mise à jour : ${STATUS_LABEL[updated.status]} · priorité ${updated.priority}/100`);
      refresh();
    } catch (err) {
      toast(`Échec de l'enregistrement : ${err.message}`);
      btn.disabled = false;
    }
  });
}

function openDrawer(html) {
  if ($('#drawer').hidden) state.lastFocus = document.activeElement;
  if (html) {
    $('#drawer-content').innerHTML = html;
    $('#drawer-close').addEventListener('click', closeDetail);
  }
  $('#drawer').hidden = false;
  $('#drawer-backdrop').hidden = false;
  $('#drawer').scrollTop = 0;
  document.body.style.overflow = 'hidden';
  $('#drawer-close').focus();
  hideTip();
}

async function openDetail(id) {
  try {
    const d = await api(`/api/cves/${encodeURIComponent(id)}`);
    state.detailId = id;
    renderDetail(d);
    openDrawer();
    writeHash();
  } catch (err) {
    toast(`CVE introuvable : ${err.message}`);
  }
}

function closeDetail() {
  $('#drawer').hidden = true;
  $('#drawer-backdrop').hidden = true;
  document.body.style.overflow = '';
  state.detailId = null;
  writeHash();
  state.lastFocus?.focus?.();
}

/* =====================================================================
   Alertes : règles, canaux, historique
   ===================================================================== */
const TYPE_LABEL = { log: 'Journal local', webhook: 'Webhook JSON', slack: 'Slack', teams: 'Microsoft Teams', email: 'E-mail (SMTP)' };
const DELIVERY_LABEL = { sent: 'Envoyée', partial: 'Partielle', failed: 'Échec', pending_digest: 'En attente du digest', no_channel: 'Aucun canal actif' };
let alertsCache = { rules: [], channels: [] };

function conditionChips(r) {
  const c = r.conditions;
  const chips = [];
  if (c.min_cvss != null) chips.push(`CVSS ≥ ${fmtScore(c.min_cvss)}`);
  if (c.min_epss != null) chips.push(`EPSS ≥ ${fmtPct(c.min_epss, 1)}`);
  if (c.min_priority != null) chips.push(`Priorité ≥ ${c.min_priority}`);
  if (c.tiers?.length) chips.push(`Niveau : ${c.tiers.map((t) => TIER_LABEL[t]).join(', ')}`);
  if (c.ssvc?.length) chips.push(`SSVC : ${c.ssvc.map((s) => SSVC_LABEL[s]).join(', ')}`);
  if (c.exploited) chips.push('Exploitation active');
  if (c.kev) chips.push('CISA KEV');
  if (c.ransomware) chips.push('Rançongiciel');
  if (c.exposure?.length) chips.push(`Exposition : ${c.exposure.map((e) => EXPOSURES[e]?.label ?? e).join(', ')}`);
  if (c.keywords?.length) chips.push(`Mots-clés : ${c.keywords.join(', ')}`);
  if (c.vendors?.length) chips.push(`Éditeurs : ${c.vendors.join(', ')}`);
  if (c.perimeters?.length) chips.push(`Périmètres : ${c.perimeters.join(', ')}`);
  const op = `<span class="cond op">${r.match === 'all' ? 'ET' : 'OU'}</span>`;
  return chips.map((t) => `<span class="cond">${esc(t)}</span>`).join(op);
}

async function loadAlerts() {
  try {
    const [rules, channels, alerts] = await Promise.all([api('/api/rules'), api('/api/channels'), api('/api/alerts?limit=150')]);
    alertsCache = { rules, channels };
    const chName = Object.fromEntries(channels.map((c) => [c.id, c.name]));
    $('#rules').innerHTML = rules.length ? rules.map((r) => `
      <div class="rule" data-id="${r.id}">
        <label class="switch" title="Activer / désactiver"><input type="checkbox" data-act="toggle" ${r.enabled ? 'checked' : ''} aria-label="Règle ${esc(r.name)} active"><span></span></label>
        <div>
          <div class="r-name">${esc(r.name)}</div>
          <div class="conds">${conditionChips(r)}</div>
          <div class="muted">${r.mode === 'digest' ? 'Digest quotidien' : 'Temps réel'} → ${r.channel_ids.map((id) => esc(chName[id] ?? `#${id}`)).join(', ') || 'aucun canal'}${r.conditions.statuses?.length ? ` · statuts : ${r.conditions.statuses.map((s) => STATUS_LABEL[s]).join(', ')}` : ''}</div>
        </div>
        <div class="row-actions"><button class="btn small" data-act="edit">Modifier</button><button class="btn small ghost danger" data-act="delete">Supprimer</button></div>
      </div>`).join('') : '<p class="muted">Aucune règle.</p>';
    $('#channels').innerHTML = channels.length ? channels.map((c) => `
      <div class="channel" data-id="${c.id}">
        <label class="switch" title="Activer / désactiver"><input type="checkbox" data-act="toggle" ${c.enabled ? 'checked' : ''} aria-label="Canal ${esc(c.name)} actif"><span></span></label>
        <div>
          <div class="r-name">${esc(c.name)}</div>
          <div class="muted">${esc(TYPE_LABEL[c.type])}${c.config.url_display ? ` · ${esc(c.config.url_display)}` : ''}${c.config.to ? ` · ${esc(c.config.to)}` : ''}${c.config.secret ? ' · signé HMAC' : ''}</div>
        </div>
        <div class="row-actions"><button class="btn small" data-act="test">Tester</button><button class="btn small" data-act="edit">Modifier</button><button class="btn small ghost danger" data-act="delete">Supprimer</button></div>
      </div>`).join('') : '<p class="muted">Aucun canal.</p>';

    $('#alerts-summary').textContent = `${alerts.events.length} alerte(s) récente(s) · ${alerts.pending_digest} en attente du digest · dernier digest : ${alerts.last_digest ? fmtDate(alerts.last_digest) : 'jamais'}`;
    $('#btn-digest').textContent = `Envoyer le digest (${alerts.pending_digest})`;
    updatePendingBadge(alerts.pending_digest);
    socWatchCard(channels);
    $('#alerts-table').innerHTML = `<thead><tr><th>Date</th><th>Règle</th><th>CVE</th><th>Niveau</th><th>Raisons</th><th>Mode</th><th>Diffusion</th></tr></thead>
      <tbody>${alerts.events.map((e) => `<tr class="clickable" data-cve="${esc(e.cve_id)}">
        <td>${fmtDateTime(e.created_at)}</td><td>${esc(e.rule_name)}</td>
        <td><span class="cve-id">${esc(e.cve_id)}</span><span class="cell-sub">${esc(e.cve_title)}</span></td>
        <td>${tierBadge(e.tier, e.priority)}</td><td>${esc(e.reasons.join(' ; '))}</td>
        <td>${e.mode === 'digest' ? 'Digest' : 'Temps réel'}</td>
        <td title="${esc(e.delivery.map((x) => `${x.channel} : ${x.status}${x.error ?? x.note ? ` (${x.error ?? x.note})` : ''}`).join('\n'))}">${esc(DELIVERY_LABEL[e.status] ?? e.status)}${e.delivery.length ? `<span class="cell-sub">${e.delivery.filter((x) => x.status !== 'skipped').map((x) => esc(x.channel)).join(', ')}</span>` : ''}</td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty-state">Aucune alerte émise.</td></tr>'}</tbody>`;
  } catch (err) {
    toast(`Chargement des alertes impossible : ${err.message}`);
  }
}

function updatePendingBadge(n) {
  const b = $('#nav-pending');
  b.hidden = !n;
  b.textContent = n;
  b.title = `${n} alerte(s) en attente du digest`;
}

function bindAlerts() {
  $('#rules').addEventListener('click', async (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    const id = Number(e.target.closest('.rule')?.dataset.id);
    if (!act || act === 'toggle') return;
    const rule = alertsCache.rules.find((r) => r.id === id);
    if (act === 'edit') openRuleDialog(rule);
    if (act === 'delete' && confirm(`Supprimer la règle « ${rule.name} » et son historique d'alertes ?`)) {
      await api(`/api/rules/${id}`, { method: 'DELETE' }).catch((err) => toast(err.message));
      loadAlerts();
    }
  });
  $('#rules').addEventListener('change', async (e) => {
    if (e.target.dataset.act !== 'toggle') return;
    const rule = alertsCache.rules.find((r) => r.id === Number(e.target.closest('.rule').dataset.id));
    await api(`/api/rules/${rule.id}`, { method: 'PUT', body: { ...rule, enabled: e.target.checked } }).catch((err) => toast(err.message));
    toast(`Règle « ${rule.name} » ${e.target.checked ? 'activée' : 'désactivée'}`);
    loadAlerts();
  });
  $('#channels').addEventListener('click', async (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    const id = Number(e.target.closest('.channel')?.dataset.id);
    if (!act || act === 'toggle') return;
    const ch = alertsCache.channels.find((c) => c.id === id);
    if (act === 'edit') openChannelDialog(ch);
    if (act === 'test') {
      const btn = e.target.closest('button');
      btn.disabled = true;
      try {
        const r = await api(`/api/channels/${id}/test`, { method: 'POST', body: {} });
        toast(r.status === 'sent' ? `Test « ${ch.name} » : ${r.note ?? 'message envoyé'}` : `Échec du test « ${ch.name} » : ${r.error}`);
      } catch (err) { toast(err.message); }
      btn.disabled = false;
    }
    if (act === 'delete' && confirm(`Supprimer le canal « ${ch.name} » ? Il sera retiré des règles qui l'utilisent.`)) {
      await api(`/api/channels/${id}`, { method: 'DELETE' }).catch((err) => toast(err.message));
      loadAlerts();
    }
  });
  $('#channels').addEventListener('change', async (e) => {
    if (e.target.dataset.act !== 'toggle') return;
    const ch = alertsCache.channels.find((c) => c.id === Number(e.target.closest('.channel').dataset.id));
    await api(`/api/channels/${ch.id}`, { method: 'PUT', body: { ...ch, enabled: e.target.checked } }).catch((err) => toast(err.message));
    loadAlerts();
  });
  $('#btn-new-rule').addEventListener('click', () => openRuleDialog(null));
  $('#btn-new-channel').addEventListener('click', () => openChannelDialog(null));
  $('#btn-evaluate').addEventListener('click', async (e) => {
    e.target.disabled = true;
    try {
      const r = await api('/api/alerts/evaluate', { method: 'POST', body: {} });
      toast(r.created || r.soc ? `${r.created + r.soc} nouvelle(s) alerte(s) : ${r.realtime} en temps réel, ${r.digest} pour le digest, ${r.soc} de l'analyse SOC` : 'Aucune nouvelle alerte (déjà notifiées ou aucune correspondance).');
      loadAlerts();
    } catch (err) { toast(err.message); }
    e.target.disabled = false;
  });
  $('#btn-digest').addEventListener('click', async (e) => {
    e.target.disabled = true;
    try {
      const r = await api('/api/alerts/digest', { method: 'POST', body: {} });
      const sent = r.results.filter((x) => x.status === 'sent').map((x) => x.channel);
      const failed = r.results.filter((x) => x.status === 'failed');
      toast(!r.alerts ? 'Aucune alerte en attente.'
        : sent.length ? `Digest envoyé : ${r.alerts} alerte(s) via ${sent.join(', ')}${failed.length ? ` · ${failed.length} échec(s)` : ''}`
          : `Digest non diffusé : aucun canal actif ou joignable (${failed.length} échec(s)).`);
      loadAlerts();
    } catch (err) { toast(err.message); }
    e.target.disabled = false;
  });
}

function checkboxes(name, items, selected = []) {
  return items.map((i) => `<label><input type="checkbox" name="${name}" value="${esc(i.key)}" ${selected.includes(i.key) ? 'checked' : ''}> ${esc(i.label)}</label>`).join('');
}

function openRuleDialog(rule) {
  const dlg = $('#rule-dialog');
  const f = $('#rule-form');
  const c = rule?.conditions ?? {};
  $('#rule-dialog-title').textContent = rule ? `Modifier « ${rule.name} »` : 'Nouvelle règle d\'alerte';
  f.name.value = rule?.name ?? '';
  f.match.value = rule?.match ?? 'any';
  f.mode.value = rule?.mode ?? 'realtime';
  f.min_cvss.value = c.min_cvss ?? '';
  f.min_epss.value = c.min_epss != null ? +(c.min_epss * 100).toFixed(2) : '';
  f.min_priority.value = c.min_priority ?? '';
  f.exploited.checked = Boolean(c.exploited);
  f.kev.checked = Boolean(c.kev);
  f.ransomware.checked = Boolean(c.ransomware);
  f.keywords.value = (c.keywords ?? []).join(', ');
  f.vendors.value = (c.vendors ?? []).join(', ');
  f.enabled.checked = rule ? rule.enabled : true;
  $('#rule-tiers').innerHTML = '<legend>Niveaux</legend>' + checkboxes('tiers', TIERS, c.tiers);
  $('#rule-ssvc').innerHTML = '<legend>Décision SSVC</legend>' + checkboxes('ssvc', SSVC_DECISIONS, c.ssvc);
  $('#rule-exposure').innerHTML = '<legend>Exposition</legend>' + checkboxes('exposure', Object.entries(EXPOSURES).map(([key, v]) => ({ key, label: v.label })), c.exposure);
  $('#rule-perimeters').innerHTML = '<legend>Périmètres</legend>' + checkboxes('perimeters', state.meta.perimeters.map((p) => ({ key: p, label: p })), c.perimeters);
  $('#rule-statuses').innerHTML = '<legend>Statuts concernés (par défaut : Nouveau et En cours)</legend>' + checkboxes('statuses', STATUSES, c.statuses ?? []);
  $('#rule-channels').innerHTML = '<legend>Canaux</legend>' + checkboxes('channels', alertsCache.channels.map((ch) => ({ key: String(ch.id), label: `${ch.name}${ch.enabled ? '' : ' (inactif)'}` })), (rule?.channel_ids ?? []).map(String));
  $('#rule-error').textContent = '';
  dlg.dataset.id = rule?.id ?? '';
  dlg.showModal();
}

function bindRuleDialog() {
  const dlg = $('#rule-dialog');
  $('#rule-form').addEventListener('submit', async (e) => {
    if (e.submitter?.value !== 'save') return;
    e.preventDefault();
    const f = e.target;
    const vals = (name) => $$(`input[name="${name}"]:checked`, f).map((i) => i.value);
    const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
    const body = {
      name: f.name.value, match: f.match.value, mode: f.mode.value, enabled: f.enabled.checked,
      conditions: {
        min_cvss: f.min_cvss.value === '' ? null : Number(f.min_cvss.value),
        min_epss: f.min_epss.value === '' ? null : Number(f.min_epss.value) / 100,
        min_priority: f.min_priority.value === '' ? null : Number(f.min_priority.value),
        exploited: f.exploited.checked, kev: f.kev.checked, ransomware: f.ransomware.checked,
        tiers: vals('tiers'), ssvc: vals('ssvc'), exposure: vals('exposure'), perimeters: vals('perimeters'), statuses: vals('statuses'),
        keywords: list(f.keywords.value), vendors: list(f.vendors.value),
      },
      channel_ids: vals('channels').map(Number),
    };
    try {
      const id = dlg.dataset.id;
      await api(id ? `/api/rules/${id}` : '/api/rules', { method: id ? 'PUT' : 'POST', body });
      dlg.close();
      toast('Règle enregistrée. Utilisez « Évaluer les règles » pour l\'appliquer aux CVE existantes.');
      loadAlerts();
    } catch (err) {
      $('#rule-error').textContent = err.message;
    }
  });
}

function openChannelDialog(ch) {
  const dlg = $('#channel-dialog');
  const f = $('#channel-form');
  $('#channel-dialog-title').textContent = ch ? `Modifier « ${ch.name} »` : 'Nouveau canal de notification';
  f.name.value = ch?.name ?? '';
  f.type.value = ch?.type ?? 'webhook';
  f.url.value = '';
  f.url.placeholder = ch?.config.url_display ? `Inchangée (${ch.config.url_display}) — saisir pour remplacer` : 'https://…';
  f.secret.value = ch?.config.secret ?? '';
  f.to.value = ch?.config.to ?? '';
  f.enabled.checked = ch ? ch.enabled : true;
  $('#channel-error').textContent = '';
  dlg.dataset.id = ch?.id ?? '';
  updateChannelFields();
  dlg.showModal();
}

function updateChannelFields() {
  const type = $('#channel-form').type.value;
  $$('#channel-form [data-for]').forEach((el) => { el.hidden = !el.dataset.for.split(' ').includes(type); });
}

function bindChannelDialog() {
  const dlg = $('#channel-dialog');
  $('#channel-form').type.addEventListener('change', updateChannelFields);
  $('#channel-form').addEventListener('submit', async (e) => {
    if (e.submitter?.value !== 'save') return;
    e.preventDefault();
    const f = e.target;
    const body = { name: f.name.value, type: f.type.value, enabled: f.enabled.checked, config: { url: f.url.value || undefined, secret: f.secret.value || undefined, to: f.to.value } };
    try {
      const id = dlg.dataset.id;
      await api(id ? `/api/channels/${id}` : '/api/channels', { method: id ? 'PUT' : 'POST', body });
      dlg.close();
      toast('Canal enregistré. Utilisez « Tester » pour vérifier la diffusion.');
      loadAlerts();
    } catch (err) {
      $('#channel-error').textContent = err.message;
    }
  });
}

/* =====================================================================
   Sources, paramètres, inventaire
   ===================================================================== */
let syncPoll;
async function loadSources() {
  try {
    const [s, assets] = await Promise.all([api('/api/sources'), api('/api/meta').then((m) => { state.meta = m; return m.assets; })]);
    const statsText = (st) => Object.entries(st ?? {}).filter(([k]) => !['window_start', 'window_end', 'catalog_version'].includes(k)).map(([k, v]) => `${k} : ${v}`).join(' · ');
    $('#sources').innerHTML = s.sources.map((src) => `
      <section class="card source">
        <div class="s-head"><h2>${esc(src.label)}</h2>
          <span class="s-status ${src.last?.status ?? ''}">${src.last ? esc({ success: 'Succès', error: 'Erreur', running: 'En cours…' }[src.last.status]) : 'Jamais synchronisée'}</span></div>
        <p class="muted">${esc(src.frequency)} · <a href="${esc(src.url)}" target="_blank" rel="noopener noreferrer">documentation ↗</a></p>
        ${src.last ? `<p class="muted">Dernière exécution ${relTime(src.last.finished_at ?? src.last.started_at)}${src.last.stats && Object.keys(src.last.stats).length ? `<br>${esc(statsText(src.last.stats))}` : ''}${src.last.error ? `<br><span class="sla-late">${esc(src.last.error)}</span>` : ''}</p>` : '<p class="muted">Les données affichées proviennent du jeu d\'exemple.</p>'}
      </section>`).join('');

    const local = s.mode === 'local';
    $$('#view-sources [data-local]').forEach((el) => { el.hidden = !local; });
    $('#server-config').innerHTML = local ? `
      <dt>Mode</dt><dd>Autonome : tout fonctionne dans ce navigateur, sans installation</dd>
      <dt>Synchronisation auto</dt><dd>${s.auto_sync ? 'toutes les 2 h, page ouverte' : 'désactivée'}</dd>
      <dt>NVD</dt><dd>accès public sans clé (5 requêtes / 30 s)</dd>
      <dt>Digest</dt><dd>envoi manuel depuis l'onglet Alertes</dd>
      <dt>Stockage utilisé</dt><dd>${s.storage_kb} Ko (limite habituelle : 5 Mo)</dd>` : `
      <dt>Synchronisation auto</dt><dd>${s.auto_sync ? `toutes les ${s.auto_sync} min` : 'désactivée (AUTO_SYNC=0)'}</dd>
      <dt>Clé API NVD</dt><dd>${s.nvd_api_key ? 'configurée (50 requêtes / 30 s)' : 'absente (5 requêtes / 30 s) — NVD_API_KEY'}</dd>
      <dt>SMTP</dt><dd>${s.smtp_configured ? 'configuré' : 'non configuré (SMTP_HOST…)'}</dd>
      <dt>Digest quotidien</dt><dd>chaque jour à ${s.digest_hour} h (DIGEST_HOUR)</dd>
      <dt>Écoute</dt><dd>${esc(location.host)}</dd>`;

    const form = $('#settings-form');
    if (local) { form.auto_sync.checked = s.auto_sync; form.desktop.checked = s.desktop; }
    form.watch_keywords.value = (s.watch_keywords ?? []).join(', ');
    $('.sla', form).innerHTML = '<legend>Délais de remédiation (SLA, en jours depuis la détection)</legend>' +
      TIERS.map((t) => `<label><span><i class="dot ${t.key}"></i> ${esc(t.label)}</span><input type="number" min="1" max="3650" name="sla_${t.key}" value="${s.sla_days[t.key]}"></label>`).join('');

    $('#assets-table').innerHTML = `<thead><tr><th>Actif</th><th>Éditeur / produit</th><th>Version</th><th>Périmètre</th><th>Exposition</th><th>Criticité</th><th class="num">CVE ouvertes</th></tr></thead>
      <tbody>${assets.map((a) => `<tr class="clickable" data-asset="${esc(a.id)}">
        <td>${esc(a.name)}${a.id.startsWith('soc:') ? '' : `<span class="cell-sub mono">${esc(a.id)}</span>`}</td><td>${esc(a.vendor)} · ${esc(a.product)}</td><td>${esc(a.version ?? '—')}</td>
        <td>${esc(a.perimeter)}</td><td>${esc(EXPOSURES[a.exposure]?.label)}</td><td>${esc(CRITICALITY[a.criticality]?.label)}</td>
        <td class="num">${a.open_count ?? '—'}</td></tr>`).join('')}</tbody>`;

    $('#runs-table').innerHTML = `<thead><tr><th>Source</th><th>Début</th><th>Durée</th><th>Statut</th><th>Détails</th></tr></thead>
      <tbody>${s.runs.map((r) => `<tr><td>${esc(r.source.toUpperCase())}</td><td>${fmtDateTime(r.started_at)}</td>
        <td>${r.finished_at ? `${Math.max(1, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000))} s` : '…'}</td>
        <td>${esc({ success: 'Succès', error: 'Erreur', running: 'En cours' }[r.status])}</td>
        <td>${esc(r.error ?? statsText(r.stats))}</td></tr>`).join('') || '<tr><td colspan="5" class="empty-state">Aucune synchronisation exécutée : les données proviennent du jeu d\'exemple.</td></tr>'}</tbody>`;

    const btn = $('#btn-sync');
    btn.disabled = s.sync.running;
    btn.textContent = s.sync.running ? 'Mise à jour en cours…' : 'Mettre à jour maintenant';
    clearTimeout(syncPoll);
    if (s.sync.running) syncPoll = setTimeout(loadSources, 2500);
    else if (btn.dataset.waiting) {
      delete btn.dataset.waiting;
      toast('Mise à jour terminée : priorités recalculées et alertes vérifiées.');
      await loadMeta();
      refresh();
    }
  } catch (err) {
    toast(`Chargement des sources impossible : ${err.message}`);
  }
}

const openAsset = (id) => setFilters({ ...structuredClone(DEFAULT_FILTERS), status: [...OPEN_STATUSES], asset: id }, { scroll: true });

async function reloadAll() {
  state.filters = structuredClone(DEFAULT_FILTERS);
  state.page = 1;
  await loadMeta();
  buildFilterControls();
  syncFormFromState();
  writeHash();
  await Promise.all([refresh(), loadSources()]);
}

function bindSources() {
  $('#btn-sync').addEventListener('click', async (e) => {
    const sources = $$('#sync-sources input:checked').map((i) => i.value);
    if (!sources.length) return toast('Sélectionnez au moins une source.');
    try {
      await api('/api/sync', { method: 'POST', body: { sources } });
      e.target.dataset.waiting = '1';
      toast(`Mise à jour lancée (${sources.join(', ').toUpperCase()}). NVD sans clé API peut prendre quelques minutes.`);
      loadSources();
    } catch (err) { toast(err.message); }
  });
  $('#settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = {
      watch_keywords: f.watch_keywords.value.split(',').map((s) => s.trim()).filter(Boolean),
      sla_days: Object.fromEntries(TIERS.map((t) => [t.key, Number(f[`sla_${t.key}`].value)])),
    };
    if (globalThis.VEILLE_BACKEND) {
      body.auto_sync = f.auto_sync.checked;
      body.desktop = f.desktop.checked;
      if (body.desktop && await globalThis.Notification?.requestPermission?.() !== 'granted') {
        body.desktop = false;
        toast('Notifications du bureau refusées par le navigateur.');
      }
    }
    try {
      await api('/api/settings', { method: 'PUT', body });
      toast('Paramètres enregistrés : échéances SLA recalculées.');
      await loadMeta();
      refresh();
      loadSources();
    } catch (err) { toast(err.message); }
  });
  const run = async (fn) => { try { await fn(); } catch (err) { toast(err.message); } };
  const onFile = (input, fn) => $(input).addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (file) run(async () => fn(await file.text()));
  });
  $('#btn-asset-edit').addEventListener('click', editInfra);
  $('#btn-asset-template').addEventListener('click', () => download('modele-inventaire.csv', `\ufeff${ASSET_CSV_EXAMPLE}`, 'text/csv;charset=utf-8'));
  $('#btn-asset-import').addEventListener('click', () => $('#asset-file').click());
  onFile('#asset-file', async (csv) => {
    const replace = $('#asset-replace').checked;
    if (replace && !confirm("Remplacer tout l'inventaire ? Les actifs absents du fichier seront supprimés.")) return;
    const r = await api('/api/assets/import', { method: 'POST', body: { csv, mode: replace ? 'replace' : 'merge' } });
    await reloadAll();
    toast(`${r.imported} actif(s) importé(s), ${r.linked} rattachement(s) à vérifier${r.errors.length ? ` · ${r.errors.length} avertissement(s) : ${r.errors[0]}` : ''}`);
  });
  $('#btn-backup').addEventListener('click', () => run(async () => download(`veille-cve-sauvegarde-${today()}.json`, JSON.stringify(await api('/api/backup')), 'application/json')));
  $('#btn-restore').addEventListener('click', () => $('#restore-file').click());
  onFile('#restore-file', async (text) => {
    let data;
    try { data = JSON.parse(text); } catch { throw new Error('Fichier illisible : JSON attendu.'); }
    if (!confirm('Remplacer toutes les données actuelles par cette sauvegarde ?')) return;
    const r = await api('/api/restore', { method: 'POST', body: data });
    forgetVisit();
    await reloadAll();
    toast(`Sauvegarde restaurée : ${r.restored} CVE suivies.`);
  });
  for (const [btn, mode, question] of [
    ['#btn-empty', 'empty', "Supprimer toutes les CVE, l'inventaire et l'historique ? Les règles, canaux et paramètres sont conservés."],
    ['#btn-demo', 'demo', 'Effacer toutes vos données et recharger le jeu de démonstration ?'],
  ]) {
    $(btn).addEventListener('click', () => {
      if (confirm(question)) run(async () => { await api('/api/reset', { method: 'POST', body: { mode } }); forgetVisit(); await reloadAll(); toast('Données réinitialisées.'); });
    });
  }
  $('#assets-table').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-asset]');
    if (!tr) return;
    openAsset(tr.dataset.asset);
  });
}

/* =====================================================================
   Méta, thème, démarrage
   ===================================================================== */
async function loadMeta() {
  state.meta = await api('/api/meta');
  $('#demo-banner').hidden = !state.meta.demo;
  const wasBlank = $('#view-dashboard').classList.contains('blank');
  $('#view-dashboard').classList.toggle('blank', state.meta.blank);
  $('#welcome').hidden = !state.meta.blank;
  const last = state.meta.sources.map((s) => s.last_success).filter(Boolean).sort().pop();
  const busy = state.meta.sync_running;
  $('#freshness').className = `freshness${busy ? ' busy' : last ? ' live' : ''}`;
  $('#freshness').textContent = busy ? 'Recherche de nouvelles failles…' : state.meta.blank ? 'En attente de vos équipements' : last ? `À jour ${relTime(last)}${state.meta.auto_sync ? ', automatique' : ', manuel'}` : state.meta.auto_sync ? 'Première mise à jour à venir' : 'Jamais mis à jour';
  $$('[data-pc-only]').forEach((el) => { el.hidden = !globalThis.VEILLE_BACKEND; });
  const changed = state.lastSync !== undefined && state.lastSync !== last;
  state.lastSync = last;
  if (changed || (wasBlank && !state.meta.blank)) return true;
  api('/api/alerts?limit=1').then((a) => updatePendingBadge(a.pending_digest)).catch(() => {});
  return false;
}

/** Les mises à jour se font en arrière-plan : l'affichage suit sans recharger la page. */
async function follow() {
  try {
    if (await loadMeta()) {
      const f = structuredClone(state.filters);
      buildFilterControls();
      state.filters = f;
      syncFormFromState();
      refresh();
      if (state.view === 'alerts') loadAlerts();
    }
  } catch { /* serveur momentanément injoignable : nouvel essai au prochain passage */ }
  setTimeout(follow, state.meta?.sync_running ? 5000 : 30000);
}

function initTheme() {
  const saved = localStorage.getItem('veille.theme');
  if (saved) document.documentElement.dataset.theme = saved;
  $('#theme-toggle').addEventListener('click', () => {
    const dark = document.documentElement.dataset.theme
      ? document.documentElement.dataset.theme === 'dark'
      : matchMedia('(prefers-color-scheme: dark)').matches;
    const next = dark ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('veille.theme', next);
  });
}

function applyHash() {
  const h = readHash();
  state.filters = h.filters;
  state.sort = h.sort;
  state.dir = h.dir === 'asc' ? 'asc' : 'desc';
  const opt = `${state.sort}:${state.dir}`;
  $('#sort-select').value = [...$('#sort-select').options].some((o) => o.value === opt) ? opt : '';
  syncFormFromState();
  showView(h.view);
  if (h.cve && h.cve !== state.detailId) openDetail(h.cve);
  if (!h.cve && state.detailId) closeDetail();
}

async function init() {
  initTheme();
  await loadMeta();
  buildFilterControls();
  bindFilters();
  bindTable();
  bindBulk();
  bindReport();
  if (globalThis.VEILLE_BACKEND) {
    TYPE_LABEL.email = 'E-mail (messagerie)';
    $('#channel-form').type.querySelector('[value="email"]').textContent = 'E-mail (messagerie)';
    $('#email-help').textContent = "Sans serveur, l'application ne peut pas envoyer d'e-mail seule : elle ouvre un brouillon dans votre messagerie lors d'un test ou de l'envoi du digest.";
  }
  bindAlerts();
  bindRuleDialog();
  bindChannelDialog();
  bindSources();
  $('#nav-pc').hidden = !globalThis.VEILLE_BACKEND;
  const refreshAll = async () => { await loadMeta(); buildFilterControls(); syncFormFromState(); refresh(); };
  bindPc({ api, toast, openAsset, refreshAll });
  bindNews({ api, toast, openDrawer, openReport: showReport, getAssets: () => state.meta.assets });
  bindSoc({
    api, toast, openReport: showReport, showView, refreshAll,
    onUrgent: (n) => { if (n === state.socUrgent) return; state.socUrgent = n; if (state.dashboard) renderWeather(state.dashboard.weather); },
  });
  bindVisit({ api, toast, openCve: openDetail, openAlert, isHome: () => state.view === 'dashboard', ready: () => !state.meta.blank && !state.filters.perimeter });
  $('#welcome-icon').innerHTML = weatherIcon('unknown');
  const demo = async (e, method, done) => {
    e.target.disabled = true;
    try { await api('/api/demo', { method }); state.filters = structuredClone(DEFAULT_FILTERS); await refreshAll(); showView('dashboard'); toast(done); } catch (err) { toast(err.message); }
    e.target.disabled = false;
  };
  $('#btn-demo-start').addEventListener('click', (e) => demo(e, 'POST', 'Démonstration ouverte.'));
  $('#btn-demo-quit').addEventListener('click', (e) => demo(e, 'DELETE', 'Démonstration fermée.'));
  $('#drawer-backdrop').addEventListener('click', closeDetail);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#drawer').hidden && !$('dialog[open]')) closeDetail(); });
  window.addEventListener('hashchange', () => { applyHash(); refresh(); });
  // Liens internes « #v=… » (onglets, bandeau, méthodologie) : on change de vue sans perdre les filtres.
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[href^="#v="]');
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    showView(new URLSearchParams(a.getAttribute('href').slice(1)).get('v'));
  });
  const ro = new ResizeObserver(debounce(() => { if (state.dashboard && state.view === 'dashboard') renderCharts(state.dashboard); }, 120));
  ro.observe($('.charts'));
  new ResizeObserver(debounce(drawNews, 120)).observe($('#view-news'));
  applyHash();
  if (!location.hash && globalThis.VEILLE_BACKEND) {
    // Ouvert par le lanceur, sans analyse : on commence par là
    const pc = await api('/api/pc');
    if (pc.agent && !pc.scan) showView('pc');
  }
  await refresh();
  if (state.view !== 'dashboard') socHome(); // pastille du menu
  setInterval(socHome, 30 * 60000);
  setTimeout(follow, 8000);
}

init().catch((err) => {
  document.getElementById('main').insertAdjacentHTML('afterbegin', `<div class="card">Impossible de démarrer l'interface : ${esc(err.message)}</div>`);
});
