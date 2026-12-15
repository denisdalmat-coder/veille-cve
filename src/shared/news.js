/**
 * Actualité des vulnérabilités, monde et France (module pur).
 * scripts/build-news.js collecte les sources puis appelle buildNews ; l'interface lit le résultat.
 * « France » = publications du CERT-FR (ANSSI), pas une mesure des attaques subies en France.
 */
import { displayVendor, vendorFromCna } from './nvd-parse.js';

export const NEWS_URL = 'https://raw.githubusercontent.com/denisdalmat-coder/veille-cve/actualite/actualite.json';
export const NEWS_WINDOW = 30;
const DAY = 86400000;

/* ------------------------------ Éditeurs ------------------------------ */

const ALIAS = {
  apachesoftware: 'apache', googlechrome: 'google', chrome: 'google', msrc: 'microsoft', mozillafirefox: 'mozilla', redhatproductsecurity: 'redhat',
  paloalto: 'paloaltonetworks', canonical: 'ubuntu', linuxkernel: 'linux', kernel: 'linux', kernelorg: 'linux', hewlettpackardenterprise: 'hpe', hewlettpackard: 'hp',
  arubanetworks: 'hpe', aruba: 'hpe', hpearubanetworking: 'hpe', dellemc: 'dell', sapse: 'sap', oraclecorporation: 'oracle', netscaler: 'citrix', cloudsoftware: 'citrix', cloudsoftwaregroup: 'citrix',
  broadcom: 'vmware', vmwarebybroadcom: 'vmware', trend: 'trendmicro', siemensag: 'siemens', postgresqlglobaldevelopment: 'postgresql',
};
const NAME = { redhat: 'Red Hat', hpe: 'HPE', hp: 'HP', sap: 'SAP', ibm: 'IBM', vmware: 'VMware', suse: 'SUSE', amd: 'AMD', nvidia: 'NVIDIA', asus: 'ASUS', linux: 'Noyau Linux', paloaltonetworks: 'Palo Alto Networks', dlink: 'D-Link', tplink: 'TP-Link', wordpress: 'WordPress', postgresql: 'PostgreSQL', trendmicro: 'Trend Micro', f5: 'F5' };
const LEGAL = /[\s,]+(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|ag|s\.?a\.?s?|b\.?v|plc|systems|technologies|foundation|software foundation|project|group)\.?$/i;
const NOT_A_VENDOR = new Set(['', 'na', 'unknown', 'none', 'unspecified', 'n', 'multiple', 'multiplevendors', 'vendor', 'opensource', 'various']);

/** Clé commune aux graphies d'un même éditeur : « Cisco Systems, Inc. », « cisco » et « Cisco » ne font qu'un. */
export function vendorKey(raw) {
  let s = String(raw ?? '').replace(/_/g, ' ').trim();
  for (let i = 0; i < 3 && LEGAL.test(s); i++) s = s.replace(LEGAL, '');
  const k = s.toLowerCase().normalize('NFD').replace(/[^a-z0-9]/g, '');
  return ALIAS[k] ?? k;
}
export const vendorName = (raw) => {
  const k = vendorKey(raw);
  let s = String(raw ?? '').replace(/_/g, ' ').trim();
  for (let i = 0; i < 3 && LEGAL.test(s); i++) s = s.replace(LEGAL, '');
  return NAME[k] ?? displayVendor(ALIAS[k] ? k : s) ?? s;
};

/* ------------------------------ Lecture des sources ------------------------------ */

const severityOf = (s) => (s == null ? 'none' : s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : 'low');

/** Version allégée d'une fiche NVD : on en lit des dizaines de milliers. */
export function slimCve({ cve: c }) {
  const own = (c.affected ?? []).filter((a) => a.source === c.sourceIdentifier);
  const data = (own.length ? own : c.affected ?? []).flatMap((a) => a.affectedData ?? []);
  const vendors = new Map();
  const add = (raw) => { const k = vendorKey(raw); if (!NOT_A_VENDOR.has(k) && !vendors.has(k)) vendors.set(k, vendorName(raw)); };
  for (const d of data) add(d.vendor);
  if (!vendors.size) {
    const cpe = (c.configurations ?? []).flatMap((x) => x.nodes ?? []).flatMap((n) => n.cpeMatch ?? []).find((m) => m.vulnerable)?.criteria;
    add(cpe ? cpe.split(/(?<!\\):/)[3] : vendorFromCna(c.sourceIdentifier));
  }
  const scores = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'].flatMap((k) => c.metrics?.[k] ?? []);
  const best = scores.find((m) => m.type === 'Primary') ?? scores[0];
  const cvss = best?.cvssData?.baseScore ?? null;
  const text = c.descriptions?.find((d) => d.lang === 'en')?.value ?? '';
  return {
    id: c.id, published: c.published.slice(0, 10), title: text.replace(/\s+/g, ' ').split(/(?<=\.)\s/)[0].slice(0, 170), vendors: [...vendors],
    product: data[0]?.product && !/^n\/?a$/i.test(data[0].product) ? String(data[0].product).slice(0, 60) : null, cvss, severity: severityOf(cvss),
    cwe: c.weaknesses?.flatMap((w) => w.description ?? []).map((d) => d.value).find((x) => /^CWE-\d+$/.test(x)) ?? null,
  };
}

const ENTITY = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', eacute: 'é', egrave: 'è', agrave: 'à' };
/** Les textes du CERT-FR contiennent du HTML et du Markdown : on n'en garde que les mots. */
export const plainText = (s) => String(s ?? '').replace(/<[^>]*>/g, ' ').replace(/&(?:#(\d+)|(\w+));/g, (m, n, e) => (n ? String.fromCodePoint(Math.min(Number(n), 0x10ffff)) : ENTITY[e] ?? m))
  .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\*\*|__|`/g, '').replace(/\*([^*]+)\*/g, '$1').replace(/\s+/g, ' ').replace(/ ([.,)])(?=\s|$)/g, '$1').trim();
const shorten = (s, n) => (s.length <= n ? s : `${s.slice(0, n).replace(/\s+\S*$/, '')}…`);

/** Avis ou alerte du CERT-FR ; la date est celle de la première version, pas de la dernière mise à jour. */
export function slimCertfr(d, site = 'https://www.cert.ssi.gouv.fr') {
  const type = d.reference.includes('-ALE-') ? 'alerte' : 'avis';
  const vendors = new Map();
  for (const a of d.affected_systems ?? []) {
    const raw = a.product?.vendor?.name;
    if (raw && !NOT_A_VENDOR.has(vendorKey(raw))) vendors.set(vendorKey(raw), vendorName(raw));
  }
  const dates = (d.revisions ?? []).map((r) => r.revision_date.slice(0, 10)).sort();
  return {
    ref: d.reference, type, title: plainText(d.title).replace(/^\[M[àa]J\]\s*/i, ''), date: dates[0] ?? null, updated: dates[dates.length - 1] ?? null,
    closed: d.closed_at ? d.closed_at.slice(0, 10) : null, vendors: [...vendors], cves: (d.cves ?? []).map((c) => c.name), risks: (d.risks ?? []).map((r) => r.description),
    summary: shorten(plainText(d.summary), 400), url: `${site}/${type}/${d.reference}/`,
  };
}

/**
 * Nombre de publications par mois à partir de la liste du CERT-FR, qui ne donne que la date de dernière révision.
 * Les références se suivent : une publication est donc antérieure à toutes celles qui portent un numéro plus élevé.
 */
export function monthlyFromList(list, months) {
  const rows = list.map((a) => { const m = /^CERTFR-(\d{4})-\w+-(\d+)$/.exec(a.reference); return m && { n: Number(m[1]) * 1e5 + Number(m[2]), year: m[1], date: a.last_revision_date.slice(0, 10) }; })
    .filter(Boolean).sort((a, b) => b.n - a.n);
  const out = Object.fromEntries(months.map((m) => [m, 0]));
  let min = '9999';
  for (const r of rows) {
    if (r.date < min) min = r.date;
    const month = (min.slice(0, 4) === r.year ? min : `${r.year}-12`).slice(0, 7);
    if (month in out) out[month]++;
  }
  return out;
}

/* ------------------------------ Agrégation ------------------------------ */

const iso = (t) => new Date(t).toISOString().slice(0, 10);
const inc = (o, k, n = 1) => { o[k] = (o[k] ?? 0) + n; };
const top = (o, n) => Object.entries(o).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
const median = (a) => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2); };
export const lastMonths = (now, n = 12) => Array.from({ length: n }, (_, i) => { const d = new Date(now); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - n + i, 1)).toISOString().slice(0, 7); });

/**
 * @param {object} src cves (slimCve, 60 jours), kev (catalogue CISA), kevPublished {cve: date}, certfr (slimCertfr),
 *   avisList/alerteList (listes brutes), monthlyCves {mois: n}, epss et epssBefore {cve: score}
 */
export function buildNews(src, now = Date.now()) {
  const today = iso(now); // les périodes s'arrêtent hier soir : des jours complets seulement
  const from = iso(now - NEWS_WINDOW * DAY);
  const prevFrom = iso(now - 2 * NEWS_WINDOW * DAY);
  const yearFrom = iso(now - 365 * DAY);
  const period = (d) => (d >= from && d < today ? 'n' : d >= prevFrom && d < from ? 'prev' : null);
  const months = lastMonths(now);

  const kevById = new Map(src.kev.map((v) => [v.cveID, v]));
  const cveById = new Map(src.cves.map((c) => [c.id, c]));
  const epss = src.epss ?? {};
  const vendors = new Map();
  const V = (key, name) => {
    if (!vendors.has(key)) {
      vendors.set(key, { key, name, world: { n: 0, prev: 0, critical: 0, high: 0 }, kev: { n: 0, prev: 0, year: 0, ransomware: 0 }, france: { avis: 0, prev: 0, alertes: 0 }, _cves: [], _avis: [], _cwe: {}, _product: {} });
    }
    return vendors.get(key);
  };

  const world = { n: 0, prev: 0, severity: { critical: 0, high: 0, medium: 0, low: 0, none: 0 }, critical_prev: 0, kev: 0, kev_prev: 0, ransomware: 0 };
  const cwe = {};
  const cwePrev = {};
  const weeks = Array.from({ length: 8 }, (_, i) => ({ start: iso(now - (8 - i) * 7 * DAY), end: iso(now - (7 - i) * 7 * DAY - DAY), critical: 0, high: 0, medium: 0, low: 0, none: 0 }));
  for (const c of src.cves) {
    const w = weeks.find((x) => c.published >= x.start && c.published <= x.end);
    if (w) w[c.severity]++;
    const p = period(c.published);
    if (!p) continue;
    world[p]++;
    if (c.severity === 'critical' && p === 'prev') world.critical_prev++;
    if (p === 'n') world.severity[c.severity]++;
    if (c.cwe) inc(p === 'n' ? cwe : cwePrev, c.cwe);
    for (const [key, name] of c.vendors) {
      const v = V(key, name);
      v.world[p]++;
      if (p === 'prev') continue;
      if (c.severity === 'critical') v.world.critical++;
      if (c.severity === 'high') v.world.high++;
      if (c.cwe) inc(v._cwe, c.cwe);
      if (c.product) inc(v._product, c.product);
      v._cves.push(c);
    }
  }

  const kevMonths = {};
  const delays = [];
  let fast = 0;
  for (const k of src.kev) {
    inc(kevMonths, k.dateAdded.slice(0, 7));
    const p = k.dateAdded >= from ? 'n' : k.dateAdded >= prevFrom ? 'prev' : null;
    const ransom = k.knownRansomwareCampaignUse === 'Known';
    if (p) world[p === 'n' ? 'kev' : 'kev_prev']++;
    if (p === 'n' && ransom) world.ransomware++;
    if (k.dateAdded < yearFrom) continue;
    const v = V(vendorKey(k.vendorProject), vendorName(k.vendorProject));
    v.kev.year++;
    if (ransom) v.kev.ransomware++;
    if (p) v.kev[p]++;
    const pub = src.kevPublished?.[k.cveID];
    // Délai mesuré sur les failles récentes : une vieille faille ajoutée tardivement fausserait la lecture
    if (pub && pub >= iso(now - 2 * 365 * DAY)) { const d = Math.max(0, Math.round((Date.parse(k.dateAdded) - Date.parse(pub)) / DAY)); delays.push(d); if (d <= 7) fast++; }
  }

  const france = { avis: 0, avis_prev: 0, alertes: 0, alertes_prev: 0, cves: 0, open_alerts: [] };
  const risks = {};
  const frCves = new Set();
  for (const a of src.certfr) {
    const p = a.date >= from ? 'n' : a.date >= prevFrom ? 'prev' : null;
    if (a.type === 'alerte' && !a.closed) france.open_alerts.push({ ref: a.ref, title: a.title, date: a.date, updated: a.updated, url: a.url, vendors: a.vendors.map(([k]) => k), cves: a.cves.slice(0, 6), risks: a.risks.slice(0, 3), summary: a.summary });
    if (!p) continue;
    inc(france, `${a.type === 'avis' ? 'avis' : 'alertes'}${p === 'prev' ? '_prev' : ''}`);
    if (p === 'n') { for (const r of a.risks) inc(risks, r); for (const c of a.cves) frCves.add(c); }
    for (const [key, name] of a.vendors) {
      const v = V(key, name);
      if (a.type === 'alerte') { if (p === 'n') v.france.alertes++; } else if (p === 'n') { v.france.avis++; v._avis.push(a); } else v.france.prev++;
    }
  }
  france.cves = frCves.size;
  france.open_alerts.sort((a, b) => b.date.localeCompare(a.date));
  const avisMonths = monthlyFromList(src.avisList, months);
  const alerteMonths = monthlyFromList(src.alerteList, months);

  // Éditeurs : les plus présents dans chacune des listes, pas seulement les plus volumineux
  const all = [...vendors.values()];
  const keep = new Set();
  const pick = (f, n) => all.filter((v) => f(v) > 0).sort((a, b) => f(b) - f(a)).slice(0, n).forEach((v) => keep.add(v));
  pick((v) => v.world.n, 35);
  pick((v) => v.france.avis, 35);
  pick((v) => v.kev.year, 35);
  pick((v) => v.france.alertes, 20);
  const weight = (c) => (kevById.has(c.id) ? 100 : 0) + (epss[c.id] ?? 0) * 50 + (c.cvss ?? 0);
  const cveOut = (c) => ({ id: c.id, title: c.title, product: c.product, cvss: c.cvss, severity: c.severity, epss: epss[c.id] ?? null, kev: kevById.has(c.id), published: c.published });
  const vendorOut = [...keep].map(({ _cves, _avis, _cwe, _product, ...v }) => ({
    ...v,
    cves: _cves.sort((a, b) => weight(b) - weight(a)).slice(0, 5).map(cveOut),
    avis: _avis.sort((a, b) => b.ref.localeCompare(a.ref)).slice(0, 4).map((a) => ({ ref: a.ref, title: a.title, date: a.date, url: a.url, n: a.cves.length })),
    cwe: top(_cwe, 3).map(([id, n]) => ({ id, n })),
    products: top(_product, 4).map(([name, n]) => ({ name, n })),
  })).sort((a, b) => b.world.n - a.world.n);

  // Fil d'actualité
  const feed = [];
  for (const a of src.certfr) if (a.date >= from) feed.push({ date: a.date, zone: 'fr', type: a.type, title: a.title, vendors: a.vendors.map(([k]) => k), cves: a.cves.slice(0, 5), n: a.cves.length, url: a.url, risks: a.risks.slice(0, 2), exploited: a.cves.some((c) => kevById.has(c)) });
  for (const k of src.kev) {
    if (k.dateAdded < from) continue;
    const c = cveById.get(k.cveID);
    feed.push({ date: k.dateAdded, zone: 'world', type: 'kev', title: k.vulnerabilityName, vendors: [vendorKey(k.vendorProject)], cves: [k.cveID], n: 1, url: `https://nvd.nist.gov/vuln/detail/${k.cveID}`, cvss: c?.cvss ?? null, epss: epss[k.cveID] ?? null, exploited: true, ransomware: k.knownRansomwareCampaignUse === 'Known' });
  }
  const known = new Set(all.filter((v) => v.kev.year || v.france.avis).map((v) => v.key)); // éditeurs suivis par la CISA ou le CERT-FR
  const recent = iso(now - 14 * DAY);
  const perVendor = {};
  src.cves.filter((c) => c.published >= recent && c.severity === 'critical' && !kevById.has(c.id) && c.vendors.some(([k]) => known.has(k)))
    .sort((a, b) => weight(b) - weight(a))
    .filter((c) => { inc(perVendor, c.vendors[0][0]); return perVendor[c.vendors[0][0]] <= 4; }) // un seul éditeur ne doit pas noyer le fil
    .slice(0, 40)
    .forEach((c) => feed.push({ date: c.published, zone: 'world', type: 'critical', title: c.title, vendors: c.vendors.slice(0, 3).map(([k]) => k), cves: [c.id], n: 1, url: `https://nvd.nist.gov/vuln/detail/${c.id}`, cvss: c.cvss, epss: epss[c.id] ?? null, exploited: false }));
  const rank = { alerte: 0, kev: 1, critical: 2, avis: 3 };
  feed.sort((a, b) => b.date.localeCompare(a.date) || rank[a.type] - rank[b.type]);

  const names = Object.fromEntries(all.filter((v) => keep.has(v) || feed.some((f) => f.vendors.includes(v.key)) || france.open_alerts.some((a) => a.vendors.includes(v.key))).map((v) => [v.key, v.name]));
  const before = src.epssBefore ?? {};
  const risers = Object.entries(epss).filter(([id]) => cveById.has(id) || kevById.has(id))
    .map(([id, e]) => ({ id, epss: e, before: before[id] ?? null, delta: e - (before[id] ?? 0.1) })).filter((r) => r.delta >= 0.1).sort((a, b) => b.delta - a.delta).slice(0, 10)
    .map((r) => { const c = cveById.get(r.id); const k = kevById.get(r.id); return { id: r.id, epss: r.epss, before: r.before, recent: (c?.published ?? src.kevPublished?.[r.id] ?? '') >= from, title: k?.vulnerabilityName ?? c.title, vendor: k ? vendorName(k.vendorProject) : c.vendors[0]?.[1] ?? null, cvss: c?.cvss ?? null, kev: Boolean(k) }; });

  return {
    schema: 1, generated_at: new Date(now).toISOString(), window: { days: NEWS_WINDOW, from, to: iso(now - DAY), prev_from: prevFrom },
    world: { ...world, exploit_delay: { median: median(delays), fast, total: delays.length } },
    france, risks: top(risks, 8).map(([label, n]) => ({ label, n })),
    months: months.map((m) => ({ month: m, cves: src.monthlyCves?.[m] ?? null, kev: kevMonths[m] ?? 0, avis: avisMonths[m], alertes: alerteMonths[m] })),
    weeks, cwe: top(cwe, 8).map(([id, n]) => ({ id, n, prev: cwePrev[id] ?? 0 })), vendors: vendorOut, names, risers, feed,
  };
}

/** Contrôle minimal d'un fichier reçu du réseau avant affichage. */
export function isNews(d) {
  return Boolean(d && d.schema === 1 && !Number.isNaN(Date.parse(d.generated_at)) && d.window?.days && d.world?.severity && d.france
    && ['vendors', 'feed', 'months', 'weeks', 'cwe', 'risks', 'risers'].every((k) => Array.isArray(d[k])) && d.names && Array.isArray(d.france.open_alerts));
}
export const newest = (a, b) => (!isNews(a) ? b : !isNews(b) ? a : a.generated_at > b.generated_at ? a : b);

export const CWE_FR = {
  'CWE-79': 'Script injecté dans une page (XSS)', 'CWE-89': 'Injection SQL', 'CWE-862': 'Autorisation absente', 'CWE-863': 'Autorisation mal vérifiée', 'CWE-352': 'Requête forcée (CSRF)',
  'CWE-22': 'Accès à des fichiers interdits', 'CWE-787': 'Écriture hors mémoire', 'CWE-125': 'Lecture hors mémoire', 'CWE-416': 'Mémoire réutilisée après libération', 'CWE-78': 'Injection de commandes système',
  'CWE-77': 'Injection de commandes', 'CWE-94': 'Injection de code', 'CWE-434': 'Envoi de fichier dangereux', 'CWE-20': 'Entrée mal contrôlée', 'CWE-200': 'Fuite d\'informations', 'CWE-284': 'Contrôle d\'accès défaillant',
  'CWE-287': 'Authentification défaillante', 'CWE-306': 'Authentification absente', 'CWE-502': 'Désérialisation dangereuse', 'CWE-918': 'Requête serveur détournée (SSRF)', 'CWE-119': 'Débordement mémoire', 'CWE-120': 'Débordement de tampon',
  'CWE-121': 'Débordement de pile', 'CWE-122': 'Débordement de tas', 'CWE-476': 'Pointeur nul', 'CWE-190': 'Dépassement d\'entier', 'CWE-400': 'Épuisement des ressources', 'CWE-770': 'Ressources allouées sans limite', 'CWE-74': 'Injection',
  'CWE-639': 'Accès aux données d\'autrui (IDOR)', 'CWE-269': 'Privilèges mal gérés', 'CWE-798': 'Identifiants codés en dur', 'CWE-362': 'Conflit d\'accès simultané', 'CWE-266': 'Privilèges mal attribués', 'CWE-98': 'Inclusion de fichier PHP', 'CWE-601': 'Redirection piégée',
};
