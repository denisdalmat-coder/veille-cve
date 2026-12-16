/**
 * Analyse par le risque : croise les failles récentes avec l'infrastructure décrite par l'utilisateur
 * et produit des alertes P1, P2, P3 (module pur, commun à la collecte et à l'interface).
 *
 *   Score sur 100 = exploitation (40) + actif (25) + exposition (20) + protections manquantes (15)
 *   P1 >= 80, P2 >= 60, P3 >= 40 ; en dessous, la faille est écartée.
 * L'infrastructure reste sur le poste : seul le fichier public des failles est téléchargé.
 */
import { CWE_FR, vendorKey, vendorName } from './news.js';
import { acceptState, cleanFollow, followOf, followText, localDay } from './soc-follow.js';

export const SOC_URL = 'https://raw.githubusercontent.com/denisdalmat-coder/veille-cve/actualite/flux-soc.json';
export const SOC_DAYS = 30; // failles publiées
export const SOC_KEV_DAYS = 90; // failles signalées comme exploitées
const DAY = 86400000;

/* ------------------------------ Catalogue ------------------------------ */

const IIS = /internet information services|\biis\b|asp\.net|\.net framework|http\.sys/i;
const ROLES = /internet information services|\biis\b|asp\.net|\.net framework|exchange server|sharepoint|sql server|hyper-v|dynamics|azure|visual studio|identity manager/i;
const LINUX_BASE = /^(openssh|openssl|sudo|glibc|the gnu c library|systemd|polkit|linux-pam|util-linux|xz)$/i;
const win = (name) => (v, p, t) => v === 'microsoft' && p.includes(name) && !ROLES.test(t);
const linux = (...own) => (v, p) => (v === 'linux' && /^(linux|kernel|linux kernel)$/i.test(p)) || LINUX_BASE.test(p) || own.some(([ov, re]) => v === ov && re.test(p));
const prod = (vendor, re) => (v, p) => v === vendor && re.test(p);
const anyProd = (re) => (v, p) => re.test(p);

/**
 * crit et exp : valeurs proposées à l'ouverture. web : un WAF peut filtrer. appliance : pas d'EDR possible.
 * admin : l'accès d'administration peut être filtré. noVersion : le correctif ne se juge pas au numéro de version.
 */
export const TECHS = [
  { key: 'ws2025', group: 'Serveurs', label: 'Windows Server 2025', os: 'win', match: win('Windows Server 2025') },
  { key: 'ws2022', group: 'Serveurs', label: 'Windows Server 2022', os: 'win', match: win('Windows Server 2022') },
  { key: 'ws2019', group: 'Serveurs', label: 'Windows Server 2019', os: 'win', match: win('Windows Server 2019') },
  { key: 'ws2016', group: 'Serveurs', label: 'Windows Server 2016', os: 'win', match: win('Windows Server 2016') },
  { key: 'ubuntu2404', group: 'Serveurs', label: 'Ubuntu 24.04', os: 'ubuntu', release: 'noble', match: linux() },
  { key: 'ubuntu2204', group: 'Serveurs', label: 'Ubuntu 22.04', os: 'ubuntu', release: 'jammy', match: linux() },
  { key: 'debian', group: 'Serveurs', label: 'Debian', os: 'linux', match: linux(['debian', /./]) },
  { key: 'rhel', group: 'Serveurs', label: 'Red Hat Enterprise Linux', os: 'linux', match: linux(['redhat', /enterprise linux/i]) },
  { key: 'ad', group: 'Identité et messagerie', label: 'Active Directory', crit: 4, noVersion: true, match: (v, p, t) => v === 'microsoft' && p.includes('Windows Server') && /kerberos|active directory|netlogon|\bldap\b|lsass|local security authority|key distribution|certificate services/i.test(t) },
  { key: 'exchange', group: 'Identité et messagerie', label: 'Microsoft Exchange Server', crit: 4, exp: 'external', web: true, noVersion: true, match: prod('microsoft', /exchange server/i) },
  { key: 'zimbra', group: 'Identité et messagerie', label: 'Zimbra', exp: 'external', web: true, match: anyProd(/zimbra/i) },
  { key: 'iis', group: 'Web et applications', label: 'IIS et ASP.NET', exp: 'external', web: true, noVersion: true, match: (v, p, t) => v === 'microsoft' && /^(microsoft )?(windows (server|1\d)|\.net framework)/i.test(p) && IIS.test(t) },
  { key: 'nginx', group: 'Web et applications', label: 'Nginx', exp: 'external', web: true, upkg: 'nginx', match: anyProd(/^nginx( (plus|open source|oss))?$/i) },
  { key: 'httpd', group: 'Web et applications', label: 'Apache HTTP Server', exp: 'external', web: true, upkg: 'apache2', match: prod('apache', /http server|httpd/i) },
  { key: 'tomcat', group: 'Web et applications', label: 'Apache Tomcat', exp: 'external', web: true, match: prod('apache', /tomcat/i) },
  { key: 'php', group: 'Web et applications', label: 'PHP', exp: 'external', web: true, match: (v, p) => /^php$/i.test(p) },
  { key: 'wordpress', group: 'Web et applications', label: 'WordPress (cœur)', exp: 'external', web: true, match: (v, p) => v === 'wordpress' && /^wordpress( core)?$/i.test(p) },
  { key: 'sharepoint', group: 'Web et applications', label: 'Microsoft SharePoint Server', web: true, noVersion: true, match: prod('microsoft', /sharepoint/i) },
  { key: 'sap', group: 'Web et applications', label: 'SAP', crit: 4, web: true, noVersion: true, match: (v) => v === 'sap' },
  { key: 'gitlab', group: 'Web et applications', label: 'GitLab', web: true, match: (v, p) => v === 'gitlab' && /^gitlab/i.test(p) },
  { key: 'jenkins', group: 'Web et applications', label: 'Jenkins', web: true, match: (v, p) => /^jenkins$/i.test(p) },
  { key: 'atlassian', group: 'Web et applications', label: 'Confluence et Jira', web: true, match: prod('atlassian', /confluence|jira/i) },
  { key: 'postgresql', group: 'Bases de données', label: 'PostgreSQL', crit: 4, upkg: 'postgresql', match: (v, p) => /^postgresql$/i.test(p) },
  { key: 'mssql', group: 'Bases de données', label: 'Microsoft SQL Server', crit: 4, noVersion: true, match: prod('microsoft', /sql server/i) },
  { key: 'oracledb', group: 'Bases de données', label: 'Oracle Database', crit: 4, match: prod('oracle', /database server|oracle database/i) },
  { key: 'mysql', group: 'Bases de données', label: 'MySQL et MariaDB', crit: 4, match: anyProd(/^(mysql server|mysql|mariadb|mariadb server)$/i) },
  { key: 'mongodb', group: 'Bases de données', label: 'MongoDB', crit: 4, match: prod('mongodb', /server|^mongodb$/i) },
  { key: 'redis', group: 'Bases de données', label: 'Redis', match: (v, p) => /^redis$/i.test(p) },
  { key: 'esxi', group: 'Virtualisation et sauvegarde', label: 'VMware ESXi', crit: 4, appliance: true, admin: true, match: prod('vmware', /\besxi?\b/i) },
  { key: 'vcenter', group: 'Virtualisation et sauvegarde', label: 'VMware vCenter', crit: 4, appliance: true, admin: true, match: prod('vmware', /vcenter/i) },
  { key: 'hyperv', group: 'Virtualisation et sauvegarde', label: 'Microsoft Hyper-V', crit: 4, noVersion: true, match: (v, p, t) => v === 'microsoft' && p.includes('Windows Server') && /hyper-v/i.test(t) },
  { key: 'veeam', group: 'Virtualisation et sauvegarde', label: 'Veeam Backup', crit: 4, admin: true, match: (v) => v === 'veeam' },
  { key: 'kubernetes', group: 'Virtualisation et sauvegarde', label: 'Kubernetes et Docker', admin: true, match: anyProd(/^(kubernetes|kubelet|docker|docker engine|moby|containerd|runc)$/i) },
  { key: 'synology', group: 'Virtualisation et sauvegarde', label: 'Synology DSM', appliance: true, admin: true, match: (v) => v === 'synology' },
  { key: 'fortigate', group: 'Réseau et sécurité', label: 'Fortinet FortiGate (FortiOS)', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('fortinet', /^fortios$/i) },
  { key: 'fortimanager', group: 'Réseau et sécurité', label: 'FortiManager et FortiAnalyzer', crit: 4, appliance: true, admin: true, match: prod('fortinet', /^(fortimanager|fortianalyzer)$/i) },
  { key: 'fortiweb', group: 'Réseau et sécurité', label: 'Fortinet FortiWeb', exp: 'external', appliance: true, admin: true, match: prod('fortinet', /^fortiweb$/i) },
  { key: 'panos', group: 'Réseau et sécurité', label: 'Palo Alto PAN-OS', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('paloaltonetworks', /pan-?os/i) },
  { key: 'ciscofw', group: 'Réseau et sécurité', label: 'Cisco ASA et Firepower', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('cisco', /adaptive security|\basa\b|firepower|secure firewall/i) },
  { key: 'ciscoios', group: 'Réseau et sécurité', label: 'Cisco IOS et IOS XE', crit: 4, appliance: true, admin: true, match: prod('cisco', /\bios\b/i) },
  { key: 'netscaler', group: 'Réseau et sécurité', label: 'Citrix NetScaler', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('citrix', /netscaler|\badc\b/i) },
  { key: 'bigip', group: 'Réseau et sécurité', label: 'F5 BIG-IP', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('f5', /big-?ip/i) },
  { key: 'ivanti', group: 'Réseau et sécurité', label: 'Ivanti Connect Secure', crit: 4, exp: 'external', appliance: true, admin: true, match: prod('ivanti', /connect secure|policy secure/i) },
  { key: 'sonicwall', group: 'Réseau et sécurité', label: 'SonicWall', crit: 4, exp: 'external', appliance: true, admin: true, match: (v) => v === 'sonicwall' },
  { key: 'checkpoint', group: 'Réseau et sécurité', label: 'Check Point', crit: 4, exp: 'external', appliance: true, admin: true, match: (v) => v === 'checkpoint' },
  { key: 'stormshield', group: 'Réseau et sécurité', label: 'Stormshield', crit: 4, exp: 'external', appliance: true, admin: true, match: (v) => v === 'stormshield' },
  { key: 'win11', group: 'Postes de travail', label: 'Windows 11', crit: 2, os: 'win', match: win('Windows 11') },
  { key: 'win10', group: 'Postes de travail', label: 'Windows 10', crit: 2, os: 'win', match: win('Windows 10') },
  { key: 'office', group: 'Postes de travail', label: 'Microsoft Office', crit: 2, noVersion: true, match: prod('microsoft', /microsoft (365 apps|office)/i) },
  { key: 'browser', group: 'Postes de travail', label: 'Chrome, Edge et Firefox', crit: 2, noVersion: true, match: (v, p) => (v === 'google' && /^chrome$/i.test(p)) || (v === 'mozilla' && /^firefox/i.test(p)) || (v === 'microsoft' && /edge/i.test(p)) },
];
for (const t of TECHS) { if (t.os) t.noVersion = true; }
export const TECH = Object.fromEntries(TECHS.map((t) => [t.key, t]));

export const SOC_CRIT = { 4: 'Critique (Tier 0 ou 1)', 3: 'Important', 2: 'Standard' };
export const SOC_EXPO = { external: 'Accessible depuis Internet', internal: 'Réseau interne', isolated: 'Réseau isolé' };
export const CONTROLS = {
  waf: 'WAF devant les applications web', edr: 'EDR sur les serveurs et les postes', segmentation: 'Réseaux segmentés (VLAN, filtrage interne)', admin: 'Administration réservée à un réseau dédié ou un bastion',
};
export const EXAMPLE_INFRA = {
  techs: { ad: {}, ws2022: {}, iis: {}, ubuntu2204: {}, nginx: {}, postgresql: {}, esxi: {}, vcenter: {}, fortigate: {}, fortimanager: {} },
  controls: { waf: true, edr: true, segmentation: true },
};

/** N'accepte que des valeurs connues : le contenu vient d'un formulaire ou d'une sauvegarde importée. */
export function cleanInfra(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const short = (s, n) => String(s ?? '').replace(/[\u0000-\u001f<>]/g, ' ').trim().slice(0, n);
  const entry = (x, def) => ({
    crit: [2, 3, 4].includes(Number(x?.crit)) ? Number(x.crit) : def.crit ?? 3,
    exp: Object.hasOwn(SOC_EXPO, x?.exp) ? x.exp : def.exp ?? 'internal',
    version: short(x?.version, 30),
  });
  const techs = {};
  for (const t of TECHS) if (raw.techs?.[t.key]) techs[t.key] = entry(raw.techs[t.key], t);
  const others = (Array.isArray(raw.others) ? raw.others : []).slice(0, 40)
    .map((o) => ({ vendor: short(o?.vendor, 60), product: short(o?.product, 60), ...entry(o, {}) })).filter((o) => o.vendor && o.product);
  const controls = Object.fromEntries(Object.keys(CONTROLS).map((k) => [k, raw.controls?.[k] === true]));
  const done = {};
  for (const [id, d] of Object.entries(raw.done ?? {}).slice(-3000)) if (/^CVE-\d{4}-\d{4,}$/.test(id)) done[id] = /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : '';
  return { techs, others, controls, done, follow: cleanFollow(raw.follow) };
}

/* ------------------------------ Versions ------------------------------ */

const verTokens = (v) => String(v).toLowerCase().replace(/\s*\b(u|update)\s*(?=\d)/g, '.').match(/\d+|[a-z]+/g) ?? [];
const PRE = /^(rc|beta|alpha|pre|dev)$/;
function cmpVersion(a, b) {
  const x = verTokens(a);
  const y = verTokens(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === y[i]) continue;
    if (x[i] === undefined) return PRE.test(y[i]) ? 1 : /^0+$/.test(y[i]) ? 0 : -1;
    if (y[i] === undefined) return PRE.test(x[i]) ? -1 : /^0+$/.test(x[i]) ? 0 : 1;
    const nx = /^\d/.test(x[i]);
    const ny = /^\d/.test(y[i]);
    if (nx && ny) { const d = Number(x[i]) - Number(y[i]); if (d) return Math.sign(d); } else if (nx !== ny) return nx ? 1 : -1;
    else return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}
const isPrefix = (short, long) => { const s = verTokens(short); const l = verTokens(long); return s.length < l.length && s.every((t, i) => t === l[i]); };

/** 'yes', 'no' ou 'maybe' (version inconnue ou trop imprécise). ranges : [début, fin, fin incluse]. */
export function versionStatus(version, ranges) {
  if (!version || !/\d/.test(version) || !ranges?.length) return { status: 'maybe', range: null };
  let maybe = null;
  for (const r of ranges) {
    const [from, to, incl] = r;
    if (isPrefix(version, from) || (to && isPrefix(version, to))) { maybe ??= r; continue; }
    if (from && cmpVersion(version, from) < 0) continue;
    if (to) { const c = cmpVersion(version, to.replace(/\*/g, '999999')); if (incl ? c > 0 : c >= 0) continue; }
    return { status: 'yes', range: r };
  }
  return maybe ? { status: 'maybe', range: maybe } : { status: 'no', range: null };
}

/* ------------------------------ Collecte ------------------------------ */

const cleanStart = (v) => (/^(0|\*|-|n\/a|unspecified|all.*)?$/i.test(v ?? '') ? '' : String(v).replace(/(\.x)+$/i, ''));
function rangesOf(versions) {
  const out = [];
  for (const v of versions ?? []) {
    if (v.status !== 'affected' || /^[0-9a-f]{12,}$/i.test(v.version ?? '')) continue; // empreintes Git du noyau
    const from = cleanStart(v.version);
    const to = v.lessThan ?? v.lessThanOrEqual ?? null;
    if (to && /^[0-9a-f]{20,}$/i.test(to)) continue;
    if (to === '*') out.push([from, '', 0]);
    else if (to) out.push([from, String(to).slice(0, 40), v.lessThan ? 0 : 1]);
    else if (from) out.push([from.slice(0, 40), from.slice(0, 40), 1]);
  }
  return out.slice(0, 8);
}
function cpeProducts(c) {
  const by = new Map();
  for (const m of (c.configurations ?? []).flatMap((x) => x.nodes ?? []).flatMap((n) => n.cpeMatch ?? [])) {
    if (!m.vulnerable) continue;
    const p = m.criteria.split(/(?<!\\):/);
    const k = `${p[3]}:${p[4]}`;
    if (!by.has(k)) by.set(k, { vendor: p[3], product: p[4] === 'linux_kernel' ? 'Linux' : p[4].replace(/_/g, ' '), versions: [] });
    const to = m.versionEndExcluding ?? m.versionEndIncluding;
    if (to || !['*', '-'].includes(p[5])) by.get(k).versions.push({ status: 'affected', version: m.versionStartIncluding ?? (to ? '0' : p[5]), ...(to ? { [m.versionEndExcluding ? 'lessThan' : 'lessThanOrEqual']: to } : {}) });
  }
  return [...by.values()];
}

/** Fiche allégée ; null si la faille ne peut intéresser personne ici (ni catalogue, ni gravité notable). */
export function slimSoc({ cve: c }, keepAll = false) {
  const own = (c.affected ?? []).filter((a) => a.source === c.sourceIdentifier).flatMap((a) => a.affectedData ?? []).filter((a) => a.product);
  const products = own.length ? own : cpeProducts(c);
  const text = (c.descriptions?.find((d) => d.lang === 'en')?.value ?? '').replace(/\s+/g, ' ');
  const t = {};
  for (const a of products) {
    const v = vendorKey(a.vendor);
    const p = String(a.product);
    for (const tech of TECHS) if (tech.match(v, p, `${text.slice(0, 300)} ${p}`)) t[tech.key] = tech.noVersion ? [] : [...(t[tech.key] ?? []), ...rangesOf(a.versions)].slice(0, 10);
  }
  const metrics = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30'].flatMap((k) => c.metrics?.[k] ?? []);
  const m = metrics.find((x) => x.type === 'Primary') ?? metrics[0];
  const cvss = m?.cvssData?.baseScore ?? null;
  if (!keepAll && !(Object.keys(t).length && (cvss ?? 7) >= 5) && !((cvss ?? 0) >= 7)) return null;
  const vec = m?.cvssData?.vectorString ?? '';
  const part = (k) => new RegExp(`/${k}:(\\w)`).exec(vec)?.[1] ?? null;
  const ssvc = Object.assign({}, ...(c.metrics?.ssvcV203?.[0]?.ssvcData?.options ?? []));
  return {
    id: c.id, published: c.published.slice(0, 10), text: text.length > 320 ? `${text.slice(0, 320).replace(/\s+\S*$/, '')}…` : text, cvss, av: part('AV'), pr: part('PR'), ui: part('UI'),
    cwe: c.weaknesses?.flatMap((w) => w.description ?? []).map((d) => d.value).find((x) => /^CWE-\d+$/.test(x)) ?? null,
    p: products.slice(0, 2).map((a) => [vendorName(a.vendor), String(a.product).slice(0, 70), rangesOf(a.versions).slice(0, 4)]), t,
    active: ssvc.exploitation === 'active', poc: ssvc.exploitation === 'poc' || (c.references ?? []).some((r) => r.tags?.includes('Exploit')),
    ref: (c.references ?? []).map((r) => r.url).find((u) => /^https:\/\//.test(u) && !/cisa\.gov/.test(u)) ?? null,
  };
}

const iso = (t) => new Date(t).toISOString().slice(0, 10);

/** Garde les failles utiles : exploitées, puis les plus menaçantes de chaque technologie. */
export function selectSoc({ list, kev, epss, certfr = [] }, now = Date.now()) {
  const K = new Map(kev.map((k) => [k.cveID, k]));
  const weight = (c) => (K.has(c.id) || c.active ? 100 : 0) + (epss[c.id] ?? 0) * 40 + (c.poc ? 6 : 0) + (c.cvss ?? 5) + (c.av === 'N' && c.pr === 'N' ? 3 : 0);
  const byId = new Map(list.map((c) => [c.id, c]));
  const kevFrom = iso(now - SOC_KEV_DAYS * DAY);
  const from = iso(now - SOC_DAYS * DAY);
  const fresh = [...byId.values()].filter((c) => c.published >= from).sort((a, b) => weight(b) - weight(a));
  const keep = new Set(kev.filter((k) => k.dateAdded >= kevFrom && byId.has(k.cveID)).map((k) => k.cveID));
  for (const t of TECHS) fresh.filter((c) => c.t[t.key]).slice(0, 14).forEach((c) => keep.add(c.id));
  fresh.filter((c) => !Object.keys(c.t).length && (epss[c.id] ?? 0) >= 0.1).slice(0, 120).forEach((c) => keep.add(c.id));
  const fr = {};
  for (const a of certfr) for (const id of a.cves) if (keep.has(id) && (!fr[id] || a.type === 'alerte')) fr[id] = { ref: a.ref, url: a.url, alert: a.type === 'alerte' };
  return [...keep].map((id) => {
    const k = K.get(id);
    return { ...byId.get(id), epss: epss[id] ?? null, kev: k ? { date: k.dateAdded, ransom: k.knownRansomwareCampaignUse === 'Known', name: k.vulnerabilityName } : null, fr: fr[id] ?? null };
  }).sort((a, b) => weight(b) - weight(a));
}

/** Numéros KB par système à partir du bulletin mensuel de Microsoft (CVRF). */
export function msrcFixes(doc) {
  const name = Object.fromEntries((doc.ProductTree?.FullProductName ?? []).map((p) => [p.ProductID, p.Value]));
  const out = {};
  for (const v of doc.Vulnerability ?? []) {
    for (const r of v.Remediations ?? []) {
      const kb = String(r.Description?.Value ?? '');
      if (r.Type !== 2 || !/^\d{7}$/.test(kb)) continue;
      for (const id of r.ProductID ?? []) {
        const os = TECHS.find((t) => t.os === 'win' && (name[id] ?? '').includes(t.label) && !/23H2 Edition/.test(name[id]));
        const key = os?.key ?? TECHS.find((t) => ['exchange', 'sharepoint', 'mssql'].includes(t.key) && t.match('microsoft', name[id] ?? '', ''))?.key;
        if (!key) continue;
        const list = ((out[v.CVE] ??= {})[key] ??= []);
        if (!list.includes(`KB${kb}`) && list.length < 4) list.push(`KB${kb}`);
      }
    }
  }
  return out;
}

/** Avis de Canonical par version d'Ubuntu : corrigé (avec le paquet), non concerné, ou en attente de correctif. */
export function ubuntuFixes(doc) {
  const out = {};
  for (const t of TECHS.filter((x) => x.os === 'ubuntu')) {
    const seen = [];
    for (const p of doc.packages ?? []) {
      if (!/^(linux|linux-hwe-[\d.]+|nginx|apache2|postgresql-\d+|openssl|openssh|sudo|glibc|systemd)$/.test(p.name)) continue;
      const s = (p.statuses ?? []).find((x) => x.release_codename === t.release);
      // DNE : paquet absent de cette version ; ignored : paquet remplacé ou en fin de vie
      if (s && !['DNE', 'ignored'].includes(s.status)) seen.push([p.name, s.status, s.description ?? '']);
    }
    if (!seen.length) continue;
    const pk = seen.filter(([, s, d]) => s === 'released' && d).map(([n, , d]) => [n, d.slice(0, 50)]);
    if (pk.length) out[t.key] = { s: 'fixed', pk };
    else out[t.key] = { s: seen.every(([, s]) => s === 'not-affected') ? 'na' : 'wait', pk: seen.filter(([, s]) => s !== 'not-affected').map(([n]) => [n, '']) };
  }
  return out;
}

export function isSoc(d) {
  return Boolean(d && d.schema === 1 && !Number.isNaN(Date.parse(d.generated_at)) && Array.isArray(d.cves) && d.cves.length
    && d.cves.every((c) => /^CVE-\d{4}-\d{4,}$/.test(c.id) && c.t && Array.isArray(c.p) && (c.cvss === null || typeof c.cvss === 'number') && (c.epss === null || typeof c.epss === 'number')));
}

/* ------------------------------ Notation ------------------------------ */

export const PRIORITIES = { P1: { label: 'Critique', min: 80 }, P2: { label: 'Élevé', min: 60 }, P3: { label: 'Modéré', min: 40 } };
const clamp = (x, a, b) => Math.min(b, Math.max(a, x));
const isExploited = (c) => Boolean(c.kev || c.active);

/** Détail des quatre critères pour une faille sur un actif. */
export function scoreSoc(c, asset, tech, controls) {
  const local = c.av === 'L' || c.av === 'P';
  const e = c.epss ?? 0;
  let exploit;
  if (isExploited(c)) exploit = 36 + (e >= 0.5 || c.kev?.ransom ? 4 : e >= 0.1 ? 2 : 0);
  else exploit = Math.min(30, 8 + 15 * clamp((Math.log10(Math.max(e, 0.001)) + 3) / 3, 0, 1) + (c.poc ? 6 : 0));
  if (local) exploit *= 0.8;
  else if (c.pr === 'H') exploit *= 0.9; // il faut déjà un compte administrateur
  const s = c.cvss ?? 7;
  const impact = { 4: 25, 3: 20, 2: 14 }[asset.crit] * (s >= 9 ? 1 : s >= 7 ? 0.92 : s >= 5 ? 0.7 : 0.5);
  let exposure = { external: 20, internal: 10, isolated: 4 }[asset.exp];
  if (local) exposure = Math.min(exposure, 6); // il faut déjà un accès à la machine
  else if (c.av === 'A') exposure = Math.min(exposure, 8);
  if (!local && c.pr && c.pr !== 'N') exposure -= 4;
  if (!local && c.ui && c.ui !== 'N') exposure -= 3;
  exposure = Math.max(2, exposure);
  const applied = [];
  if (controls.waf && tech.web && !local) applied.push(['waf', 4]);
  if (controls.edr && !tech.appliance) applied.push(['edr', 3]);
  if (controls.segmentation && asset.exp !== 'external') applied.push(['segmentation', 3]);
  if (controls.admin && tech.admin) applied.push(['admin', 4]);
  const residual = Math.max(3, 15 - applied.reduce((n, [, v]) => n + v, 0));
  const parts = { exploit: Math.round(exploit), impact: Math.round(impact), exposure: Math.round(exposure), residual };
  let total = parts.exploit + parts.impact + parts.exposure + parts.residual;
  // Exploitée, accessible depuis Internet et sans compte : toujours urgente, quels que soient les contrôles
  const floor = isExploited(c) && asset.exp === 'external' && c.av === 'N' && c.pr === 'N' && total < 80;
  if (floor) total = 80;
  return { total: Math.min(100, total), parts, floor, applied: applied.map(([k]) => k) };
}
export const priorityOf = (n) => Object.keys(PRIORITIES).find((k) => n >= PRIORITIES[k].min) ?? null;

/* ------------------------------ Rédaction ------------------------------ */

const low = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
const listFr = (a) => (a.length < 2 ? a.join('') : `${a.slice(0, -1).join(', ')} et ${a[a.length - 1]}`);
const pctFr = (x) => (x == null ? 'non connu' : x > 0.99 ? '> 99 %' : x < 0.01 ? '< 1 %' : `${Math.round(x * 100)} %`);
const numFr = (x) => (x == null ? 'non noté' : x.toFixed(1).replace('.', ','));
const cpeWord = (s) => s.replace(/\s*\(Server Core installation\)/, '');
const fullName = ([v, p]) => (/^n\/a$/i.test(p) ? null : low(p).startsWith(low(v)) ? cpeWord(p) : `${v} ${cpeWord(p)}`);

/** Type de faille : CWE traduit, sinon déduit de la description. */
const KINDS = [[/execute (arbitrary |unauthorized )?(code|commands?)|code execution/i, 'Exécution de code'], [/buffer overflow|memory corruption|use.after.free|out.of.bounds/i, 'Corruption mémoire'], [/denial of service|deny service|crash|terminat/i, 'Déni de service'], [/bypass|circumvent/i, 'Contournement de sécurité'], [/privilege/i, 'Élévation de privilèges'], [/\bdisclos|sensitive information/i, "Fuite d'informations"]];
function titleOf(c, hit) {
  const kind = CWE_FR[c.cwe] ?? KINDS.find(([re]) => re.test(c.text))?.[1] ?? 'Faille de sécurité';
  if (/http\.sys/i.test(c.text)) return `${kind} dans Windows HTTP.sys`;
  if (hit.tech.key === 'iis') return `${kind} dans ${/internet information|\biis\b/i.test(c.text) ? 'IIS' : 'ASP.NET'}`;
  const component = /\bin (?:the )?((?:Microsoft |Windows )[A-Z][\w.\- ()]{2,50}?) allows/.exec(c.text)?.[1];
  if (component) return `${kind} dans ${component}`;
  if (c.p[0]?.[1] === 'Linux') return `${kind} dans le noyau Linux`;
  return `${kind} dans ${hit.tech.os ? cpeWord(c.p[0]?.[1] ?? hit.label) : hit.label}`;
}

function analysisOf(c, hits, score) {
  const a = hits[0];
  const how = c.av === 'L' || c.av === 'P' ? 'Il faut déjà un accès à la machine, mais la faille peut donner des droits plus élevés'
    : `La faille s'exploite à distance${c.pr === 'N' ? ' sans compte' : c.pr === 'H' ? ' avec un compte administrateur' : c.pr ? ' avec un compte' : ''}${c.ui && c.ui !== 'N' ? ', si un utilisateur agit (clic, ouverture)' : ''}`;
  const many = / et /.test(a.label);
  const where = a.exp === 'external' ? `${a.label} ${many ? 'sont accessibles' : 'est accessible'} depuis Internet chez vous` : a.exp === 'isolated' ? `${a.label} ${many ? 'sont' : 'est'} sur un réseau isolé chez vous` : `${a.label} ${many ? 'ne sont joignables' : "n'est joignable"} que depuis votre réseau interne`;
  const threat = c.kev?.ransom ? 'Des attaques sont en cours, y compris par rançongiciel' : isExploited(c) ? 'Des attaques réelles sont signalées'
    : c.poc ? "Un code d'attaque public existe, sans attaque confirmée" : 'Aucune attaque n\'est confirmée à ce jour';
  const names = { waf: 'le WAF', edr: "l'EDR", segmentation: 'la segmentation', admin: "l'administration filtrée" };
  const ctl = score.applied.map((k) => names[k]);
  const help = ctl.length ? ` ; ${listFr(ctl)} ${ctl.length > 1 ? 'réduisent' : 'réduit'} le risque sans le supprimer` : ' ; aucune de vos protections déclarées ne couvre ce cas';
  return `${how}, et ${where}. ${threat}${help}.`;
}

const isNet = (c) => c.p.some(([, p]) => /\.NET Framework/i.test(p));
/** Derniers correctifs connus : ils contiennent les précédents (mises à jour cumulatives de Windows, paquets Ubuntu). */
function latestFixes(cves) {
  const kb = {};
  const pk = {};
  const top = (list) => Math.max(...list.map((x) => Number(x.slice(2))));
  for (const c of cves) {
    for (const [k, list] of Object.entries(c.kb ?? {})) if (TECH[k]?.os === 'win' && !isNet(c) && (!kb[k] || top(list) > top(kb[k]))) kb[k] = list;
    for (const [k, u] of Object.entries(c.ubuntu ?? {})) if (u.s === 'fixed') for (const [n, v] of u.pk) { const id = `${k}/${n}`; if (!pk[id] || cmpVersion(v, pk[id]) > 0) pk[id] = v; }
  }
  return { kb, pk };
}
const targets = (h) => (h.range ? [h.range] : h.ranges ?? []);
const branch = (v) => { const t = verTokens(v); return (/^[a-z]/.test(t[0]) ? t.slice(1) : t).slice(0, 2).join('.'); };
/** Une version citée seule et courte (« 9.0 ») désigne toute une branche, sans correctif connu. */
const usable = (r) => Boolean(r[1]) && !/\*/.test(r[1]) && !(r[0] === r[1] && verTokens(r[1]).length < 3);
const bare = (v) => String(v).replace(/^[a-z]+[- ]?/i, '');
/** Vrai si les versions demandées par a corrigent aussi b, branche par branche. */
const covers = (a, b) => a.length > 0 && b.length > 0 && b.every((r) => usable(r) && a.some((x) => {
  if (!usable(x) || branch(x[1]) !== branch(r[1])) return false;
  const c = cmpVersion(bare(x[1]), bare(r[1]));
  return c > 0 || (c === 0 && x[2] >= r[2]);
}));

/** Correctif : KB Microsoft, paquet Ubuntu, sinon version corrigée déduite de la fiche. */
function fixOf(c, hits, infra, latest) {
  const kb = [];
  for (const k of Object.keys(infra.techs)) for (const x of (c.kb?.[k] && !isNet(c) && latest.kb[k]) || c.kb?.[k] || []) if (!kb.includes(x)) kb.push(x);
  if (kb.length) return { key: kb.join(), text: kb.length > 1 ? `installer le correctif adapté à votre version (${kb.join(', ')})` : `installer ${kb[0]}`, reboot: true };
  const h = hits.find((x) => x.range) ?? hits[0];
  const os = Object.keys(infra.techs).filter((k) => c.ubuntu?.[k]);
  const packaged = hits.some((x) => x.tech.os === 'ubuntu' || x.tech.upkg);
  if (os.length && packaged) {
    const fixed = os.filter((k) => c.ubuntu[k].s === 'fixed');
    const waiting = os.filter((k) => c.ubuntu[k].s === 'wait');
    const names = [...new Set((fixed.length ? fixed : waiting).flatMap((k) => c.ubuntu[k].pk.map(([n]) => n)))];
    const family = [...new Set(names.map((n) => n.replace(/-hwe-.*/, '')))].join();
    if (fixed.length) {
      // Tous les paquets de la même famille : un serveur utilise l'un ou l'autre noyau (linux ou linux-hwe)
      const pk = fixed.flatMap((k) => Object.entries(latest.pk).filter(([id]) => id.startsWith(`${k}/`) && family.split(',').includes(id.slice(k.length + 1).replace(/-hwe-.*/, '')))
        .map(([id, v]) => `${id.slice(k.length + 1)} ${v}${fixed.length > 1 ? ` (${TECH[k].label})` : ''}`));
      return { key: `ubuntu:${family}`, text: `mettre à jour le paquet Ubuntu : ${pk.slice(0, 4).join(' ou ')}, ou plus récent${h.tech.upkg ? " ; si vous n'utilisez pas le paquet Ubuntu, installer la dernière version de l'éditeur" : ''}`, reboot: family === 'linux' };
    }
    if (waiting.length) return { key: `attente:${family}`, text: `surveiller le paquet Ubuntu ${family}, dont le correctif n'est pas encore publié, et l'installer dès sa sortie`, reboot: family === 'linux', wait: true };
  }
  if (hits[0].tech.os && c.p[0]?.[1] === 'Linux') return { key: 'noyau', text: 'installer le dernier noyau fourni par votre distribution', reboot: true };
  // Machines de versions différentes : la consigne doit couvrir toutes leurs branches
  const ranges = [...new Set(hits.filter((x) => x.key === h.key).flatMap(targets))];
  const say = [...new Map(ranges.filter(usable).map((r) => [`${r[1]}/${r[2]}`, r])).values()].slice(0, 4);
  if (say.length) {
    const exact = say.filter((r) => !r[2]).map((r) => r[1].trim());
    const after = say.filter((r) => r[2]).map((r) => r[1].trim());
    const text = [exact.length && `${exact.join(', ')} ou plus récente`, after.length && `postérieure à ${after.join(', ')}`].filter(Boolean).join(', ou ');
    const only = os.length && h.tech.upkg ? "le paquet Ubuntu n'est pas concerné ; si vous utilisez la version de l'éditeur, " : '';
    return { key: `${h.label}:${only}${text}`, text: `${only}passer ${h.label} en version ${text}${say.length > 1 ? ', selon votre branche' : ''}`, reboot: false, product: h.key, ranges };
  }
  return { key: `editeur:${h.key}`, text: "appliquer le correctif indiqué par l'éditeur", reboot: false };
}

function actionOf(c, hits, score, prio, fix) {
  const a = hits[0];
  const sla = prio === 'P1' ? (a.exp === 'external' || c.kev?.ransom ? '24 h' : '48 h') : prio === 'P2' ? '7 jours' : '30 jours';
  const extra = [];
  if (fix.reboot) extra.push('puis redémarrer');
  let s = `${fix.wait ? 'Dès maintenant' : `Sous ${sla}`} : ${fix.text}${extra.length ? `, ${extra.join(', ')}` : ''}.`;
  if (prio !== 'P3' && a.tech.admin && !score.applied.includes('admin')) s += " En attendant, n'autoriser l'administration que depuis des adresses de confiance.";
  else if (prio === 'P1' && a.tech.web && score.applied.includes('waf')) s += ' En attendant, activer la règle du WAF si votre fournisseur en propose une.';
  if (isExploited(c)) s += " Chercher des traces d'intrusion avant de clore : le correctif ne chasse pas un attaquant déjà entré.";
  return { sla: fix.wait ? 'Dès parution' : sla, text: s };
}

/* Pistes issues des bulletins publics (CERT-FR, Fortinet, Mandiant, Hive Pro) pour les attaques de fin 2026. */
const HUNT_CVE = {
  'CVE-2026-142748': ["Motif des attaques publiques dans les journaux IIS. Vérifier aussi si w3wp.exe a lancé vbc.exe, cmd.exe ou whoami.exe.", 'index=iis | regex _raw="(%E2%80%9[CD]|%EF%BC%82).*%E2%80%A[89]" | stats count by c_ip, host, cs_uri_stem'],
  'CVE-2026-105519': ['Échecs de validation ViewState, signe possible de clés machine volées.', 'index=wineventlog EventCode=1316 "*viewstate*" | stats count min(_time) by host'],
  'CVE-2026-123903': ['Connexions à l\'annuaire vCenter hors du réseau d\'administration. Vérifier aussi les administrateurs SSO inconnus.', 'index=firewall dest_ip=<IP_vCenter> dest_port IN (389,636,2012) NOT src_ip IN (<reseau_admin>) | stats count by src_ip, dest_port'],
  'CVE-2026-147577': ['Adresses publiées par Fortinet. Chercher aussi un administrateur nommé « a » et le fichier /tmp/a_auth_keys.bak.', 'index=* ("166.88.100.226" OR "13.193.195.208" OR "96.126.191.254" OR "107.149.105.246") | stats count by index, host, src_ip, dest_ip'],
};
HUNT_CVE['CVE-2026-123890'] = HUNT_CVE['CVE-2026-123903'];

export function huntOf(c, tech) {
  if (HUNT_CVE[c.id]) return HUNT_CVE[c.id];
  if (tech.key === 'iis' || tech.key === 'exchange' || tech.key === 'sharepoint') return ['Commandes lancées par le serveur web IIS.', 'index=edr parent_process_name="w3wp.exe" process_name IN ("cmd.exe","powershell.exe","whoami.exe","csc.exe","vbc.exe") | stats count min(_time) by host, process_name, process'];
  if (tech.key === 'nginx' || tech.key === 'httpd') return ['Arrêts brutaux du serveur web, signe possible de corruption mémoire.', 'index=web (sourcetype=nginx:error OR sourcetype=apache:error) ("exited on signal 11" OR "Segmentation fault") | timechart span=5m count by host'];
  if (tech.key === 'ad') return ['Plantages de lsass.exe sur les contrôleurs de domaine.', 'index=wineventlog EventCode IN (1000,1015) "lsass.exe" | stats count min(_time) by host'];
  if (tech.group === 'Bases de données') return ['Connexions à la base depuis des machines inhabituelles.', 'index=firewall dest_ip IN (<IP_bases>) NOT src_ip IN (<serveurs_applicatifs>) | stats count by src_ip, dest_ip, dest_port'];
  if (tech.os === 'win') return c.av === 'L' ? ['Processus système lancés par un programme utilisateur.', 'index=edr user="*SYSTEM" parent_process_path IN ("*\\\\Users\\\\*","*\\\\Temp\\\\*") | stats count min(_time) by host, parent_process_name, process_name'] : ['Plantages de services Windows, regroupés par machine.', 'index=wineventlog EventCode IN (1000,7031,7034) | stats count dc(_time) by host, Application_Name | sort - count'];
  if (tech.os) return ['Programmes lancés en root à partir d\'un compte ordinaire ou de service.', 'index=linux sourcetype=linux:audit type=SYSCALL euid=0 uid!=0 | stats count min(_time) by host, uid, exe, comm'];
  if (tech.web) return ['Adresses qui provoquent beaucoup d\'erreurs sur l\'application.', 'index=web host IN (<serveurs_web>) status>=500 | stats count dc(uri_path) by src_ip, host | where count>50'];
  if (tech.admin) return ['Accès à l\'équipement hors du réseau d\'administration.', 'index=firewall dest_ip IN (<IP_equipement>) NOT src_ip IN (<reseau_admin>) | stats count by src_ip, dest_ip, dest_port'];
  return ['Connexions inhabituelles vers les machines concernées.', 'index=firewall dest_ip IN (<IP_actifs>) | stats count earliest(_time) by src_ip, dest_ip, dest_port | sort - count'];
}

/* ------------------------------ Analyse ------------------------------ */

function hitsOf(c, infra) {
  const hits = [];
  const out = [];
  for (const [key, a] of Object.entries(infra.techs)) {
    const ranges = c.t[key];
    if (!ranges) continue;
    const tech = TECH[key];
    // Canonical vérifie chaque faille pour ses propres paquets : son avis prime
    if (c.ubuntu?.[key]?.s === 'na') { out.push({ label: tech.label, version: '' }); continue; }
    for (const u of a.units ?? [a]) {
      const v = tech.noVersion ? { status: 'maybe', range: null } : versionStatus(u.version, ranges);
      (v.status === 'no' ? out : hits).push({ ...u, key, tech, label: tech.label, ranges, range: v.range, sure: v.status === 'yes', checkable: !tech.noVersion });
    }
  }
  for (const o of infra.others) {
    const y = low(o.product);
    const p = c.p.find(([v, name]) => { const x = low(name); return x && y && (x.includes(y) || y.includes(x)) && vendorKey(v) === vendorKey(o.vendor); });
    if (!p) continue;
    const v = versionStatus(o.version, p[2]);
    (v.status === 'no' ? out : hits).push({ ...o, key: `${o.vendor} ${o.product}`, tech: {}, label: o.label ?? `${o.vendor} ${o.product}`, ranges: p[2], range: v.range, sure: v.status === 'yes', checkable: true });
  }
  return { hits, out };
}

/** Résultat complet : alertes triées, et ce qui a été écarté avec la raison. */
export function analyze(flux, infra, today = localDay()) {
  const alerts = [];
  const dropped = { outside: 0, version: [], low: 0 };
  const elsewhere = [];
  const latest = latestFixes(flux.cves);
  for (const c of flux.cves) {
    const { hits, out } = hitsOf(c, infra);
    if (!hits.length) {
      if (out.length) dropped.version.push({ id: c.id, label: out[0].label, version: out[0].version });
      else { dropped.outside++; if (c.kev) elsewhere.push({ id: c.id, name: (c.p[0] && fullName(c.p[0])) ?? c.kev.name, date: c.kev.date }); }
      continue;
    }
    for (const h of hits) h.score = scoreSoc(c, h, h.tech, infra.controls);
    hits.sort((a, b) => b.score.total - a.score.total);
    const score = hits[0].score;
    const priority = priorityOf(score.total);
    if (!priority) { dropped.low++; continue; }
    const fix = fixOf(c, hits, infra, latest);
    alerts.push({ c, hits, score, priority, fix });
  }
  alerts.sort((a, b) => b.score.total - a.score.total || (b.c.epss ?? 0) - (a.c.epss ?? 0) || b.c.id.localeCompare(a.c.id));
  // Les failles traitées sont groupées à part : une nouvelle faille du même produit redonne une alerte
  const isDone = (a) => Object.hasOwn(infra.done, a.c.id);
  // De même pour un risque accepté, tant que la décision tient
  const isHeld = (a) => !isDone(a) && acceptState(infra.follow?.[a.c.id]?.accept, { priority: a.priority, exploited: isExploited(a.c) }, today) === 'held';
  const groups = (test) => groupAlerts(alerts.filter(test)).map((g) => ({ ...g, follow: followOf(g, infra.follow, today) }));
  return { alerts: groups((a) => !isDone(a) && !isHeld(a)), accepted: groups(isHeld), done: groups(isDone), dropped, elsewhere: elsewhere.sort((a, b) => b.date.localeCompare(a.date)), total: flux.cves.length };
}

/** Machines touchées, réunies par produit et version. */
function groupAssets(hits) {
  const groups = new Map();
  for (const h of hits) {
    const check = h.checkable ? (h.sure ? 'version touchée' : 'version à vérifier') : '';
    const version = h.checkable ? h.version ?? '' : '';
    const id = [h.label, version, check].join('|');
    if (!groups.has(id)) groups.set(id, { label: h.label, version, exp: h.exp, check, names: [] });
    if (h.name && h.name !== h.label) groups.get(id).names.push(h.name);
  }
  return [...groups.values()];
}

/** Une machine telle qu'elle est déclarée : si elle change, ce n'est plus la même pour la comparaison entre deux visites. */
export const unitSig = (u) => [u.key, u.name ?? '', u.version ?? '', u.crit, u.exp].join('|');
/** Machines qui justifient la priorité d'une faille. */
const unitsOf = (hits, priority) => [...new Set(hits.filter((h) => priorityOf(h.score.total) === priority).map(unitSig))];

/** Un même correctif règle plusieurs failles : une seule alerte, portée par la plus grave. */
function groupAlerts(alerts) {
  const groups = new Map();
  for (const a of alerts) {
    const same = (g) => a.fix.product && g.fix.product === a.fix.product;
    // Jamais l'inverse : une alerte urgente ne doit pas réclamer une version plus récente, peut-être pas encore sortie
    const g = groups.get(a.fix.key) ?? [...groups.values()].find((x) => same(x) && covers(x.fix.ranges, a.fix.ranges));
    if (g) g.also.push({ id: a.c.id, priority: a.priority, exploited: isExploited(a.c), units: unitsOf(a.hits, a.priority) });
    else groups.set(a.fix.key, { ...a, also: [] });
  }
  return [...groups.values()].map(({ c, hits, score, priority, fix, also }) => {
    const [huntText, spl] = huntOf(c, hits[0].tech);
    const action = actionOf(c, hits, score, priority, fix);
    return {
      id: c.id, priority, score, title: titleOf(c, hits[0]), cvss: c.cvss, epss: c.epss, kev: c.kev, exploited: isExploited(c), fr: c.fr, text: c.text, ref: c.ref, published: c.published, also,
      assets: groupAssets(hits), units: unitsOf(hits, priority),
      analysis: analysisOf(c, hits, score), action: action.text, sla: action.sla, hunt: huntText, spl,
    };
  });
}

export const NOTHING = 'Aucune alerte critique pertinente détectée pour votre périmètre.';
const namesFr = (n) => (n.length > 4 ? `${n.slice(0, 3).join(', ')} et ${n.length - 3} autres` : listFr(n));
/** « Nginx 1.28.0 sur SRV-WEB-01 et SRV-WEB-02 » */
export const assetText = (x) => `${x.label}${x.version ? ` ${x.version}` : ''}${x.names?.length ? ` sur ${namesFr(x.names)}` : ''}`;
export const assetLine = (a) => a.assets.map((x) => `${assetText(x)}${x.check ? ` (${x.check})` : ''}`).join(' ; ');
export const scoreLine = (a) => `CVSS : ${numFr(a.cvss)} | EPSS : ${pctFr(a.epss)} | CISA KEV : ${a.kev ? `Oui${a.kev.ransom ? ', rançongiciel' : ''}` : 'Non'}`;

/** Texte prêt à coller dans un ticket ou un message, au format demandé par l'équipe SOC. */
export function toMarkdown(alerts) {
  if (!alerts.length) return NOTHING;
  return alerts.map((a) => `---
**[PRIORITÉ : ${a.priority}] - ${a.id} : ${a.title}**
* **Score de Risque Calculé :** ${a.score.total}/100 (${scoreLine(a)})
* **Actifs impactés chez nous :** ${assetLine(a)}
* **Analyse d'exposition et de menace :** ${a.analysis}
* **Action recommandée & Délai (SLA) :** ${a.action}${a.also.length ? `\n* **Réglées par le même correctif :** ${a.also.map((x) => x.id).join(', ')}` : ''}${a.follow && followText(a.follow) ? `\n* **Suivi :** ${followText(a.follow)}` : ''}
* **Requête de chasse (Hunting) :** ${a.hunt}
\`\`\`spl
${a.spl}
\`\`\``).join('\n') + '\n---\n';
}
