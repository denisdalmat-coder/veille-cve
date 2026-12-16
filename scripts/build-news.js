/**
 * Collecte l'actualité mondiale et française des vulnérabilités et l'agrège dans un petit fichier JSON.
 * Usage : node scripts/build-news.js [sortie]   (défaut : data/actualite.json ; 5 à 10 minutes, NVD limite le rythme)
 * Exécuté chaque jour par .github/workflows/actualite.yml. Aucune donnée d'inventaire n'est utilisée ni envoyée.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { NVD_API } from '../src/shared/nvd-parse.js';
import { SOC_DAYS, SOC_KEV_DAYS, SOC_URL, isSoc, msrcFixes, selectSoc, slimSoc, ubuntuFixes } from '../src/shared/soc.js';
import { NEWS_WINDOW, buildNews, isNews, lastMonths, slimCertfr, slimCve } from '../src/shared/news.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.resolve(process.argv[2] ?? path.join(ROOT, 'data', 'actualite.json'));
const outSoc = path.join(path.dirname(out), 'flux-soc.json'); // failles à croiser avec une infrastructure
const CACHE = process.env.NEWS_CACHE; // dossier facultatif, pour relancer l'agrégation sans tout télécharger
const CERTFR = 'https://www.cert.ssi.gouv.fr';
const KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const EPSS = 'https://api.first.org/data/v1/epss';
const DAY = 86400000;
const now = Date.now();
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

async function getJson(url, tries = 5, wait = 120000) {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { headers: { accept: 'application/json', 'user-agent': 'veille-cve-actualite/1.0' }, signal: AbortSignal.timeout(wait) });
      if (res.ok) return await res.json();
      throw Object.assign(new Error(`HTTP ${res.status}`), { final: res.status === 404 || res.status === 400 });
    } catch (err) {
      if (err.final || i >= tries) throw new Error(`${new URL(url).host} : ${err.message}`);
      await sleep(8000 * i);
    }
  }
}
async function step(name, fn) {
  const file = CACHE && path.join(CACHE, `${name}.json`);
  if (file && fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
  const t = Date.now();
  const data = await fn();
  console.log(`${name} : ${Math.round((Date.now() - t) / 1000)} s`);
  if (file) fs.writeFileSync(file, JSON.stringify(data));
  return data;
}

let nvdNext = 0;
const gap = process.env.NVD_API_KEY ? 700 : 6500;
async function nvd(params, flags = '') {
  await sleep(Math.max(0, nvdNext - Date.now()));
  nvdNext = Date.now() + gap;
  return getJson(`${NVD_API}?${new URLSearchParams(params)}${flags}`);
}
const at = (t) => new Date(t).toISOString().replace('Z', '+00:00');

const src = {};
const raw = await step('cves-soc', async () => {
  const list = new Map();
  const soc = new Map();
  const socFrom = new Date(now - SOC_DAYS * DAY).toISOString().slice(0, 10);
  for (let index = 0; ; index += 2000) {
    const d = await nvd({ pubStartDate: at(now - 2 * NEWS_WINDOW * DAY - DAY), pubEndDate: at(now), resultsPerPage: '2000', startIndex: String(index) }, '&noRejected');
    for (const v of d.vulnerabilities) {
      const c = slimCve(v);
      list.set(c.id, c);
      if (c.published >= socFrom) { const s = slimSoc(v); if (s) soc.set(s.id, s); }
    }
    if (index + 2000 >= d.totalResults) return { cves: [...list.values()], soc: [...soc.values()] };
  }
});
src.cves = raw.cves;
src.monthlyCves = await step('mois', async () => {
  const r = {};
  for (const m of lastMonths(now)) {
    const start = Date.parse(`${m}-01T00:00:00Z`);
    const end = new Date(start); end.setUTCMonth(end.getUTCMonth() + 1);
    r[m] = (await nvd({ pubStartDate: at(start), pubEndDate: at(end.getTime() - 1), resultsPerPage: '1' }, '&noRejected')).totalResults;
  }
  return r;
});
src.kev = (await step('kev', () => getJson(KEV))).vulnerabilities;
const kevRecords = await step('kev-soc', async () => {
  const r = {};
  const soc = [];
  const recent = new Set(src.kev.filter((k) => k.dateAdded >= new Date(now - SOC_KEV_DAYS * DAY).toISOString().slice(0, 10)).map((k) => k.cveID));
  for (let index = 0; ; index += 2000) {
    const d = await nvd({ resultsPerPage: '2000', startIndex: String(index) }, '&hasKev');
    for (const v of d.vulnerabilities) { r[v.cve.id] = v.cve.published.slice(0, 10); if (recent.has(v.cve.id)) soc.push(slimSoc(v, true)); }
    if (index + 2000 >= d.totalResults) return { dates: r, soc };
  }
});
src.kevPublished = kevRecords.dates;
src.avisList = await step('avis-liste', () => getJson(`${CERTFR}/avis/json/`));
src.alerteList = await step('alertes-liste', () => getJson(`${CERTFR}/alerte/json/`));
src.certfr = await step('certfr', async () => {
  const since = (days) => new Date(now - days * DAY).toISOString().slice(0, 10);
  const refs = [
    ...src.avisList.filter((a) => /^CERTFR-\d{4}-AVI-/.test(a.reference) && a.last_revision_date.slice(0, 10) >= since(2 * NEWS_WINDOW)),
    ...src.alerteList.filter((a) => /^CERTFR-\d{4}-ALE-/.test(a.reference) && a.last_revision_date.slice(0, 10) >= since(365)),
  ];
  const list = [];
  for (const a of refs) { // l'un après l'autre, sans charger le site du CERT-FR
    list.push(slimCertfr(await getJson(`${CERTFR}${a.json_url}`)));
    await sleep(150);
  }
  return list;
});
const epssAbove = async (date) => {
  const r = {};
  for (let offset = 0; ; offset += 10000) {
    const d = await getJson(`${EPSS}?${new URLSearchParams({ 'epss-gt': '0.1', limit: '10000', offset: String(offset), ...(date ? { date } : {}) })}`);
    for (const e of d.data) r[e.cve] = Math.round(Number(e.epss) * 1000) / 1000;
    if (offset + 10000 >= d.total) return r;
  }
};
src.epss = await step('epss', () => epssAbove());
src.epssBefore = await step('epss-avant', () => epssAbove(new Date(now - NEWS_WINDOW * DAY).toISOString().slice(0, 10)));

const news = buildNews(src, now);
// Une source vide signale une panne : mieux vaut garder le fichier de la veille
if (!isNews(news) || news.world.n < 500 || !news.france.avis || src.kev.length < 1000) throw new Error('Collecte incomplète : le fichier précédent est conservé');
fs.writeFileSync(out, JSON.stringify(news));

// Failles à croiser avec une infrastructure, avec les correctifs publiés par Microsoft et Canonical
async function buildSoc() {
  const picked = selectSoc({ list: [...raw.soc, ...kevRecords.soc], kev: src.kev, epss: src.epss, certfr: src.certfr }, now);
  const details = await step('soc-details', async () => {
    const r = { epss: {}, kb: {}, ubuntu: {} };
    for (let i = 0; i < picked.length; i += 80) {
      const d = await getJson(`${EPSS}?${new URLSearchParams({ cve: picked.slice(i, i + 80).map((c) => c.id).join(','), limit: '100' })}`);
      for (const e of d.data) r.epss[e.cve] = Math.round(Number(e.epss) * 10000) / 10000;
    }
    // Compléments facultatifs : sans eux, l'alerte renvoie vers l'éditeur
    for (const m of new Set(picked.filter((c) => c.p.some(([v]) => v === 'Microsoft')).map((c) => c.published.slice(0, 7)))) {
      const name = `${m.slice(0, 4)}-${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][Number(m.slice(5)) - 1]}`;
      try { Object.assign(r.kb, msrcFixes(await getJson(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${name}`, 2))); } catch (err) { console.warn(`Correctifs Microsoft ${name} : ${err.message}`); }
    }
    // ubuntu.com met parfois une minute à préparer une fiche, puis la sert aussitôt : deux passages, quatre fiches à la fois, cinq minutes au plus
    let todo = picked.filter((x) => ['ubuntu2204', 'ubuntu2404', 'nginx', 'httpd', 'postgresql'].some((k) => x.t[k])).map((c) => c.id);
    const limit = Date.now() + 300000;
    for (let pass = 0; pass < 2 && todo.length; pass++) {
      const queue = todo;
      todo = [];
      await Promise.all(Array.from({ length: 4 }, async () => {
        for (let id = queue.shift(); id; id = queue.shift()) {
          if (Date.now() > limit) { todo.push(id); continue; }
          try { const u = ubuntuFixes(await getJson(`https://ubuntu.com/security/cves/${id}.json`, 1, 70000)); if (Object.keys(u).length) r.ubuntu[id] = u; } catch (err) { if (!/HTTP 404/.test(err.message)) todo.push(id); }
        }
      }));
    }
    if (todo.length) console.warn(`Ubuntu : ${todo.length} fiches non lues (${todo.slice(0, 5).join(', ')})`);
    return r;
  });
  const soc = {
    schema: 1, generated_at: new Date(now).toISOString(), days: SOC_DAYS, kev_days: SOC_KEV_DAYS, scanned: news.world.n,
    cves: picked.map((c) => ({ ...c, epss: details.epss[c.id] ?? c.epss, ...(details.kb[c.id] ? { kb: details.kb[c.id] } : {}), ...(details.ubuntu[c.id] ? { ubuntu: details.ubuntu[c.id] } : {}) })),
  };
  if (!isSoc(soc) || soc.cves.length < 100) throw new Error('Flux SOC incomplet : le fichier précédent est conservé');
  return { soc, details };
}
try {
  const { soc, details } = await buildSoc();
  fs.writeFileSync(outSoc, JSON.stringify(soc));
  console.log(`${path.basename(outSoc)} : ${Math.round(fs.statSync(outSoc).size / 1024)} Ko, ${soc.cves.length} failles, ${Object.keys(details.kb).length} correctifs Microsoft, ${Object.keys(details.ubuntu).length} Ubuntu`);
} catch (err) {
  // L'actualité reste publiée ; le flux précédent est repris s'il existe
  console.warn(`Flux SOC : ${err.message}`);
  if (!fs.existsSync(outSoc)) { const old = await getJson(SOC_URL, 2).catch(() => null); if (isSoc(old)) fs.writeFileSync(outSoc, JSON.stringify(old)); }
}
console.log(`${path.basename(out)} : ${Math.round(fs.statSync(out).size / 1024)} Ko, ${news.world.n} CVE, ${news.france.avis} avis CERT-FR, ${news.vendors.length} éditeurs, ${news.feed.length} actualités`);
