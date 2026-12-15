/**
 * Collecte l'actualité mondiale et française des vulnérabilités et l'agrège dans un petit fichier JSON.
 * Usage : node scripts/build-news.js [sortie]   (défaut : data/actualite.json ; 5 à 10 minutes, NVD limite le rythme)
 * Exécuté chaque jour par .github/workflows/actualite.yml. Aucune donnée d'inventaire n'est utilisée ni envoyée.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { NVD_API } from '../src/shared/nvd-parse.js';
import { NEWS_WINDOW, buildNews, isNews, lastMonths, slimCertfr, slimCve } from '../src/shared/news.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.resolve(process.argv[2] ?? path.join(ROOT, 'data', 'actualite.json'));
const CACHE = process.env.NEWS_CACHE; // dossier facultatif, pour relancer l'agrégation sans tout télécharger
const CERTFR = 'https://www.cert.ssi.gouv.fr';
const KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const EPSS = 'https://api.first.org/data/v1/epss';
const DAY = 86400000;
const now = Date.now();
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

async function getJson(url, tries = 5) {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { headers: { accept: 'application/json', 'user-agent': 'veille-cve-actualite/1.0' }, signal: AbortSignal.timeout(120000) });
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
src.cves = await step('cves', async () => {
  const list = new Map();
  for (let index = 0; ; index += 2000) {
    const d = await nvd({ pubStartDate: at(now - 2 * NEWS_WINDOW * DAY - DAY), pubEndDate: at(now), resultsPerPage: '2000', startIndex: String(index) }, '&noRejected');
    for (const v of d.vulnerabilities) { const c = slimCve(v); list.set(c.id, c); }
    if (index + 2000 >= d.totalResults) return [...list.values()];
  }
});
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
src.kevPublished = await step('kev-dates', async () => {
  const r = {};
  for (let index = 0; ; index += 2000) {
    const d = await nvd({ resultsPerPage: '2000', startIndex: String(index) }, '&hasKev');
    for (const { cve } of d.vulnerabilities) r[cve.id] = cve.published.slice(0, 10);
    if (index + 2000 >= d.totalResults) return r;
  }
});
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
console.log(`${path.basename(out)} : ${Math.round(fs.statSync(out).size / 1024)} Ko, ${news.world.n} CVE, ${news.france.avis} avis CERT-FR, ${news.vendors.length} éditeurs, ${news.feed.length} actualités`);
