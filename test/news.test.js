import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildNews, isNews, lastMonths, monthlyFromList, newest, slimCertfr, slimCve, vendorKey, vendorName } from '../src/shared/news.js';

const now = Date.parse('2026-03-15T09:00:00Z');
const cve = (id, published, vendor, score, extra = {}) => slimCve({ cve: {
  id, published: `${published}T10:00:00.000`, sourceIdentifier: 'psirt@x.com', descriptions: [{ lang: 'en', value: `Flaw in ${vendor}. More.` }],
  affected: [{ source: 'psirt@x.com', affectedData: [{ vendor, product: 'P' }] }],
  metrics: score == null ? {} : { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: score } }] }, weaknesses: [{ description: [{ value: 'CWE-79' }] }], ...extra,
} });
const avis = (n, date, vendor, cves, type = 'AVI', over = {}) => ({
  reference: `CERTFR-2026-${type}-${n}`, title: '[MàJ] Vulnérabilité', revisions: [{ revision_date: '2026-03-14T00:00:00' }, { revision_date: `${date}T00:00:00` }], closed_at: null,
  affected_systems: [{ product: { vendor: { name: vendor } } }], cves: cves.map((name) => ({ name })), risks: [{ description: 'Déni de service' }], summary: 'Résumé', ...over,
});

test('éditeurs : une seule clé par éditeur', () => {
  for (const s of ['Cisco', 'cisco', 'Cisco Systems, Inc.']) assert.equal(vendorKey(s), 'cisco');
  assert.equal(vendorKey('Apache Software Foundation'), vendorKey('apache'));
  assert.equal(vendorKey('Red Hat'), vendorKey('redhat'));
  assert.equal(vendorName('paloaltonetworks'), 'Palo Alto Networks');
  assert.deepEqual(cve('CVE-2026-1', '2026-03-01', 'n/a', 5).vendors.map(([k]) => k), ['x'], "à défaut d'éditeur, celui de l'organisme déclarant");
});

test('CERT-FR : date de première publication et titre sans mention de mise à jour', () => {
  const a = slimCertfr(avis('0100', '2026-03-02', 'Fortinet', ['CVE-2026-2']));
  assert.deepEqual([a.date, a.updated, a.title, a.type], ['2026-03-02', '2026-03-14', 'Vulnérabilité', 'avis']);
  assert.equal(a.url, 'https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0100/');
});

test('CERT-FR : résumés sans balises, coupés entre deux mots', () => {
  const a = slimCertfr(avis('0101', '2026-03-02', 'X', [], 'AVI', { summary: '<span class="x">[Mise à jour]</span><br> Texte **fort** *net* &amp; [lien](https://a.b) Microsoft .NET .' }));
  assert.equal(a.summary, '[Mise à jour] Texte fort net & lien Microsoft .NET.');
  const long = slimCertfr(avis('0102', '2026-03-02', 'X', [], 'AVI', { summary: 'mot '.repeat(300) })).summary;
  assert.ok(long.length <= 401 && long.endsWith('mot…'));
});

test('CERT-FR : mois de publication déduit du numéro, malgré les révisions tardives', () => {
  const row = (ref, d) => ({ reference: ref, last_revision_date: `${d}T00:00:00` });
  const r = monthlyFromList([row('CERTFR-2026-AVI-0001', '2026-03-10'), row('CERTFR-2026-AVI-0002', '2026-01-05'), row('CERTFR-2026-AVI-0003', '2026-02-01'), row('CERTA-2001-AVI-1', '2026-01-01')], ['2026-01', '2026-02', '2026-03']);
  assert.deepEqual(r, { '2026-01': 2, '2026-02': 1, '2026-03': 0 });
});

test('agrégation : périodes, éditeurs, France et fil', () => {
  const news = buildNews({
    cves: [
      cve('CVE-2026-1', '2026-03-10', 'Fortinet', 9.8), cve('CVE-2026-2', '2026-03-11', 'Fortinet, Inc.', 7.5), cve('CVE-2026-3', '2026-02-01', 'fortinet', 5),
      cve('CVE-2026-4', '2026-03-15', 'Fortinet', 9.9), cve('CVE-2026-5', '2026-03-12', 'Inconnu SARL', 10), cve('CVE-2026-6', '2026-03-12', 'Cisco', null),
    ],
    kev: [{ cveID: 'CVE-2026-2', vendorProject: 'Fortinet', vulnerabilityName: 'Fortinet flaw', dateAdded: '2026-03-13', knownRansomwareCampaignUse: 'Known' }, { cveID: 'CVE-2020-9', vendorProject: 'Cisco', vulnerabilityName: 'Old', dateAdded: '2021-11-03' }],
    kevPublished: { 'CVE-2026-2': '2026-03-11' },
    certfr: [avis('0100', '2026-03-02', 'Fortinet', ['CVE-2026-2']), avis('0050', '2026-02-01', 'Fortinet', ['CVE-2026-3']), avis('001', '2025-10-01', 'Cisco', ['CVE-2020-9'], 'ALE'), avis('002', '2025-11-01', 'Cisco', [], 'ALE', { closed_at: '2026-01-01T00:00:00' })].map((a) => slimCertfr(a)),
    avisList: [], alerteList: [], monthlyCves: Object.fromEntries(lastMonths(now).map((m) => [m, 10])), epss: { 'CVE-2026-2': 0.6 }, epssBefore: {},
  }, now);
  assert.ok(isNews(news));
  assert.deepEqual([news.world.n, news.world.prev, news.world.severity.critical, news.world.severity.none], [4, 1, 2, 1], "la journée en cours n'est pas comptée");
  assert.deepEqual([news.world.kev, news.world.ransomware, news.world.exploit_delay.median], [1, 1, 2]);
  assert.deepEqual([news.france.avis, news.france.avis_prev, news.france.open_alerts.length], [1, 1, 1], 'une alerte ancienne mais non close reste en cours');
  const f = news.vendors.find((v) => v.key === 'fortinet');
  assert.deepEqual([f.world.n, f.world.prev, f.world.critical, f.kev.year, f.france.avis, f.france.prev], [2, 1, 1, 1, 1, 1]);
  assert.equal(f.cves[0].id, 'CVE-2026-2', 'une faille exploitée passe avant une faille mieux notée');
  const crit = news.feed.filter((x) => x.type === 'critical').map((x) => x.cves[0]);
  assert.deepEqual(crit.sort(), ['CVE-2026-1', 'CVE-2026-4'], 'seuls les éditeurs suivis par la CISA ou le CERT-FR entrent dans le fil');
  assert.equal(news.feed.find((x) => x.type === 'avis').exploited, true);
  assert.equal(news.risers[0].id, 'CVE-2026-2');
  assert.equal(news.months.length, 12);
  assert.equal(news.months.at(-1).month, '2026-02');
});

test('relevé fourni : valide, et jamais remplacé par un fichier abîmé', () => {
  const d = JSON.parse(fs.readFileSync(new URL('../data/actualite.json', import.meta.url), 'utf8'));
  assert.ok(isNews(d));
  assert.equal(newest({ schema: 1 }, d), d);
  assert.equal(newest({ ...d, generated_at: '2000-01-01T00:00:00Z' }, d), d);
  assert.ok(d.feed.every((f) => f.url.startsWith('https://')));
});
