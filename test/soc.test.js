import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  EXAMPLE_INFRA, NOTHING, TECH, analyze, cleanInfra, infraFromAssets, isSoc, msrcFixes, scoreSoc, selectSoc, slimSoc, toMarkdown, ubuntuFixes, versionStatus,
} from '../src/shared/soc.js';

const cve = (over = {}) => ({
  id: 'CVE-2026-100001', published: '2026-12-01', text: 'A flaw.', cvss: 9.8, av: 'N', pr: 'N', ui: 'N', cwe: null, p: [['Nginx', 'nginx', []]], t: { nginx: [['1.0', '1.30.9', 0]] },
  active: false, poc: false, ref: null, epss: 0.01, kev: null, fr: null, ...over,
});
const infra = (techs, controls = {}, others = []) => cleanInfra({ techs, controls, others });
const run = (cves, i) => analyze({ cves }, i);
const KEV = { date: '2026-12-09', ransom: false, name: 'x' };

test('versions : plages, branches et versions imprécises', () => {
  const r = [['7.6.0', '7.6.7', 1], ['8.0.0', '8.0.2', 0]];
  assert.equal(versionStatus('7.6.7', r).status, 'yes');
  assert.equal(versionStatus('7.6.8', r).status, 'no');
  assert.equal(versionStatus('8.0.2', r).status, 'no');
  assert.equal(versionStatus('8.0.1', r).status, 'yes');
  assert.equal(versionStatus('7.6', r).status, 'maybe', 'version trop courte : on ne tranche pas');
  assert.equal(versionStatus('', r).status, 'maybe');
  assert.equal(versionStatus('7.4.2', []).status, 'maybe', 'aucune plage publiée');
  assert.equal(versionStatus('8.0 U3', [['8.0', '8.0 U3m', 0]]).status === 'no', false);
});

test('une faille hors périmètre ou hors version est écartée, avec la raison', () => {
  const r = run([cve(), cve({ id: 'CVE-2026-100002', t: { exchange: [] }, kev: KEV, p: [['Microsoft', 'Exchange Server', []]] })], infra({ nginx: { version: '1.30.9' } }));
  assert.equal(r.alerts.length, 0);
  assert.deepEqual(r.dropped.version.map((x) => x.id), ['CVE-2026-100001']);
  assert.equal(r.dropped.outside, 1);
  assert.equal(r.elsewhere[0].id, 'CVE-2026-100002');
  assert.equal(toMarkdown(r.alerts), NOTHING);
});

test("exploitée, sans compte et exposée à Internet : toujours P1, malgré toutes les protections", () => {
  const all = { waf: true, edr: true, segmentation: true, admin: true };
  const r = run([cve({ kev: KEV, cvss: 5.3, epss: 0.001 })], infra({ nginx: { exp: 'external', crit: 2 } }, all));
  assert.equal(r.alerts[0].priority, 'P1');
  assert.equal(r.alerts[0].sla, '24 h');
});

test("le CVSS seul ne suffit pas : 9,8 sans menace sur un réseau isolé n'est pas P1 ni P2", () => {
  const r = run([cve({ epss: 0.0005 })], infra({ nginx: { exp: 'isolated', crit: 3 } }, { segmentation: true, edr: true, waf: true }));
  assert.ok(!r.alerts.some((a) => a.priority !== 'P3'));
});

test('les critères font varier le score dans le bon sens et restent dans leurs bornes', () => {
  const t = TECH.nginx;
  const base = { crit: 3, exp: 'internal' };
  const s = (c, a = base, k = {}) => scoreSoc(c, a, t, k).total;
  assert.ok(s(cve({ kev: KEV })) > s(cve()));
  assert.ok(s(cve(), { ...base, exp: 'external' }) > s(cve()));
  assert.ok(s(cve(), { ...base, crit: 4 }) > s(cve()));
  assert.ok(s(cve(), base, { waf: true, edr: true }) < s(cve()));
  assert.ok(s(cve({ av: 'L' }), { ...base, exp: 'external' }) < s(cve(), { ...base, exp: 'external' }));
  const top = scoreSoc(cve({ kev: { ...KEV, ransom: true }, epss: 1 }), { crit: 4, exp: 'external' }, t, {});
  assert.deepEqual(top.parts, { exploit: 40, impact: 25, exposure: 20, residual: 15 });
});

test('un même correctif ne produit qu\'une alerte, portée par la faille la plus grave', () => {
  const ms = (id, over) => cve({ id, t: { ws2022: [] }, p: [['Microsoft', 'Windows Server 2022', []]], kb: { ws2022: ['KB5143584'] }, ...over });
  const r = run([ms('CVE-2026-100003'), ms('CVE-2026-100004', { kev: KEV })], infra({ ws2022: {} }));
  assert.equal(r.alerts.length, 1);
  assert.equal(r.alerts[0].id, 'CVE-2026-100004');
  assert.deepEqual(r.alerts[0].also.map((x) => x.id), ['CVE-2026-100003']);
  assert.match(r.alerts[0].action, /KB5143584, puis redémarrer/);
});

test("l'avis de Canonical prime : Ubuntu non concerné écarte la faille", () => {
  const linux = (id, s, pk = []) => cve({ id, t: { ubuntu2204: [] }, p: [['Noyau Linux', 'Linux', []]], ubuntu: { ubuntu2204: { s, pk } } });
  const r = run([linux('CVE-2026-100005', 'na'), linux('CVE-2026-100006', 'fixed', [['linux', '5.15.0-100.110']]), linux('CVE-2026-100007', 'fixed', [['linux', '5.15.0-198.208']]), linux('CVE-2026-100008', 'wait', [['linux', '']])], infra({ ubuntu2204: {} }));
  assert.equal(r.dropped.version[0].id, 'CVE-2026-100005');
  assert.equal(r.alerts.length, 2, 'un correctif disponible, un en attente');
  assert.ok(r.alerts.some((a) => /5\.15\.0-198\.208/.test(a.action) && a.also.length === 1), 'le paquet le plus récent couvre les deux');
  assert.ok(r.alerts.some((a) => /pas encore publié/.test(a.action)));
});

test('Windows : le dernier correctif cumulatif remplace les précédents, pas ceux de .NET', () => {
  const ms = (id, kb, name = 'Windows Server 2022') => cve({ id, t: { ws2022: [] }, p: [['Microsoft', name, []]], kb: { ws2022: [kb] } });
  const r = run([ms('CVE-2026-100010', 'KB5133464'), ms('CVE-2026-100011', 'KB5143584'), ms('CVE-2026-100012', 'KB5199999', '.NET Framework 4.8')], infra({ ws2022: {} }));
  assert.deepEqual(r.alerts.map((a) => /KB\d+/.exec(a.action)[0]).sort(), ['KB5143584', 'KB5199999']);
});

test('versions cibles : regroupées seulement si toutes les branches sont couvertes', () => {
  const f = (id, r, over) => cve({ id, t: { fortimanager: r }, p: [['Fortinet', 'FortiManager', r]], ...over });
  const r = run([
    f('CVE-2026-100013', [['7.6.0', '7.6.7', 1]]), f('CVE-2026-100014', [['7.6.0', '7.6.8', 1], ['7.4.0', '7.4.11', 1]], { kev: KEV }), f('CVE-2026-100015', [['7.6.0', '7.6.9', 1]]),
  ], infra({ fortimanager: {} }));
  assert.equal(r.alerts.length, 2);
  assert.equal(r.alerts[0].id, 'CVE-2026-100014');
  assert.match(r.alerts[0].action, /postérieure à 7\.6\.8, 7\.4\.11/, "l'alerte urgente garde sa propre version cible");
  assert.deepEqual(r.alerts[0].also.map((x) => x.id), ['CVE-2026-100013']);
});

test('une alerte traitée quitte la liste sans disparaître', () => {
  const i = infra({ nginx: { exp: 'external' } });
  i.done = { 'CVE-2026-100001': '2026-12-16' };
  const r = run([cve()], i);
  assert.equal(r.alerts.length, 0);
  assert.equal(r.done.length, 1);
  // Une nouvelle faille corrigée par le même paquet redonne une alerte
  const next = run([cve(), cve({ id: 'CVE-2026-100099' })], i);
  assert.deepEqual(next.alerts.map((a) => a.id), ['CVE-2026-100099']);
});

test('la description saisie est nettoyée', () => {
  const i = cleanInfra({ techs: { nginx: { crit: 9, exp: 'lune', version: '<b>1.2\u0007' }, inconnu: {} }, others: [{ vendor: 'Progress', product: 'MOVEit' }, { vendor: '', product: 'x' }], controls: { waf: 'oui', edr: true }, done: { pas_une_cve: 'x' } });
  assert.deepEqual(Object.keys(i.techs), ['nginx']);
  assert.equal(i.techs.nginx.exp, 'external');
  assert.equal(i.techs.nginx.crit, 3);
  assert.ok(!/[<>\u0007]/.test(i.techs.nginx.version));
  assert.equal(i.others.length, 1);
  assert.deepEqual([i.controls.waf, i.controls.edr], [false, true]);
  assert.deepEqual(i.done, {});
  assert.equal(cleanInfra(null), null);
});

test('produit libre reconnu par éditeur et produit', () => {
  const c = cve({ t: {}, p: [['Progress', 'MOVEit Transfer', [['2026.0', '2026.0.4', 0]]]] });
  assert.equal(run([c], infra({}, {}, [{ vendor: 'Progress', product: 'MOVEit', exp: 'external' }])).alerts.length, 1);
  assert.equal(run([c], infra({}, {}, [{ vendor: 'Progress', product: 'MOVEit', version: '2026.0.4' }])).alerts.length, 0);
});

test("l'inventaire existant propose les technologies connues", () => {
  const t = infraFromAssets([{ name: 'SRV-WEB', vendor: 'Nginx', product: 'nginx', version: '1.28.0', exposure: 'external', criticality: 3 }, { name: 'SRV-AD', vendor: 'Microsoft', product: 'Windows Server 2022', exposure: 'internal', criticality: 4 }]);
  assert.equal(t.nginx.version, '1.28.0');
  assert.equal(t.ws2022.crit, 4);
});

test('fiche NVD allégée et sélection', () => {
  const v = { cve: { id: 'CVE-2026-100009', sourceIdentifier: 's', published: '2026-12-10T10:00:00.000', descriptions: [{ lang: 'en', value: 'Auth bypass.' }],
    affected: [{ source: 's', affectedData: [{ vendor: 'Fortinet', product: 'FortiManager', versions: [{ status: 'affected', version: '7.6.0', lessThanOrEqual: '7.6.8' }] }] }],
    metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] }, references: [{ url: 'https://example.test/x', tags: ['Exploit'] }] } };
  const s = slimSoc(v);
  assert.deepEqual(s.t, { fortimanager: [['7.6.0', '7.6.8', 1]] });
  assert.deepEqual([s.av, s.pr, s.poc], ['N', 'N', true]);
  const picked = selectSoc({ list: [s], kev: [{ cveID: s.id, dateAdded: '2026-12-11', knownRansomwareCampaignUse: 'Known', vulnerabilityName: 'n' }], epss: {} }, Date.parse('2026-12-16T00:00:00Z'));
  assert.equal(picked[0].kev.ransom, true);
});

test('correctifs Microsoft et Ubuntu', () => {
  const kb = msrcFixes({ ProductTree: { FullProductName: [{ ProductID: '1', Value: 'Windows Server 2022' }] }, Vulnerability: [{ CVE: 'CVE-2026-1', Remediations: [{ Type: 2, Description: { Value: '5143584' }, ProductID: ['1'] }, { Type: 2, Description: { Value: 'Release Notes' }, ProductID: ['1'] }] }] });
  assert.deepEqual(kb, { 'CVE-2026-1': { ws2022: ['KB5143584'] } });
  assert.deepEqual(ubuntuFixes({ packages: [{ name: 'nginx', statuses: [{ release_codename: 'jammy', status: 'released', description: '1.18.0-6ubuntu14.24' }, { release_codename: 'noble', status: 'needed', description: '' }] }] }), { ubuntu2204: { s: 'fixed', pk: [['nginx', '1.18.0-6ubuntu14.24']] }, ubuntu2404: { s: 'wait', pk: [['nginx', '']] } });
});

test('relevé fourni avec le projet : lisible, et l\'exemple produit des alertes complètes', () => {
  const flux = JSON.parse(fs.readFileSync(new URL('../data/flux-soc.json', import.meta.url), 'utf8'));
  assert.ok(isSoc(flux));
  const r = analyze(flux, cleanInfra(EXAMPLE_INFRA));
  assert.ok(r.alerts.some((a) => a.priority === 'P1'));
  for (const a of r.alerts) {
    for (const k of ['title', 'analysis', 'action', 'hunt', 'spl', 'sla']) assert.ok(a[k] && !/undefined|null|NaN/.test(a[k]), `${a.id} ${k} : ${a[k]}`);
    assert.ok((a.analysis.match(/\.(\s|$)/g) ?? []).length <= 2, `${a.id} : deux phrases au plus`);
  }
  const totals = r.alerts.map((a) => a.score.total);
  assert.deepEqual(totals, [...totals].sort((x, y) => y - x));
  assert.match(toMarkdown(r.alerts), /^---\n\*\*\[PRIORITÉ : P1\] - CVE-/);
});
