import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { openDb } from '../src/db.js';
import { seedDemo } from '../src/seed.js';
import {
  applyFilters, cveDetail, dashboard, loadEnriched, parseFilters, refreshPriorities, sortItems, toCsv, updateTracking,
} from '../src/repository.js';
import { evaluateRules, matchRule, publicChannel, saveChannel } from '../src/alerts/engine.js';

let db;
before(async () => {
  db = openDb(':memory:');
  await seedDemo(db, { quiet: true });
});

const filters = (qs) => parseFilters(new URLSearchParams(qs));

test('jeu de démonstration : météo en tempête portée par des CVE exploitées', () => {
  const d = dashboard(db, loadEnriched(db));
  assert.equal(d.kpis.total, 49);
  assert.equal(d.weather.level, 'storm');
  assert.ok(d.kpis.exploited_open >= 1);
  assert.ok(d.weather.contributors.every((c) => c.tier && c.title));
  assert.equal(d.trend.length, 90);
  assert.equal(d.weekly.length, 12);
});

test('filtres : niveau, statut, exploitation, hors SLA, recherche', () => {
  const items = loadEnriched(db);
  const crit = applyFilters(items, filters('tier=critical&status=new,in_progress'));
  assert.ok(crit.length > 0 && crit.every((i) => i.tier === 'critical' && i.open));
  assert.ok(applyFilters(items, filters('exploited=yes')).every((i) => i.exploited));
  assert.ok(applyFilters(items, filters('overdue=yes')).every((i) => i.overdue));
  assert.deepEqual(applyFilters(items, filters('q=netscaler 7775')).map((i) => i.id), ['CVE-2025-7775']);
  assert.ok(applyFilters(items, filters('cvss_min=9&cvss_max=9.5')).every((i) => i.cvss >= 9 && i.cvss <= 9.5));
});

test('tri par priorité : risque ouvert avant les CVE clôturées', () => {
  const sorted = sortItems(loadEnriched(db), 'priority', 'desc');
  const firstClosed = sorted.findIndex((i) => !i.open);
  assert.ok(firstClosed > 0);
  assert.ok(sorted.slice(firstClosed).every((i) => !i.open));
  for (let k = 1; k < firstClosed; k++) assert.ok(sorted[k - 1].priority >= sorted[k].priority);
});

test('changement de statut : date de résolution, journal, effet sur la météo', () => {
  const before = dashboard(db, loadEnriched(db)).weather.index;
  for (const id of ['CVE-2025-55182', 'CVE-2025-7775', 'CVE-2025-59287']) updateTracking(db, id, { status: 'fixed', author: 'test', note: 'Correctif déployé' });
  refreshPriorities(db);
  const d = cveDetail(db, 'CVE-2025-7775');
  assert.equal(d.status, 'fixed');
  assert.ok(d.resolved_at);
  assert.ok(d.activity.some((a) => a.kind === 'status' && a.to_status === 'fixed'));
  assert.ok(d.activity.some((a) => a.kind === 'note' && a.body === 'Correctif déployé'));
  const after = dashboard(db, loadEnriched(db)).weather.index;
  assert.ok(after < before, `${before} → ${after}`);
  assert.throws(() => updateTracking(db, 'CVE-2025-7775', { status: 'inconnu' }), /Statut invalide/);
});

test('export CSV : neutralisation des formules', () => {
  const csv = toCsv([{ id: 'CVE-1', title: '=HYPERLINK("http://x")', vendor: '+cmd', product: '@SUM', assets: [], tier: 'low' }]);
  assert.ok(csv.includes(`"'=HYPERLINK(""http://x"")"`));
  assert.ok(csv.includes(`'+cmd`));
  assert.ok(csv.includes(`'@SUM`));
});

test('règles : OU / ET, statuts ouverts par défaut', () => {
  const item = { id: 'CVE-X', title: 'FortiOS SSL-VPN', status: 'new', cvss: 9.8, epss_score: 0.2, priority: 95, tier: 'critical', exploited: true, kev: true, exposure: 'external', assets: [{ name: 'fw', perimeter: 'Internet' }], vendor: 'Fortinet' };
  assert.equal(matchRule({ match: 'any', conditions: { min_cvss: 9, keywords: ['PAN-OS'] } }, item).matched, true);
  assert.equal(matchRule({ match: 'all', conditions: { min_cvss: 9, keywords: ['PAN-OS'] } }, item).matched, false);
  assert.equal(matchRule({ match: 'all', conditions: { exposure: ['external'], min_epss: 0.1 } }, item).matched, true);
  assert.equal(matchRule({ match: 'any', conditions: { min_cvss: 9 } }, { ...item, status: 'fixed' }).matched, false);
  assert.equal(matchRule({ match: 'any', conditions: { min_cvss: 9, statuses: ['fixed'] } }, { ...item, status: 'fixed' }).matched, true);
  assert.equal(matchRule({ match: 'any', conditions: {} }, item).matched, false);
});

test('alertes : déduplication, puis nouvelle alerte seulement en cas d\'escalade', async () => {
  const first = await evaluateRules(db);
  const again = await evaluateRules(db);
  assert.equal(again.created, 0, `première passe : ${first.created}, seconde : ${again.created}`);
});

test('canaux : URL et secret jamais renvoyés à l\'interface, conservés à la mise à jour', () => {
  const id = saveChannel(db, { name: 'Hook', type: 'webhook', config: { url: 'https://hooks.exemple.invalid/T000/secret-path', secret: 's3cr3t' } });
  const row = db.prepare('SELECT * FROM channel WHERE id = ?').get(id);
  const pub = publicChannel({ ...row, config: JSON.parse(row.config) });
  assert.equal(pub.config.url, undefined);
  assert.equal(pub.config.url_display, 'https://hooks.exemple.invalid/…');
  assert.equal(pub.config.secret, '••••••');
  saveChannel(db, { name: 'Hook 2', type: 'webhook', config: { secret: '••••••' } }, id);
  const cfg = JSON.parse(db.prepare('SELECT config FROM channel WHERE id = ?').get(id).config);
  assert.equal(cfg.url, 'https://hooks.exemple.invalid/T000/secret-path');
  assert.equal(cfg.secret, 's3cr3t');
  assert.throws(() => saveChannel(db, { name: 'x', type: 'slack', config: { url: 'javascript:alert(1)' } }), /URL de webhook invalide/);
});
