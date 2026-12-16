import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { registerHooks } from 'node:module';
import { openDb } from '../src/db.js';
import { seedDemo } from '../src/seed.js';
import { bulkUpdate, cveDetail, importAssets, loadAssets, loadEnriched } from '../src/repository.js';
import { dashboardFor, listPage, parseAssetsCsv } from '../src/shared/model.js';
import { computeSsvc } from '../src/shared/scoring.js';

// Environnement navigateur minimal pour charger js/local/backend.js dans Node
const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); } };
globalThis.location = { protocol: 'file:', origin: 'null', pathname: '/' };
globalThis.VEILLE_DATASET = JSON.parse(fs.readFileSync(new URL('../data/sample-dataset.json', import.meta.url), 'utf8'));
const realInterval = globalThis.setInterval;
const realTimeout = globalThis.setTimeout;
globalThis.setInterval = () => 0;
globalThis.setTimeout = () => 0; // pas de synchronisation de fond pendant les tests
registerHooks({
  resolve: (spec, ctx, next) => next(spec.startsWith('/shared/') ? new URL(`../src${spec}`, import.meta.url).href : spec, ctx),
});
await import('../public/js/local/backend.js');
await globalThis.VEILLE_BACKEND.request('/api/demo', { method: 'POST' });
await globalThis.VEILLE_BACKEND.request('/api/settings', { method: 'PUT', body: { auto_sync: false } });
globalThis.setInterval = realInterval;
globalThis.setTimeout = realTimeout;
const local = (path, method = 'GET', body = undefined) => globalThis.VEILLE_BACKEND.request(path, { method, body });

const server = openDb(':memory:');
await seedDemo(server, { quiet: true });

test('SSVC : arbre CISA Coordinator 2.0.3', () => {
  const full = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  const local31 = 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H';
  assert.equal(computeSsvc({ exploited: true, cvss31_vector: full }, { criticality: 4 }).decision, 'act');
  assert.equal(computeSsvc({ exploited: true, cvss31_vector: local31 }, { criticality: 3 }).decision, 'attend');
  assert.equal(computeSsvc({ poc_public: true, cvss31_vector: full }, { criticality: 3 }).decision, 'track*');
  assert.equal(computeSsvc({ cvss31_vector: local31 }, { criticality: 1 }).decision, 'track');
});

test('SSVC : sans vecteur, un score ≥ 9 vaut impact technique total', () => {
  assert.equal(computeSsvc({ exploited: true, cvss40_score: 9.2 }, { criticality: 3 }).decision, 'attend');
  assert.equal(computeSsvc({ exploited: true }, {}).technical_impact, 'partial');
});

test('mode autonome : mêmes résultats que le serveur sur le jeu de démonstration', async () => {
  const sp = new URLSearchParams('page_size=500');
  const a = listPage(loadEnriched(server), sp);
  const b = await local('/api/cves?page_size=500');
  const pick = (l) => l.items.map((i) => [i.id, i.priority, i.tier, i.ssvc, i.status, i.overdue, i.assets.length]);
  assert.deepEqual(pick(b), pick(a));
  const da = dashboardFor(loadEnriched(server), loadAssets(server), sp);
  const dbl = await local('/api/dashboard');
  assert.equal(dbl.weather.index, da.weather.index);
  assert.deepEqual(dbl.kpis, da.kpis);
  const alerts = await local('/api/alerts?limit=1000');
  assert.equal(alerts.events.length, server.prepare('SELECT COUNT(*) AS n FROM alert_event').get().n);
});

test('traitement groupé : tout ou rien, sur les deux modes', async () => {
  const ids = ['CVE-2025-7775', 'CVE-2025-55182'];
  assert.throws(() => bulkUpdate(server, { ids: [ids[0], 'CVE-X'], status: 'fixed' }));
  assert.notEqual(cveDetail(server, ids[0]).status, 'fixed');
  await assert.rejects(local('/api/cves', 'PATCH', { ids: [ids[0], 'CVE-X'], status: 'fixed' }));
  assert.notEqual((await local(`/api/cves/${ids[0]}`)).status, 'fixed');
  assert.equal(bulkUpdate(server, { ids, status: 'fixed' }).updated, 2);
  assert.equal((await local('/api/cves', 'PATCH', { ids, status: 'fixed' })).updated, 2);
  assert.equal((await local(`/api/cves/${ids[1]}`)).status, 'fixed');
});

test('import CSV : séparateurs, guillemets, alias, lignes invalides', () => {
  const r = parseAssetsCsv('Nom,Éditeur,Produit,Périmètre,Exposition,Criticité\n"VPN, siège",Fortinet,FortiOS,Siège,externe,vital\n,x,y,z,,');
  assert.equal(r.assets.length, 1);
  assert.deepEqual([r.assets[0].name, r.assets[0].exposure, r.assets[0].criticality], ['VPN, siège', 'external', 4]);
  assert.equal(r.errors.length, 1);
  assert.match(parseAssetsCsv('a;b\n1;2').errors[0], /obligatoire manquante/);
});

test('import, sauvegarde, vidage et restauration', async () => {
  const csv = 'nom;editeur;produit;perimetre\nServeur A;Redis;Redis;Test';
  assert.equal(importAssets(server, { csv, mode: 'replace' }).imported, 1);
  assert.equal(loadAssets(server).length, 1);
  const backup = await local('/api/backup');
  await local('/api/assets/import', 'POST', { csv, mode: 'replace' });
  assert.equal((await local('/api/meta')).assets.length, 1);
  await local('/api/reset', 'POST', { mode: 'empty' });
  assert.equal((await local('/api/cves')).total, 0);
  await assert.rejects(local('/api/restore', 'POST', { version: 1 }));
  await local('/api/restore', 'POST', backup);
  assert.equal((await local('/api/cves')).total, 49);
});

test('canaux : secrets jamais renvoyés à l\'interface en mode autonome', async () => {
  const { id } = await local('/api/channels', 'POST', { name: 'T', type: 'webhook', config: { url: 'https://h.example/secret', secret: 'abc' } });
  const ch = (await local('/api/channels')).find((c) => c.id === id);
  assert.equal(ch.config.url, undefined);
  assert.equal(JSON.stringify(ch).includes('abc'), false);
});

test('la version autonome livrée correspond aux sources', async () => {
  const file = new URL('../Veille-CVE.html', import.meta.url);
  const before = fs.readFileSync(file, 'utf8');
  await import('../scripts/build-standalone.js');
  assert.equal(fs.readFileSync(file, 'utf8') === before, true, 'lancer « npm run build » puis valider le résultat');
});
