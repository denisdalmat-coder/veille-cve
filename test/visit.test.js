// Ce qui a changé depuis la dernière visite.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { openDb } from '../src/db.js';
import { seedDemo } from '../src/seed.js';
import { loadAssets, loadEnriched, updateTracking } from '../src/repository.js';
import { infraOf, rowFor } from '../src/shared/infra.js';
import { changesSince, isSnapshot, snapshotOf, visitState } from '../src/shared/visit.js';

const flux = JSON.parse(fs.readFileSync(new URL('../data/flux-soc.json', import.meta.url), 'utf8'));
const server = { id: 'srv', exposure: 'internal', criticality: 3 };
const cve = (id, o = {}) => ({ id, title: id, tier: 'high', exploited: false, open: true, assets: [server], ...o });
const state = (o = {}) => visitState({ items: [], assets: [server], keywords: [], demo: false, flux, infra: null, ...o });
const nginx = (o = {}) => ({ ...rowFor('nginx'), ...o });
const infra = (rows, o = {}) => infraOf(rows, { controls: {}, done: {}, ...o });
const brief = (c) => c.rows.map((r) => [r.id, r.kind]);

test('failles suivies : nouvelle, aggravée, attaquée, corrigée', () => {
  const base = snapshotOf(state({ items: [cve('A', { tier: 'medium' }), cve('B'), cve('C'), cve('D')] }), 1);
  const c = changesSince(base, state({ items: [cve('A'), cve('B', { exploited: true }), cve('C', { open: false }), cve('D'), cve('E', { tier: 'critical' }), cve('F', { open: false })] }));
  assert.deepEqual(brief(c), [['E', 'new'], ['B', 'worse'], ['A', 'worse']], 'la plus grave d\'abord ; une nouvelle déjà close n\'est pas annoncée');
  assert.deepEqual([c.rows[1].attacked, c.rows[2].from, c.rows[2].level, c.closed], [true, 'Moyenne', 'Élevée', 1]);
});

test("ce que la personne change elle-même n'est pas une nouveauté", () => {
  const base = snapshotOf(state({ items: [cve('A', { tier: 'medium' })] }), 1);
  const added = { id: 'neuf', exposure: 'external', criticality: 4 };
  const exposed = { ...server, exposure: 'external' };
  assert.deepEqual(brief(changesSince(base, state({ assets: [server, added], items: [cve('N', { assets: [added] }), cve('M', { assets: [added, server] })] }))), [['M', 'new']]);
  assert.deepEqual(brief(changesSince(base, state({ assets: [exposed], items: [cve('A', { tier: 'critical', assets: [exposed] })] }))), []);
  assert.deepEqual(brief(changesSince(base, state({ keywords: ['x'], items: [cve('K', { assets: [] })] }))), []);
  const pc = (v) => ({ id: `pc:a:b:${v}`, exposure: 'internal', criticality: 3 });
  assert.deepEqual(brief(changesSince(base, state({ assets: [server, pc(1)], items: [cve('P', { assets: [pc(1)] })] }))), [], 'première analyse du PC');
  const withPc = snapshotOf(state({ assets: [server, pc(1)] }), 1);
  assert.deepEqual(brief(changesSince(withPc, state({ assets: [server, pc(2)], items: [cve('P', { assets: [pc(2)] })] }))), [['P', 'new']]);
});

test('analyse SOC : nouvelle alerte sur une machine connue, pas sur une machine ajoutée', () => {
  const one = infra([nginx()]);
  const full = state({ infra: one });
  assert.ok(full.soc.length > 2);
  assert.deepEqual(changesSince(snapshotOf(full, 1), full), { rows: [], closed: 0 });
  const [missing] = full.soc;
  const base = snapshotOf(full, 1);
  delete base.soc[missing.id];
  const c = changesSince(base, full);
  assert.deepEqual([c.rows.length, c.rows[0].id, c.rows[0].kind, c.rows[0].soc], [1, missing.head, 'new', true]);

  // Même relevé, équipement ajouté ou version précisée : rien à annoncer
  const before = snapshotOf(state({ infra: infra([nginx()]) }), 1);
  assert.deepEqual(changesSince(before, state({ infra: infra([nginx(), { ...rowFor('fortigate') }]) })).rows, []);
  assert.deepEqual(changesSince(before, state({ infra: infra([nginx({ version: '1.20.0' })]) })).rows, []);

  // Alerte marquée comme traitée : comptée une fois, jamais comme nouveauté
  const done = changesSince(before, state({ infra: infra([nginx()], { done: { [missing.id]: '2026-12-16' } }) }));
  assert.ok(done.closed >= 1);
  assert.ok(done.rows.every((r) => r.id !== missing.id));
});

test('une faille vue par les deux analyses ne donne qu\'une ligne', () => {
  const full = state({ infra: infra([nginx()]) });
  const id = full.soc.find((x) => x.id === x.head).id;
  const base = snapshotOf(full, 1);
  delete base.soc[id];
  const c = changesSince(base, state({ infra: infra([nginx()]), items: [cve(id)] }));
  assert.equal(c.rows.filter((r) => r.id === id).length, 1);
});

test('relevé SOC illisible, démonstration, photo abîmée : aucune fausse nouveauté', () => {
  const full = state({ infra: infra([nginx()]) });
  const base = snapshotOf(full, 1);
  const offline = state({ flux: null, infra: infra([nginx()]) });
  assert.deepEqual(changesSince(base, offline), { rows: [], closed: 0 });
  assert.deepEqual(snapshotOf(offline, 2, base).soc, base.soc, 'les alertes connues sont gardées');
  assert.deepEqual(changesSince(base, { ...full, demo: true, cves: [] }), { rows: [], closed: 0 });
  for (const bad of [null, {}, { v: 2 }, { v: 1, at: 1 }]) { assert.equal(isSnapshot(bad), false); assert.deepEqual(changesSince(bad, full).rows, []); }
});

test('avec la base du serveur : une correction est comptée', async () => {
  const db = openDb(':memory:');
  await seedDemo(db, { quiet: true });
  const now = () => visitState({ items: loadEnriched(db), assets: loadAssets(db), keywords: [], demo: true, flux, infra: null });
  const base = JSON.parse(JSON.stringify(snapshotOf(now(), 1)));
  updateTracking(db, 'CVE-2025-7775', { status: 'fixed', author: 'essai' });
  assert.deepEqual(changesSince(base, now()), { rows: [], closed: 1 });
});
