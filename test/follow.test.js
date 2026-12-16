// Suivi des alertes SOC : responsable, échéance, risque accepté.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { infraOf, rowFor } from '../src/shared/infra.js';
import { analyze, cleanInfra, toMarkdown } from '../src/shared/soc.js';
import { acceptState, addDays, cleanFollow, daysBetween, localDay, saveFollow } from '../src/shared/soc-follow.js';
import { planWatch, socSummary } from '../src/shared/soc-watch.js';
import { changesSince, snapshotOf, visitState } from '../src/shared/visit.js';

const flux = JSON.parse(fs.readFileSync(new URL('../data/flux-soc.json', import.meta.url), 'utf8'));
const T = '2026-12-16';
const infra = (follow = {}, done = {}) => infraOf([rowFor('nginx'), rowFor('iis')], { controls: {}, done, follow });
const run = (follow, today = T) => analyze(flux, infra(follow), today);
const start = run({});
const group = start.alerts.find((a) => a.also.length) ?? start.alerts[0];
const ids = [group.id, ...group.also.map((x) => x.id)];
const accept = (over = {}) => saveFollow({}, start, { id: group.id, action: 'accept', reason: 'Machine isolée', by: 'RSSI', until: '2027-01-15', ...over }, T);

test('responsable et échéance : enregistrés pour tout le correctif, retard signalé', () => {
  const follow = saveFollow({}, start, { id: group.id, action: 'assign', owner: ' Équipe <b>réseau ', due: '2026-12-18' }, T);
  assert.deepEqual(Object.keys(follow).sort(), [...ids].sort());
  let a = run(follow).alerts.find((x) => x.id === group.id);
  assert.deepEqual([a.follow.owner, a.follow.due, a.follow.late], ['Équipe b réseau', '2026-12-18', false]);
  assert.match(toMarkdown([a]), /Suivi :\*\* confiée à Équipe b réseau, échéance le 18 décembre 2026/);
  assert.equal(run(follow, '2026-12-18').alerts.find((x) => x.id === group.id).follow.late, false, "le jour même n'est pas un retard");
  a = run(follow, '2026-12-19').alerts.find((x) => x.id === group.id);
  assert.equal(a.follow.late, true);
  assert.deepEqual(saveFollow(follow, run(follow), { id: group.id, action: 'assign', owner: '', due: '' }, T), {}, 'suivi vidé : rien de gardé');
});

test('risque accepté : quitte la liste, revient à la date de fin', () => {
  const follow = accept();
  let r = run(follow);
  assert.ok(!r.alerts.some((a) => ids.includes(a.id)));
  assert.deepEqual([r.accepted.length, r.accepted[0].follow.accept.reason, r.accepted[0].follow.back], [1, 'Machine isolée', null]);
  assert.equal(run(follow, '2027-01-15').accepted.length, 1, 'le dernier jour est compris');
  r = run(follow, '2027-01-16');
  assert.equal(r.accepted.length, 0);
  assert.equal(r.alerts.find((a) => a.id === group.id).follow.back, 'expired');
  // Attribuer l'alerte revenue clôt l'ancienne décision
  const next = saveFollow(follow, r, { id: group.id, action: 'assign', owner: 'Web', due: '' }, '2027-01-16');
  assert.equal(analyze(flux, infra(next), '2027-01-16').alerts.find((a) => a.id === group.id).follow.back, null);
  assert.deepEqual(saveFollow(follow, run(follow), { id: group.id, action: 'resume' }, T), {});
});

test('risque accepté : revient si la faille s\'aggrave', () => {
  const a = { level: 'P2', exploited: false, until: '2027-01-15' };
  assert.equal(acceptState(a, { priority: 'P2', exploited: false }, T), 'held');
  assert.equal(acceptState(a, { priority: 'P3', exploited: false }, T), 'held');
  assert.equal(acceptState(a, { priority: 'P1', exploited: false }, T), 'worse');
  assert.equal(acceptState(a, { priority: 'P2', exploited: true }, T), 'worse');
  assert.equal(acceptState(undefined, { priority: 'P1' }, T), null);
});

test('saisies refusées et contenu importé filtré', () => {
  assert.throws(() => accept({ reason: ' ' }), /pourquoi/);
  assert.throws(() => accept({ by: '' }), /qui accepte/);
  assert.throws(() => accept({ until: T }), /à venir/);
  assert.throws(() => accept({ until: '2027-02-31' }), /à venir/);
  assert.throws(() => accept({ until: '2029-01-01' }), /un an/);
  assert.throws(() => saveFollow({}, start, { id: 'CVE-2000-0001', action: 'assign' }, T), /n'existe plus/);
  assert.throws(() => saveFollow({}, start, { id: group.id, action: 'assign', due: 'demain' }, T), /échéance/);
  assert.throws(() => saveFollow({}, start, { id: group.id, action: 'autre' }, T), /inconnue/);
  assert.deepEqual(cleanFollow({ __proto__x: {}, 'CVE-2026-1234': { owner: '<i>', due: 'x', accept: { until: 'x', level: 'P1' } }, 'CVE-2026-1235': null }), { 'CVE-2026-1234': { owner: 'i', due: '' } });
  assert.deepEqual(cleanInfra({}).follow, {}, 'une description antérieure à la 1.9 reste lisible');
  assert.deepEqual([addDays('2026-12-31', 1), daysBetween('2026-12-16', '2027-01-01'), localDay(new Date(2026, 0, 5))], ['2027-01-01', 16, '2026-01-05']);
});

test('accueil, notifications et dernière visite suivent la décision', () => {
  const today = localDay();
  const now = analyze(flux, infra());
  const held = saveFollow({}, now, { id: group.id, action: 'accept', reason: 'x', by: 'y', until: addDays(today, 30) });
  const s = socSummary(flux, infra(held), { seen: {}, log: [] });
  assert.equal(s.accepted, 1);
  assert.ok(!s.top.some((a) => a.id === group.id));
  const late = saveFollow({}, now, { id: group.id, action: 'assign', owner: 'Web', due: addDays(today, -2) });
  assert.equal(socSummary(flux, infra(late), { seen: {}, log: [] }).late, 1);

  // Accepter puis reprendre ne renvoie pas une notification déjà partie
  const watch = { enabled: true, level: 'P2', seen: {} };
  const { seen } = planWatch(flux, infra(held), watch);
  assert.deepEqual(planWatch(flux, infra(), { ...watch, seen }).fresh, []);

  const state = (follow) => visitState({ items: [], assets: [], keywords: [], demo: false, flux, infra: infra(follow) });
  assert.deepEqual(changesSince(snapshotOf(state({}), 1), state(held)), { rows: [], closed: 0 }, "accepter n'est pas corriger");
  assert.deepEqual(changesSince(snapshotOf(state(held), 1), state({})), { rows: [], closed: 0 });
});
