import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from '../src/config.js';
import {
  computePriority, computeWeather, contextFromAssets, cvss31BaseScore, epssFactor, slaDueDate, tierOf, weatherLevel, weatherRisk,
} from '../src/shared/scoring.js';

test('calculateur CVSS 3.1 : vecteurs de référence', () => {
  const cases = {
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0,
    'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N': 5.9,
    'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H': 7.8,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N': 0,
  };
  for (const [vector, expected] of Object.entries(cases)) assert.equal(cvss31BaseScore(vector), expected, vector);
});

test('jeu d\'exemple : chaque score CVSS 3.1 correspond à son vecteur', () => {
  const data = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'sample-dataset.json'), 'utf8'));
  let checked = 0;
  for (const c of data.cves) {
    if (!c.cvss31?.vector) continue;
    assert.equal(cvss31BaseScore(c.cvss31.vector), c.cvss31.score, `${c.id} ${c.cvss31.vector}`);
    checked++;
  }
  assert.ok(checked > 30, `${checked} vecteurs vérifiés`);
});

test('facteur EPSS logarithmique', () => {
  assert.equal(epssFactor(0.001), 0);
  assert.ok(Math.abs(epssFactor(0.01) - 1 / 3) < 1e-9);
  assert.ok(Math.abs(epssFactor(0.1) - 2 / 3) < 1e-9);
  assert.equal(epssFactor(1), 1);
  assert.equal(epssFactor(0.00001), 0);
  assert.equal(epssFactor(null), 0);
});

test('niveaux de priorité', () => {
  assert.equal(tierOf(80).key, 'critical');
  assert.equal(tierOf(79.9).key, 'high');
  assert.equal(tierOf(60).key, 'high');
  assert.equal(tierOf(40).key, 'medium');
  assert.equal(tierOf(39).key, 'low');
});

test('priorité : planchers d\'exploitation et ajustement rançongiciel', () => {
  const external = contextFromAssets([{ exposure: 'external', criticality: 2 }]);
  const internal = contextFromAssets([{ exposure: 'internal', criticality: 1 }]);
  // CVSS modeste mais exploitée et exposée sur Internet : plancher 90
  const p1 = computePriority({ cvss31_score: 5.3, kev: 1 }, external);
  assert.ok(p1.score >= 90, `score ${p1.score}`);
  assert.equal(p1.tier, 'critical');
  // Exploitée mais interne : plancher 70
  const p2 = computePriority({ cvss31_score: 5.3, exploited: 1 }, internal);
  assert.ok(p2.score >= 70 && p2.score < 80, `score ${p2.score}`);
  // Rançongiciel : +5
  const base = computePriority({ cvss31_score: 9.8, kev: 1 }, internal).score;
  const ransom = computePriority({ cvss31_score: 9.8, kev: 1, kev_ransomware: 1 }, internal).score;
  assert.ok(ransom > base);
});

test('priorité : CVSS v4.0 préféré, CVE non scorée à 5,0', () => {
  const p = computePriority({ cvss31_score: 7.5, cvss40_score: 9.2 }, {});
  assert.equal(p.cvss.version, '4.0');
  assert.equal(p.cvss.score, 9.2);
  const u = computePriority({}, {});
  assert.equal(u.cvss, null);
  assert.equal(u.contributions.severity, 22.5);
});

test('priorité : sans exploitation ni EPSS, une CVE critique isolée reste en dessous de Critique', () => {
  const ctx = contextFromAssets([{ exposure: 'isolated', criticality: 1 }]);
  const p = computePriority({ cvss31_score: 9.8, epss_score: 0.0004 }, ctx);
  assert.ok(p.score < 60, `score ${p.score}`);
});

test('contribution météo : statut et SLA', () => {
  const open = weatherRisk({ priority: 90, status: 'new' });
  const mitigated = weatherRisk({ priority: 90, status: 'mitigated' });
  const overdue = weatherRisk({ priority: 90, status: 'new', overdue: true });
  assert.ok(Math.abs(mitigated / open - 0.25) < 1e-9);
  assert.ok(overdue > open);
  assert.equal(weatherRisk({ priority: 99, status: 'fixed' }), 0);
  assert.equal(weatherRisk({ priority: 99, status: 'not_applicable' }), 0);
  assert.ok(weatherRisk({ priority: 99, status: 'new', overdue: true }) <= 0.95);
});

test('indice météo : calme, tempête, garde-fous', () => {
  assert.deepEqual([computeWeather([]).index, computeWeather([]).level], [0, 'calm']);
  const storm = computeWeather([{ id: 'A', priority: 95, status: 'new' }]);
  assert.equal(storm.level, 'storm');
  // Beaucoup de CVE « Élevée » : jamais de rouge sans CVE critique ouverte
  const highs = Array.from({ length: 30 }, (_, i) => ({ id: `H${i}`, priority: 79, status: 'new', overdue: true }));
  const capped = computeWeather(highs);
  assert.equal(capped.level, 'alert');
  assert.ok(capped.capped);
  // Des CVE moyennes seules ne font pas quitter le vert
  const mediums = Array.from({ length: 20 }, (_, i) => ({ id: `M${i}`, priority: 50, status: 'new' }));
  assert.equal(computeWeather(mediums).level, 'calm');
  // Tout corrigé : retour au calme
  assert.equal(computeWeather([{ id: 'A', priority: 95, status: 'fixed' }]).index, 0);
});

test('seuils de météo', () => {
  assert.equal(weatherLevel(75).key, 'storm');
  assert.equal(weatherLevel(74).key, 'alert');
  assert.equal(weatherLevel(50).key, 'alert');
  assert.equal(weatherLevel(25).key, 'moderate');
  assert.equal(weatherLevel(24).key, 'calm');
});

test('échéance SLA', () => {
  assert.equal(slaDueDate('2026-01-01T00:00:00.000Z', 'critical'), '2026-01-08T00:00:00.000Z');
  assert.equal(slaDueDate('2026-01-01T00:00:00.000Z', 'high', { high: 15 }), '2026-01-16T00:00:00.000Z');
  assert.equal(slaDueDate(null, 'low'), null);
});
