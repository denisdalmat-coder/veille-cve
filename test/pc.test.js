import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { registerHooks } from 'node:module';
import { assetMatchesCpe, compareVersions } from '../src/shared/matcher.js';
import { identifySoftware, normalizeScan, nvdQueries, pcIndicators, pcMatch } from '../src/shared/pc.js';

// Relevé entièrement fictif
const scan = (software, over = {}) => ({
  schema: 1, scanned_at: '2026-03-02T08:00:00Z', host: 'PC-TEST',
  os: { build: 26100, ubr: 4000, display_version: '24H2', edition: 'Professional', server: false },
  software: software.map(([name, version]) => ({ name, version, publisher: 'Test' })),
  checks: {
    antivirus: { products: [{ name: 'Antivirus A', active: true, up_to_date: true }] },
    firewall: { Domain: true, Private: true, Public: true }, uac: { enabled: true, prompt: 5 }, updates: { items: [] }, smb1: { enabled: false },
  },
  ...over,
});

test('logiciels reconnus, non comparables et non reconnus', () => {
  const r = identifySoftware(scan([
    ['7-Zip 23.01 (x64)', '23.01'], ['Mozilla Firefox ESR (x64 fr)', '128.3.0'], ['Python 3.12.1 (64-bit)', '3.12-64'], ['Java 8 Update 401 (64-bit)', '8.0.4010.10'],
    ['Zoom Workplace', '6.1.0 (45504)'], ['Microsoft 365 Apps for business - fr-fr', '16.0.1'], ['Outil Maison', '1.0'], ['Python Launcher', '3.12.1'],
  ]));
  const by = Object.fromEntries(r.tracked.map((t) => [t.product, t]));
  assert.equal(by.windows_11_24h2.cpe, 'cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.4000:*:*:*:*:*:*:*');
  assert.equal(by.python.version, '3.12.1');
  assert.equal(by.workplace_desktop.version, '6.1.0');
  assert.equal(by.jre.shown, '8u401');
  assert.equal(r.untracked.length, 1);
  assert.deepEqual(r.unknown.map((u) => u.name), ['Outil Maison', 'Python Launcher']);
});

test('CPE : plateforme, édition ESR et mises à jour Java', () => {
  const r = identifySoftware(scan([['Mozilla Firefox ESR (x64 fr)', '128.3.0'], ['Java 8 Update 401 (64-bit)', '8.0.4010.10'], ['Zoom Workplace', '6.1.0 (1)']]));
  const get = (p) => r.tracked.find((t) => t.product === p);
  const m = (criteria, range = {}) => [{ vulnerable: true, criteria, ...range }];
  const before = { versionEndExcluding: '200.0' };
  assert.equal(assetMatchesCpe(get('firefox'), m('cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*', before)), false);
  assert.equal(assetMatchesCpe(get('firefox'), m('cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*', before)), true);
  assert.equal(assetMatchesCpe(get('workplace_desktop'), m('cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:macos:*:*', before)), false);
  assert.equal(assetMatchesCpe(get('workplace_desktop'), m('cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:windows:*:*', before)), true);
  assert.equal(assetMatchesCpe(get('jre'), m('cpe:2.3:a:oracle:jre:1.8.0:update411:*:*:-:*:*:*')), true);
  assert.equal(assetMatchesCpe(get('jre'), m('cpe:2.3:a:oracle:jre:1.8.0:update391:*:*:-:*:*:*')), false);
  assert.equal(compareVersions('24.09.00.0', '24.09'), 0);
});

test('requêtes NVD : plages et versions exactes ; failles anciennes sans version écartées', () => {
  const r = identifySoftware(scan([['7-Zip 19.00 (x64)', '19.00'], ['Java 8 Update 401 (64-bit)', '8.0.4010.10']]));
  const zip = r.tracked.find((t) => t.product === '7-zip');
  const [range, exact] = nvdQueries(zip);
  assert.deepEqual([range.virtualMatchString, range.versionStart, range.versionEnd], ['cpe:2.3:a:7-zip:7-zip', '19.00', '19.00']);
  assert.equal(exact.virtualMatchString, 'cpe:2.3:a:7-zip:7-zip:19.00');
  assert.equal(nvdQueries(r.tracked.find((t) => t.java)).length, 1);
  const c = { vulnerable: true, criteria: 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*' };
  const now = Date.parse('2026-03-02');
  assert.equal(pcMatch(zip, [c], '2007-04-11', now), 'vague');
  assert.equal(pcMatch(zip, [c], '2026-02-01', now), 'yes');
  assert.equal(pcMatch(zip, [{ ...c, versionEndExcluding: '24.07' }], '2007-04-11', now), 'yes');
  assert.equal(pcMatch(zip, [{ ...c, versionEndExcluding: '18.00' }], '2026-02-01', now), 'no');
});

test('indicateurs : une information absente est « non vérifiable », jamais conforme', () => {
  const now = Date.parse('2026-03-02T08:00:00Z');
  const good = pcIndicators(normalizeScan(scan([])), now);
  assert.equal(good.score, 100);
  assert.equal(good.items.find((i) => i.key === 'disk_encryption').status, 'unknown');
  const s = scan([]);
  s.checks.firewall.Public = false;
  s.checks.antivirus.products[0].active = false;
  const bad = pcIndicators(s, now);
  assert.ok(bad.score < 60);
  assert.deepEqual(bad.items.slice(0, 2).map((i) => i.key).sort(), ['antivirus', 'firewall']);
  const old = pcIndicators({ ...s, os: { ...s.os, build: 22621, display_version: '22H2' } }, now);
  assert.equal(old.items.find((i) => i.key === 'os_support').status, 'bad');
  assert.equal(pcIndicators({ ...s, checks: {}, os: {} }, now).score, null);
  assert.equal(normalizeScan({ schema: 1 }), null);
});

test("cycle complet : détection, mise à jour du logiciel, clôture automatique", async () => {
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); } };
  globalThis.location = { protocol: 'file:', origin: 'null', pathname: '/' };
  globalThis.VEILLE_DATASET = JSON.parse(fs.readFileSync(new URL('../data/sample-dataset.json', import.meta.url), 'utf8'));
  registerHooks({ resolve: (spec, c, next) => next(spec.startsWith('/shared/') ? new URL(`../src${spec}`, import.meta.url).href : spec, c) });
  const real = { setTimeout: globalThis.setTimeout, setInterval: globalThis.setInterval, fetch: globalThis.fetch };
  globalThis.setInterval = () => 0;
  globalThis.setTimeout = () => 0; // pas de tâche de fond pendant les tests
  await import('../public/js/local/backend.js');
  const call = (path, method = 'GET', body = undefined) => globalThis.VEILLE_BACKEND.request(path, { method, body });
  await call('/api/demo', 'POST');
  globalThis.setTimeout = (fn) => real.setTimeout(fn, 0); // les pauses imposées par NVD sont neutralisées
  const asked = [];
  let failing = false;
  globalThis.fetch = async (url) => {
    asked.push(String(url));
    const u = new URL(url);
    if (failing && u.host.includes('nvd')) return { ok: false, status: 404 };
    const match = u.searchParams.get('virtualMatchString') ?? '';
    const vulnerabilities = (match.endsWith(':7-zip:7-zip') && u.searchParams.get('versionStart')) ? [{ cve: {
      id: 'CVE-2099-0001', vulnStatus: 'Analyzed', published: '2026-01-01T00:00:00', lastModified: '2026-01-02T00:00:00', sourceIdentifier: 'x@nist.gov',
      descriptions: [{ lang: 'en', value: 'Test.' }], metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 8.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H' } }] },
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*', versionEndExcluding: '24.08' }] }] }],
    } }] : [];
    const data = u.host.includes('nvd') ? { totalResults: vulnerabilities.length, vulnerabilities } : { data: [] };
    return { ok: true, status: 200, json: async () => data };
  };
  const analyze = async (software) => {
    await call('/api/pc/import', 'POST', scan(software));
    for (let i = 0; i < 400; i++) { const s = await call('/api/pc'); if (!s.run) return s; await new Promise((r) => real.setTimeout(r, 5)); }
    throw new Error('analyse trop longue');
  };
  try {
    const a = await analyze([['7-Zip 23.01 (x64)', '23.01'], ['7-Zip 22.01 (x64)', '22.01']]);
    assert.equal(a.error, null);
    assert.equal(a.cves, 1);
    assert.equal(a.demo, false, 'les données fictives sont retirées');
    const zip = a.software.find((x) => x.version === '23.01');
    assert.deepEqual([zip.open, zip.total, zip.fix], [1, 1, '24.08']);
    assert.equal(a.software.find((x) => x.os).known, false, 'produit absent de NVD : signalé, pas déclaré sain');
    const cve = await call('/api/cves/CVE-2099-0001');
    assert.match(cve.remediation, /7-Zip vers la version 24\.08/);
    assert.equal((await call('/api/cves')).total, 1);
    assert.equal(asked.some((u) => u.includes('PC-TEST')), false, 'le nom du PC ne sort jamais');

    failing = true;
    await analyze([['7-Zip 24.08 (x64)', '24.08']]);
    assert.equal((await call('/api/cves/CVE-2099-0001')).status, 'new', 'vérification en échec : rien n\'est clôturé');
    failing = false;
    const b = await analyze([['7-Zip 24.08 (x64)', '24.08']]);
    assert.equal(b.software.find((x) => x.label === '7-Zip').open, 0);
    assert.equal((await call('/api/cves/CVE-2099-0001')).status, 'fixed');

    await call('/api/assets/import', 'POST', { csv: 'nom;editeur;produit;perimetre\nServeur A;Redis;Redis;Test', mode: 'replace' });
    assert.equal((await call('/api/meta')).assets.some((x) => x.id.startsWith('pc:')), true, 'un import CSV ne retire pas les logiciels du PC');
  } finally { Object.assign(globalThis, real); }
});
