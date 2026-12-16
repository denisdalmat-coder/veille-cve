import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { registerHooks } from 'node:module';
import { TECHS, analyze, assetLine, cleanInfra } from '../src/shared/soc.js';
import { applyRows, infraOf, legacyRows, rowFor, rowsOf, techKeys } from '../src/shared/infra.js';

const asset = (over) => ({ id: 'a', name: 'SRV', vendor: 'F5', product: 'Nginx', version: null, cpe: null, perimeter: 'Serveurs', exposure: 'internal', criticality: 3, owner: null, ...over });
const none = { controls: {}, done: {} };
const nginx = (id, ranges) => ({ id, published: '2026-12-01', text: 'A flaw.', cvss: 9.8, av: 'N', pr: 'N', ui: 'N', cwe: null, p: [['Nginx', 'nginx', ranges]], t: { nginx: ranges }, active: false, poc: false, ref: null, epss: 0.02, kev: null, fr: null });

test('chaque technologie du catalogue se retrouve après enregistrement dans l\'inventaire', () => {
  const { save } = applyRows([], TECHS.map((t) => rowFor(t.key)));
  assert.equal(save.length, TECHS.length);
  assert.deepEqual(save.map((a) => techKeys(a)), TECHS.map((t) => [t.key]));
  for (const a of save) assert.ok(a.vendor && a.product && a.perimeter && a.criticality, a.id);
});

test('inventaire importé : technologies reconnues, les autres produits gardés, le PC à part', () => {
  const rows = rowsOf([
    asset({ id: '1', name: 'Contrôleur de domaine', vendor: 'Microsoft', product: 'Windows Server 2022' }),
    asset({ id: '2', name: 'Bastion', vendor: 'OpenBSD', product: 'OpenSSH', version: '9.6p1' }),
    asset({ id: '3', name: 'CI', vendor: 'Jenkins', product: 'Jenkins LTS' }),
    asset({ id: 'pc:chrome', vendor: 'Google', product: 'Chrome' }), asset({ id: 'fictif' }),
  ], new Set(['fictif']));
  assert.deepEqual(rows.map((r) => r.keys), [['ws2022', 'ad'], [], []]);
  assert.deepEqual(rows.map((r) => r.label).slice(1), ['OpenBSD OpenSSH', 'Jenkins LTS']);
  assert.equal(infraOf([], none), null);
});

test('plusieurs machines du même produit : seules celles qui sont touchées sont citées', () => {
  const rows = rowsOf([
    asset({ id: '1', name: 'WEB-1', version: '1.28.0', exposure: 'external' }), asset({ id: '2', name: 'WEB-2', version: '1.28.0' }),
    asset({ id: '3', name: 'WEB-3', version: '1.31.0' }), asset({ id: '4', name: 'WEB-4', version: '1.30.2' }),
  ]);
  const flux = { cves: [nginx('CVE-2026-100001', [['1.28.0', '1.28.9', 0], ['1.30.0', '1.30.7', 0], ['1.26.0', '1.26.5', 0]])] };
  const { alerts } = analyze(flux, infraOf(rows, none));
  assert.equal(assetLine(alerts[0]), 'Nginx 1.28.0 sur WEB-1 et WEB-2 (version touchée) ; Nginx 1.30.2 sur WEB-4 (version touchée)');
  assert.match(alerts[0].action, /1\.28\.9, 1\.30\.7 ou plus récente, selon votre branche/, 'une version cible par branche utilisée');
  assert.equal(alerts[0].score.parts.exposure, 20, 'la machine la plus exposée fixe le score');
});

test('modifier une ligne garde ce que le formulaire ne montre pas', () => {
  const cur = asset({ id: 'srv', cpe: 'cpe:2.3:a:f5:nginx:1.28.0', owner: 'Équipe web', criticality: 1 });
  const row = rowsOf([cur])[0];
  assert.deepEqual(applyRows([cur], [row]).save, [], 'rien à écrire sans changement');
  const { save } = applyRows([cur], [{ ...row, version: '1.30.0<b>' }]);
  assert.deepEqual([save[0].version, save[0].cpe, save[0].owner, save[0].criticality], ['1.30.0 b', cur.cpe, 'Équipe web', 1]);
  assert.equal(applyRows([cur], [{ ...row, crit: 4 }]).save[0].criticality, 4);
});

test('ajouts et suppressions : identifiants uniques, le PC intouchable, valeurs inconnues ignorées', () => {
  const list = [asset({ id: 'soc:nginx' }), asset({ id: 'pc:chrome' })];
  const { save, removed } = applyRows(list, [{ key: 'nginx', name: 'WEB-2', exp: 'lune', crit: 9 }, { key: 'inconnu' }, { vendor: 'Progress', product: 'MOVEit' }, { vendor: 'x' }, { id: 'pc:chrome', name: 'piège' }], ['soc:nginx', 'pc:chrome', 'absent']);
  assert.deepEqual(save.map((a) => a.id), ['soc:nginx-2', 'soc:autre-progress-moveit']);
  assert.deepEqual([save[0].exposure, save[0].criticality], ['external', 3]);
  assert.deepEqual(techKeys(save[0]), ['nginx']);
  assert.deepEqual(removed, ['soc:nginx']);
});

test("ancienne description : seul ce qui manque à l'inventaire est ajouté", () => {
  const old = cleanInfra({ techs: { nginx: { version: '1.2' }, fortigate: { version: '7.6.1', crit: 2 } }, others: [{ vendor: 'Progress', product: 'MOVEit', version: '2026.0' }] });
  const { save } = applyRows([asset({})], legacyRows(old, rowsOf([asset({})])));
  assert.deepEqual(save.map((a) => [a.id, a.version, a.criticality]), [['soc:fortigate', '7.6.1', 2], ['soc:autre-progress-moveit', '2026.0', 3]]);
});

/* ------------------------------ Dans les deux modes ------------------------------ */

let child = null;
after(() => child?.kill());

/** Part de la démonstration : la description la remplace, l'inventaire et l'analyse montrent la même liste. */
async function scenario(call, imported) {
  await call('/api/demo', 'POST');
  await call('/api/settings', 'PUT', { auto_sync: false });
  await imported(['CVE-2026-200001', 'CVE-2026-200002'], 'fw-edge-01');
  await call('/api/cves/CVE-2026-200002', 'PATCH', { status: 'in_progress', author: 'essai' });
  assert.equal((await call('/api/meta')).demo, true);
  let s = await call('/api/soc');
  assert.deepEqual([s.infra, s.rows.length, s.demo], [null, 0, true], 'les équipements fictifs ne sont pas analysés');
  s = await call('/api/soc', 'PUT', { rows: [{ key: 'fortigate', name: 'FW-SIEGE', version: '7.6.1' }, { key: 'iis' }], controls: { waf: true } });
  assert.deepEqual([s.demo, s.controls.waf, s.rows.map((r) => r.name).sort()], [false, true, ['FW-SIEGE', 'IIS et ASP.NET']]);
  const meta = await call('/api/meta');
  assert.deepEqual([meta.demo, meta.assets.map((a) => a.id).sort()], [false, ['soc:fortigate', 'soc:iis']]);
  const left = (await call('/api/cves')).items.map((c) => c.id);
  assert.deepEqual(left, ['CVE-2026-200002'], 'plus aucune faille fictive ; celle prise en charge est gardée');

  // Import CSV : l'analyse SOC suit, sans ressaisie
  await call('/api/assets/import', 'POST', { csv: 'id;nom;editeur;produit;version;perimetre;exposition;criticite\nvc;vCenter Paris;VMware;vCenter Server;8.0;Datacenter;interne;4' });
  s = await call('/api/soc');
  assert.ok(s.infra.techs.vcenter && s.infra.techs.fortigate);
  const top = (await call('/api/soc/summary')).top[0];
  assert.equal((await call('/api/soc/done', 'PUT', { ids: [top.id], done: true })).infra.done[top.id].length, 10);

  // Responsable et risque accepté
  const next = (await call('/api/soc/summary')).top[0];
  assert.equal((await call('/api/soc/follow', 'PUT', { id: next.id, action: 'assign', owner: 'Réseau', due: '2020-01-01' })).infra.follow[next.id].owner, 'Réseau');
  assert.equal((await call('/api/soc/summary')).late, 1);
  await assert.rejects(call('/api/soc/follow', 'PUT', { id: next.id, action: 'accept' }), /pourquoi/);
  assert.equal((await call('/api/soc')).tool, null);
  await call('/api/soc/ticket-tool', 'PUT', { tool: 'glpi', url: 'https://glpi.exemple.fr/front/central.php' });
  assert.deepEqual((await call('/api/soc')).tool, { tool: 'glpi', url: 'https://glpi.exemple.fr', fill: true });
  assert.equal((await call('/api/soc/follow', 'PUT', { id: next.id, action: 'ticket', ref: '42' })).infra.follow[next.id].ticket, '42');
  // Retrait depuis le formulaire : l'inventaire suit, le suivi est conservé
  s = await call('/api/soc', 'PUT', { rows: s.rows, removed: ['vc'], controls: s.controls });
  assert.deepEqual((await call('/api/meta')).assets.map((a) => a.id).sort(), ['soc:fortigate', 'soc:iis']);
  assert.ok(s.infra.done[top.id] && s.infra.follow[next.id]);
  await assert.rejects(call('/api/soc', 'PUT', { techs: {} }), /invalide/);
}

test('liste commune, mode navigateur, et reprise d\'une sauvegarde 1.5', async () => {
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); } };
  globalThis.location = { protocol: 'file:', origin: 'null', pathname: '/' };
  const read = (f) => JSON.parse(fs.readFileSync(new URL(`../data/${f}`, import.meta.url), 'utf8'));
  globalThis.VEILLE_SOC = read('flux-soc.json');
  globalThis.VEILLE_DATASET = read('sample-dataset.json');
  const { fetch: realFetch, setInterval: realInterval, setTimeout: realTimeout, console: realConsole } = globalThis;
  globalThis.fetch = () => Promise.reject(new Error('hors connexion'));
  globalThis.setInterval = () => 0;
  globalThis.setTimeout = () => 0;
  registerHooks({ resolve: (spec, ctx, next) => next(spec.startsWith('/shared/') ? new URL(`../src${spec}`, import.meta.url).href : spec, ctx) });
  await import('../public/js/local/backend.js');
  const call = (p, method = 'GET', body = undefined) => globalThis.VEILLE_BACKEND.request(p, { method, body });
  await call('/api/meta');
  Object.assign(globalThis, { setInterval: realInterval, setTimeout: realTimeout, console: realConsole });
  try {
    await scenario(call, async (ids, asset) => {
      const d = JSON.parse(store.get('veille-cve:v1'));
      for (const id of ids) {
        d.cves[id] = { ...Object.values(d.cves)[0], id, source: 'kev' };
        d.tracking[id] = { status: 'new', assignee: null, detected_at: new Date().toISOString(), status_changed_at: null, resolved_at: null, exposure_override: null, criticality_override: null };
        d.links[id] = { [asset]: 'kev-produit' };
      }
      await call('/api/restore', 'POST', d);
    });
    const d = JSON.parse(store.get('veille-cve:v1'));
    d.settings.soc_infra = { techs: { iis: { exp: 'external' }, panos: { exp: 'external', crit: 4, version: '11.1.6' } }, others: [], controls: { edr: true }, done: {} };
    d.settings.soc_watch = { enabled: false, seen: {} };
    await call('/api/restore', 'POST', d);
    const s = await call('/api/soc');
    assert.deepEqual(s.rows.map((r) => r.id).sort(), ['soc:fortigate', 'soc:iis', 'soc:panos']);
    assert.equal(s.controls.edr, true);
    const after = JSON.parse(store.get('veille-cve:v1')).settings;
    assert.equal(after.soc_infra.shared, true);
    assert.ok(Object.keys(after.soc_watch.seen).length > 0, 'ce que la reprise fait apparaître ne sera pas notifié');
  } finally { globalThis.fetch = realFetch; }
});

test('liste commune, mode serveur ; la démonstration retirée ne revient pas au redémarrage', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veille-infra-'));
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const port = 20000 + Math.floor(Math.random() * 20000);
  const start = async () => {
    child = spawn(process.execPath, ['server.js'], { cwd: root, env: { ...process.env, PORT: String(port), DB_PATH: path.join(dir, 't.db'), AUTO_SYNC: '0' } });
    await new Promise((ok, ko) => { child.stdout.on('data', (d) => { if (String(d).includes(String(port))) ok(); }); child.on('exit', () => ko(new Error('serveur arrêté'))); });
  };
  const call = async (p, method = 'GET', body = undefined) => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const out = await res.json();
    if (!res.ok) throw new Error(out.error);
    return out;
  };
  await start();
  const { openDb } = await import('../src/db.js');
  const { ensureTracking, upsertCve } = await import('../src/ingest/store.js');
  await scenario(call, async (ids, asset) => {
    const db = openDb(path.join(dir, 't.db'));
    for (const id of ids) { upsertCve(db, { id, title: id, source: 'kev' }); ensureTracking(db, id, { assets: [asset] }); }
    db.close();
  });
  const stopped = new Promise((ok) => { child.on('exit', ok); });
  child.kill();
  await stopped;
  await start();
  const meta = await call('/api/meta');
  assert.deepEqual([meta.demo, meta.assets.length], [false, 2]);
});
