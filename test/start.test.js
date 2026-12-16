// Premier démarrage : application vide, démonstration à la demande, puis retour à l'application vide.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';

let child = null;
after(() => child?.kill());

async function scenario(call) {
  let m = await call('/api/meta');
  assert.deepEqual([m.blank, m.demo, m.assets.length], [true, false, 0], 'aucune donnée fictive au premier lancement');
  assert.equal((await call('/api/cves')).total, 0);
  assert.equal((await call('/api/dashboard')).weather.index, 0);
  const rules = (await call('/api/rules')).length;
  const channels = await call('/api/channels');
  assert.ok(rules > 0, 'les règles proposées sont là');
  assert.deepEqual(channels.filter((c) => c.enabled).map((c) => c.type), ['log']);

  // Un canal réel actif recevrait de fausses alertes : la démonstration est refusée
  const { id } = await call('/api/channels', 'POST', { name: 'Vrai canal', type: 'webhook', enabled: true, config: { url: 'https://h.example/x' } });
  await assert.rejects(call('/api/demo', 'POST'), /canaux/);
  await call(`/api/channels/${id}`, 'PUT', { name: 'Vrai canal', type: 'webhook', enabled: false, config: {} });

  await call('/api/demo', 'POST');
  m = await call('/api/meta');
  assert.deepEqual([m.blank, m.demo], [false, true]);
  assert.equal((await call('/api/cves')).total, 49);
  assert.equal((await call('/api/rules')).length, rules, 'les règles ne sont pas doublées');
  assert.equal((await call('/api/channels')).length, channels.length + 1, "le canal de l'utilisateur est conservé");
  await assert.rejects(call('/api/demo', 'POST'), /vide/);

  await call('/api/demo', 'DELETE');
  m = await call('/api/meta');
  assert.deepEqual([m.blank, m.demo, m.assets.length], [true, false, 0]);
  assert.equal((await call('/api/alerts?limit=10')).events.length, 0, 'aucune alerte fictive ne reste');
  assert.equal((await call('/api/channels')).length, channels.length + 1);

  // Une application déjà renseignée n'est jamais remplacée par la démonstration
  await call('/api/settings', 'PUT', { auto_sync: false });
  await call('/api/soc', 'PUT', { rows: [{ key: 'nginx' }], controls: {} });
  assert.equal((await call('/api/meta')).blank, false);
  await assert.rejects(call('/api/demo', 'POST'), /vide/);
  await call('/api/demo', 'DELETE');
  assert.equal((await call('/api/meta')).assets.length, 1, 'quitter sans démonstration ne retire rien');
}

test('premier démarrage, mode navigateur ; rien à chercher tant que rien n\'est renseigné', async () => {
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); } };
  globalThis.location = { protocol: 'file:', origin: 'null', pathname: '/' };
  const read = (f) => JSON.parse(fs.readFileSync(new URL(`../data/${f}`, import.meta.url), 'utf8'));
  globalThis.VEILLE_SOC = read('flux-soc.json');
  globalThis.VEILLE_DATASET = read('sample-dataset.json');
  const { fetch: realFetch, setInterval: realInterval, setTimeout: realTimeout } = globalThis;
  const asked = [];
  let tick = null;
  globalThis.fetch = (url) => { asked.push(String(url)); return Promise.reject(new Error('hors connexion')); };
  globalThis.setInterval = (fn) => { tick = fn; return 0; };
  globalThis.setTimeout = () => 0;
  registerHooks({ resolve: (spec, ctx, next) => next(spec.startsWith('/shared/') ? new URL(`../src${spec}`, import.meta.url).href : spec, ctx) });
  await import('../public/js/local/backend.js');
  const call = (p, method = 'GET', body = undefined) => globalThis.VEILLE_BACKEND.request(p, { method, body });
  await call('/api/meta');
  Object.assign(globalThis, { setInterval: realInterval, setTimeout: realTimeout });
  try {
    asked.length = 0;
    await tick();
    assert.deepEqual(asked, []);
    await scenario(call);
  } finally { globalThis.fetch = realFetch; }
});

test('premier démarrage, mode serveur', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veille-debut-'));
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const port = 20000 + Math.floor(Math.random() * 20000);
  child = spawn(process.execPath, ['server.js'], { cwd: root, env: { ...process.env, PORT: String(port), DB_PATH: path.join(dir, 't.db'), AUTO_SYNC: '0' } });
  await new Promise((ok, ko) => { child.stdout.on('data', (d) => { if (String(d).includes(String(port))) ok(); }); child.on('exit', () => ko(new Error('serveur arrêté'))); });
  await scenario(async (p, method = 'GET', body = undefined) => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const out = await res.json();
    if (!res.ok) throw new Error(out.error);
    return out;
  });
});
