import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { registerHooks } from 'node:module';
import { cleanInfra } from '../src/shared/soc.js';
import { cleanWatch, dropChannel, planWatch, rebase, runWatch, saveWatch, socEvent, socSummary } from '../src/shared/soc-watch.js';
import { formatMessage } from '../src/shared/model.js';

const KEV = { date: '2026-12-09', ransom: false, name: 'x' };
const cve = (id, over = {}) => ({
  id, published: '2026-12-01', text: 'A flaw.', cvss: 9.8, av: 'N', pr: 'N', ui: 'N', cwe: null, p: [['Nginx', 'nginx', []]], t: { nginx: [['1.0', '1.30.9', 0]] },
  active: false, poc: false, ref: null, epss: 0.01, kev: null, fr: null, ...over,
});
const fluxOf = (...cves) => ({ generated_at: '2026-12-16T12:00:00.000Z', cves });
const infra = cleanInfra({ techs: { nginx: { exp: 'external', crit: 4 } } });
const A = 'CVE-2026-100001';
const B = 'CVE-2026-100002';
const urgent = (id, over = {}) => cve(id, { kev: KEV, ...over });
const otherFix = { t: { nginx: [['1.0', '1.31.5', 0]] } }; // demande une version plus récente : alerte séparée

/** Surveillance en mémoire ; `outcome` donne le résultat de l'envoi. */
function rig(watch, outcome = 'sent') {
  const r = { watch: cleanWatch(watch), sent: [], outcome };
  r.run = (flux, i = infra) => runWatch({
    flux, infra: i, load: () => r.watch, store: (w) => { r.watch = w; },
    send: async (ids, events) => { r.sent.push(events.map((e) => e.cve_id)); return ids.map((id) => ({ channel_id: id, channel: `c${id}`, status: r.outcome, ...(r.outcome === 'failed' ? { error: 'HTTP 500' } : {}) })); },
  });
  return r;
}
const on = { enabled: true, level: 'P1', channel_ids: [1] };

test("premier passage : l'existant est mémorisé sans être notifié, puis seule la nouveauté part, une fois", async () => {
  const r = rig(on);
  await r.run(fluxOf(urgent(A)));
  assert.deepEqual(r.sent, []);
  const next = fluxOf(urgent(A), urgent(B, otherFix));
  await r.run(next);
  await r.run(next);
  assert.deepEqual(r.sent, [[B]]);
  assert.deepEqual(r.watch.log[0].channels, ['c1']);
});

test('une P2 ne part pas au niveau P1, mais part si elle devient P1', async () => {
  const r = rig(on);
  await r.run(fluxOf());
  await r.run(fluxOf(cve(A, { epss: 0.02 })));
  assert.equal(r.watch.seen[A], 'P2');
  assert.deepEqual(r.sent, []);
  await r.run(fluxOf(urgent(A)));
  assert.deepEqual(r.sent, [[A]]);
});

test("notifications coupées : rien ne part, et les activer n'envoie pas l'arriéré", async () => {
  const r = rig({ ...on, enabled: false });
  await r.run(fluxOf());
  await r.run(fluxOf(urgent(A)));
  r.watch = { ...r.watch, enabled: true };
  await r.run(fluxOf(urgent(A)));
  assert.deepEqual(r.sent, []);
});

test("échec complet : nouvel essai au passage suivant, sans empiler les échecs dans l'historique", async () => {
  const r = rig(on, 'failed');
  await r.run(fluxOf());
  await r.run(fluxOf(urgent(A)));
  await r.run(fluxOf(urgent(A)));
  assert.equal(r.watch.log.length, 1);
  assert.equal(r.watch.log[0].error, 'HTTP 500');
  r.outcome = 'sent';
  await r.run(fluxOf(urgent(A)));
  await r.run(fluxOf(urgent(A)));
  assert.equal(r.sent.length, 3);
  assert.deepEqual(r.watch.log.map((e) => e.status), ['sent']);
});

test("changer la description ne notifie pas ce qu'elle fait apparaître, mais ne masque pas une nouveauté en attente", () => {
  const flux = fluxOf(urgent(A), cve(B, { kev: KEV, p: [['Apache', 'Tomcat', []]], t: { tomcat: [['9.0', '9.0.99', 0]] } }));
  const before = cleanWatch({ ...on, seen: {} }); // A vient d'arriver, pas encore notifiée
  const wider = cleanInfra({ techs: { nginx: infra.techs.nginx, tomcat: { exp: 'external', crit: 4 } } });
  const w = rebase(flux, infra, wider, before);
  assert.equal(w.seen[B], 'P1');
  assert.deepEqual(planWatch(flux, wider, w).fresh.map((a) => a.id), [A]);
});

test('le message reprend priorité, action et produits, avec un lien vers la page SOC', async () => {
  const { fresh } = planWatch(fluxOf(urgent(A)), infra, cleanWatch({ ...on, seen: {} }));
  const e = socEvent(fresh[0]);
  assert.equal(e.tier, 'critical');
  assert.equal(e.exposure, 'external');
  const msg = formatMessage([e], { baseUrl: 'https://exemple.test/' });
  assert.match(msg.text, /Règle : Analyse SOC — P1\. Sous 24 h/);
  assert.match(msg.text, /Actifs : Nginx/);
  assert.match(msg.text, /https:\/\/exemple\.test\/#v=soc/);
});

test("réglages : un canal est obligatoire, les canaux inconnus sont retirés, la suppression du dernier coupe l'envoi", () => {
  const ch = [{ id: 1 }, { id: 2 }];
  assert.throws(() => saveWatch(cleanWatch(null), { enabled: true, level: 'P1', channel_ids: [9] }, ch), /au moins un canal/);
  const w = saveWatch(cleanWatch({ seen: { [A]: 'P1' } }), { enabled: true, level: 'P2', channel_ids: [2, 9] }, ch);
  assert.deepEqual([w.channel_ids, w.level, w.seen], [[2], 'P2', { [A]: 'P1' }]);
  assert.equal(dropChannel(w, 2).enabled, false);
  assert.equal(cleanWatch({ seen: { '<img>': 'P1', [A]: 'zz' }, log: 'x' }).log.length, 0);
});

test("accueil : compte par priorité, et rien tant que l'infrastructure n'est pas décrite", () => {
  assert.equal(socSummary(fluxOf(urgent(A)), null, cleanWatch(null)).described, false);
  const s = socSummary(fluxOf(urgent(A)), infra, cleanWatch(null));
  assert.deepEqual([s.counts.P1, s.top[0].id, 'seen' in s.watch], [1, A, false]);
});

/* ------------------------------ Envoi réel, dans les deux modes ------------------------------ */

const received = [];
const hook = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => { received.push(JSON.parse(body)); res.end('ok'); });
});
await new Promise((ok) => { hook.listen(0, '127.0.0.1', ok); });
const hookUrl = `http://127.0.0.1:${hook.address().port}/`;
let child = null;
after(() => { hook.close(); child?.kill(); });

/** Décrit l'infrastructure, active l'envoi, oublie une alerte connue : elle doit repartir une seule fois. */
async function scenario(call, forget) {
  await call('/api/soc'); // charge le relevé le plus récent, s'il y a une connexion : il ne changera plus pendant l'essai
  const { id } = await call('/api/channels', 'POST', { name: 'Essai', type: 'webhook', enabled: true, config: { url: hookUrl } });
  await call('/api/soc', 'PUT', { techs: { fortigate: { exp: 'external', crit: 4 }, vcenter: { crit: 4 }, iis: { exp: 'external' }, aspnet: { exp: 'external' } } });
  const s = await call('/api/soc/summary');
  assert.ok(s.described && s.counts.P1 > 0);
  await assert.rejects(call('/api/soc/watch', 'PUT', { enabled: true, level: 'P1', channel_ids: [] }), /au moins un canal/);
  await call('/api/soc/watch', 'PUT', { enabled: true, level: 'P1', channel_ids: [id] });
  received.length = 0;
  assert.equal((await call('/api/alerts/evaluate', 'POST', {})).soc, 0);
  await forget(s.top[0].id);
  assert.equal((await call('/api/alerts/evaluate', 'POST', {})).soc, 1);
  assert.equal((await call('/api/alerts/evaluate', 'POST', {})).soc, 0);
  const soc = received.filter((m) => m.alerts[0].soc);
  assert.deepEqual(soc.map((m) => m.alerts.map((a) => a.cve_id)), [[s.top[0].id]]);
  const { watch } = await call('/api/soc/summary');
  assert.deepEqual([watch.log[0].status, watch.log[0].channels], ['sent', ['Essai']]);
  await call(`/api/channels/${id}`, 'DELETE');
  assert.equal((await call('/api/soc/summary')).watch.enabled, false);
}

test('envoi de bout en bout, mode navigateur', async () => {
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); } };
  globalThis.location = { protocol: 'file:', origin: 'null', pathname: '/' };
  globalThis.VEILLE_SOC = JSON.parse(fs.readFileSync(new URL('../data/flux-soc.json', import.meta.url), 'utf8'));
  const { fetch: realFetch, setInterval: realInterval, setTimeout: realTimeout } = globalThis;
  globalThis.fetch = (url, o) => (String(url).startsWith(hookUrl) ? realFetch(url, o) : Promise.reject(new Error('hors connexion')));
  globalThis.setInterval = () => 0;
  globalThis.setTimeout = () => 0;
  registerHooks({ resolve: (spec, ctx, next) => next(spec.startsWith('/shared/') ? new URL(`../src${spec}`, import.meta.url).href : spec, ctx) });
  await import('../public/js/local/backend.js');
  const call = (p, method = 'GET', body = undefined) => globalThis.VEILLE_BACKEND.request(p, { method, body });
  await call('/api/meta');
  Object.assign(globalThis, { setInterval: realInterval, setTimeout: realTimeout });
  try {
    await scenario(call, (id) => {
      const d = JSON.parse(store.get('veille-cve:v1'));
      delete d.settings.soc_watch.seen[id];
      return call('/api/restore', 'POST', d);
    });
  } finally { globalThis.fetch = realFetch; }
});

test('envoi de bout en bout, mode serveur', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veille-soc-'));
  const dbPath = path.join(dir, 't.db');
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const port = 20000 + Math.floor(Math.random() * 20000);
  child = spawn(process.execPath, ['server.js'], { cwd: root, env: { ...process.env, PORT: String(port), DB_PATH: dbPath, AUTO_SYNC: '0' } });
  await new Promise((ok, ko) => { child.stdout.on('data', (d) => { if (String(d).includes(String(port))) ok(); }); child.on('exit', () => ko(new Error('serveur arrêté'))); });
  const call = async (p, method = 'GET', body = undefined) => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const out = await res.json();
    if (!res.ok) throw new Error(out.error);
    return out;
  };
  const { openDb, getSetting, setSetting } = await import('../src/db.js');
  await scenario(call, (id) => {
    const db = openDb(dbPath);
    const w = getSetting(db, 'soc_watch');
    delete w.seen[id];
    setSetting(db, 'soc_watch', w);
    db.close();
  });
});
