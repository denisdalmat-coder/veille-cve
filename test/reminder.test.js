// Rappel quotidien : retards et fins d'acceptation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cleanInfra } from '../src/shared/soc.js';
import { addDays } from '../src/shared/soc-follow.js';
import { cleanWatch, dropChannel, publicWatch, runReminder, saveWatch } from '../src/shared/soc-watch.js';
import { formatMessage, slackPayload, teamsPayload, webhookPayload } from '../src/shared/model.js';

const A = 'CVE-2026-100001';
const B = 'CVE-2026-100002';
const cve = (id, fixed) => ({
  id, published: '2026-12-01', text: 'A flaw.', cvss: 9.8, av: 'N', pr: 'N', ui: 'N', cwe: null, p: [['Nginx', 'nginx', []]], t: { nginx: [['1.0', fixed, 0]] },
  active: false, poc: false, ref: null, epss: 0.01, kev: { date: '2026-12-09', ransom: false, name: 'x' }, fr: null,
});
const flux = { generated_at: '2026-12-16T12:00:00.000Z', cves: [cve(A, '1.30.9'), cve(B, '1.31.5')] };
const accept = (until, at = '2026-12-01') => ({ reason: 'Isolée', by: 'RSSI', at, until, level: 'P1', exploited: true });
const infra = (follow) => cleanInfra({ techs: { nginx: { exp: 'external', crit: 4 } }, follow });

function rig(follow, outcome = 'sent') {
  const r = { watch: cleanWatch({ remind: true, channel_ids: [1] }), sent: [], outcome, follow };
  r.run = (day, hour = 9) => runReminder({
    flux, infra: infra(r.follow), load: () => r.watch, store: (w) => { r.watch = cleanWatch(JSON.parse(JSON.stringify(w))); }, hour: 8, now: new Date(`${day}T${String(hour).padStart(2, '0')}:00:00`),
    send: async (ids, events, kind) => { r.sent.push({ day, kind, events }); return ids.map((id) => ({ channel_id: id, channel: 'c', status: r.outcome, error: r.outcome === 'failed' ? 'HTTP 500' : undefined })); },
  });
  return r;
}
const brief = (r) => r.sent.map((s) => [s.day, ...s.events.map((e) => `${e.reminder.kind} ${e.cve_id}`)]);

test('un retard est rappelé une fois, puis une fois par semaine, jamais avant 8 h', async () => {
  const r = rig({ [A]: { owner: 'Web', due: '2026-12-16', ticket: 'SEC-1' } });
  await r.run('2026-12-16');
  assert.equal(r.sent.length, 0, "le jour de l'échéance n'est pas un retard");
  await r.run('2026-12-17', 7);
  assert.equal(r.sent.length, 0);
  for (let d = '2026-12-17'; d <= '2026-12-25'; d = addDays(d, 1)) { await r.run(d); await r.run(d, 15); }
  assert.deepEqual(brief(r), [['2026-12-17', `late ${A}`], ['2026-12-24', `late ${A}`]]);
  assert.deepEqual(r.sent[0].events[0].reasons, ['1 jour de retard', 'confiée à Web, échéance le 16 décembre 2026, ticket SEC-1']);

  // Échéance repoussée puis dépassée : nouveau rappel
  r.follow = { [A]: { owner: 'Web', due: '2026-12-26' } };
  await r.run('2026-12-26');
  await r.run('2026-12-27');
  assert.deepEqual(brief(r).at(-1), ['2026-12-27', `late ${A}`]);
});

test('risque accepté : prévenu avant la fin, puis à la fin ; une acceptation courte attend', async () => {
  const r = rig({ [A]: { accept: accept('2027-01-15') } });
  for (let d = '2027-01-05'; d <= '2027-01-17'; d = addDays(d, 1)) await r.run(d);
  assert.deepEqual(brief(r), [['2027-01-08', `ending ${A}`], ['2027-01-15', `ending ${A}`], ['2027-01-16', `ended ${A}`]]);
  assert.match(r.sent[1].events[0].reasons[0], /prend fin aujourd'hui\. Accepté par RSSI/);
  const short = rig({ [A]: { accept: accept('2026-12-20', '2026-12-16') } });
  for (const d of ['2026-12-16', '2026-12-17', '2026-12-18']) await short.run(d);
  assert.deepEqual(brief(short), [['2026-12-18', `ending ${A}`]]);
});

test('un seul message réunit tout ; échec retenté, désactivé muet', async () => {
  const follow = { [A]: { owner: 'Web', due: '2026-12-10' }, [B]: { accept: accept('2026-12-12') } };
  const r = rig(follow, 'failed');
  await r.run('2026-12-17');
  await r.run('2026-12-17', 10);
  assert.deepEqual([r.sent.length, r.watch.log.length, r.watch.log[0].kind, r.watch.reminded_on], [2, 1, 'reminder', '']);
  r.outcome = 'skipped'; // canal inactif : rien n'est parti, le rappel reste dû
  await r.run('2026-12-17', 10);
  await r.run('2026-12-17', 10);
  assert.deepEqual([r.watch.log.map((e) => e.status), r.watch.reminded_on], [['no_channel'], '']);
  r.sent.length = 2;
  r.outcome = 'sent';
  await r.run('2026-12-17', 11);
  await r.run('2026-12-17', 12);
  assert.equal(r.sent.length, 3);
  assert.deepEqual(r.sent[2].events.map((e) => e.reminder.kind).sort(), ['ended', 'late']);
  assert.deepEqual(r.watch.log.map((e) => e.status), ['sent']);

  const msg = formatMessage(r.sent[2].events, { kind: 'reminder', baseUrl: 'https://exemple.test/' });
  assert.equal(msg.subject, 'Rappel : 1 alerte en retard et 1 risque à réexaminer');
  assert.match(msg.text, /Rappel SOC — 7 jours de retard ; confiée à Web/);
  assert.equal(webhookPayload(r.sent[2].events, msg, 'reminder').type, 'cve.reminder');
  for (const p of [slackPayload, teamsPayload]) assert.match(JSON.stringify(p(r.sent[2].events, msg)), /7 jours de retard/);

  const off = rig(follow);
  off.watch = cleanWatch({ channel_ids: [1] });
  await off.run('2026-12-17');
  assert.equal(off.sent.length, 0);
});

test('réglages : canal obligatoire, mémoire interne non exposée', () => {
  assert.throws(() => saveWatch(cleanWatch(null), { remind: true, channel_ids: [] }, [{ id: 1 }]), /au moins un canal/);
  const w = saveWatch(cleanWatch({ reminded: { [`late:${A}:2026-12-10`]: '2026-12-11', '<b>': 'x' } }), { remind: true, channel_ids: [1] }, [{ id: 1 }]);
  assert.deepEqual([w.remind, w.enabled, Object.keys(w.reminded)], [true, false, [`late:${A}:2026-12-10`]]);
  assert.equal(dropChannel(w, 1).remind, false);
  assert.deepEqual(Object.keys(publicWatch(w)).filter((k) => /reminded|seen/.test(k)), []);
});
