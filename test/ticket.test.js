// Ticket créé à partir d'une alerte SOC.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { infraOf, rowFor } from '../src/shared/infra.js';
import { analyze } from '../src/shared/soc.js';
import { saveFollow } from '../src/shared/soc-follow.js';
import { cleanTool, createUrl, readRef, saveTool, ticketText, ticketTitle, ticketUrl } from '../src/shared/soc-ticket.js';

const flux = JSON.parse(fs.readFileSync(new URL('../data/flux-soc.json', import.meta.url), 'utf8'));
const run = (follow = {}) => analyze(flux, infraOf([{ ...rowFor('nginx'), name: 'SRV-ESSAI' }], { controls: {}, done: {}, follow }), '2026-12-16');
const glpi = { tool: 'glpi', url: 'https://glpi.exemple.fr', fill: true };
const jira = { tool: 'jira', url: 'https://exemple.atlassian.net', fill: true };
const snow = { tool: 'servicenow', url: 'https://exemple.service-now.com', fill: true };

test('adresse de l\'outil : page collée réduite à la base, valeurs douteuses refusées', () => {
  const url = (tool, u) => saveTool({ tool, url: u }).url;
  assert.equal(url('glpi', ' https://exemple.fr/glpi/front/central.php?x=1 '), 'https://exemple.fr/glpi');
  assert.equal(url('glpi', 'http://glpi.local/'), 'http://glpi.local');
  assert.equal(url('jira', 'https://exemple.atlassian.net/jira/software/projects/SEC/boards/1'), jira.url);
  assert.equal(url('jira', 'https://exemple.fr/jira/browse/SEC-1'), 'https://exemple.fr/jira');
  assert.equal(url('servicenow', 'https://exemple.service-now.com/now/nav/ui/home'), snow.url);
  assert.deepEqual(saveTool({ tool: 'other', url: '' }), { tool: 'other', url: '', fill: true });
  for (const bad of ['', 'glpi.exemple.fr', 'javascript:alert(1)', 'https://moi:secret@glpi.fr']) assert.throws(() => saveTool({ tool: 'glpi', url: bad }), /adresse complète/, bad);
  assert.throws(() => saveTool({ tool: 'other', url: 'javascript:alert(1)' }), /adresse complète/);
  assert.throws(() => saveTool({ tool: 'constructor' }), /outil/);
  for (const bad of [null, 'x', { tool: 'glpi' }, { tool: 'toString', url: 'https://a.fr' }]) assert.equal(cleanTool(bad), null);
});

test('formulaire rempli selon l\'outil', () => {
  const title = '[P1] CVE-2026-1 : A & B ^ C';
  const text = 'Ligne <1> & 2\nLigne ^ deux = trois';
  let q = new URL(createUrl(glpi, title, text)).searchParams;
  assert.deepEqual([q.get('name'), q.get('content')], [title, 'Ligne &lt;1&gt; &amp; 2<br>Ligne ^ deux = trois']);
  assert.equal(new URL(createUrl({ ...glpi, fill: false }, title, text)).searchParams.has('content'), false);

  const inner = new URL(createUrl(snow, title, text)).searchParams.get('uri');
  assert.ok(inner.startsWith('incident.do?sys_id=-1&sysparm_query='));
  q = new URL(`https://x.fr/${inner}`).searchParams.get('sysparm_query');
  assert.equal(q, 'short_description=[P1] CVE-2026-1 : A & B   C^description=Ligne <1> & 2\nLigne   deux = trois', 'un ^ du texte ne crée pas de champ');
  assert.equal(createUrl(jira, title, text), jira.url, 'Jira : rien dans l\'adresse');
  assert.equal(createUrl({ tool: 'other', url: '' }, title, text), '');
  for (const t of [glpi, snow]) assert.ok(createUrl(t, title, 'é '.repeat(5000)).length < 20000);
});

test('texte du ticket et numéro noté sur l\'alerte', () => {
  const r = run();
  const [a] = r.alerts;
  const text = ticketText(a);
  assert.ok(ticketTitle(a).startsWith(`[${a.priority}] ${a.id}`));
  for (const part of ['SRV-ESSAI', a.action, a.spl, `nvd.nist.gov/vuln/detail/${a.id}`]) assert.ok(text.includes(part), part);
  assert.doesNotMatch(text, /undefined|null|false|\n\n\n/);

  const follow = saveFollow({}, r, { id: a.id, action: 'ticket', ref: 'SEC-12' }, '2026-12-16');
  const next = run(follow).alerts.find((x) => x.id === a.id);
  assert.equal(next.follow.ticket, 'SEC-12');
  const assigned = saveFollow(follow, run(follow), { id: a.id, action: 'assign', owner: 'Web', due: '' }, '2026-12-16');
  assert.equal(assigned[a.id].ticket, 'SEC-12', 'attribuer ne perd pas le ticket');
  assert.deepEqual(saveFollow(follow, run(follow), { id: a.id, action: 'ticket', ref: '' }, '2026-12-16'), {});
});

test('numéro lu dans une adresse collée, lien vers le ticket', () => {
  assert.equal(readRef(glpi, 'https://glpi.exemple.fr/front/ticket.form.php?id=42'), '42');
  assert.equal(readRef(glpi, '#42'), '42');
  assert.equal(readRef(jira, 'https://exemple.atlassian.net/browse/SEC-123?focused=1'), 'SEC-123');
  assert.equal(readRef(snow, ticketUrl(snow, 'INC0012345')), 'INC0012345');
  assert.equal(readRef(jira, 'https://ailleurs.fr/browse/SEC-1'), 'https://ailleurs.fr/browse/SEC-1', 'autre site : adresse gardée entière');
  assert.equal(ticketUrl(glpi, '42'), 'https://glpi.exemple.fr/front/ticket.form.php?id=42');
  assert.equal(ticketUrl(jira, 'SEC-123'), 'https://exemple.atlassian.net/browse/SEC-123');
  assert.equal(ticketUrl({ tool: 'other', url: 'https://t.fr' }, '12'), '');
  for (const bad of ['javascript:alert(1)', '', 'a b', '../x']) for (const t of [glpi, jira, snow, null]) assert.equal(ticketUrl(t, bad), '');
});
