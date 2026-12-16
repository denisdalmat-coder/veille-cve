/**
 * Ticket créé à partir d'une alerte SOC. L'application n'a ni compte ni clé d'accès dans l'outil :
 * elle ouvre son formulaire, rempli quand il le permet, et la personne valide elle-même.
 *
 *   GLPI 10 et plus : ticket.form.php lit `name` et `content` (interface technicien seulement)
 *   ServiceNow      : incident.do?sys_id=-1&sysparm_query=champ=valeur^champ=valeur (documenté par l'éditeur)
 *   Jira            : les liens de création remplis sont désactivés depuis la version 9, le texte est à coller
 */
import { HttpError } from './model.js';
import { assetLine } from './soc.js';
import { followText } from './soc-follow.js';

export const TICKET_TOOLS = {
  glpi: { label: 'GLPI', fills: true, example: 'https://glpi.exemple.fr', ref: '1234' },
  jira: { label: 'Jira', fills: false, example: 'https://exemple.atlassian.net', ref: 'SEC-123' },
  servicenow: { label: 'ServiceNow', fills: true, example: 'https://exemple.service-now.com', ref: 'INC0012345' },
  other: { label: 'Autre outil', fills: false, example: 'https://tickets.exemple.fr', ref: '1234' },
};
const MAX_TEXT = 1500; // au-delà, l'adresse risque d'être refusée par le serveur

/** Adresse de base : ce qui suit (page ouverte, recherche) est retiré pour les outils connus. Vide si elle est inutilisable. */
function baseUrl(tool, raw) {
  let u;
  try { u = new URL(String(raw ?? '').trim()); } catch { return ''; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password) return '';
  if (tool === 'servicenow') return u.origin;
  let path = u.pathname;
  if (tool === 'glpi') path = path.replace(/\/(front\/.*|index\.php|Helpdesk|ServiceCatalog)$/i, '');
  if (tool === 'jira') path = path.replace(/\/(browse|secure|projects|issues|jira\/(software|core|servicedesk|your-work|for-you|dashboards|projects|people))(\/.*)?$/, '');
  return (u.origin + path).replace(/\/+$/, '').slice(0, 300);
}

/** Réglage enregistré ; null s'il est absent ou illisible (sauvegarde importée, par exemple). */
export function cleanTool(raw) {
  if (!raw || typeof raw !== 'object' || !Object.hasOwn(TICKET_TOOLS, raw.tool)) return null;
  const url = baseUrl(raw.tool, raw.url);
  return url || raw.tool === 'other' ? { tool: raw.tool, url, fill: raw.fill !== false } : null;
}
export function saveTool(body) {
  if (!Object.hasOwn(TICKET_TOOLS, body?.tool ?? '')) throw new HttpError(400, 'Choisissez un outil.');
  const tool = cleanTool(body);
  if (!tool || (String(body.url ?? '').trim() && !tool.url)) throw new HttpError(400, `Indiquez l'adresse complète, par exemple ${TICKET_TOOLS[body.tool].example}`);
  return tool;
}

export const ticketTitle = (a) => `[${a.priority}] ${a.id} : ${a.title}`.slice(0, 160);

/** Description en texte simple : aucun outil n'affiche le même balisage. */
export function ticketText(a) {
  const follow = followText({ ...a.follow, ticket: '' });
  return [
    `Priorité : ${a.priority}, score ${a.score.total} sur 100`,
    `Équipements : ${assetLine(a)}`,
    follow ? `Suivi : ${follow}` : null,
    '', `Menace : ${a.analysis}`,
    '', `Action : ${a.action}`,
    a.also.length > 0 && `\nRéglées par le même correctif : ${a.also.map((x) => x.id).join(', ')}`,
    '', `Chasse : ${a.hunt}`, a.spl,
    '', `Fiche : https://nvd.nist.gov/vuln/detail/${a.id}`,
    a.fr?.url && `CERT-FR : ${a.fr.url}`,
  ].filter((x) => x === '' || x).join('\n');
}

const cut = (s) => (s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT).replace(/\s+\S*$/, '')}…` : s);
const html = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\n/g, '<br>');

/** Adresse à ouvrir pour créer le ticket ; vide si l'outil n'a pas d'adresse. */
export function createUrl(tool, title, text) {
  if (!tool?.url) return '';
  if (tool.tool === 'glpi') {
    const q = new URLSearchParams({ name: title, ...(tool.fill ? { content: html(cut(text)) } : {}) });
    return `${tool.url}/front/ticket.form.php?${q}`;
  }
  if (tool.tool === 'servicenow') {
    const value = (s) => encodeURIComponent(s.replace(/\^/g, ' ')); // ^ sépare les champs
    const query = `short_description=${value(title)}${tool.fill ? `^description=${value(cut(text))}` : ''}`;
    return `${tool.url}/nav_to.do?uri=${encodeURIComponent(`incident.do?sys_id=-1&sysparm_query=${query}`)}`;
  }
  return tool.url;
}

/** Numéro tiré d'une adresse collée, ou saisie telle quelle. */
export function readRef(tool, raw) {
  const s = String(raw ?? '').trim();
  if (!/^https?:/i.test(s)) return tool?.tool === 'glpi' ? s.replace(/^#\s*/, '') : s;
  if (!tool?.url || !s.startsWith(tool.url)) return s;
  const found = { glpi: /ticket\.form\.php\?(?:.*&)?id=(\d+)/, jira: /\/browse\/([A-Z][A-Z0-9_]*-\d+)/i, servicenow: /number(?:=|%3D|%253D)([A-Z]+\d+)/i }[tool.tool]?.exec(s);
  return found ? found[1] : s;
}

/** Lien vers le ticket ; vide si le numéro ne permet pas de le construire. */
export function ticketUrl(tool, ref) {
  if (/^https?:\/\/[^\s"']+$/i.test(ref ?? '')) return ref;
  if (!tool?.url || !ref) return '';
  if (tool.tool === 'glpi' && /^\d+$/.test(ref)) return `${tool.url}/front/ticket.form.php?id=${ref}`;
  if (tool.tool === 'jira' && /^[A-Z][A-Z0-9_]*-\d+$/i.test(ref)) return `${tool.url}/browse/${ref}`;
  if (tool.tool === 'servicenow' && /^[A-Z]+\d+$/i.test(ref)) return `${tool.url}/nav_to.do?uri=${encodeURIComponent(`incident.do?sysparm_query=number=${ref}`)}`;
  return '';
}
