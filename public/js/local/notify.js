/**
 * Canaux de notification en mode autonome (navigateur, sans serveur).
 *
 * Limites inhérentes au navigateur, signalées dans le résultat de chaque envoi :
 *  - Slack / Teams / webhook : si le service ne renvoie pas les en-têtes CORS, l'envoi est fait en mode
 *    « no-cors » (le message part, mais le navigateur ne peut pas lire l'accusé de réception ; la signature
 *    HMAC, qui passe par un en-tête, ne peut alors pas être jointe).
 *  - E-mail : aucun envoi SMTP possible depuis une page web ; un brouillon est ouvert dans la messagerie
 *    (mailto:) lors d'une action manuelle (test, digest).
 */
import {
  eventLine, formatMessage, slackPayload, teamsPayload, webhookPayload,
} from '/shared/model.js';

const baseUrl = () => (location.protocol === 'file:' ? '' : `${location.origin}${location.pathname}`);

async function hmacHex(secret, body) {
  if (!globalThis.crypto?.subtle) return null;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** POST JSON ; repli « no-cors » si le destinataire n'autorise pas les appels depuis une page web. */
async function post(url, body, headers = {}) {
  const u = new URL(url);
  if (!['https:', 'http:'].includes(u.protocol)) throw new Error('URL invalide (http/https uniquement)');
  try {
    const res = await fetch(u, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body, signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status} ${(await res.text()).slice(0, 200)}`), { http: true });
    return null;
  } catch (err) {
    if (err.http || err.name === 'TimeoutError') throw err;
    // Erreur réseau ou CORS : envoi « opaque » en text/plain (requête simple, sans en-tête personnalisé)
    await fetch(u, { method: 'POST', mode: 'no-cors', headers: { 'content-type': 'text/plain;charset=UTF-8' }, body, signal: AbortSignal.timeout(20000) });
    return 'envoyé sans accusé de réception (le service ne répond pas aux pages web : CORS)';
  }
}

function desktopNotify(title, body) {
  try {
    if (globalThis.Notification?.permission === 'granted') new Notification(title, { body: body.slice(0, 240), tag: 'veille-cve' });
  } catch { /* notifications indisponibles (file://, navigateur) */ }
}

const SENDERS = {
  async log(channel, events, msg, kind, opts) {
    console.info(`[alerte:${channel.name}] ${msg.subject}\n${events.map(eventLine).join('\n')}`);
    if (opts.desktop) desktopNotify(msg.subject, events.map((e) => `${e.cve_id} · ${e.title}`).join('\n'));
    return null;
  },

  async webhook(channel, events, msg, kind) {
    const body = JSON.stringify(webhookPayload(events, msg, kind));
    const headers = {};
    if (channel.config.secret) {
      const sig = await hmacHex(channel.config.secret, body);
      if (sig) headers['x-veille-signature'] = `sha256=${sig}`;
    }
    const note = await post(channel.config.url, body, headers);
    return note && channel.config.secret ? `${note} ; signature HMAC non transmise` : note;
  },

  async slack(channel, events, msg) {
    return post(channel.config.url, JSON.stringify(slackPayload(events, msg)));
  },

  async teams(channel, events, msg) {
    return post(channel.config.url, JSON.stringify(teamsPayload(events, msg)));
  },

  async email(channel, events, msg, kind, opts) {
    if (!opts.interactive) {
      throw Object.assign(new Error('envoi automatique impossible depuis le navigateur : utilisez « Envoyer le digest »'), { skip: true });
    }
    const body = msg.text.length > 1800 ? `${msg.text.slice(0, 1800)}\n…\n(liste tronquée : voir l'application)` : msg.text;
    const a = document.createElement('a');
    a.href = `mailto:${encodeURIComponent(channel.config.to).replace(/%2C/gi, ',').replace(/%40/g, '@')}?subject=${encodeURIComponent(msg.subject)}&body=${encodeURIComponent(body)}`;
    a.click();
    return 'brouillon ouvert dans la messagerie (envoi à confirmer)';
  },
};

/**
 * Envoie un lot d'événements sur un canal ; renvoie { channel_id, channel, type, status, error?, note? }.
 * @param opts.interactive action déclenchée par un clic (autorise l'ouverture de la messagerie)
 * @param opts.desktop     afficher une notification du bureau pour le canal « journal »
 */
export async function deliver(channel, events, kind = 'realtime', opts = {}) {
  const result = { channel_id: channel.id, channel: channel.name, type: channel.type };
  try {
    if (!channel.enabled) return { ...result, status: 'skipped', error: 'canal désactivé' };
    const sender = SENDERS[channel.type];
    if (!sender) throw new Error(`Type de canal inconnu : ${channel.type}`);
    const note = await sender(channel, events, formatMessage(events, { kind, baseUrl: baseUrl() }), kind, opts);
    return { ...result, status: 'sent', ...(note ? { note } : {}) };
  } catch (err) {
    return { ...result, status: err.skip ? 'skipped' : 'failed', error: String(err.message ?? err).slice(0, 300) };
  }
}
