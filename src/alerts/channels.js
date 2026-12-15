import crypto from 'node:crypto';
import { config } from '../config.js';
import { sendMail } from './smtp.js';
import {
  eventLine, formatMessage as formatShared, slackPayload, teamsPayload, webhookPayload,
} from '../shared/model.js';

/**
 * Canaux de notification (serveur). Chaque canal reçoit une liste d'événements (1 en temps réel,
 * N pour un digest ou un lot) et produit un message adapté au format cible.
 *
 *  log     : journal serveur (démo / tests) — toujours disponible
 *  webhook : POST JSON générique, signature HMAC-SHA256 optionnelle (en-tête X-Veille-Signature)
 *  slack   : webhook entrant Slack (Block Kit)
 *  teams   : webhook « Workflows » Microsoft Teams (Adaptive Card)
 *  email   : SMTP (paramètres serveur via variables d'environnement, destinataires par canal)
 */
export { CHANNEL_TYPES } from '../shared/model.js';

export const formatMessage = (events, { kind = 'realtime' } = {}) => formatShared(events, { kind, baseUrl: `${config.publicUrl}/` });

async function post(url, body, headers = {}) {
  const u = new URL(url);
  if (!['https:', 'http:'].includes(u.protocol)) throw new Error('URL de webhook invalide (http/https uniquement)');
  const res = await fetch(u, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': config.userAgent, ...headers },
    body,
    signal: AbortSignal.timeout(config.httpTimeoutMs),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${(await res.text()).slice(0, 200)}`);
}

const SENDERS = {
  async log(channel, events, msg) {
    console.log(`[alerte:${channel.name}] ${msg.subject}\n${events.map(eventLine).join('\n')}`);
  },

  async webhook(channel, events, msg, kind) {
    const body = JSON.stringify(webhookPayload(events, msg, kind));
    const headers = {};
    if (channel.config.secret) {
      headers['x-veille-signature'] = `sha256=${crypto.createHmac('sha256', channel.config.secret).update(body).digest('hex')}`;
    }
    await post(channel.config.url, body, headers);
  },

  async slack(channel, events, msg) {
    await post(channel.config.url, JSON.stringify(slackPayload(events, msg)));
  },

  async teams(channel, events, msg) {
    await post(channel.config.url, JSON.stringify(teamsPayload(events, msg)));
  },

  async email(channel, events, msg) {
    await sendMail({ ...config.smtp, to: channel.config.to, subject: msg.subject, text: msg.text, html: msg.html });
  },
};

/** Envoie un lot d'événements sur un canal ; renvoie { channel_id, status, error }. */
export async function deliver(channel, events, kind = 'realtime') {
  const result = { channel_id: channel.id, channel: channel.name, type: channel.type };
  try {
    if (!channel.enabled) return { ...result, status: 'skipped', error: 'canal désactivé' };
    const sender = SENDERS[channel.type];
    if (!sender) throw new Error(`Type de canal inconnu : ${channel.type}`);
    await sender(channel, events, formatMessage(events, { kind }), kind);
    return { ...result, status: 'sent' };
  } catch (err) {
    return { ...result, status: 'failed', error: String(err.message ?? err).slice(0, 300) };
  }
}
