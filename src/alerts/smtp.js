import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';

/**
 * Client SMTP minimal (sans dépendance) : TLS implicite (465) ou STARTTLS, AUTH LOGIN,
 * message multipart texte + HTML encodé en base64. Suffisant pour un relais interne,
 * Mailpit/MailHog en développement, ou un relais Microsoft 365 / Gmail authentifié.
 */
class SmtpConnection {
  constructor(socket, timeoutMs) {
    this.timeoutMs = timeoutMs;
    this.attach(socket);
  }

  attach(socket) {
    if (this.socket) { // passage en TLS (STARTTLS) : l'ancien socket brut ne doit plus rien piloter
      this.socket.removeAllListeners('data');
      this.socket.removeAllListeners('error');
      this.socket.setTimeout(0);
    }
    this.socket = socket;
    this.buf = '';
    socket.setEncoding('utf8');
    socket.setTimeout(this.timeoutMs, () => this.fail(new Error('SMTP : délai dépassé')));
    socket.on('data', (d) => { this.buf += d; this.check(); });
    socket.on('error', (e) => this.fail(e));
  }

  fail(err) {
    const p = this.pending;
    this.pending = null;
    p?.reject(err);
    this.socket.destroy();
  }

  check() {
    if (!this.pending) return;
    const lines = this.buf.split('\r\n');
    for (let i = 0; i < lines.length - 1; i++) {
      if (/^\d{3}(?: |$)/.test(lines[i])) {
        const reply = lines.slice(0, i + 1);
        this.buf = lines.slice(i + 1).join('\r\n');
        const p = this.pending;
        this.pending = null;
        p.resolve({ code: Number(reply[i].slice(0, 3)), lines: reply });
        return;
      }
    }
  }

  read() {
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject };
      this.check();
    });
  }

  async cmd(line, expect, label = line.split(' ')[0]) {
    this.socket.write(`${line}\r\n`);
    const r = await this.read();
    if (!expect.includes(r.code)) throw new Error(`SMTP ${label} refusé : ${r.lines.join(' | ')}`);
    return r;
  }
}

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n');
const encodeHeader = (s) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`);
const addr = (s) => String(s).replace(/[\r\n<>]/g, '').trim();

function connect({ host, port, secure, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ host, port, servername: host }, () => resolve(socket))
      : net.connect({ host, port }, () => resolve(socket));
    socket.once('error', reject);
  });
}

export async function sendMail({ host, port = 587, secure = false, user, pass, from, to, subject, text, html, timeoutMs = 20000, allowInsecureAuth = false }) {
  if (!host) throw new Error('SMTP_HOST non configuré');
  const recipients = (Array.isArray(to) ? to : String(to).split(',')).map(addr).filter(Boolean);
  if (!recipients.length) throw new Error('Aucun destinataire');

  const conn = new SmtpConnection(await connect({ host, port, secure, timeoutMs }), timeoutMs);
  try {
    let r = await conn.read();
    if (r.code !== 220) throw new Error(`SMTP accueil inattendu : ${r.lines.join(' | ')}`);
    r = await conn.cmd('EHLO veille-cve.local', [250]);
    let isTls = secure;
    if (!secure && r.lines.some((l) => /STARTTLS/i.test(l))) {
      await conn.cmd('STARTTLS', [220]);
      const upgraded = await new Promise((resolve, reject) => {
        const s = tls.connect({ socket: conn.socket, servername: host }, () => resolve(s));
        s.once('error', reject);
      });
      conn.attach(upgraded);
      isTls = true;
      await conn.cmd('EHLO veille-cve.local', [250]);
    }
    if (user) {
      if (!isTls && !allowInsecureAuth) throw new Error('Authentification SMTP refusée sans TLS');
      await conn.cmd('AUTH LOGIN', [334]);
      await conn.cmd(Buffer.from(user).toString('base64'), [334], 'AUTH(user)');
      await conn.cmd(Buffer.from(pass ?? '').toString('base64'), [235], 'AUTH(pass)');
    }
    await conn.cmd(`MAIL FROM:<${addr(from)}>`, [250]);
    for (const rcpt of recipients) await conn.cmd(`RCPT TO:<${rcpt}>`, [250, 251]);
    await conn.cmd('DATA', [354]);

    const boundary = `b_${crypto.randomBytes(8).toString('hex')}`;
    const msg = [
      `From: ${addr(from)}`,
      `To: ${recipients.join(', ')}`,
      `Subject: ${encodeHeader(subject.replace(/[\r\n]/g, ' '))}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${crypto.randomUUID()}@veille-cve.local>`,
      'MIME-Version: 1.0',
      `Content-Type: multipart/alternative; boundary="${boundary}"`,
      '',
      `--${boundary}`,
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      b64(text),
      `--${boundary}`,
      'Content-Type: text/html; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      b64(html),
      `--${boundary}--`,
      '',
    ].join('\r\n');
    await conn.cmd(`${msg}\r\n.`, [250], 'DATA(contenu)');
    await conn.cmd('QUIT', [221]).catch(() => {});
  } finally {
    conn.socket.end();
  }
}
