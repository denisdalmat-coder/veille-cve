import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const env = process.env;
const int = (v, d) => (v === undefined || v === '' ? d : Number.parseInt(v, 10));

export const config = {
  host: env.HOST || '127.0.0.1', // écoute locale par défaut : pas d'exposition réseau sans authentification
  port: int(env.PORT, 8080),
  dbPath: env.DB_PATH || path.join(ROOT, 'data', 'veille.db'),
  publicUrl: env.PUBLIC_URL || `http://localhost:${int(env.PORT, 8080)}`,

  // Ingestion
  autoSync: env.AUTO_SYNC !== '0',
  syncIntervalMin: int(env.SYNC_INTERVAL_MIN, 120),
  nvdApiKey: env.NVD_API_KEY || '',
  nvdLookbackDays: int(env.NVD_LOOKBACK_DAYS, 7),
  httpTimeoutMs: int(env.HTTP_TIMEOUT_MS, 30000),
  userAgent: env.HTTP_USER_AGENT || 'veille-cve-meteo/1.0',

  // Alertes
  digestHour: int(env.DIGEST_HOUR, 8), // heure locale d'envoi du digest quotidien
  smtp: {
    host: env.SMTP_HOST || '',
    port: int(env.SMTP_PORT, 587),
    secure: env.SMTP_SECURE === '1', // TLS implicite (465) ; sinon STARTTLS si proposé
    user: env.SMTP_USER || '',
    pass: env.SMTP_PASS || '', // secret jamais stocké en base
    from: env.SMTP_FROM || 'veille-cve@localhost',
  },
};
