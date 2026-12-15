import { config } from '../config.js';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** GET JSON avec délai d'expiration, User-Agent générique et reprise sur 429/5xx (backoff exponentiel). */
export async function fetchJson(url, { headers = {}, retries = 3 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { accept: 'application/json', 'user-agent': config.userAgent, ...headers },
        signal: AbortSignal.timeout(config.httpTimeoutMs),
      });
      if (res.ok) return await res.json();
      lastErr = new Error(`HTTP ${res.status} sur ${new URL(url).host}`);
      if (res.status !== 429 && res.status < 500) throw lastErr;
    } catch (err) {
      lastErr = err;
      if (/HTTP 4(?!29)/.test(err.message)) throw err;
    }
    if (attempt < retries) await sleep(2000 * 2 ** attempt);
  }
  throw lastErr;
}
