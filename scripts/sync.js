// Synchronisation manuelle des sources (à planifier via cron / Planificateur de tâches si besoin).
// Usage : npm run sync                -> KEV + NVD + EPSS
//         npm run sync -- kev epss    -> sources choisies
import { config } from '../src/config.js';
import { openDb } from '../src/db.js';
import { runSync } from '../src/ingest/sync.js';
import { isEmpty, seedDemo } from '../src/seed.js';

const sources = process.argv.slice(2).filter((s) => ['kev', 'nvd', 'epss'].includes(s));
const db = openDb(config.dbPath);
if (isEmpty(db)) await seedDemo(db, { quiet: true });
const { results } = await runSync(db, sources.length ? sources : undefined);
db.close();
process.exitCode = results.some((r) => r.status === 'error') ? 1 : 0;
