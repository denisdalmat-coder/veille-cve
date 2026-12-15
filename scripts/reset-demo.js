// Réinitialise la base avec le jeu de démonstration (dates recalculées par rapport à aujourd'hui).
// Usage : npm run seed            (arrêter le serveur avant)
import fs from 'node:fs';
import { config } from '../src/config.js';
import { openDb } from '../src/db.js';
import { seedDemo } from '../src/seed.js';

for (const suffix of ['', '-wal', '-shm']) fs.rmSync(config.dbPath + suffix, { force: true });
const db = openDb(config.dbPath);
const r = await seedDemo(db);
db.close();
console.log(`Base réinitialisée (${config.dbPath}) : ${r.cves} CVE, ${r.assets} actifs, ${r.rules} règles, ${r.channels} canaux.`);
