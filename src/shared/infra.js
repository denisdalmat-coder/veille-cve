/**
 * Liste unique des équipements : l'inventaire. L'analyse SOC la lit, et son formulaire la modifie.
 * Module commun au serveur et au navigateur ; chaque mode fournit sa lecture et son écriture.
 *
 * Les logiciels de « Mon PC » (identifiants pc:…) restent à part : ils sont déjà comparés version par version.
 */
import { SOC_EXPO, TECH, TECHS } from './soc.js';
import { vendorKey } from './news.js';

const OWN = /^soc:([a-z0-9]+)(?:-\d+)?$/; // équipement ajouté depuis le catalogue
const EXPO_RANK = { external: 3, internal: 2, isolated: 1 };
const isPc = (a) => a.id.startsWith('pc:');
const short = (s, n) => String(s ?? '').replace(/[\u0000-\u001f<>]/g, ' ').trim().slice(0, n);
const plain = (s) => String(s ?? '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');

/** Éditeur et produit enregistrés pour une technologie du catalogue (noms proches de ceux de CISA KEV). */
const NAMES = {
  ubuntu2404: ['Canonical', 'Ubuntu 24.04 LTS'], ubuntu2204: ['Canonical', 'Ubuntu 22.04 LTS'], debian: ['Debian', 'Debian'], rhel: ['Red Hat', 'Enterprise Linux'],
  ad: ['Microsoft', 'Active Directory'], exchange: ['Microsoft', 'Exchange Server'], zimbra: ['Synacor', 'Zimbra Collaboration Suite'], iis: ['Microsoft', 'Internet Information Services'],
  nginx: ['F5', 'Nginx'], httpd: ['Apache', 'HTTP Server'], tomcat: ['Apache', 'Tomcat'], php: ['PHP', 'PHP'], wordpress: ['WordPress', 'WordPress'], sharepoint: ['Microsoft', 'SharePoint Server'],
  sap: ['SAP', 'NetWeaver'], gitlab: ['GitLab', 'GitLab'], jenkins: ['Jenkins', 'Jenkins'], atlassian: ['Atlassian', 'Confluence'], postgresql: ['PostgreSQL', 'PostgreSQL'],
  mssql: ['Microsoft', 'SQL Server'], oracledb: ['Oracle', 'Database Server'], mysql: ['Oracle', 'MySQL'], mongodb: ['MongoDB', 'MongoDB Server'], redis: ['Redis', 'Redis'],
  esxi: ['VMware', 'ESXi'], vcenter: ['VMware', 'vCenter Server'], hyperv: ['Microsoft', 'Hyper-V'], veeam: ['Veeam', 'Backup & Replication'], kubernetes: ['Kubernetes', 'Kubernetes'],
  synology: ['Synology', 'DiskStation Manager'], fortigate: ['Fortinet', 'FortiOS'], fortimanager: ['Fortinet', 'FortiManager'], fortiweb: ['Fortinet', 'FortiWeb'],
  panos: ['Palo Alto Networks', 'PAN-OS'], ciscofw: ['Cisco', 'Adaptive Security Appliance'], ciscoios: ['Cisco', 'IOS XE'], netscaler: ['Citrix', 'NetScaler'], bigip: ['F5', 'BIG-IP'],
  ivanti: ['Ivanti', 'Connect Secure'], sonicwall: ['SonicWall', 'SonicOS'], checkpoint: ['Check Point', 'Quantum Security Gateway'], stormshield: ['Stormshield', 'Network Security'],
  office: ['Microsoft', 'Office'], browser: ['Google', 'Chrome'],
};
const namesOf = (t) => NAMES[t.key] ?? ['Microsoft', t.label]; // versions de Windows

/** Technologies du catalogue présentes sur un équipement : un contrôleur de domaine en a deux. */
export function techKeys(a) {
  const own = OWN.exec(a.id ?? '')?.[1];
  if (own && Object.hasOwn(TECH, own)) return [own];
  const v = vendorKey(a.vendor);
  const p = String(a.product ?? '');
  const text = `${a.name} ${p} ${a.version ?? ''}`;
  return TECHS.filter((t) => {
    if (t.os === 'win') return v === 'microsoft' && text.includes(t.label);
    if (t.os === 'ubuntu') return /ubuntu/i.test(text) && text.includes(t.label.slice(7));
    if (t.key === 'debian') return /\bdebian\b/i.test(text);
    if (t.key === 'rhel') return /red ?hat|\brhel\b/i.test(`${a.vendor} ${text}`);
    if (t.key === 'ad') return /active directory|controleurs? de domaine|domain controller/.test(plain(text));
    return t.match(v, p, p);
  }).map((t) => t.key);
}
const productLabel = (a) => (plain(a.product).startsWith(plain(a.vendor)) ? a.product : `${a.vendor} ${a.product}`);

/** Équipements modifiables dans le formulaire. `fictional` : identifiants de la démonstration, jamais analysés. */
export function rowsOf(assets, fictional = new Set()) {
  return assets.filter((a) => !isPc(a) && !fictional.has(a.id)).map((a) => {
    const keys = techKeys(a);
    return { id: a.id, keys, name: a.name, vendor: a.vendor, product: a.product, label: keys.length ? keys.map((k) => TECH[k].label).join(', ') : productLabel(a), version: a.version ?? '', crit: Math.max(2, a.criticality), exp: a.exposure };
  });
}

/** Nouvelle ligne de formulaire pour une technologie du catalogue. */
export function rowFor(key) {
  const t = TECH[key];
  const [vendor, product] = namesOf(t);
  return { id: null, key, keys: [key], name: t.label, vendor, product, label: t.label, version: '', crit: t.crit ?? 3, exp: t.exp ?? 'internal' };
}

/** Infrastructure à analyser ; null si aucun équipement n'est déclaré. */
export function infraOf(rows, { controls, done, follow = {} }) {
  if (!rows.length) return null;
  const techs = {};
  const others = [];
  for (const r of rows) {
    const unit = { name: r.name, version: r.version, crit: r.crit, exp: r.exp };
    if (!r.keys.length) others.push({ ...unit, vendor: r.vendor, product: r.product, label: r.label });
    for (const k of r.keys) {
      const t = (techs[k] ??= { crit: 2, exp: 'isolated', version: '', units: [] });
      t.crit = Math.max(t.crit, r.crit);
      if (EXPO_RANK[r.exp] > EXPO_RANK[t.exp]) t.exp = r.exp;
      t.units.push(unit);
    }
  }
  return { techs, others, controls, done, follow };
}

/** Équipements à écrire et à supprimer. Ce que le formulaire ne montre pas (périmètre, CPE, responsable) est conservé. */
export function applyRows(assets, rows, removed = []) {
  const byId = new Map(assets.filter((a) => !isPc(a)).map((a) => [a.id, a]));
  const ids = new Set(assets.map((a) => a.id));
  const gone = [...new Set((Array.isArray(removed) ? removed : []).map(String))].filter((id) => byId.has(id));
  const save = [];
  for (const r of (Array.isArray(rows) ? rows : []).slice(0, 5000)) {
    const cur = byId.get(r?.id);
    if (cur && gone.includes(cur.id)) continue;
    const key = Object.hasOwn(TECH, r?.key ?? '') ? r.key : null;
    const def = key ? rowFor(key) : { name: '', vendor: short(r?.vendor, 80), product: short(r?.product, 120), crit: 3, exp: 'internal' };
    const crit = [2, 3, 4].includes(Number(r?.crit)) ? Number(r.crit) : null;
    const exp = Object.hasOwn(SOC_EXPO, r?.exp ?? '') ? r.exp : null;
    const version = short(r?.version, 60) || null;
    if (cur) {
      const next = {
        ...cur, name: short(r.name, 120) || cur.name, version, exposure: exp ?? cur.exposure,
        criticality: !crit || crit === Math.max(2, cur.criticality) ? cur.criticality : crit, // « faible » s'affiche « standard » : ne pas l'écraser
      };
      if (['name', 'version', 'exposure', 'criticality'].some((k) => (next[k] ?? null) !== (cur[k] ?? null))) save.push(next);
      continue;
    }
    if (!def.vendor || !def.product) continue;
    const base = key ? `soc:${key}` : `soc:autre-${plain(`${def.vendor}-${def.product}`).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60)}`;
    let id = base;
    for (let n = 2; ids.has(id); n++) id = `${base}-${n}`;
    ids.add(id);
    save.push({
      id, name: short(r.name, 120) || def.name || productLabel(def), vendor: def.vendor, product: def.product, version, cpe: null,
      perimeter: key ? TECH[key].group : 'Autres équipements', exposure: exp ?? def.exp, criticality: crit ?? def.crit, owner: null,
    });
  }
  return { save, removed: gone };
}

/** Ancienne description SOC (jusqu'à la version 1.5) : ce que l'inventaire ne connaît pas encore y est ajouté. */
export function legacyRows(infra, rows) {
  const known = new Set(rows.flatMap((r) => r.keys));
  const same = (o) => rows.some((r) => plain(r.vendor) === plain(o.vendor) && plain(r.product) === plain(o.product));
  return [
    ...Object.entries(infra.techs).filter(([k]) => !known.has(k)).map(([k, a]) => ({ ...rowFor(k), ...a })),
    ...infra.others.filter((o) => !same(o)).map((o) => ({ ...o, name: '' })),
  ];
}
