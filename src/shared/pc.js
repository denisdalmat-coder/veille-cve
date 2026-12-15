/**
 * Analyse du PC (module pur) : reconnaissance des logiciels relevés par pc/agent.ps1,
 * indicateurs de protection et score. Aucune donnée n'est envoyée d'ici.
 */
import { assetMatchesCpe, compareVersions, criterionMatches, isUnbounded, parseCpe } from './matcher.js';

export const PC_PERIMETER = 'Ce PC';

/* ------------------------------------------------------------------ */
/* Logiciel installé → identifiant NVD (CPE)                            */
/* ------------------------------------------------------------------ */

/**
 * [motif sur le nom affiché par Windows, éditeur CPE, produit CPE, nom court, options]
 * Le premier motif qui convient l'emporte. Options :
 *   fromName   : lire la version dans le nom (DisplayVersion inexploitable)
 *   sw         : édition CPE (Firefox ESR)
 *   untracked  : produit reconnu, mais dont NVD ne publie pas de versions comparables
 */
const OFFICE = "se met à jour par son propre canal ; NVD ne publie pas de numéros de version comparables. Vérifiez dans Word : Fichier, Compte, Options de mise à jour.";
const PRODUCTS = [
  [/^Google Chrome$/i, 'google', 'chrome', 'Google Chrome'],
  [/^Microsoft Edge$/i, 'microsoft', 'edge_chromium', 'Microsoft Edge'],
  [/^Mozilla Firefox .*ESR/i, 'mozilla', 'firefox', 'Firefox ESR', { sw: 'esr' }],
  [/^Mozilla Firefox/i, 'mozilla', 'firefox', 'Firefox', { sw: '-' }],
  [/^Mozilla Thunderbird/i, 'mozilla', 'thunderbird', 'Thunderbird'],
  [/^Opera Stable/i, 'opera', 'opera_browser', 'Opera'],
  [/^7-Zip /i, '7-zip', '7-zip', '7-Zip'],
  [/^WinRAR /i, 'rarlab', 'winrar', 'WinRAR'],
  [/^Adobe Acrobat Reader/i, 'adobe', 'acrobat_reader_dc', 'Adobe Acrobat Reader'],
  [/^Adobe Acrobat/i, 'adobe', 'acrobat_dc', 'Adobe Acrobat'],
  [/^Foxit PDF Editor/i, 'foxit', 'pdf_editor', 'Foxit PDF Editor'],
  [/^Foxit (PDF )?Reader/i, 'foxit', 'pdf_reader', 'Foxit PDF Reader'],
  [/^SumatraPDF/i, 'sumatrapdfreader', 'sumatrapdf', 'SumatraPDF'],
  [/^Java\S* (\d+) Update (\d+)/i, 'oracle', 'jre', 'Java', { java: true, sw: '-' }],
  [/^Python \d+\.\d+\.\d+ ?(\(|$)/i, 'python', 'python', 'Python', { fromName: true }],
  [/^Node\.js/i, 'nodejs', 'node.js', 'Node.js'],
  [/^Git( version [\d.]+)?$/i, 'git-scm', 'git', 'Git'],
  [/^(Microsoft )?Visual Studio Code/i, 'microsoft', 'visual_studio_code', 'Visual Studio Code'],
  [/^Microsoft (Windows Desktop Runtime|\.NET Runtime|ASP\.NET Core) ?-? ?\d+\.\d+\.\d+/i, 'microsoft', '.net', '.NET', { fromName: true }],
  [/^PowerShell 7/i, 'microsoft', 'powershell', 'PowerShell'],
  [/^Docker Desktop/i, 'docker', 'desktop', 'Docker Desktop'],
  [/^IntelliJ IDEA/i, 'jetbrains', 'intellij_idea', 'IntelliJ IDEA'],
  [/^Zoom( Workplace|$)/i, 'zoom', 'workplace_desktop', 'Zoom Workplace'],
  [/^FortiClient/i, 'fortinet', 'forticlient', 'FortiClient'],
  [/^GlobalProtect/i, 'paloaltonetworks', 'globalprotect', 'GlobalProtect'],
  [/^Cisco Secure Client/i, 'cisco', 'secure_client', 'Cisco Secure Client'],
  [/^Citrix Workspace/i, 'citrix', 'workspace', 'Citrix Workspace'],
  [/^OpenVPN Connect/i, 'openvpn', 'connect', 'OpenVPN Connect'],
  [/^OpenVPN \d/i, 'openvpn', 'openvpn', 'OpenVPN', { fromName: true }],
  [/^AnyDesk/i, 'anydesk', 'anydesk', 'AnyDesk'],
  [/^TeamViewer/i, 'teamviewer', 'teamviewer', 'TeamViewer'],
  [/^TightVNC/i, 'tightvnc', 'tightvnc', 'TightVNC'],
  [/^Ollama/i, 'ollama', 'ollama', 'Ollama'],
  [/^VLC media player/i, 'videolan', 'vlc_media_player', 'VLC'],
  [/^Notepad\+\+/i, 'notepad-plus-plus', 'notepad\\+\\+', 'Notepad++'],
  [/^PuTTY/i, 'putty', 'putty', 'PuTTY'],
  [/^WinSCP/i, 'winscp', 'winscp', 'WinSCP'],
  [/^FileZilla( Client)? \d/i, 'filezilla-project', 'filezilla_client', 'FileZilla'],
  [/^LibreOffice \d/i, 'libreoffice', 'libreoffice', 'LibreOffice'],
  [/^OpenSSL \d/i, 'openssl', 'openssl', 'OpenSSL'],
  [/^Wireshark/i, 'wireshark', 'wireshark', 'Wireshark'],
  [/^GIMP \d/i, 'gimp', 'gimp', 'GIMP'],
  [/^Inkscape/i, 'inkscape', 'inkscape', 'Inkscape'],
  [/^Audacity/i, 'audacityteam', 'audacity', 'Audacity'],
  [/^KeePass /i, 'keepass', 'keepass', 'KeePass'],
  [/^IrfanView/i, 'irfanview', 'irfanview', 'IrfanView'],
  [/^Oracle (VM )?VirtualBox/i, 'oracle', 'vm_virtualbox', 'VirtualBox'],
  [/^VMware Workstation/i, 'vmware', 'workstation', 'VMware Workstation'],
  [/^PostgreSQL \d/i, 'postgresql', 'postgresql', 'PostgreSQL'],
  [/^MySQL Server/i, 'oracle', 'mysql_server', 'MySQL Server'],
  [/^iTunes$/i, 'apple', 'itunes', 'iTunes'],
  [/^Nextcloud/i, 'nextcloud', 'desktop', 'Nextcloud'],
  [/^Microsoft OneDrive$/i, 'microsoft', 'onedrive', 'OneDrive'],
  [/^Microsoft (365|Office)/i, 'microsoft', '365_apps', 'Microsoft 365 / Office', { untracked: OFFICE }],
];

const firstVersion = (s) => /\d+(?:\.\d+)+/.exec(String(s ?? ''))?.[0] ?? null;

function windowsProduct(os) {
  if (!os?.build || os.server) return null;
  const eleven = os.build >= 22000; // ProductName indique encore « Windows 10 » sur Windows 11
  const release = String(os.display_version || '').toLowerCase();
  if (!/^\d\dh\d$/.test(release)) return null;
  const version = `10.0.${os.build}.${os.ubr ?? 0}`;
  const product = `windows_${eleven ? 11 : 10}_${release}`;
  return { label: `Windows ${eleven ? 11 : 10} ${release.toUpperCase()}`, vendor: 'microsoft', product, version, cpe: `cpe:2.3:o:microsoft:${product}:${version}:*:*:*:*:*:*:*`, os: true };
}

/** Trie les logiciels d'une analyse : à comparer avec NVD, reconnus mais non comparables, non reconnus. */
export function identifySoftware(scan) {
  const tracked = new Map();
  const untracked = new Map();
  const unknown = [];
  const os = windowsProduct(scan.os);
  if (os) tracked.set(`pc:${os.vendor}:${os.product}:${os.version}`, os);
  for (const s of scan.software ?? []) {
    const rule = PRODUCTS.find(([re]) => re.test(s.name));
    if (!rule) { unknown.push({ name: s.name, version: s.version || null, publisher: s.publisher || null }); continue; }
    const [re, vendor, product, label, opt = {}] = rule;
    if (opt.untracked) { untracked.set(label, { label, version: s.version || null, reason: opt.untracked }); continue; }
    let version = opt.fromName ? firstVersion(s.name) : firstVersion(s.version) ?? firstVersion(s.name);
    let update = '*';
    let shown = version;
    if (opt.java) {
      const [, major, up] = re.exec(s.name);
      version = `1.${major}.0`;
      update = `update${up}`;
      shown = `${major}u${up}`;
    }
    if (!version) { unknown.push({ name: s.name, version: s.version || null, publisher: s.publisher || null }); continue; }
    tracked.set(`pc:${vendor}:${product}:${shown}`, {
      label, vendor, product, version, shown, cpe: `cpe:2.3:a:${vendor}:${product}:${version}:${update}:*:*:${opt.sw ?? '*'}:windows:*:*`, java: Boolean(opt.java),
    });
  }
  return {
    tracked: [...tracked].map(([id, t]) => ({ id, shown: t.version, ...t })),
    untracked: [...untracked.values()],
    unknown,
  };
}

const nvdName = (t) => `cpe:2.3:${t.os ? 'o' : 'a'}:${t.vendor}:${t.product}`;

/**
 * Requêtes NVD d'un logiciel. Il en faut deux : la version exacte seule ignore les failles décrites
 * par plage (« avant 24.07 »), et la plage seule ignore celles décrites sans version.
 * Java n'est décrit que par version exacte (voir criterionMatches).
 */
export function nvdQueries(t) {
  const exact = { virtualMatchString: `${nvdName(t)}:${t.version}` };
  if (t.java) return [exact];
  return [{ virtualMatchString: nvdName(t), versionStart: t.version, versionStartType: 'including', versionEnd: t.version, versionEndType: 'including' }, exact];
}
export const nvdAnyVersion = (t) => ({ virtualMatchString: nvdName(t), resultsPerPage: '1' });

const VAGUE_MAX_AGE = 2 * 365 * 86400000;
/**
 * 'yes' : la version installée est visée ; 'vague' : CVE de plus de deux ans sans aucune version précisée
 * (NVD en garde des années 2000 sur Firefox), comptée à part ; 'no' : non concerné.
 */
export function pcMatch(t, cpeMatches, publishedAt, now = Date.now()) {
  if (!assetMatchesCpe(t, cpeMatches)) return 'no';
  if (assetMatchesCpe(t, cpeMatches.filter((m) => !isUnbounded(m)))) return 'yes';
  return now - Date.parse(publishedAt) > VAGUE_MAX_AGE ? 'vague' : 'yes';
}

/** Version corrigée la plus basse qui couvre ce critère CVE, ou null si NVD ne la donne pas. */
export function fixedVersion(t, cpeMatches) {
  const a = parseCpe(t.cpe);
  const ends = cpeMatches.filter((m) => m.versionEndExcluding && criterionMatches(a, t.version, m)).map((m) => m.versionEndExcluding);
  return ends.sort(compareVersions)[0] ?? null;
}

export const highestVersion = (list) => list.filter(Boolean).sort(compareVersions).pop() ?? null;

/* ------------------------------------------------------------------ */
/* Indicateurs de protection                                            */
/* ------------------------------------------------------------------ */

// Fin des correctifs : [build, version, Famille/Pro, Entreprise/Éducation] — calendrier publié par Microsoft
const WINDOWS_SUPPORT = [
  [19045, 'Windows 10 22H2', '2025-10-14', '2025-10-14'],
  [22000, 'Windows 11 21H2', '2023-10-10', '2024-10-08'],
  [22621, 'Windows 11 22H2', '2024-10-08', '2025-10-14'],
  [22631, 'Windows 11 23H2', '2025-11-11', '2026-11-10'],
  [26100, 'Windows 11 24H2', '2026-10-13', '2027-10-12'],
  [26200, 'Windows 11 25H2', '2027-10-12', '2028-10-10'],
];
const DAY = 86400000;
const fr = (iso) => iso.split('-').reverse().join('/');
// Services Windows habituels ; les ports dynamiques (49152 et plus) sont ouverts par Windows lui-même
const WINDOWS_PROCESSES = new Set(['system', 'svchost', 'lsass', 'wininit', 'services', 'spoolsv', 'idle', '']);

const CHECKS = [
  ['updates', 'Mises à jour Windows', 20, (c) => {
    const n = c.items.length;
    if (!n) return ['ok', 'Aucune mise à jour en attente'];
    const sec = c.items.filter((u) => u.security).length;
    return [c.items.some((u) => u.severity === 'Critical') ? 'bad' : 'warn',
      sec ? `${sec} correctif${sec > 1 ? 's' : ''} de sécurité à installer` : `${n} mise${n > 1 ? 's' : ''} à jour à installer`,
      'Ouvrez Paramètres, puis Windows Update, et installez les mises à jour proposées.', c.items.map((u) => u.title)];
  }],
  ['last_update', 'Dernier correctif installé', 8, (c, s, now) => {
    const days = Math.max(0, Math.floor((now - Date.parse(c.date)) / DAY));
    const text = `${c.id} le ${fr(c.date)}`;
    return days <= 35 ? ['ok', text] : [days <= 60 ? 'warn' : 'bad', `${text}, il y a ${days} jours`, 'Windows publie des correctifs chaque mois : vérifiez que Windows Update fonctionne.'];
  }],
  ['os_support', 'Version de Windows', 10, (c, s, now) => {
    const ent = /Enterprise|Education/i.test(s.os.edition ?? '');
    const row = WINDOWS_SUPPORT.find(([b]) => b === s.os.build);
    const last = WINDOWS_SUPPORT[WINDOWS_SUPPORT.length - 1];
    if (!row) {
      if (s.os.build > last[0] && now < Date.parse(last[2])) return ['ok', `${s.os.display_version}, plus récente que ${last[1]}`];
      return s.os.build < 22000 ? ['bad', `Version ${s.os.display_version || s.os.build}, qui ne reçoit plus de correctifs`, 'Passez à une version de Windows prise en charge.'] : null;
    }
    const end = row[ent ? 3 : 2];
    const left = Math.floor((Date.parse(end) - now) / DAY);
    if (left < 0) return ['bad', `${row[1]} ne reçoit plus de correctifs depuis le ${fr(end)}`, 'Passez à une version prise en charge (ou vérifiez que ce PC bénéficie du support étendu).'];
    return left < 90 ? ['warn', `${row[1]}, corrigée jusqu'au ${fr(end)}`, 'Prévoyez le passage à la version suivante de Windows.'] : ['ok', `${row[1]}, corrigée jusqu'au ${fr(end)}`];
  }],
  ['antivirus', 'Antivirus', 20, (c) => {
    if (!c.products.length) return null;
    const on = c.products.filter((p) => p.active);
    if (!on.length) return ['bad', `Aucune protection active (${c.products.map((p) => p.name).join(', ')})`, 'Ouvrez Sécurité Windows et réactivez la protection en temps réel.'];
    const names = on.map((p) => p.name).join(', ');
    return on.some((p) => p.up_to_date) ? ['ok', `${names}, actif et à jour`] : ['warn', `${names} est actif, mais ses définitions sont anciennes`, "Lancez la mise à jour des définitions de l'antivirus."];
  }],
  ['firewall', 'Pare-feu', 15, (c) => {
    const label = { Domain: 'domaine', Private: 'privé', Public: 'public' };
    const off = Object.keys(label).filter((k) => c[k] === false);
    return off.length ? ['bad', `Désactivé sur le réseau ${off.map((k) => label[k]).join(', ')}`, 'Ouvrez Sécurité Windows, puis Pare-feu et protection du réseau, et réactivez-le.'] : ['ok', 'Actif sur tous les réseaux'];
  }],
  ['disk_encryption', 'Chiffrement du disque', 10, (c) => {
    if ([1, 6].includes(c.state)) return ['ok', 'BitLocker protège le disque système'];
    if ([3, 4, 5, 8].includes(c.state)) return ['warn', 'BitLocker est présent, mais la protection est incomplète ou suspendue', 'Ouvrez Gérer BitLocker et terminez ou reprenez la protection.'];
    return c.state === 2 ? ['bad', "Le disque système n'est pas chiffré", "En cas de vol, les fichiers sont lisibles. Activez BitLocker ou le chiffrement de l'appareil."] : null;
  }],
  ['uac', 'Contrôle de compte (UAC)', 8, (c) => {
    if (!c.enabled) return ['bad', 'Désactivé', "Réactivez le contrôle de compte d'utilisateur dans le Panneau de configuration."];
    return c.prompt === 0 ? ['warn', 'Actif, mais sans demande de confirmation', "Remontez le niveau d'avertissement du contrôle de compte."] : ['ok', 'Actif'];
  }],
  ['secure_boot', 'Démarrage sécurisé', 5, (c) => (c.enabled ? ['ok', 'Actif'] : ['warn', 'Inactif', 'Activez Secure Boot dans le BIOS/UEFI du PC.'])],
  ['admin_account', 'Compte utilisé', 5, (c) => (c.member ? ['warn', 'Votre compte est administrateur', 'Pour le travail quotidien, un compte standard limite les dégâts d\'un logiciel malveillant.'] : ['ok', 'Compte standard, sans droits administrateur'])],
  ['remote_desktop', 'Bureau à distance', 5, (c) => {
    if (!c.enabled) return ['ok', 'Désactivé'];
    return c.nla ? ['warn', 'Activé, avec authentification préalable', "Désactivez-le s'il ne sert pas."] : ['bad', 'Activé sans authentification préalable (NLA)', 'Désactivez-le, ou exigez l\'authentification au niveau du réseau.'];
  }],
  ['auto_logon', 'Ouverture de session automatique', 5, (c) => (c.enabled ? ['bad', 'Le PC ouvre la session sans mot de passe', "Désactivez l'ouverture de session automatique."] : ['ok', 'Désactivée'])],
  ['smb1', 'Partage de fichiers SMBv1', 5, (c) => (c.enabled ? ['bad', 'Protocole ancien activé (exploité par WannaCry)', 'Retirez « Support de partage de fichiers SMB 1.0 » dans les fonctionnalités Windows.'] : ['ok', 'Désactivé'])],
  ['lsa_protection', 'Protection des identifiants (LSA)', 3, (c) => (c.enabled ? ['ok', 'Active'] : ['warn', 'Inactive', "Ouvrez Sécurité Windows, puis Sécurité de l'appareil, Isolation du noyau, et activez la protection LSA."])],
  ['reboot', 'Redémarrage en attente', 3, (c) => (c.pending ? ['warn', 'Un redémarrage est nécessaire pour terminer des mises à jour', 'Redémarrez le PC.'] : ['ok', 'Aucun'])],
  ['ports', 'Programmes à l\'écoute du réseau', 3, (c) => {
    const apps = c.items.filter((p) => !WINDOWS_PROCESSES.has(String(p.process).toLowerCase()));
    if (!apps.length) return ['ok', 'Seulement des services Windows'];
    const names = [...new Set(apps.map((p) => p.process))];
    return ['warn', `${names.length} programme${names.length > 1 ? 's' : ''} hors Windows : ${names.slice(0, 4).join(', ')}${names.length > 4 ? '…' : ''}`,
      'Vérifiez que vous les connaissez. Le pare-feu peut déjà en bloquer l\'accès.', apps.map((p) => `${p.process}, port ${p.port}`)];
  }],
];
const STATUS_ORDER = { bad: 0, warn: 1, unknown: 2, ok: 3 };

/** Indicateurs et score 0-100 (conforme = 1, à améliorer = 0,5 ; les points non vérifiables sont exclus). */
export function pcIndicators(scan, now = Date.now()) {
  let total = 0;
  let got = 0;
  const items = CHECKS.map(([key, label, weight, fn]) => {
    const value = key === 'os_support' ? scan.os : scan.checks?.[key];
    let r = null;
    if (value) { try { r = fn(value, scan, now); } catch { r = null; } } // relevé incomplet : non vérifiable
    if (!r) return { key, label, weight, status: 'unknown', detail: "Windows n'a pas communiqué cette information", advice: null, list: [] };
    const [status, detail, advice = null, list = []] = r;
    total += weight;
    got += { ok: 1, warn: 0.5, bad: 0 }[status] * weight;
    return { key, label, weight, status, detail, advice, list };
  });
  items.sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || b.weight - a.weight);
  const count = (s) => items.filter((i) => i.status === s).length;
  return { items, score: total ? Math.round((got / total) * 100) : null, ok: count('ok'), warn: count('warn'), bad: count('bad'), unknown: count('unknown') };
}

/** Vérifie et borne un fichier d'analyse (il peut venir d'un import manuel). */
export function normalizeScan(raw) {
  const str = (v, max = 200) => String(v ?? '').slice(0, max);
  const os = raw?.os;
  if (raw?.schema !== 1 || !Array.isArray(raw.software) || !os || !Number.isInteger(os.build) || Number.isNaN(Date.parse(raw.scanned_at))) return null;
  return {
    schema: 1,
    scanned_at: new Date(raw.scanned_at).toISOString(),
    host: str(raw.host, 80),
    os: { build: os.build, ubr: Number(os.ubr) || 0, display_version: str(os.display_version, 20), edition: str(os.edition, 60), server: Boolean(os.server) },
    software: raw.software.slice(0, 1000).filter((s) => s?.name).map((s) => ({ name: str(s.name), version: str(s.version, 80), publisher: str(s.publisher) })),
    checks: raw.checks && typeof raw.checks === 'object' ? raw.checks : {},
  };
}
