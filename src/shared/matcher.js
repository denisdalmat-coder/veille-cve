/**
 * Rapprochement CVE <-> inventoire.
 *  - CPE 2.3 : même éditeur + produit, puis version exacte ou plage (versionStart/End Including/Excluding)
 *  - Nom éditeur/produit (catalogue KEV, qui ne fournit pas de CPE)
 *  - Mots-clés surveillés (watchlist) : CVE suivie sans actif rattaché (exposition inconnue)
 */

export function parseCpe(cpe) {
  if (!cpe || !cpe.startsWith('cpe:2.3:')) return null;
  const p = cpe.split(/(?<!\\):/);
  return { part: p[2], vendor: p[3], product: p[4], version: p[5] ?? '*', update: p[6] ?? '*', swEdition: p[9] ?? '*', targetSw: p[10] ?? '*' };
}

const tokens = (v) => String(v).toLowerCase().match(/\d+|[a-z]+/g) ?? [];

/** Comparaison de versions tolérante (7.2.6, 22.7R2.4, 9.6p1, 14.1-43.50, 2.15.0-rc1...). */
export function compareVersions(a, b) {
  const ta = tokens(a);
  const tb = tokens(b);
  const n = Math.max(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const x = ta[i];
    const y = tb[i];
    if (/^0+$/.test(x ?? y) && (x === undefined || y === undefined)) continue; // 24.09 = 24.09.00.0
    if (x === undefined) return /^\d/.test(y) ? -1 : 1; // 1.0 < 1.0.1 mais 1.0 > 1.0rc1
    if (y === undefined) return /^\d/.test(x) ? 1 : -1;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) {
      const d = Number(x) - Number(y);
      if (d) return Math.sign(d);
    } else if (nx !== ny) {
      return nx ? 1 : -1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

export function versionInRange(version, m) {
  if (!version) return false;
  if (m.versionStartIncluding && compareVersions(version, m.versionStartIncluding) < 0) return false;
  if (m.versionStartExcluding && compareVersions(version, m.versionStartExcluding) <= 0) return false;
  if (m.versionEndIncluding && compareVersions(version, m.versionEndIncluding) > 0) return false;
  if (m.versionEndExcluding && compareVersions(version, m.versionEndExcluding) >= 0) return false;
  return true;
}

const javaUpdate = (u) => /^update_?(\d+)$/.exec(u)?.[1];

/** Vrai si un critère CPE précis vise l'actif (édition et plateforme comprises quand elles sont connues). */
export function criterionMatches(a, version, m) {
  if (m.vulnerable === false) return false;
  const c = parseCpe(m.criteria);
  if (!c || c.vendor !== a.vendor || c.product !== a.product) return false;
  const known = (x) => x !== '*' && x !== '-';
  if (known(a.targetSw) && known(c.targetSw) && a.targetSw !== c.targetSw) return false; // ex. version macOS d'un logiciel Windows
  if (a.swEdition === 'esr' ? c.swEdition !== 'esr' : a.swEdition === '-' && known(c.swEdition)) return false; // Firefox ESR et classique
  // « - » = version non applicable (souvent un couple OS/matériel) : jamais « toutes versions »
  if (c.version === '-') return !version || version === '-';
  if (c.version !== '*') {
    if (compareVersions(version, c.version) !== 0) return false;
    // Java : Oracle ne cite que la dernière mise à jour vulnérable ; les précédentes le sont aussi
    const own = javaUpdate(a.update);
    if (!own || c.update === '*') return true;
    return Number(javaUpdate(c.update) ?? -1) >= Number(own);
  }
  const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
  return hasRange ? versionInRange(version, m) : true;
}

/** « Toutes versions » : ni version ni plage. Vrai à la publication de la CVE, rarement des années plus tard. */
export function isUnbounded(m) {
  return parseCpe(m.criteria)?.version === '*' && !m.versionStartIncluding && !m.versionStartExcluding && !m.versionEndIncluding && !m.versionEndExcluding;
}

/** Vrai si l'actif correspond à l'un des critères CPE vulnérables (format NVD cpeMatch). */
export function assetMatchesCpe(asset, cpeMatches) {
  const a = parseCpe(asset.cpe);
  if (!a) return false;
  const version = asset.version || a.version;
  return cpeMatches.some((m) => criterionMatches(a, version, m));
}

const norm = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');

/** Correspondance par noms (KEV) : éditeur identique et produit inclus dans l'un ou l'autre sens. */
export function assetMatchesName(asset, vendor, product) {
  const av = norm(asset.vendor);
  const ap = norm(asset.product);
  const v = norm(vendor);
  const p = norm(product);
  if (!av || !v || !(av.includes(v) || v.includes(av))) return false;
  return Boolean(p && ap && (ap.includes(p) || p.includes(ap)));
}

export function matchesKeywords(text, keywords = []) {
  const hay = String(text ?? '').toLowerCase();
  return keywords.find((k) => k && hay.includes(String(k).toLowerCase())) ?? null;
}
