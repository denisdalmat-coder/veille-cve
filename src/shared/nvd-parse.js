/**
 * Conversion des enregistrements NVD API 2.0 et du catalogue CISA KEV au format interne
 * (module pur, partagé entre le serveur et le mode autonome navigateur).
 */
import { parseCpe } from './matcher.js';

export const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const NVD_MAX_WINDOW_DAYS = 120; // limite imposée par l'API NVD pour lastModStartDate/EndDate

export const nvdDate = (d) => d.toISOString().replace('Z', '+00:00');
const pickMetric = (arr) => (arr?.length ? arr.find((m) => m.type === 'Primary') ?? arr[0] : null);

/**
 * Éditeur déduit du CNA (ex. psirt@fortinet.com → Fortinet) pour les CVE encore sans configuration CPE
 * (file d'attente d'analyse NVD). Les CNA multi-éditeurs sont ignorés.
 */
const MULTI_VENDOR_CNAS = new Set(['mitre', 'vuldb', 'github', 'nist', 'cisa', 'wordfence', 'patchstack', 'wpscan', 'huntr', 'hackerone', 'snyk', 'jpcert', 'incibe', 'certcc', 'cert', 'vulncheck', 'tenable', 'zdi', 'trendmicro', 'redhat', 'fluidattacks', 'mend', 'cyberdanube', 'gitlab', 'kernel', 'cloud', 'gmail']);
const VENDOR_LABEL = {
  paloaltonetworks: 'Palo Alto Networks', netscaler: 'Citrix', ibm: 'IBM', hpe: 'HPE', sap: 'SAP', vmware: 'VMware',
  php: 'PHP', openbsd: 'OpenBSD', openssl: 'OpenSSL', openssh: 'OpenSSH', jetbrains: 'JetBrains', gitlab: 'GitLab',
  sonicwall: 'SonicWall', f5: 'F5', qnap: 'QNAP', zyxel: 'Zyxel', 'trendmicro': 'Trend Micro', 'checkpoint': 'Check Point',
  nodejs: 'Node.js', expressjs: 'OpenJS Foundation', vercel: 'Vercel', 'golang': 'Go', 'erlang': 'Erlang',
};

/** Nom d'éditeur lisible et stable (« paloaltonetworks » → « Palo Alto Networks », « fortinet » → « Fortinet »). */
export function displayVendor(raw) {
  if (!raw) return undefined;
  const key = String(raw).toLowerCase().replace(/[\s_]+/g, '');
  if (VENDOR_LABEL[key]) return VENDOR_LABEL[key];
  const s = String(raw).replace(/_/g, ' ').trim();
  return s === s.toLowerCase() ? s.replace(/\b\p{L}/gu, (c) => c.toUpperCase()) : s;
}

export function vendorFromCna(sourceIdentifier) {
  const domain = String(sourceIdentifier ?? '').split('@')[1];
  if (!domain) return undefined;
  const parts = domain.toLowerCase().split('.');
  const name = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
  if (!name || MULTI_VENDOR_CNAS.has(name)) return undefined;
  return displayVendor(name);
}

/** Convertit un enregistrement NVD 2.0 au format interne. */
export function parseNvdVulnerability(v) {
  const c = v.cve;
  const description = c.descriptions?.find((d) => d.lang === 'en')?.value ?? '';
  const m40 = pickMetric(c.metrics?.cvssMetricV40);
  const m31 = pickMetric(c.metrics?.cvssMetricV31) ?? pickMetric(c.metrics?.cvssMetricV30);
  const cpeMatches = (c.configurations ?? []).flatMap((cfg) => cfg.nodes ?? []).flatMap((n) => n.cpeMatch ?? []).filter((m) => m.vulnerable);
  const first = parseCpe(cpeMatches[0]?.criteria);
  const affected = cpeMatches.slice(0, 15).map((m) => {
    const p = parseCpe(m.criteria);
    const range = [
      m.versionStartIncluding && `≥ ${m.versionStartIncluding}`,
      m.versionStartExcluding && `> ${m.versionStartExcluding}`,
      m.versionEndIncluding && `≤ ${m.versionEndIncluding}`,
      m.versionEndExcluding && `< ${m.versionEndExcluding}`,
    ].filter(Boolean).join(' et ');
    return {
      product: `${p?.vendor} ${p?.product}`.replace(/_/g, ' '),
      versions: range || (p?.version && p.version !== '*' ? p.version : 'toutes versions'),
      fixed: m.versionEndExcluding ?? null,
    };
  });
  const title = c.cisaVulnerabilityName
    || `${first ? `${first.vendor} ${first.product}`.replace(/_/g, ' ') + ' : ' : ''}${description.split(/(?<=\.)\s/)[0].slice(0, 140)}`;
  const cwe = c.weaknesses?.flatMap((w) => w.description ?? []).map((d) => d.value).find((x) => /^CWE-\d+/.test(x)) ?? null;
  return {
    record: {
      id: c.id,
      title,
      description,
      vendor: displayVendor(first?.vendor) ?? vendorFromCna(c.sourceIdentifier),
      product: first?.product?.replace(/_/g, ' ') ?? undefined,
      cwe,
      published_at: c.published,
      modified_at: c.lastModified,
      cvss31_score: m31?.cvssData?.baseScore ?? null,
      cvss31_vector: m31?.cvssData?.vectorString ?? null,
      cvss40_score: m40?.cvssData?.baseScore ?? null,
      cvss40_vector: m40?.cvssData?.vectorString ?? null,
      cvss_source: (m40 ?? m31)?.source ?? null,
      affected,
      refs: (c.references ?? []).slice(0, 20).map((r) => ({ url: r.url, label: (r.tags ?? []).join(', ') || r.source })),
      ...(c.cisaExploitAdd ? { kev: true, exploited: true, kev_date_added: c.cisaExploitAdd, kev_due_date: c.cisaActionDue, remediation: c.cisaRequiredAction } : {}),
      source: 'nvd',
    },
    cpeMatches,
    rejected: c.vulnStatus === 'Rejected',
  };
}

const REFRESHABLE = ['modified_at', 'cvss31_score', 'cvss31_vector', 'cvss40_score', 'cvss40_vector', 'cvss_source', 'kev', 'exploited', 'kev_date_added', 'kev_due_date'];
/** Champs rafraîchis sur une fiche rédigée localement ou issue de KEV (le reste est conservé). */
export function refreshableFields(record) {
  const out = { id: record.id };
  for (const k of REFRESHABLE) if (record[k] != null) out[k] = record[k];
  return out;
}

/** Fiche interne d'une entrée du catalogue CISA KEV. */
export function kevRecord(v) {
  return {
    id: v.cveID,
    kev: true,
    exploited: true,
    kev_date_added: v.dateAdded,
    kev_due_date: v.dueDate,
    kev_ransomware: v.knownRansomwareCampaignUse === 'Known',
    title: v.vulnerabilityName,
    description: v.shortDescription,
    vendor: v.vendorProject,
    product: v.product,
    cwe: v.cwes?.[0] ?? null,
    remediation: v.requiredAction,
    exploit_sources: ['CISA KEV'],
    refs: [{ url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=${v.cveID}`, label: 'CISA KEV' }],
    source: 'kev',
  };
}
