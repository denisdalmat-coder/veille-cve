/**
 * Moteur de scoring partagé (serveur Node.js ET navigateur, module ES pur, sans dépendance).
 *
 *  1. Score de priorité contextuel (0-100) par CVE :
 *       P = 100 x (0,45·S + 0,30·T + 0,15·E + 0,10·B)  + ajustements (bonus / planchers)
 *     S = sévérité CVSS / 10 (v4.0 si disponible, sinon v3.1)
 *     T = menace : 1 si exploitée (KEV ou autre source), sinon max(f(EPSS), 0,5 si PoC public, 0,05)
 *         f(EPSS) = (log10(EPSS) + 3) / 3 borné à [0,1]  -> chaque x10 de probabilité = +1/3
 *     E = exposition : externe 1 · interne 0,6 · isolé 0,3 (inconnue 0,6)
 *     B = impact métier : vital 1 · important 0,8 · modéré 0,6 · faible 0,4 (inconnu 0,6)
 *     Ajustements : +5 si rançongiciel connu ; plancher 90 si exploitée ET exposée Internet ;
 *                   plancher 70 si exploitée.
 *     Niveaux : Critique >= 80 · Élevée >= 60 · Moyenne >= 40 · Faible < 40
 *
 *  2. Indice météo (0-100) d'un périmètre = agrégation « noisy-OR » des risques ouverts :
 *       W = 100 x (1 - Π (1 - r_i))
 *       r_i = 0,85 / (1 + e^(-(P_i - 78) / 5)) x facteur_statut x (1,15 si SLA dépassé), borné à 0,95
 *       facteur_statut : Nouveau / En cours 1 · Mitigé 0,25 · Corrigé / Non applicable 0
 *     -> une seule CVE exploitée exposée (P >= 90) suffit à déclencher l'alerte rouge,
 *        alors qu'il faut des dizaines de CVE « Moyenne » pour sortir du vert.
 *     Météo : Tempête critique >= 75 · Alerte forte >= 50 · Modérée >= 25 · Calme < 25
 *     Garde-fous : le rouge exige au moins une CVE « Critique » ouverte, l'orange au moins une
 *     « Élevée » ouverte ; sinon le niveau est plafonné au cran inférieur (le volume seul
 *     ne peut pas simuler une menace avérée).
 */

export const WEIGHTS = Object.freeze({ severity: 0.45, threat: 0.3, exposure: 0.15, business: 0.1 });

export const TIERS = Object.freeze([
  { key: 'critical', label: 'Critique', min: 80 },
  { key: 'high', label: 'Élevée', min: 60 },
  { key: 'medium', label: 'Moyenne', min: 40 },
  { key: 'low', label: 'Faible', min: 0 },
]);
export const TIER_RANK = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1 });
export const TIER_LABEL = Object.freeze(Object.fromEntries(TIERS.map((t) => [t.key, t.label])));

export const STATUSES = Object.freeze([
  { key: 'new', label: 'Nouveau', open: true, weather: 1 },
  { key: 'in_progress', label: 'En cours', open: true, weather: 1 },
  { key: 'mitigated', label: 'Mitigé', open: false, weather: 0.25 },
  { key: 'fixed', label: 'Corrigé', open: false, weather: 0 },
  { key: 'not_applicable', label: 'Faux positif / Non applicable', open: false, weather: 0 },
]);
export const STATUS_LABEL = Object.freeze(Object.fromEntries(STATUSES.map((s) => [s.key, s.label])));
export const OPEN_STATUSES = Object.freeze(STATUSES.filter((s) => s.open).map((s) => s.key));
const STATUS_WEATHER = Object.fromEntries(STATUSES.map((s) => [s.key, s.weather]));

export const EXPOSURES = Object.freeze({
  external: { label: 'Externe (Internet)', factor: 1, rank: 3 },
  internal: { label: 'Interne', factor: 0.6, rank: 2 },
  isolated: { label: 'Isolé', factor: 0.3, rank: 1 },
});
export const CRITICALITY = Object.freeze({
  4: { label: 'Vital', factor: 1 },
  3: { label: 'Important', factor: 0.8 },
  2: { label: 'Modéré', factor: 0.6 },
  1: { label: 'Faible', factor: 0.4 },
});
const UNKNOWN_FACTOR = 0.6;

export const DEFAULT_SLA_DAYS = Object.freeze({ critical: 7, high: 30, medium: 90, low: 180 });

export const WEATHER_LEVELS = Object.freeze([
  { key: 'storm', label: 'Tempête critique', short: 'Rouge', min: 75,
    advice: 'Menace avérée sur un actif exposé : cellule de crise et remédiation immédiate.' },
  { key: 'alert', label: 'Alerte forte', short: 'Orange', min: 50,
    advice: 'Vulnérabilités critiques non traitées : prioriser les correctifs sous 7 jours.' },
  { key: 'moderate', label: 'Modérée', short: 'Jaune', min: 25,
    advice: 'Risque maîtrisé mais à surveiller : planifier les correctifs dans le cycle normal.' },
  { key: 'calm', label: 'Calme', short: 'Vert', min: 0,
    advice: 'Aucune menace significative ouverte : maintenir la veille.' },
]);

const clamp = (x, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, x));
const round = (x, d = 0) => Math.round(x * 10 ** d) / 10 ** d;

export function tierOf(score) {
  return TIERS.find((t) => score >= t.min) ?? TIERS[TIERS.length - 1];
}

export function weatherLevel(index) {
  return WEATHER_LEVELS.find((l) => index >= l.min) ?? WEATHER_LEVELS[WEATHER_LEVELS.length - 1];
}

/** Sévérité qualitative officielle FIRST (CVSS v3.1 / v4.0). */
export function cvssSeverity(score) {
  if (score == null) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

/** Score de base retenu : CVSS v4.0 s'il existe, sinon v3.1. */
export function cvssBase(cve) {
  if (cve.cvss40_score != null) return { score: cve.cvss40_score, version: '4.0' };
  if (cve.cvss31_score != null) return { score: cve.cvss31_score, version: '3.1' };
  return null;
}

/* ------------------------------------------------------------------ */
/* Décision SSVC (CISA « Coordinator » 2.0.3, CERT/CC)                  */
/* ------------------------------------------------------------------ */

export const SSVC_DECISIONS = Object.freeze([
  { key: 'act', label: 'Act', fr: 'Agir', advice: 'Traiter en urgence, au plus haut niveau de l\'organisation (correctif ou mitigation immédiats).' },
  { key: 'attend', label: 'Attend', fr: 'Prendre en charge', advice: 'Traiter plus vite que le cycle normal ; informer les responsables.' },
  { key: 'track*', label: 'Track*', fr: 'Suivre de près', advice: 'Cycle de correctif normal, mais surveiller toute évolution (exploitation, PoC).' },
  { key: 'track', label: 'Track', fr: 'Suivre', advice: 'Cycle de correctif normal.' },
]);
export const SSVC_LABEL = Object.freeze(Object.fromEntries(SSVC_DECISIONS.map((d) => [d.key, d.label])));
export const SSVC_RANK = Object.freeze({ act: 4, attend: 3, 'track*': 2, track: 1 });

// Table officielle : data/csv/cisa/cisa_coordinator_2_0_3.csv (dépôt CERTCC/SSVC).
// Clé : exploitation|automatable|technical impact|mission & well-being
const SSVC_TABLE = (() => {
  const rows = `none,no,partial,low,track;none,no,partial,medium,track;none,no,partial,high,track;none,no,total,low,track;none,no,total,medium,track;none,no,total,high,track*;
none,yes,partial,low,track;none,yes,partial,medium,track;none,yes,partial,high,attend;none,yes,total,low,track;none,yes,total,medium,track;none,yes,total,high,attend;
poc,no,partial,low,track;poc,no,partial,medium,track;poc,no,partial,high,track*;poc,no,total,low,track;poc,no,total,medium,track*;poc,no,total,high,attend;
poc,yes,partial,low,track;poc,yes,partial,medium,track;poc,yes,partial,high,attend;poc,yes,total,low,track;poc,yes,total,medium,track*;poc,yes,total,high,attend;
active,no,partial,low,track;active,no,partial,medium,track;active,no,partial,high,attend;active,no,total,low,track;active,no,total,medium,attend;active,no,total,high,act;
active,yes,partial,low,attend;active,yes,partial,medium,attend;active,yes,partial,high,act;active,yes,total,low,attend;active,yes,total,medium,act;active,yes,total,high,act`;
  return Object.fromEntries(rows.split(';').map((r) => r.trim()).filter(Boolean).map((r) => { const p = r.split(','); return [p.slice(0, 4).join('|'), p[4]]; }));
})();

function vectorMetrics(vector) {
  const m = {};
  for (const part of String(vector ?? '').split('/')) { const [k, v] = part.split(':'); if (k && v) m[k] = v; }
  return m;
}

/**
 * Décision SSVC déduite des données disponibles :
 *  - Exploitation : active (KEV / exploitation connue) · poc (PoC public) · none
 *  - Automatable  : oui si attaque réseau, sans privilège ni interaction (et faible complexité), d'après le vecteur CVSS
 *  - Technical impact : total si confidentialité ET intégrité « High » (prise de contrôle / divulgation totale)
 *  - Mission & well-being : criticité métier des actifs (vital → high, important → medium, sinon low ; inconnue → medium)
 */
export function computeSsvc(cve, ctx = {}) {
  const exploitation = cve.exploited || cve.kev ? 'active' : cve.poc_public ? 'poc' : 'none';
  const v4 = cve.cvss40_vector ? vectorMetrics(cve.cvss40_vector) : null;
  const v3 = cve.cvss31_vector ? vectorMetrics(cve.cvss31_vector) : null;
  let automatable = 'no';
  let technical = 'partial';
  let basis = 'vecteur CVSS absent : hypothèses prudentes (non automatisable, impact partiel)';
  if (v4) {
    automatable = v4.AV === 'N' && v4.AC === 'L' && v4.AT === 'N' && v4.PR === 'N' && v4.UI === 'N' ? 'yes' : 'no';
    technical = v4.VC === 'H' && v4.VI === 'H' ? 'total' : 'partial';
    basis = 'déduit du vecteur CVSS v4.0';
  } else if (v3) {
    automatable = v3.AV === 'N' && v3.AC === 'L' && v3.PR === 'N' && v3.UI === 'N' ? 'yes' : 'no';
    technical = v3.C === 'H' && v3.I === 'H' ? 'total' : 'partial';
    basis = 'déduit du vecteur CVSS v3.1';
  }
  if (!v4 && !v3 && cvssBase(cve)?.score >= 9) {
    technical = 'total'; // un score critique suppose presque toujours une prise de contrôle
    basis = 'estimé d\'après le score CVSS (vecteur absent) ; automatisation non établie';
  }
  const crit = ctx.criticality;
  const mission = crit == null ? 'medium' : crit >= 4 ? 'high' : crit === 3 ? 'medium' : 'low';
  const decision = SSVC_TABLE[`${exploitation}|${automatable}|${technical}|${mission}`] ?? 'track';
  return { decision, exploitation, automatable, technical_impact: technical, mission, basis };
}

/** Transformation logarithmique de la probabilité EPSS (0,001 -> 0 ; 0,01 -> 0,33 ; 0,1 -> 0,67 ; 1 -> 1). */
export function epssFactor(p) {
  if (p == null || !(p > 0)) return 0;
  return clamp((Math.log10(p) + 3) / 3);
}

/** Contexte d'exposition d'une CVE : pire exposition et plus forte criticité parmi les actifs touchés. */
export function contextFromAssets(assets = [], overrides = {}) {
  let exposure = null;
  let criticality = null;
  for (const a of assets) {
    if (a.exposure && (!exposure || EXPOSURES[a.exposure].rank > EXPOSURES[exposure].rank)) exposure = a.exposure;
    if (a.criticality && (!criticality || a.criticality > criticality)) criticality = a.criticality;
  }
  return {
    exposure: overrides.exposure || exposure,
    criticality: overrides.criticality || criticality,
  };
}

/**
 * Score de priorité contextuel d'une CVE.
 * @param {object} cve   champs cvss31_score, cvss40_score, epss_score, kev, exploited, kev_ransomware, poc_public
 * @param {object} ctx   { exposure: 'external'|'internal'|'isolated'|null, criticality: 1..4|null }
 */
export function computePriority(cve, ctx = {}) {
  const base = cvssBase(cve);
  const s = base ? clamp(base.score / 10) : 0.5; // CVE non encore scorée : hypothèse « moyenne »
  const exploited = Boolean(cve.exploited || cve.kev);

  let t;
  let threatReason;
  if (exploited) {
    t = 1;
    threatReason = cve.kev ? 'Exploitation active confirmée (CISA KEV)' : 'Exploitation active signalée';
  } else {
    const fe = cve.epss_score == null ? 0.1 : epssFactor(cve.epss_score);
    t = Math.max(fe, cve.poc_public ? 0.5 : 0, 0.05);
    threatReason = cve.poc_public && t === 0.5
      ? 'Preuve de concept publique'
      : cve.epss_score == null ? 'EPSS inconnu' : `EPSS ${(cve.epss_score * 100).toFixed(1)} %`;
  }

  const exposure = ctx.exposure ?? null;
  const e = exposure ? EXPOSURES[exposure].factor : UNKNOWN_FACTOR;
  const criticality = ctx.criticality ?? null;
  const b = criticality ? CRITICALITY[criticality].factor : UNKNOWN_FACTOR;

  const contributions = {
    severity: 100 * WEIGHTS.severity * s,
    threat: 100 * WEIGHTS.threat * t,
    exposure: 100 * WEIGHTS.exposure * e,
    business: 100 * WEIGHTS.business * b,
  };
  let score = contributions.severity + contributions.threat + contributions.exposure + contributions.business;
  const adjustments = [];

  if (cve.kev_ransomware) {
    adjustments.push({ label: 'Exploitée par des rançongiciels', delta: 5 });
    score += 5;
  }
  if (exploited && exposure === 'external' && score < 90) {
    adjustments.push({ label: 'Plancher : exploitée et exposée sur Internet', delta: round(90 - score, 1) });
    score = 90;
  } else if (exploited && score < 70) {
    adjustments.push({ label: 'Plancher : exploitation active', delta: round(70 - score, 1) });
    score = 70;
  }

  score = Math.min(100, Math.round(score));
  return {
    score,
    tier: tierOf(score).key,
    cvss: base,
    exploited,
    threatReason,
    exposure,
    criticality,
    factors: { severity: round(s, 3), threat: round(t, 3), exposure: e, business: b },
    contributions: Object.fromEntries(Object.entries(contributions).map(([k, v]) => [k, round(v, 1)])),
    adjustments,
  };
}

/** Contribution d'une CVE à la « pression » météo (0 si traitée). */
export function weatherRisk({ priority, status, overdue }) {
  const sf = STATUS_WEATHER[status] ?? 0;
  if (!sf) return 0;
  let r = 0.85 / (1 + Math.exp(-(priority - 78) / 5));
  r *= sf;
  if (overdue) r *= 1.15;
  return Math.min(r, 0.95);
}

/**
 * Indice météo d'un ensemble de CVE.
 * @param {Array<{id:string, priority:number, status:string, overdue?:boolean}>} entries
 */
export function computeWeather(entries, { topN = 5 } = {}) {
  let logSurvival = 0;
  let worstOpen = 0;
  const contribs = [];
  for (const e of entries) {
    if (OPEN_STATUSES.includes(e.status)) worstOpen = Math.max(worstOpen, TIER_RANK[tierOf(e.priority).key]);
    const r = weatherRisk(e);
    if (r <= 0) continue;
    const ls = Math.log(1 - r);
    logSurvival += ls;
    contribs.push({ id: e.id, risk: r, ls });
  }
  const index = Math.min(100, Math.round(100 * (1 - Math.exp(logSurvival))));
  let level = weatherLevel(index).key;
  let capped = null;
  if (level === 'storm' && worstOpen < TIER_RANK.critical) { level = 'alert'; capped = 'Aucune CVE critique ouverte : niveau plafonné à « Alerte forte ».'; }
  if (level === 'alert' && worstOpen < TIER_RANK.high) { level = 'moderate'; capped = 'Aucune CVE élevée ouverte : niveau plafonné à « Modérée ».'; }
  contribs.sort((a, b) => b.risk - a.risk);
  return {
    index,
    level,
    capped,
    contributors: contribs.slice(0, topN).map((c) => ({
      id: c.id,
      risk: round(c.risk, 3),
      share: logSurvival ? round(c.ls / logSurvival, 3) : 0,
    })),
  };
}

/** Date d'échéance SLA à partir de la détection et du niveau de priorité. */
export function slaDueDate(detectedAt, tier, slaDays = DEFAULT_SLA_DAYS) {
  if (!detectedAt) return null;
  const days = slaDays[tier] ?? DEFAULT_SLA_DAYS[tier] ?? 90;
  return new Date(new Date(detectedAt).getTime() + days * 86400000).toISOString();
}

/* ------------------------------------------------------------------ */
/* Calculateur CVSS v3.1 (spécification FIRST, section 7)              */
/* ------------------------------------------------------------------ */
const V31 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 },
  PR_CHANGED: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

function roundUp31(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** Calcule le score de base CVSS v3.1 depuis un vecteur ; renvoie null si le vecteur est invalide. */
export function cvss31BaseScore(vector) {
  if (!vector || !/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = Object.fromEntries(vector.split('/').slice(1).map((p) => p.split(':')));
  const changed = m.S === 'C';
  const need = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  if (!need.every((k) => k in m)) return null;
  const iss = 1 - (1 - V31.CIA[m.C]) * (1 - V31.CIA[m.I]) * (1 - V31.CIA[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const pr = (changed ? V31.PR_CHANGED : V31.PR)[m.PR];
  const exploitability = 8.22 * V31.AV[m.AV] * V31.AC[m.AC] * pr * V31.UI[m.UI];
  if ([iss, pr, exploitability].some(Number.isNaN)) return null;
  if (impact <= 0) return 0;
  return changed
    ? roundUp31(Math.min(1.08 * (impact + exploitability), 10))
    : roundUp31(Math.min(impact + exploitability, 10));
}
