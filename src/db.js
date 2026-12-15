import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DEFAULT_SLA_DAYS } from './shared/scoring.js';

/**
 * Schéma de données.
 *  - cve          : connaissance (écrasée/enrichie par l'ingestion NVD, KEV, EPSS)
 *  - tracking     : état de traitement propre à l'organisation (jamais écrasé par l'ingestion)
 *  - asset        : inventaire / périmètre (exposition + criticité métier)
 *  - cve_asset    : rapprochement CVE <-> actifs (CPE, mot-clé, manuel)
 *  - activity     : journal d'audit (changements de statut, notes, alertes, ingestion)
 *  - alert_rule / channel / alert_event : moteur d'alertes et historique de notification
 *  - ingestion_run: traçabilité et fraîcheur des sources
 *  - setting      : paramètres (SLA, mots-clés surveillés, dernier digest...)
 */
export const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS asset (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  vendor       TEXT NOT NULL,
  product      TEXT NOT NULL,
  version      TEXT,
  cpe          TEXT,
  perimeter    TEXT NOT NULL,
  exposure     TEXT NOT NULL CHECK (exposure IN ('external','internal','isolated')),
  criticality  INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 4),
  owner        TEXT
);

CREATE TABLE IF NOT EXISTS cve (
  id               TEXT PRIMARY KEY,
  title            TEXT NOT NULL,
  description      TEXT,
  vendor           TEXT,
  product          TEXT,
  cwe              TEXT,
  published_at     TEXT,
  modified_at      TEXT,
  cvss31_score     REAL,
  cvss31_vector    TEXT,
  cvss40_score     REAL,
  cvss40_vector    TEXT,
  cvss_source      TEXT,
  epss_score       REAL,
  epss_percentile  REAL,
  epss_date        TEXT,
  kev              INTEGER NOT NULL DEFAULT 0,
  kev_date_added   TEXT,
  kev_due_date     TEXT,
  kev_ransomware   INTEGER NOT NULL DEFAULT 0,
  exploited        INTEGER NOT NULL DEFAULT 0,
  exploit_sources  TEXT NOT NULL DEFAULT '[]',
  poc_public       INTEGER NOT NULL DEFAULT 0,
  affected         TEXT NOT NULL DEFAULT '[]',
  remediation      TEXT,
  mitigation       TEXT,
  refs             TEXT NOT NULL DEFAULT '[]',
  source           TEXT NOT NULL DEFAULT 'sample',
  ingested_at      TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cve_published ON cve(published_at);

CREATE TABLE IF NOT EXISTS cve_asset (
  cve_id      TEXT NOT NULL REFERENCES cve(id) ON DELETE CASCADE,
  asset_id    TEXT NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
  matched_by  TEXT NOT NULL DEFAULT 'manual',
  PRIMARY KEY (cve_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_cve_asset_asset ON cve_asset(asset_id);

CREATE TABLE IF NOT EXISTS tracking (
  cve_id             TEXT PRIMARY KEY REFERENCES cve(id) ON DELETE CASCADE,
  status             TEXT NOT NULL DEFAULT 'new'
                     CHECK (status IN ('new','in_progress','mitigated','fixed','not_applicable')),
  assignee           TEXT,
  detected_at        TEXT NOT NULL,
  status_changed_at  TEXT,
  resolved_at        TEXT,
  exposure_override  TEXT CHECK (exposure_override IN ('external','internal','isolated')),
  criticality_override INTEGER CHECK (criticality_override BETWEEN 1 AND 4),
  priority_score     INTEGER,
  priority_tier      TEXT
);
CREATE INDEX IF NOT EXISTS idx_tracking_status ON tracking(status);

CREATE TABLE IF NOT EXISTS activity (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id      TEXT NOT NULL REFERENCES cve(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('note','status','alert','ingest','assign')),
  author      TEXT,
  body        TEXT,
  from_status TEXT,
  to_status   TEXT,
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activity_cve ON activity(cve_id, created_at);

CREATE TABLE IF NOT EXISTS channel (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  type        TEXT NOT NULL CHECK (type IN ('log','webhook','slack','teams','email')),
  enabled     INTEGER NOT NULL DEFAULT 1,
  config      TEXT NOT NULL DEFAULT '{}',
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rule (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  enabled     INTEGER NOT NULL DEFAULT 1,
  match       TEXT NOT NULL DEFAULT 'any' CHECK (match IN ('any','all')),
  conditions  TEXT NOT NULL DEFAULT '{}',
  mode        TEXT NOT NULL DEFAULT 'realtime' CHECK (mode IN ('realtime','digest')),
  channel_ids TEXT NOT NULL DEFAULT '[]',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_event (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id      INTEGER NOT NULL REFERENCES alert_rule(id) ON DELETE CASCADE,
  cve_id       TEXT NOT NULL REFERENCES cve(id) ON DELETE CASCADE,
  tier         TEXT NOT NULL,
  priority     INTEGER NOT NULL,
  reasons      TEXT NOT NULL DEFAULT '[]',
  mode         TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('pending_digest','sent','partial','failed','no_channel')),
  delivery     TEXT NOT NULL DEFAULT '[]',
  created_at   TEXT NOT NULL,
  delivered_at TEXT,
  UNIQUE (rule_id, cve_id, tier)
);
CREATE INDEX IF NOT EXISTS idx_alert_event_created ON alert_event(created_at);

CREATE TABLE IF NOT EXISTS ingestion_run (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  source      TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  status      TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','success','error')),
  stats       TEXT NOT NULL DEFAULT '{}',
  error       TEXT
);

CREATE TABLE IF NOT EXISTS setting (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);
`;

export const DEFAULT_SETTINGS = {
  sla_days: DEFAULT_SLA_DAYS,
  watch_keywords: [],
  last_digest_date: null,
  demo: false,
};

export function openDb(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(SCHEMA);
  return db;
}

export function tx(db, fn) {
  db.exec('BEGIN');
  try {
    const r = fn();
    db.exec('COMMIT');
    return r;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function getSetting(db, key) {
  const row = db.prepare('SELECT value FROM setting WHERE key = ?').get(key);
  return row ? JSON.parse(row.value) : DEFAULT_SETTINGS[key];
}

export function setSetting(db, key, value) {
  db.prepare('INSERT INTO setting(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(key, JSON.stringify(value));
}

export const parseJson = (s, fallback) => {
  if (s == null) return fallback;
  try { return JSON.parse(s); } catch { return fallback; }
};

export const nowIso = () => new Date().toISOString();
