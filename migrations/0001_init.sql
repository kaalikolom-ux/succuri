-- Succuri SiteCheck D1 Schema
-- Stores website security scan reports and cached public threat-intelligence indicators.

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  target_url TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  resolved_ip TEXT,
  status TEXT NOT NULL DEFAULT 'completed',
  risk_level TEXT NOT NULL,
  grade TEXT NOT NULL,
  score INTEGER NOT NULL,
  malware_count INTEGER NOT NULL DEFAULT 0,
  blacklist_hits INTEGER NOT NULL DEFAULT 0,
  warning_count INTEGER NOT NULL DEFAULT 0,
  waf_detected TEXT,
  cms_name TEXT,
  cms_version TEXT,
  ssl_valid INTEGER NOT NULL DEFAULT 0,
  http_status INTEGER,
  scan_duration_ms INTEGER NOT NULL DEFAULT 0,
  is_public INTEGER NOT NULL DEFAULT 1,
  report_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_hostname_created
  ON scans (hostname, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_scans_public_created
  ON scans (is_public, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_scans_risk_created
  ON scans (risk_level, created_at DESC);

CREATE TABLE IF NOT EXISTS threat_feeds (
  source TEXT NOT NULL,
  indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL,
  threat_type TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (source, indicator)
);

CREATE INDEX IF NOT EXISTS idx_threat_feeds_lookup
  ON threat_feeds (indicator, indicator_type);

CREATE TABLE IF NOT EXISTS feed_sync_state (
  source TEXT PRIMARY KEY,
  last_synced_at TEXT NOT NULL,
  record_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  error_message TEXT
);
