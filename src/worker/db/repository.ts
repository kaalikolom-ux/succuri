import type { PlatformStats, ScanListItem, SiteCheckReport } from '../../shared/types';

export interface ThreatFeedMatch {
  source: string;
  indicator: string;
  indicatorType: string;
  threatType: string;
}

export async function saveScanReport(db: D1Database, report: SiteCheckReport): Promise<void> {
  await db
    .prepare(
      `INSERT INTO scans (
        id, target_url, normalized_url, hostname, resolved_ip, status,
        risk_level, grade, score, malware_count, blacklist_hits, warning_count,
        waf_detected, cms_name, cms_version, ssl_valid, http_status,
        scan_duration_ms, is_public, report_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      report.id,
      report.targetUrl,
      report.normalizedUrl,
      report.hostname,
      report.resolvedIp,
      'completed',
      report.summary.riskLevel,
      report.summary.grade,
      report.summary.score,
      report.summary.malwareCount,
      report.summary.blacklistHits,
      report.summary.warningCount,
      report.waf.provider,
      report.software.cms?.name ?? null,
      report.software.cms?.version ?? null,
      report.summary.sslValid ? 1 : 0,
      report.http.statusCode,
      report.scanDurationMs,
      report.isPublic ? 1 : 0,
      JSON.stringify(report),
      report.scannedAt,
    )
    .run();
}

export async function updateScanReport(db: D1Database, report: SiteCheckReport): Promise<void> {
  await db
    .prepare(
      `UPDATE scans SET
        risk_level = ?,
        grade = ?,
        score = ?,
        malware_count = ?,
        blacklist_hits = ?,
        warning_count = ?,
        scan_duration_ms = ?,
        report_json = ?
       WHERE id = ?`,
    )
    .bind(
      report.summary.riskLevel,
      report.summary.grade,
      report.summary.score,
      report.summary.malwareCount,
      report.summary.blacklistHits,
      report.summary.warningCount,
      report.scanDurationMs,
      JSON.stringify(report),
      report.id,
    )
    .run();
}

export async function getScanById(db: D1Database, id: string): Promise<SiteCheckReport | null> {
  const row = await db
    .prepare('SELECT report_json FROM scans WHERE id = ? LIMIT 1')
    .bind(id)
    .first<{ report_json: string }>();
  if (!row) return null;
  try {
    return JSON.parse(row.report_json) as SiteCheckReport;
  } catch {
    return null;
  }
}

export async function findRecentScanByNormalizedUrl(
  db: D1Database,
  normalizedUrl: string,
  maxAgeMinutes = 5,
): Promise<SiteCheckReport | null> {
  const cutoffIso = new Date(Date.now() - maxAgeMinutes * 60_000).toISOString();
  const row = await db
    .prepare(
      `SELECT report_json FROM scans
       WHERE normalized_url = ? AND created_at >= ?
       ORDER BY created_at DESC LIMIT 1`,
    )
    .bind(normalizedUrl, cutoffIso)
    .first<{ report_json: string }>();
  if (!row) return null;
  try {
    const parsed = JSON.parse(row.report_json) as SiteCheckReport;
    return { ...parsed, cached: true };
  } catch {
    return null;
  }
}

export async function listPublicScans(
  db: D1Database,
  options: { limit?: number; offset?: number; q?: string; risk?: string } = {},
): Promise<{ items: ScanListItem[]; total: number }> {
  const limit = Math.min(Math.max(options.limit ?? 20, 1), 50);
  const offset = Math.max(options.offset ?? 0, 0);
  const q = options.q?.trim().toLowerCase() || '';
  const risk = options.risk?.trim().toLowerCase() || '';

  const whereClauses: string[] = ['is_public = 1'];
  const params: Array<string | number> = [];

  if (q) {
    whereClauses.push('(LOWER(hostname) LIKE ? OR LOWER(normalized_url) LIKE ?)');
    params.push(`%${q}%`, `%${q}%`);
  }

  if (risk && ['low', 'medium', 'high', 'critical'].includes(risk)) {
    whereClauses.push('risk_level = ?');
    params.push(risk);
  }

  const whereSql = whereClauses.join(' AND ');

  const countRow = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM scans WHERE ${whereSql}`)
    .bind(...params)
    .first<{ cnt: number }>();

  const rows = await db
    .prepare(
      `SELECT id, hostname, normalized_url, resolved_ip, risk_level, grade, score,
              malware_count, blacklist_hits, warning_count, waf_detected, cms_name,
              ssl_valid, scan_duration_ms, created_at
       FROM scans
       WHERE ${whereSql}
       ORDER BY created_at DESC
       LIMIT ? OFFSET ?`,
    )
    .bind(...params, limit, offset)
    .all<{
      id: string;
      hostname: string;
      normalized_url: string;
      resolved_ip: string | null;
      risk_level: ScanListItem['riskLevel'];
      grade: ScanListItem['grade'];
      score: number;
      malware_count: number;
      blacklist_hits: number;
      warning_count: number;
      waf_detected: string | null;
      cms_name: string | null;
      ssl_valid: number;
      scan_duration_ms: number;
      created_at: string;
    }>();

  const items: ScanListItem[] = (rows.results ?? []).map((r) => ({
    id: r.id,
    hostname: r.hostname,
    normalizedUrl: r.normalized_url,
    resolvedIp: r.resolved_ip,
    riskLevel: r.risk_level,
    grade: r.grade,
    score: r.score,
    malwareCount: r.malware_count,
    blacklistHits: r.blacklist_hits,
    warningCount: r.warning_count,
    wafDetected: r.waf_detected,
    cmsName: r.cms_name,
    sslValid: r.ssl_valid === 1,
    scanDurationMs: r.scan_duration_ms,
    createdAt: r.created_at,
  }));

  return { items, total: countRow?.cnt ?? items.length };
}

export async function getPlatformStats(db: D1Database): Promise<PlatformStats> {
  const [scanAgg, feedAgg, lastSync] = await Promise.all([
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_scans,
           COALESCE(SUM(CASE WHEN malware_count > 0 THEN 1 ELSE 0 END), 0) AS threats_detected,
           COALESCE(SUM(CASE WHEN blacklist_hits > 0 THEN 1 ELSE 0 END), 0) AS blacklisted_sites,
           COALESCE(SUM(CASE WHEN malware_count = 0 AND blacklist_hits = 0 AND risk_level = 'low' THEN 1 ELSE 0 END), 0) AS clean_sites
         FROM scans`,
      )
      .first<{
        total_scans: number;
        threats_detected: number;
        blacklisted_sites: number;
        clean_sites: number;
      }>(),
    db
      .prepare('SELECT COUNT(*) AS cnt FROM threat_feeds')
      .first<{ cnt: number }>(),
    db
      .prepare('SELECT MAX(last_synced_at) AS latest FROM feed_sync_state WHERE status = ?')
      .bind('ok')
      .first<{ latest: string | null }>(),
  ]);

  return {
    totalScans: scanAgg?.total_scans ?? 0,
    threatsDetected: scanAgg?.threats_detected ?? 0,
    blacklistedSites: scanAgg?.blacklisted_sites ?? 0,
    cleanSites: scanAgg?.clean_sites ?? 0,
    cachedThreatIndicators: feedAgg?.cnt ?? 0,
    lastFeedSyncAt: lastSync?.latest ?? null,
  };
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function ipMatchesCidr(ipInt: number, cidr: string): boolean {
  const [netStr, prefixStr] = cidr.split('/');
  const netInt = ipv4ToInt(netStr);
  const prefix = Number.parseInt(prefixStr, 10);
  if (netInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    return false;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

export async function ensureThreatFeedsWarm(db: D1Database): Promise<void> {
  const state = await db
    .prepare(
      `SELECT
         SUM(CASE WHEN status = 'ok' AND record_count > 0 THEN 1 ELSE 0 END) AS ok_count,
         MAX(last_synced_at) AS latest
       FROM feed_sync_state`,
    )
    .first<{ ok_count: number | null; latest: string | null }>();
  if (state?.latest) {
    const ageMs = Date.now() - Date.parse(state.latest);
    const allHealthy = (state.ok_count ?? 0) >= 3;
    if (!Number.isNaN(ageMs) && ((allHealthy && ageMs < 6 * 3600_000) || (!allHealthy && ageMs < 15 * 60_000))) {
      return;
    }
  }
  await syncThreatFeeds(db);
}

async function replaceFeedRows(
  db: D1Database,
  source: string,
  rows: Array<{ indicator: string; indicatorType: string; threatType: string }>,
  nowIso: string,
): Promise<number> {
  await db.prepare('DELETE FROM threat_feeds WHERE source = ?').bind(source).run();

  const chunkSize = 80;
  for (let i = 0; i < rows.length; i += chunkSize) {
    const chunk = rows.slice(i, i + chunkSize);
    const stmts = chunk.map((r) =>
      db
        .prepare(
          `INSERT OR REPLACE INTO threat_feeds (source, indicator, indicator_type, threat_type, updated_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(source, r.indicator, r.indicatorType, r.threatType, nowIso),
    );
    await db.batch(stmts);
  }

  await db
    .prepare(
      `INSERT OR REPLACE INTO feed_sync_state (source, last_synced_at, record_count, status, error_message)
       VALUES (?, ?, ?, 'ok', NULL)`,
    )
    .bind(source, nowIso, rows.length)
    .run();

  return rows.length;
}

export async function syncThreatFeeds(
  db: D1Database,
): Promise<{ syncedSources: Record<string, number>; errors: Record<string, string> }> {
  const nowIso = new Date().toISOString();
  const syncedSources: Record<string, number> = {};
  const errors: Record<string, string> = {};

  // 1. OpenPhish active verified phishing feed
  try {
    const res = await fetch('https://openphish.com/feed.txt', {
      signal: AbortSignal.timeout(7000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const seen = new Map<string, { indicator: string; indicatorType: string; threatType: string }>();
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      try {
        const u = new URL(line);
        const host = u.hostname.toLowerCase();
        seen.set(`url:${u.href.toLowerCase()}`, {
          indicator: u.href.toLowerCase().slice(0, 512),
          indicatorType: 'url',
          threatType: 'phishing',
        });
        seen.set(`dom:${host}`, {
          indicator: host,
          indicatorType: 'domain',
          threatType: 'phishing',
        });
      } catch {
        // skip invalid line
      }
    }
    syncedSources.openphish = await replaceFeedRows(db, 'openphish', Array.from(seen.values()), nowIso);
  } catch (err) {
    errors.openphish = err instanceof Error ? err.message : String(err);
  }

  // 2. abuse.ch Feodo Tracker recommended C2 IP blocklist
  try {
    const res = await fetch('https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', {
      signal: AbortSignal.timeout(7000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const rows: Array<{ indicator: string; indicatorType: string; threatType: string }> = [];
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(line)) {
        rows.push({ indicator: line, indicatorType: 'ip', threatType: 'botnet_c2' });
      }
    }
    syncedSources.feodo_ip = await replaceFeedRows(db, 'feodo_ip', rows, nowIso);
  } catch (err) {
    errors.feodo_ip = err instanceof Error ? err.message : String(err);
  }

  // 3. Spamhaus DROP CIDR list (with FireHOL GitHub mirror fallback for edge compatibility)
  try {
    let text = '';
    const primaryRes = await fetch('https://www.spamhaus.org/drop/drop.txt', {
      signal: AbortSignal.timeout(6000),
    });
    if (primaryRes.ok) {
      text = await primaryRes.text();
    } else {
      const mirrorRes = await fetch(
        'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/spamhaus_drop.netset',
        { signal: AbortSignal.timeout(7000) },
      );
      if (!mirrorRes.ok) throw new Error(`HTTP ${primaryRes.status} / mirror HTTP ${mirrorRes.status}`);
      text = await mirrorRes.text();
    }

    const rows: Array<{ indicator: string; indicatorType: string; threatType: string }> = [];
    for (const rawLine of text.split(/\r?\n/)) {
      const clean = rawLine.split(';')[0]?.split('#')[0]?.trim();
      if (!clean) continue;
      if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(clean)) {
        rows.push({ indicator: clean, indicatorType: 'cidr', threatType: 'hijacked_netblock' });
      }
    }
    syncedSources.spamhaus_drop = await replaceFeedRows(db, 'spamhaus_drop', rows, nowIso);
  } catch (err) {
    errors.spamhaus_drop = err instanceof Error ? err.message : String(err);
  }

  for (const [source, msg] of Object.entries(errors)) {
    await db
      .prepare(
        `INSERT OR REPLACE INTO feed_sync_state (source, last_synced_at, record_count, status, error_message)
         VALUES (?, ?, COALESCE((SELECT record_count FROM feed_sync_state WHERE source = ?), 0), 'error', ?)`,
      )
      .bind(source, nowIso, source, msg.slice(0, 300))
      .run();
  }

  return { syncedSources, errors };
}

export async function lookupD1ThreatFeeds(
  db: D1Database,
  params: {
    hostname: string;
    rootDomain: string;
    normalizedUrl: string;
    resolvedIp: string | null;
  },
): Promise<{
  openphish: ThreatFeedMatch | null;
  feodoIp: ThreatFeedMatch | null;
  spamhausDrop: ThreatFeedMatch | null;
  feedHealth: Record<string, { ok: boolean; recordCount: number }>;
}> {
  const hostLower = params.hostname.toLowerCase();
  const rootLower = params.rootDomain.toLowerCase();
  const urlLower = params.normalizedUrl.toLowerCase();

  const [stateRows, domainMatch] = await Promise.all([
    db
      .prepare('SELECT source, status, record_count FROM feed_sync_state')
      .all<{ source: string; status: string; record_count: number }>(),
    db
      .prepare(
        `SELECT source, indicator, indicator_type, threat_type
         FROM threat_feeds
         WHERE source = 'openphish' AND indicator IN (?, ?, ?)
         LIMIT 1`,
      )
      .bind(urlLower, hostLower, rootLower)
      .first<{ source: string; indicator: string; indicator_type: string; threat_type: string }>(),
  ]);

  const feedHealth: Record<string, { ok: boolean; recordCount: number }> = {};
  for (const s of stateRows.results ?? []) {
    feedHealth[s.source] = { ok: s.status === 'ok' && s.record_count > 0, recordCount: s.record_count };
  }

  let feodoIp: ThreatFeedMatch | null = null;
  let spamhausDrop: ThreatFeedMatch | null = null;

  if (params.resolvedIp && /^\d{1,3}(\.\d{1,3}){3}$/.test(params.resolvedIp)) {
    const ipRow = await db
      .prepare(
        `SELECT source, indicator, indicator_type, threat_type
         FROM threat_feeds
         WHERE source = 'feodo_ip' AND indicator = ?
         LIMIT 1`,
      )
      .bind(params.resolvedIp)
      .first<{ source: string; indicator: string; indicator_type: string; threat_type: string }>();

    if (ipRow) {
      feodoIp = {
        source: ipRow.source,
        indicator: ipRow.indicator,
        indicatorType: ipRow.indicator_type,
        threatType: ipRow.threat_type,
      };
    }

    const firstOctet = params.resolvedIp.split('.')[0];
    const cidrRows = await db
      .prepare(
        `SELECT source, indicator, indicator_type, threat_type
         FROM threat_feeds
         WHERE source = 'spamhaus_drop' AND indicator LIKE ?`,
      )
      .bind(`${firstOctet}.%`)
      .all<{ source: string; indicator: string; indicator_type: string; threat_type: string }>();

    const ipInt = ipv4ToInt(params.resolvedIp);
    if (ipInt !== null) {
      for (const r of cidrRows.results ?? []) {
        if (ipMatchesCidr(ipInt, r.indicator)) {
          spamhausDrop = {
            source: r.source,
            indicator: r.indicator,
            indicatorType: r.indicator_type,
            threatType: r.threat_type,
          };
          break;
        }
      }
    }
  }

  return {
    openphish: domainMatch
      ? {
          source: domainMatch.source,
          indicator: domainMatch.indicator,
          indicatorType: domainMatch.indicator_type,
          threatType: domainMatch.threat_type,
        }
      : null,
    feodoIp,
    spamhausDrop,
    feedHealth,
  };
}
