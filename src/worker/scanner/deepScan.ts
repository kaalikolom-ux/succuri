import type {
  CrawledPageInfo,
  InspectedScriptInfo,
  MalwareFinding,
  SiteCheckReport,
} from '../../shared/types';
import { getScanById, updateScanReport } from '../db/repository';
import { runExtendedHardeningProbes } from '../lib/audit';
import { checkThirdPartyDomains } from '../lib/blacklists';
import {
  analyzeContentForMalware,
  computeScriptObfuscationScore,
  extractExternalScriptsWithMetadata,
  extractIframes,
  extractInternalPageLinks,
  extractMixedContent,
} from '../lib/malware';
import { isBlockedHostname, readBodyLimited } from '../lib/url';
import { BROWSER_UA, buildRecommendations, computeGradeAndRisk, extractTitleAndDescription } from './runScan';

function extractSitemapUrls(xml: string, rootDomain: string): string[] {
  const urls: string[] = [];
  const locRegex = /<loc>\s*(https?:\/\/[^<\s]+)\s*<\/loc>/gi;
  let match: RegExpExecArray | null;
  while ((match = locRegex.exec(xml)) !== null) {
    const raw = match[1].trim();
    if (/\.xml(\?|$)/i.test(raw)) continue; // skip nested sitemap index files
    try {
      const u = new URL(raw);
      const host = u.hostname.toLowerCase();
      if (host === rootDomain || host.endsWith(`.${rootDomain}`)) {
        urls.push(u.href);
      }
    } catch {
      // ignore
    }
    if (urls.length >= 20) break;
  }
  return urls;
}

export async function runDeepScanStage(
  db: D1Database,
  scanId: string,
): Promise<SiteCheckReport | null> {
  const report = await getScanById(db, scanId);
  if (!report) return null;
  if (report.deepScan?.completed) return report;

  const deepStart = Date.now();
  const origin = new URL(report.finalUrl).origin;
  const baseHost = new URL(report.finalUrl).hostname.toLowerCase();

  let requestsExecuted = report.deepScan?.totalRequestsExecuted ?? 0;
  let totalBytes = report.deepScan?.totalBytesAnalyzed ?? report.http.htmlBytes;

  // 1. Fetch robots.txt, sitemap.xml, and landing page HTML in parallel to discover internal attack surface
  const [robotsRes, sitemapRes, homeRes] = await Promise.all([
    fetch(`${origin}/robots.txt`, {
      headers: { 'User-Agent': BROWSER_UA },
      signal: AbortSignal.timeout(3500),
    }).catch(() => null),
    fetch(`${origin}/sitemap.xml`, {
      headers: { 'User-Agent': BROWSER_UA },
      signal: AbortSignal.timeout(4000),
    }).catch(() => null),
    report.http.reachable
      ? fetch(report.finalUrl, {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(5000),
        }).catch(() => null)
      : Promise.resolve(null),
  ]);
  requestsExecuted += 3;

  let robotsTxtFound = false;
  let sitemapFound = false;
  const candidateUrls = new Set<string>();

  if (robotsRes && robotsRes.ok && (robotsRes.headers.get('content-type') ?? '').toLowerCase().includes('text/plain')) {
    const { text, bytes } = await readBodyLimited(robotsRes, 40_000);
    totalBytes += bytes;
    if (/user-agent\s*:/i.test(text)) {
      robotsTxtFound = true;
      for (const line of text.split(/\r?\n/)) {
        const disallow = line.match(/^Disallow:\s*(\/[^\s#]+)/i);
        if (disallow?.[1] && disallow[1].length > 1 && !disallow[1].includes('*')) {
          candidateUrls.add(`${origin}${disallow[1]}`);
        }
      }
    }
  } else {
    await robotsRes?.body?.cancel();
  }

  if (sitemapRes && sitemapRes.ok && (sitemapRes.headers.get('content-type') ?? '').toLowerCase().includes('xml')) {
    const { text, bytes } = await readBodyLimited(sitemapRes, 150_000);
    totalBytes += bytes;
    if (text.includes('<urlset') || text.includes('<loc>')) {
      sitemapFound = true;
      for (const u of extractSitemapUrls(text, report.rootDomain)) {
        candidateUrls.add(u);
      }
    }
  } else {
    await sitemapRes?.body?.cancel();
  }

  const allScriptsMap = new Map<string, { url: string; hasSri: boolean }>();
  const thirdPartyMap = new Map<string, { script: boolean; iframe: boolean }>();

  const registerThirdParty = (urlStr: string, type: 'script' | 'iframe') => {
    try {
      const h = new URL(urlStr).hostname.toLowerCase();
      if (!h || h === baseHost || h.endsWith(`.${report.rootDomain}`)) return;
      const cur = thirdPartyMap.get(h) ?? { script: false, iframe: false };
      if (type === 'script') cur.script = true;
      else cur.iframe = true;
      thirdPartyMap.set(h, cur);
    } catch {
      // ignore
    }
  };

  for (const s of report.http.externalScripts) {
    allScriptsMap.set(s, { url: s, hasSri: false });
    registerThirdParty(s, 'script');
  }
  for (const frame of report.http.iframes) {
    registerThirdParty(frame.src, 'iframe');
  }

  if (homeRes && homeRes.ok) {
    const { text: homeHtml } = await readBodyLimited(homeRes, 600_000);
    for (const ref of extractExternalScriptsWithMetadata(homeHtml, report.finalUrl)) {
      allScriptsMap.set(ref.url, ref);
      registerThirdParty(ref.url, 'script');
    }
    for (const link of extractInternalPageLinks(homeHtml, report.finalUrl, report.rootDomain)) {
      candidateUrls.add(link);
    }
  } else {
    await homeRes?.body?.cancel();
  }

  // Always check common high-risk application routes if not already listed
  for (const p of ['/login', '/wp-login.php', '/checkout', '/cart', '/contact']) {
    candidateUrls.add(`${origin}${p}`);
  }
  const seenNormalizedUrls = new Set<string>([
    report.finalUrl.replace(/\/+$/, ''),
    report.normalizedUrl.replace(/\/+$/, ''),
  ]);
  const pagesToCrawl: string[] = [];
  for (const cand of candidateUrls) {
    const norm = cand.replace(/\/+$/, '');
    if (seenNormalizedUrls.has(norm)) continue;
    seenNormalizedUrls.add(norm);
    pagesToCrawl.push(cand);
    if (pagesToCrawl.length >= 7) break;
  }

  // 2. Crawl up to 7 additional internal pages
  const crawledPages: CrawledPageInfo[] = [...(report.deepScan?.pagesCrawled ?? [])];
  const mergedFindings: MalwareFinding[] = [...report.malware.findings];
  const seenFindingKeys = new Set(mergedFindings.map((f) => `${f.ruleId}:${f.location}`));
  const mixedUrls = new Set(report.ssl.mixedContentUrls);

  const addFindings = (items: MalwareFinding[]) => {
    for (const f of items) {
      const key = `${f.ruleId}:${f.location}`;
      if (seenFindingKeys.has(key)) continue;
      seenFindingKeys.add(key);
      mergedFindings.push({ ...f, id: `${f.ruleId}-${mergedFindings.length + 1}` });
    }
  };

  const pageResults = await Promise.all(
    pagesToCrawl.map(async (pageUrl) => {
      try {
        const parsed = new URL(pageUrl);
        if (isBlockedHostname(parsed.hostname)) return null;
        const res = await fetch(pageUrl, {
          headers: { 'User-Agent': BROWSER_UA },
          redirect: 'follow',
          signal: AbortSignal.timeout(4500),
        });
        const ct = (res.headers.get('content-type') ?? '').toLowerCase();
        if (!res.ok || (!ct.includes('text/html') && !ct.includes('application/xhtml'))) {
          await res.body?.cancel();
          return {
            url: pageUrl,
            path: parsed.pathname || '/',
            status: res.status,
            bytes: 0,
            html: '',
            title: null,
          };
        }
        const { text, bytes } = await readBodyLimited(res, 450_000);
        const { title } = extractTitleAndDescription(text);
        return {
          url: res.url || pageUrl,
          path: parsed.pathname || '/',
          status: res.status,
          bytes,
          html: text,
          title,
        };
      } catch {
        return null;
      }
    }),
  );
  requestsExecuted += pagesToCrawl.length;

  for (const p of pageResults) {
    if (!p) continue;
    totalBytes += p.bytes;
    let pageFindingsCount = 0;

    if (p.html) {
      for (const ref of extractExternalScriptsWithMetadata(p.html, p.url)) {
        if (!allScriptsMap.has(ref.url)) {
          allScriptsMap.set(ref.url, ref);
        }
        registerThirdParty(ref.url, 'script');
      }
      const frames = extractIframes(p.html, p.url, baseHost);
      for (const f of frames) registerThirdParty(f.src, 'iframe');

      for (const mUrl of extractMixedContent(p.html, p.url)) {
        mixedUrls.add(mUrl);
      }

      const pageFindings = analyzeContentForMalware({
        html: p.html,
        finalUrl: p.url,
        hostname: baseHost,
        externalScripts: [],
        iframes: frames,
        cloakingDiverged: false,
        cloakingDetail: '',
      });
      pageFindingsCount = pageFindings.length;
      addFindings(pageFindings);
    }

    crawledPages.push({
      url: p.url,
      path: p.path,
      status: p.status,
      bytes: p.bytes,
      findingsCount: pageFindingsCount,
      title: p.title,
    });
  }

  // 3. Fetch up to 10 additional external JS scripts discovered across internal pages
  const alreadyInspectedUrls = new Set((report.deepScan?.scriptsInspected ?? []).map((s) => s.url));
  const extraScripts = Array.from(allScriptsMap.values())
    .filter((s) => !alreadyInspectedUrls.has(s.url))
    .slice(0, 10);

  const extraScriptResults = await Promise.all(
    extraScripts.map(async (ref) => {
      try {
        const parsed = new URL(ref.url);
        if (isBlockedHostname(parsed.hostname)) return null;
        const res = await fetch(ref.url, {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4000),
        });
        if (!res.ok) {
          await res.body?.cancel();
          return null;
        }
        const { text, bytes } = await readBodyLimited(res, 250_000);
        return { url: ref.url, hasSri: ref.hasSri, body: text, bytes };
      } catch {
        return null;
      }
    }),
  );
  requestsExecuted += extraScripts.length;

  const validExtraScripts = extraScriptResults.filter(
    (s): s is { url: string; hasSri: boolean; body: string; bytes: number } => Boolean(s && s.bytes > 0),
  );

  if (validExtraScripts.length > 0) {
    const jsFindings = analyzeContentForMalware({
      html: '',
      finalUrl: report.finalUrl,
      hostname: baseHost,
      externalScripts: validExtraScripts,
      iframes: [],
      cloakingDiverged: false,
      cloakingDetail: '',
    });
    addFindings(jsFindings);
  }

  const allInspectedScripts: InspectedScriptInfo[] = [
    ...(report.deepScan?.scriptsInspected ?? []),
    ...validExtraScripts.map((s) => {
      totalBytes += s.bytes;
      let extDom: string | null = null;
      try {
        const h = new URL(s.url).hostname.toLowerCase();
        if (h !== baseHost && !h.endsWith(`.${report.rootDomain}`)) extDom = h;
      } catch {
        // ignore
      }
      return {
        url: s.url,
        bytes: s.bytes,
        hasSri: s.hasSri,
        externalDomain: extDom,
        obfuscationScore: computeScriptObfuscationScore(s.body),
        findingsCount: mergedFindings.filter((f) => f.location === s.url).length,
      };
    }),
  ];

  // 4. Third-party CDN / external domain blacklist verification + 10 extended hardening probes
  const thirdPartyEntries = Array.from(thirdPartyMap.entries()).map(([domain, roles]) => ({
    domain,
    role: (roles.script && roles.iframe ? 'both' : roles.script ? 'script' : 'iframe') as
      | 'script'
      | 'iframe'
      | 'both',
  }));

  const [thirdPartyResults, extendedHardening] = await Promise.all([
    checkThirdPartyDomains(db, thirdPartyEntries),
    report.http.reachable
      ? runExtendedHardeningProbes(report.finalUrl, report.hardening.checks)
      : Promise.resolve({ checks: report.hardening.checks, score: report.hardening.score, probesCount: 0 }),
  ]);
  requestsExecuted += Math.min(8, thirdPartyEntries.length) + extendedHardening.probesCount;

  // Flag any blacklisted third-party script/iframe domain as critical supply-chain malware
  let extraBlacklistHits = 0;
  for (const tp of thirdPartyResults) {
    if (tp.status === 'blacklisted') {
      extraBlacklistHits++;
      addFindings([
        {
          id: `MAL-3P-BLACKLISTED-${mergedFindings.length + 1}`,
          ruleId: 'MAL-3P-BLACKLISTED-DOMAIN',
          title: `Blacklisted Third-Party Resource Domain (${tp.domain})`,
          category: 'Malware',
          severity: 'critical',
          location: tp.domain,
          evidence: `${tp.role.toUpperCase()} loaded from blacklisted host ${tp.domain}: ${tp.detail}`,
          description:
            'The site loads an external script or iframe from a domain flagged for malware or phishing, indicating third-party script injection or Magecart compromise.',
          remediation:
            'Remove all references to this external host immediately and audit CMS templates and plugins for injection backdoors.',
        },
      ]);
    }
  }

  const sriMissingCount = Array.from(allScriptsMap.values()).filter((ref) => {
    try {
      const h = new URL(ref.url).hostname.toLowerCase();
      return h !== baseHost && !h.endsWith(`.${report.rootDomain}`) && !ref.hasSri;
    } catch {
      return false;
    }
  }).length;

  const updatedMixed = Array.from(mixedUrls).slice(0, 20);
  const sslIssues = [...report.ssl.issues];
  if (updatedMixed.length > report.ssl.mixedContentUrls.length) {
    const idx = sslIssues.findIndex((i) => i.includes('insecure HTTP subresource'));
    const msg = `${updatedMixed.length} insecure HTTP subresource reference(s) found across crawled pages.`;
    if (idx >= 0) sslIssues[idx] = msg;
    else sslIssues.push(msg);
  }

  const criticalMalwareCount = mergedFindings.filter((f) => f.severity === 'critical').length;
  const malwareStatus: SiteCheckReport['malware']['status'] = !report.http.reachable
    ? 'unscanned'
    : criticalMalwareCount > 0 || mergedFindings.some((f) => f.severity === 'high')
      ? 'infected'
      : mergedFindings.length > 0
        ? 'suspicious'
        : 'clean';

  const totalBlacklistHits = report.blacklists.hitCount + extraBlacklistHits;
  const outdatedSoftwareCount = report.software.technologies.filter((t) => t.outdated).length;
  const hardeningIssues = extendedHardening.checks.filter((c) => c.status !== 'pass').length;
  const headerFailures = report.headers.checks.filter((c) => c.status === 'fail').length;

  const scoring = computeGradeAndRisk({
    malwareCount: mergedFindings.length,
    criticalMalwareCount,
    blacklistHits: totalBlacklistHits,
    sslValid: report.ssl.valid,
    headersScore: report.headers.score,
    hardeningScore: extendedHardening.score,
    outdatedCount: outdatedSoftwareCount,
    wafDetected: report.waf.detected,
    reachable: report.http.reachable,
  });

  const deepDurationMs = Date.now() - deepStart;

  const updatedWithoutRecs: Omit<SiteCheckReport, 'recommendations'> = {
    ...report,
    scanDurationMs: report.scanDurationMs + deepDurationMs,
    summary: {
      ...report.summary,
      riskLevel: scoring.riskLevel,
      statusTitle: scoring.statusTitle,
      statusSubtitle: scoring.statusSubtitle,
      grade: scoring.grade,
      score: scoring.score,
      malwareCount: mergedFindings.length,
      blacklistHits: totalBlacklistHits,
      warningCount: headerFailures + hardeningIssues + outdatedSoftwareCount + sslIssues.length,
      hardeningIssues,
    },
    http: {
      ...report.http,
      externalScripts: Array.from(allScriptsMap.keys()).slice(0, 40),
      scannedScriptsCount: allInspectedScripts.length,
    },
    malware: {
      status: malwareStatus,
      findings: mergedFindings,
    },
    blacklists: {
      ...report.blacklists,
      hitCount: totalBlacklistHits,
      status: totalBlacklistHits > 0 ? 'blacklisted' : report.blacklists.status,
    },
    ssl: {
      ...report.ssl,
      mixedContentUrls: updatedMixed,
      issues: sslIssues,
    },
    hardening: {
      score: extendedHardening.score,
      checks: extendedHardening.checks,
    },
    deepScan: {
      completed: true,
      durationMs: deepDurationMs,
      totalRequestsExecuted: requestsExecuted,
      totalBytesAnalyzed: totalBytes,
      pagesCrawled: crawledPages,
      scriptsInspected: allInspectedScripts,
      thirdPartyDomains: thirdPartyResults,
      sitemapFound,
      robotsTxtFound,
      sriMissingCount,
    },
  };

  const finalReport: SiteCheckReport = {
    ...updatedWithoutRecs,
    recommendations: buildRecommendations(updatedWithoutRecs),
  };

  await updateScanReport(db, finalReport);
  return finalReport;
}
