import type {
  InspectedScriptInfo,
  RecommendationItem,
  RedirectHop,
  RiskLevel,
  SecurityGrade,
  SiteCheckReport,
} from '../../shared/types';
import { findRecentScanByNormalizedUrl, saveScanReport } from '../db/repository';
import { auditSecurityHeaders, detectSoftwareAndCms, detectWafAndCdn, runHardeningProbes } from '../lib/audit';
import { type OptionalThreatSecrets, runBlacklistChecks } from '../lib/blacklists';
import { fetchIpMetadata, inspectDnsAndDomain } from '../lib/dns';
import {
  analyzeContentForMalware,
  computeScriptObfuscationScore,
  extractExternalScriptsWithMetadata,
  extractIframes,
  extractMixedContent,
} from '../lib/malware';
import { inspectSslCertificate } from '../lib/tls';
import { isBlockedHostname, normalizeTargetUrl, readBodyLimited } from '../lib/url';

export const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const GOOGLEBOT_UA =
  'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

async function fetchWithRedirects(
  startUrl: string,
  userAgent: string,
): Promise<{
  response: Response | null;
  finalUrl: string;
  redirectChain: RedirectHop[];
  responseTimeMs: number | null;
  error: string | null;
}> {
  const chain: RedirectHop[] = [];
  let currentUrl = startUrl;
  const startMs = Date.now();

  for (let hop = 0; hop < 6; hop++) {
    let parsedCurrent: URL;
    try {
      parsedCurrent = new URL(currentUrl);
    } catch {
      return { response: null, finalUrl: currentUrl, redirectChain: chain, responseTimeMs: null, error: 'Invalid redirect URL' };
    }

    if (isBlockedHostname(parsedCurrent.hostname)) {
      return {
        response: null,
        finalUrl: currentUrl,
        redirectChain: chain,
        responseTimeMs: null,
        error: 'Blocked redirect to private or internal host',
      };
    }

    try {
      const res = await fetch(currentUrl, {
        method: 'GET',
        headers: {
          'User-Agent': userAgent,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        redirect: 'manual',
        signal: AbortSignal.timeout(7000),
      });

      const loc = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && loc) {
        await res.body?.cancel();
        const nextUrl = new URL(loc, currentUrl).href;
        chain.push({ url: currentUrl, status: res.status, location: nextUrl });
        currentUrl = nextUrl;
        continue;
      }

      return {
        response: res,
        finalUrl: currentUrl,
        redirectChain: chain,
        responseTimeMs: Date.now() - startMs,
        error: null,
      };
    } catch (err) {
      return {
        response: null,
        finalUrl: currentUrl,
        redirectChain: chain,
        responseTimeMs: null,
        error: err instanceof Error ? err.message : 'Network connection failed',
      };
    }
  }

  return {
    response: null,
    finalUrl: currentUrl,
    redirectChain: chain,
    responseTimeMs: null,
    error: 'Too many HTTP redirects (> 6)',
  };
}

async function checkHttpRedirectsToHttps(httpUrl: string): Promise<boolean> {
  try {
    const res = await fetch(httpUrl, {
      method: 'GET',
      headers: { 'User-Agent': BROWSER_UA },
      redirect: 'manual',
      signal: AbortSignal.timeout(4500),
    });
    await res.body?.cancel();
    const loc = res.headers.get('location') ?? '';
    return res.status >= 300 && res.status < 400 && loc.toLowerCase().startsWith('https://');
  } catch {
    return false;
  }
}

async function checkGooglebotCloaking(
  targetUrl: string,
  browserFinalUrl: string,
  browserStatus: number | null,
): Promise<{
  checked: boolean;
  diverged: boolean;
  summary: string;
  googlebotStatus?: number;
  googlebotLocation?: string;
}> {
  try {
    const botFetch = await fetchWithRedirects(targetUrl, GOOGLEBOT_UA);
    if (!botFetch.response) {
      return {
        checked: false,
        diverged: false,
        summary: 'Googlebot probe could not reach target.',
      };
    }
    await botFetch.response.body?.cancel();

    const browserHost = new URL(browserFinalUrl).hostname.toLowerCase();
    const botHost = new URL(botFetch.finalUrl).hostname.toLowerCase();

    if (botHost !== browserHost) {
      return {
        checked: true,
        diverged: true,
        summary: `Googlebot was redirected to external host "${botHost}" while standard browsers stayed on "${browserHost}".`,
        googlebotStatus: botFetch.response.status,
        googlebotLocation: botFetch.finalUrl,
      };
    }

    return {
      checked: true,
      diverged: false,
      summary: `Consistent response for browsers (${browserStatus ?? 'N/A'}) and Googlebot (${botFetch.response.status}).`,
      googlebotStatus: botFetch.response.status,
      googlebotLocation: botFetch.finalUrl,
    };
  } catch {
    return {
      checked: false,
      diverged: false,
      summary: 'Googlebot cloaking probe timed out.',
    };
  }
}

export function extractTitleAndDescription(html: string): { title: string | null; description: string | null } {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 160) : null;

  const descMatch = html.match(
    /<meta[^>]+name=['"]description['"][^>]+content=['"]([^'"]*)['"]/i,
  );
  const description = descMatch ? descMatch[1].replace(/\s+/g, ' ').trim().slice(0, 260) : null;
  return { title, description };
}

export function computeGradeAndRisk(params: {
  malwareCount: number;
  criticalMalwareCount: number;
  blacklistHits: number;
  sslValid: boolean;
  headersScore: number;
  hardeningScore: number;
  outdatedCount: number;
  wafDetected: boolean;
  reachable: boolean;
}): {
  score: number;
  grade: SecurityGrade;
  riskLevel: RiskLevel;
  statusTitle: string;
  statusSubtitle: string;
} {
  let score = 100;

  if (params.blacklistHits > 0) score -= 50 + Math.min(20, (params.blacklistHits - 1) * 10);
  if (params.criticalMalwareCount > 0) score -= 55;
  else if (params.malwareCount > 0) score -= 35;

  if (!params.sslValid) score -= 20;
  if (!params.wafDetected) score -= 8;

  score -= Math.round(((100 - params.headersScore) / 100) * 18);
  score -= Math.round(((100 - params.hardeningScore) / 100) * 20);
  score -= Math.min(15, params.outdatedCount * 7);

  if (!params.reachable) score = Math.min(score, 55);
  score = Math.max(0, Math.min(100, score));

  let grade: SecurityGrade = 'A+';
  if (score < 40) grade = 'F';
  else if (score < 55) grade = 'D';
  else if (score < 70) grade = 'C';
  else if (score < 85) grade = 'B';
  else if (score < 94) grade = 'A';

  let riskLevel: RiskLevel = 'low';
  let statusTitle = 'No Malware Found';
  let statusSubtitle = 'Site appears clean across malware signatures and checked threat blacklists.';

  if (params.blacklistHits > 0 || params.criticalMalwareCount > 0) {
    riskLevel = 'critical';
    grade = score >= 50 ? 'D' : 'F';
    statusTitle =
      params.blacklistHits > 0 && params.malwareCount > 0
        ? 'Malware Detected & Site Blacklisted'
        : params.blacklistHits > 0
          ? 'Website Blacklisted by Threat Intelligence'
          : 'Critical Malware / Injection Detected';
    statusSubtitle =
      'Immediate remediation recommended. Malicious indicators or active blacklist entries were detected.';
  } else if (params.malwareCount > 0 || params.hardeningScore < 70 || !params.sslValid) {
    riskLevel = 'high';
    statusTitle =
      params.malwareCount > 0
        ? 'Suspicious Code / Malware Indicators Found'
        : !params.sslValid
          ? 'SSL / Certificate Security Failure'
          : 'Critical Hardening Exposure Detected';
    statusSubtitle =
      'High-severity security issues were detected that expose visitors or server configuration.';
  } else if (params.headersScore < 65 || params.outdatedCount > 0 || !params.wafDetected) {
    riskLevel = 'medium';
    statusTitle = 'No Malware Found — Hardening Recommended';
    statusSubtitle =
      'No active malware or blacklisting detected, but security headers, WAF, or software updates need attention.';
  }

  return { score, grade, riskLevel, statusTitle, statusSubtitle };
}

export function buildRecommendations(report: Omit<SiteCheckReport, 'recommendations'>): RecommendationItem[] {
  const recs: RecommendationItem[] = [];

  for (const finding of report.malware.findings) {
    recs.push({
      priority: finding.severity,
      category: finding.category,
      title: finding.title,
      detail: finding.remediation,
    });
  }

  if (report.blacklists.hitCount > 0) {
    recs.push({
      priority: 'critical',
      category: 'Blacklist Removal',
      title: `Domain or IP flagged on ${report.blacklists.hitCount} threat intelligence source(s)`,
      detail:
        'Clean all malicious files/redirects first, confirm clean scan results, then submit delisting/review requests to the flagging authorities.',
    });
  }

  for (const h of report.hardening.checks) {
    if (h.status !== 'pass') {
      recs.push({
        priority: h.status === 'fail' ? 'critical' : 'medium',
        category: 'Server Hardening',
        title: h.title,
        detail: h.recommendation,
      });
    }
  }

  for (const issue of report.ssl.issues) {
    recs.push({
      priority: report.ssl.valid ? 'medium' : 'high',
      category: 'SSL / HTTPS',
      title: issue,
      detail: 'Install a valid CA-signed TLS certificate, enforce HTTPS redirects, and update http:// subresources to https://.',
    });
  }

  if (!report.waf.detected) {
    recs.push({
      priority: 'medium',
      category: 'Website Firewall',
      title: 'No Web Application Firewall (WAF) Detected',
      detail: 'Place your site behind Cloudflare WAF or Sucuri CloudProxy to block exploit bots, SQLi/XSS payloads, and DDoS traffic.',
    });
  }

  for (const hc of report.headers.checks) {
    if (hc.status === 'fail') {
      recs.push({
        priority: 'medium',
        category: 'Security Headers',
        title: `Missing ${hc.header} header`,
        detail: hc.recommendation,
      });
    }
  }

  if ((report.deepScan?.sriMissingCount ?? 0) > 0) {
    recs.push({
      priority: 'low',
      category: 'Supply-Chain Security',
      title: `${report.deepScan?.sriMissingCount} third-party script(s) lack Subresource Integrity (SRI)`,
      detail: 'Add `integrity="sha384-..."` and `crossorigin="anonymous"` on external CDN `<script>` tags to block third-party tampering.',
    });
  }

  for (const tech of report.software.technologies) {
    if (tech.outdated && tech.advisory) {
      recs.push({
        priority: 'high',
        category: 'Outdated Software',
        title: `${tech.name} ${tech.version ?? ''} is outdated`.trim(),
        detail: tech.advisory,
      });
    }
  }

  if (!report.dns.dmarc.valid) {
    recs.push({
      priority: 'low',
      category: 'Email & DNS Security',
      title: 'Strengthen DMARC email authentication',
      detail: report.dns.dmarc.issue || 'Publish a DMARC TXT record with p=quarantine or p=reject.',
    });
  }

  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  return recs.sort((a, b) => order[a.priority] - order[b.priority]).slice(0, 18);
}

export async function runSiteScan(params: {
  db: D1Database;
  rawTarget: string;
  forceRescan?: boolean;
  isPublic?: boolean;
  secrets: OptionalThreatSecrets;
}): Promise<SiteCheckReport> {
  const startedAt = Date.now();
  const target = normalizeTargetUrl(params.rawTarget);

  if (!params.forceRescan) {
    const cached = await findRecentScanByNormalizedUrl(params.db, target.normalizedUrl, 5);
    if (cached) {
      return cached;
    }
  }

  const dnsResult = await inspectDnsAndDomain(target.hostname, target.rootDomain, target.isIpTarget);
  if (dnsResult.resolvesPrivateIp) {
    throw new Error('Target domain resolves to a private or reserved IP address and cannot be scanned.');
  }

  const baselineResolves = dnsResult.dns.a.length > 0 || dnsResult.dns.aaaa.length > 0;

  const primaryFetch = await fetchWithRedirects(target.httpsUrl, BROWSER_UA);
  let activeFetch = primaryFetch;
  const httpsReachable = Boolean(primaryFetch.response);

  if (!primaryFetch.response) {
    const httpFallback = await fetchWithRedirects(target.httpUrl, BROWSER_UA);
    if (httpFallback.response) {
      activeFetch = httpFallback;
    }
  }

  const finalUrl = activeFetch.finalUrl || target.normalizedUrl;
  const finalHost = (() => {
    try {
      return new URL(finalUrl).hostname.toLowerCase();
    } catch {
      return target.hostname;
    }
  })();

  let html = '';
  let htmlBytes = 0;
  const responseHeaders = activeFetch.response ? activeFetch.response.headers : new Headers();
  if (activeFetch.response) {
    const bodyRead = await readBodyLimited(activeFetch.response, 1_500_000);
    html = bodyRead.text;
    htmlBytes = bodyRead.bytes;
  }

  const { title, description } = extractTitleAndDescription(html);
  const scriptRefs = extractExternalScriptsWithMetadata(html, finalUrl);
  const externalScriptUrls = scriptRefs.map((s) => s.url);
  const iframes = extractIframes(html, finalUrl, finalHost);
  const mixedContentUrls = extractMixedContent(html, finalUrl);

  const externalLinksCount = (html.match(/<a\b[^>]*\bhref\s*=\s*['"]https?:\/\//gi) ?? []).length;

  // Fetch up to 8 external scripts concurrently (max 250 KB each)
  const scriptsToScan = scriptRefs.slice(0, 8);
  const scriptFetchResults = await Promise.all(
    scriptsToScan.map(async (ref) => {
      try {
        const parsed = new URL(ref.url);
        if (isBlockedHostname(parsed.hostname)) {
          return { url: ref.url, hasSri: ref.hasSri, body: '', bytes: 0 };
        }
        const res = await fetch(ref.url, {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4000),
        });
        if (!res.ok) {
          await res.body?.cancel();
          return { url: ref.url, hasSri: ref.hasSri, body: '', bytes: 0 };
        }
        const { text, bytes } = await readBodyLimited(res, 250_000);
        return { url: ref.url, hasSri: ref.hasSri, body: text, bytes };
      } catch {
        return { url: ref.url, hasSri: ref.hasSri, body: '', bytes: 0 };
      }
    }),
  );

  const isWordPress =
    html.includes('/wp-content/') ||
    html.includes('/wp-includes/') ||
    /wordpress/i.test(html);

  const [
    redirectsHttps,
    cloakingCheck,
    blacklists,
    ssl,
    software,
    hardening,
    ipInfo,
  ] = await Promise.all([
    checkHttpRedirectsToHttps(target.httpUrl),
    activeFetch.response
      ? checkGooglebotCloaking(finalUrl, finalUrl, activeFetch.response.status)
      : Promise.resolve({
          checked: false,
          diverged: false,
          summary: 'Skipped because target did not respond.',
        }),
    runBlacklistChecks({
      db: params.db,
      hostname: target.hostname,
      rootDomain: target.rootDomain,
      normalizedUrl: target.normalizedUrl,
      resolvedIp: dnsResult.resolvedIp,
      baselineResolves,
      isIpTarget: target.isIpTarget,
      domainAgeDays: dnsResult.dns.rdap?.domainAgeDays ?? null,
      secrets: params.secrets,
    }),
    inspectSslCertificate(target.hostname, httpsReachable, mixedContentUrls),
    detectSoftwareAndCms(html, responseHeaders),
    activeFetch.response
      ? runHardeningProbes(finalUrl, isWordPress)
      : Promise.resolve({ score: 100, checks: [] }),
    dnsResult.resolvedIp ? fetchIpMetadata(dnsResult.resolvedIp) : Promise.resolve(null),
  ]);

  if (ssl.enabled && !redirectsHttps) {
    ssl.issues.unshift('HTTP (port 80) does not automatically redirect to HTTPS.');
  }

  const malwareFindings = activeFetch.response
    ? analyzeContentForMalware({
        html,
        finalUrl,
        hostname: finalHost,
        externalScripts: scriptFetchResults,
        iframes,
        cloakingDiverged: cloakingCheck.diverged,
        cloakingDetail: cloakingCheck.summary,
      })
    : [];

  const waf = detectWafAndCdn(responseHeaders, dnsResult.dns.ns, html);
  const headersAudit = auditSecurityHeaders(responseHeaders, finalUrl.startsWith('https://'));

  const criticalMalwareCount = malwareFindings.filter((f) => f.severity === 'critical').length;
  const malwareStatus: SiteCheckReport['malware']['status'] = !activeFetch.response
    ? 'unscanned'
    : criticalMalwareCount > 0 || malwareFindings.some((f) => f.severity === 'high')
      ? 'infected'
      : malwareFindings.length > 0
        ? 'suspicious'
        : 'clean';

  const outdatedSoftwareCount = software.technologies.filter((t) => t.outdated).length;
  const hardeningIssues = hardening.checks.filter((c) => c.status !== 'pass').length;
  const headerFailures = headersAudit.checks.filter((c) => c.status === 'fail').length;

  const scoring = computeGradeAndRisk({
    malwareCount: malwareFindings.length,
    criticalMalwareCount,
    blacklistHits: blacklists.hitCount,
    sslValid: ssl.valid,
    headersScore: headersAudit.score,
    hardeningScore: hardening.score,
    outdatedCount: outdatedSoftwareCount,
    wafDetected: waf.detected,
    reachable: Boolean(activeFetch.response),
  });

  const scriptsInspected: InspectedScriptInfo[] = scriptFetchResults
    .filter((s) => s.bytes > 0)
    .map((s) => {
      let extDom: string | null = null;
      try {
        const h = new URL(s.url).hostname.toLowerCase();
        if (h !== finalHost && !h.endsWith(`.${target.rootDomain}`)) {
          extDom = h;
        }
      } catch {
        // ignore
      }
      return {
        url: s.url,
        bytes: s.bytes,
        hasSri: s.hasSri,
        externalDomain: extDom,
        obfuscationScore: computeScriptObfuscationScore(s.body),
        findingsCount: malwareFindings.filter((f) => f.location === s.url).length,
      };
    });

  const sriMissingCount = scriptRefs.filter((ref) => {
    try {
      const h = new URL(ref.url).hostname.toLowerCase();
      return h !== finalHost && !h.endsWith(`.${target.rootDomain}`) && !ref.hasSri;
    } catch {
      return false;
    }
  }).length;

  const totalBytesAnalyzed =
    htmlBytes + scriptFetchResults.reduce((sum, s) => sum + s.bytes, 0);

  const scanDurationMs = Date.now() - startedAt;
  const id = crypto.randomUUID().split('-')[0] + '-' + crypto.randomUUID().split('-')[1];

  const finalPath = (() => {
    try {
      return new URL(finalUrl).pathname || '/';
    } catch {
      return '/';
    }
  })();

  const baseReport: Omit<SiteCheckReport, 'recommendations'> = {
    id,
    targetUrl: target.rawInput,
    normalizedUrl: target.normalizedUrl,
    finalUrl,
    hostname: target.hostname,
    rootDomain: target.rootDomain,
    resolvedIp: dnsResult.resolvedIp,
    resolvedIpv6: dnsResult.resolvedIpv6,
    ipInfo,
    scannedAt: new Date().toISOString(),
    scanDurationMs,
    cached: false,
    isPublic: params.isPublic ?? true,
    summary: {
      riskLevel: scoring.riskLevel,
      statusTitle: scoring.statusTitle,
      statusSubtitle: scoring.statusSubtitle,
      grade: scoring.grade,
      score: scoring.score,
      malwareCount: malwareFindings.length,
      blacklistHits: blacklists.hitCount,
      warningCount: headerFailures + hardeningIssues + outdatedSoftwareCount + ssl.issues.length,
      hardeningIssues,
      outdatedSoftwareCount,
      wafProtected: waf.detected,
      sslValid: ssl.valid,
    },
    http: {
      reachable: Boolean(activeFetch.response),
      fetchError: activeFetch.error,
      statusCode: activeFetch.response?.status ?? null,
      statusText: activeFetch.response?.statusText ?? null,
      responseTimeMs: activeFetch.responseTimeMs,
      redirectsHttps,
      redirectChain: activeFetch.redirectChain,
      htmlBytes,
      title,
      metaDescription: description,
      externalScripts: externalScriptUrls.slice(0, 30),
      scannedScriptsCount: scriptsInspected.length,
      iframes: iframes.slice(0, 20),
      externalLinksCount,
      cloakingCheck,
    },
    malware: {
      status: malwareStatus,
      findings: malwareFindings,
    },
    blacklists,
    ssl,
    waf,
    headers: headersAudit,
    hardening,
    software,
    dns: dnsResult.dns,
    deepScan: {
      completed: false,
      durationMs: 0,
      totalRequestsExecuted:
        10 + activeFetch.redirectChain.length + 1 + scriptsToScan.length + hardening.checks.length + 6,
      totalBytesAnalyzed,
      pagesCrawled: activeFetch.response
        ? [
            {
              url: finalUrl,
              path: finalPath,
              status: activeFetch.response.status,
              bytes: htmlBytes,
              findingsCount: malwareFindings.filter((f) => f.location === finalUrl).length,
              title,
            },
          ]
        : [],
      scriptsInspected,
      thirdPartyDomains: [],
      sitemapFound: false,
      robotsTxtFound: false,
      sriMissingCount,
    },
  };

  const report: SiteCheckReport = {
    ...baseReport,
    recommendations: buildRecommendations(baseReport),
  };

  await saveScanReport(params.db, report);
  return report;
}
