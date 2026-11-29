export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface RedirectHop {
  url: string;
  status: number;
  location?: string;
}

export interface IframeInfo {
  src: string;
  hidden: boolean;
  external: boolean;
}

export interface MalwareFinding {
  id: string;
  ruleId: string;
  title: string;
  category:
    | 'Malware'
    | 'Skimmer'
    | 'SEO Spam'
    | 'Injection'
    | 'Cloaking'
    | 'Phishing'
    | 'Defacement'
    | 'Suspicious';
  severity: Severity;
  location: string;
  evidence: string;
  description: string;
  remediation: string;
}

export interface BlacklistEngineResult {
  id: string;
  name: string;
  category: 'DNS Threat Intel' | 'Phishing Feed' | 'Botnet & IP Intel' | 'Reputation API';
  status: 'clean' | 'blacklisted' | 'warning' | 'unavailable' | 'unconfigured';
  detail: string;
  referenceUrl?: string;
  durationMs?: number;
}

export interface HeaderCheckResult {
  header: string;
  status: 'pass' | 'warn' | 'fail';
  value: string | null;
  weight: number;
  recommendation: string;
}

export interface InfoLeakResult {
  header: string;
  value: string;
  recommendation: string;
}

export interface HardeningCheckResult {
  id: string;
  title: string;
  path: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  recommendation: string;
}

export interface DetectedTechnology {
  name: string;
  category: string;
  version: string | null;
  outdated: boolean;
  advisory?: string;
  evidence: string;
}

export interface CmsDetection {
  name: string;
  version: string | null;
  latestVersion: string | null;
  outdated: boolean;
  confidence: 'high' | 'medium' | 'low';
  evidence: string;
}

export interface RecommendationItem {
  priority: Severity;
  category: string;
  title: string;
  detail: string;
}

export interface CrawledPageInfo {
  url: string;
  path: string;
  status: number | null;
  bytes: number;
  findingsCount: number;
  title: string | null;
}

export interface InspectedScriptInfo {
  url: string;
  bytes: number;
  hasSri: boolean;
  externalDomain: string | null;
  obfuscationScore: number;
  findingsCount: number;
}

export interface ThirdPartyDomainCheck {
  domain: string;
  role: 'script' | 'iframe' | 'both';
  status: 'clean' | 'blacklisted' | 'unavailable';
  detail: string;
}

export interface DeepScanTelemetry {
  completed: boolean;
  durationMs: number;
  totalRequestsExecuted: number;
  totalBytesAnalyzed: number;
  pagesCrawled: CrawledPageInfo[];
  scriptsInspected: InspectedScriptInfo[];
  thirdPartyDomains: ThirdPartyDomainCheck[];
  sitemapFound: boolean;
  robotsTxtFound: boolean;
  sriMissingCount: number;
}

export interface SiteCheckReport {
  id: string;
  targetUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  hostname: string;
  rootDomain: string;
  resolvedIp: string | null;
  resolvedIpv6: string | null;
  ipInfo: {
    ip: string;
    org?: string;
    asn?: string;
    country?: string;
    city?: string;
  } | null;
  scannedAt: string;
  scanDurationMs: number;
  cached: boolean;
  isPublic: boolean;
  summary: {
    riskLevel: RiskLevel;
    statusTitle: string;
    statusSubtitle: string;
    grade: SecurityGrade;
    score: number;
    malwareCount: number;
    blacklistHits: number;
    warningCount: number;
    hardeningIssues: number;
    outdatedSoftwareCount: number;
    wafProtected: boolean;
    sslValid: boolean;
  };
  http: {
    reachable: boolean;
    fetchError: string | null;
    statusCode: number | null;
    statusText: string | null;
    responseTimeMs: number | null;
    redirectsHttps: boolean;
    redirectChain: RedirectHop[];
    htmlBytes: number;
    title: string | null;
    metaDescription: string | null;
    externalScripts: string[];
    scannedScriptsCount: number;
    iframes: IframeInfo[];
    externalLinksCount: number;
    cloakingCheck: {
      checked: boolean;
      diverged: boolean;
      summary: string;
      googlebotStatus?: number;
      googlebotLocation?: string;
    };
  };
  malware: {
    status: 'clean' | 'infected' | 'suspicious' | 'unscanned';
    findings: MalwareFinding[];
  };
  blacklists: {
    status: 'clean' | 'blacklisted' | 'warning';
    checkedCount: number;
    hitCount: number;
    engines: BlacklistEngineResult[];
  };
  ssl: {
    enabled: boolean;
    valid: boolean;
    hostnameMatches: boolean | null;
    selfSigned: boolean;
    protocol: string | null;
    subject: string | null;
    issuer: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    sans: string[];
    serialNumber: string | null;
    source: 'tls_socket' | 'certspotter' | 'crtsh' | 'https_probe' | 'none';
    mixedContentUrls: string[];
    issues: string[];
  };
  waf: {
    detected: boolean;
    provider: string | null;
    confidence: 'high' | 'medium' | 'none';
    evidence: string[];
    cdnDetected: string | null;
  };
  headers: {
    score: number;
    maxScore: number;
    raw: Array<{ name: string; value: string }>;
    checks: HeaderCheckResult[];
    infoLeaks: InfoLeakResult[];
    cookieIssues: string[];
  };
  hardening: {
    score: number;
    checks: HardeningCheckResult[];
  };
  software: {
    cms: CmsDetection | null;
    technologies: DetectedTechnology[];
    wpPlugins: Array<{ slug: string; version: string | null }>;
    wpThemes: Array<{ slug: string; version: string | null }>;
  };
  dns: {
    dnssec: boolean;
    a: string[];
    aaaa: string[];
    ns: string[];
    mx: Array<{ priority: number; exchange: string }>;
    txt: string[];
    caa: string[];
    spf: {
      present: boolean;
      record: string | null;
      valid: boolean;
      issue?: string;
    };
    dmarc: {
      present: boolean;
      record: string | null;
      policy: string | null;
      valid: boolean;
      issue?: string;
    };
    rdap: {
      registrar: string | null;
      createdAt: string | null;
      expiresAt: string | null;
      domainAgeDays: number | null;
      statuses: string[];
    } | null;
  };
  deepScan?: DeepScanTelemetry;
  recommendations: RecommendationItem[];
}

export interface ScanListItem {
  id: string;
  hostname: string;
  normalizedUrl: string;
  resolvedIp: string | null;
  riskLevel: RiskLevel;
  grade: SecurityGrade;
  score: number;
  malwareCount: number;
  blacklistHits: number;
  warningCount: number;
  wafDetected: string | null;
  cmsName: string | null;
  sslValid: boolean;
  scanDurationMs: number;
  createdAt: string;
}

export interface PlatformStats {
  totalScans: number;
  threatsDetected: number;
  blacklistedSites: number;
  cleanSites: number;
  cachedThreatIndicators: number;
  lastFeedSyncAt: string | null;
}
