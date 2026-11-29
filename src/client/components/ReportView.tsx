import { useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Bug,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  Flame,
  Globe,
  Lock,
  Printer,
  Radar,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Wrench,
  XCircle,
} from 'lucide-react';
import type { RiskLevel, Severity, SiteCheckReport } from '../../shared/types';
import type { ScanPhase } from './ScannerHero';

interface ReportViewProps {
  report: SiteCheckReport;
  rescanning: boolean;
  scanPhase?: ScanPhase;
  onRunDeepScan?: () => void;
  onRescan: () => void;
  onBack: () => void;
}

type ReportTab =
  | 'malware'
  | 'blacklists'
  | 'ssl'
  | 'waf-dns'
  | 'headers-hardening'
  | 'software';

const RISK_STYLES: Record<
  RiskLevel,
  {
    banner: string;
    badge: string;
    gradeBg: string;
    icon: React.ReactNode;
    label: string;
  }
> = {
  low: {
    banner:
      'border-emerald-200 bg-emerald-50/90 text-emerald-950 dark:border-emerald-800/80 dark:bg-emerald-950/35 dark:text-emerald-100',
    badge:
      'bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-900/70 dark:text-emerald-200 dark:border-emerald-700',
    gradeBg: 'bg-emerald-600 text-white',
    icon: <ShieldCheck className="h-7 w-7 text-emerald-600 dark:text-emerald-400" />,
    label: 'Minimal Security Risk',
  },
  medium: {
    banner:
      'border-amber-200 bg-amber-50/90 text-amber-950 dark:border-amber-800/80 dark:bg-amber-950/30 dark:text-amber-100',
    badge:
      'bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-900/70 dark:text-amber-200 dark:border-amber-700',
    gradeBg: 'bg-amber-500 text-white',
    icon: <AlertTriangle className="h-7 w-7 text-amber-600 dark:text-amber-400" />,
    label: 'Medium Security Risk',
  },
  high: {
    banner:
      'border-orange-300 bg-orange-50/90 text-orange-950 dark:border-orange-800/80 dark:bg-orange-950/30 dark:text-orange-100',
    badge:
      'bg-orange-100 text-orange-900 border-orange-300 dark:bg-orange-900/70 dark:text-orange-200 dark:border-orange-700',
    gradeBg: 'bg-orange-600 text-white',
    icon: <ShieldAlert className="h-7 w-7 text-orange-600 dark:text-orange-400" />,
    label: 'High Security Risk',
  },
  critical: {
    banner:
      'border-rose-300 bg-rose-50/95 text-rose-950 dark:border-rose-800/80 dark:bg-rose-950/35 dark:text-rose-100',
    badge:
      'bg-rose-100 text-rose-900 border-rose-300 dark:bg-rose-900/70 dark:text-rose-200 dark:border-rose-700',
    gradeBg: 'bg-rose-600 text-white',
    icon: <Flame className="h-7 w-7 text-rose-600 dark:text-rose-400" />,
    label: 'Critical Security Risk',
  },
};

function InlineCodeText({ text }: { text: string }) {
  const parts = text.split(/(`[^`]+`)/g);
  return (
    <>
      {parts.map((part, idx) =>
        part.startsWith('`') && part.endsWith('`') && part.length > 2 ? (
          <code
            key={idx}
            className="rounded bg-slate-200/75 px-1 py-0.5 font-mono text-[11px] text-slate-900 dark:bg-slate-800 dark:text-emerald-300"
          >
            {part.slice(1, -1)}
          </code>
        ) : (
          <span key={idx}>{part}</span>
        ),
      )}
    </>
  );
}

function severityBadge(sev: Severity) {
  const map: Record<Severity, string> = {
    critical: 'bg-rose-100 text-rose-800 border-rose-200 dark:bg-rose-950/80 dark:text-rose-300 dark:border-rose-800',
    high: 'bg-orange-100 text-orange-800 border-orange-200 dark:bg-orange-950/80 dark:text-orange-300 dark:border-orange-800',
    medium: 'bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-950/80 dark:text-amber-300 dark:border-amber-800',
    low: 'bg-sky-100 text-sky-800 border-sky-200 dark:bg-sky-950/80 dark:text-sky-300 dark:border-sky-800',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${map[sev]}`}
    >
      {sev}
    </span>
  );
}

export function ReportView({
  report,
  rescanning,
  scanPhase = 'idle',
  onRunDeepScan,
  onRescan,
  onBack,
}: ReportViewProps) {
  const [activeTab, setActiveTab] = useState<ReportTab>(() => {
    if (report.malware.findings.length > 0) return 'malware';
    if (report.blacklists.hitCount > 0) return 'blacklists';
    return 'malware';
  });
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedConfig, setCopiedConfig] = useState(false);

  const style = RISK_STYLES[report.summary.riskLevel];
  const shareUrl = `${window.location.origin}/scan/${report.id}`;

  const copyShareLink = async () => {
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 2000);
    } catch {
      // ignore
    }
  };

  const downloadJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sitecheck-${report.hostname}-${report.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const tabs: Array<{ id: ReportTab; label: string; badge?: string; alert?: boolean }> = [
    {
      id: 'malware',
      label: 'Malware & Crawl',
      badge: String(report.malware.findings.length),
      alert: report.malware.findings.length > 0,
    },
    {
      id: 'blacklists',
      label: 'Blacklists',
      badge: `${report.blacklists.hitCount}/${report.blacklists.checkedCount}`,
      alert: report.blacklists.hitCount > 0,
    },
    {
      id: 'ssl',
      label: 'SSL / HTTPS',
      badge: report.ssl.valid ? 'Valid' : 'Issue',
      alert: !report.ssl.valid,
    },
    {
      id: 'waf-dns',
      label: 'Firewall & DNS',
      badge: report.waf.detected ? 'Protected' : 'No WAF',
    },
    {
      id: 'headers-hardening',
      label: 'Headers & Hardening',
      badge: `${report.headers.score}/100`,
      alert: report.summary.hardeningIssues > 0,
    },
    {
      id: 'software',
      label: 'Software & CMS',
      badge: report.software.cms?.name ?? `${report.software.technologies.length}`,
      alert: report.summary.outdatedSoftwareCount > 0,
    },
  ];

  const recommendedNginxHeaders = [
    'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    'add_header X-Frame-Options "SAMEORIGIN" always;',
    'add_header X-Content-Type-Options "nosniff" always;',
    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
  ].join('\n');

  const toolBtnCls =
    'inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 cursor-pointer';

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      {/* Top Toolbar */}
      <div className="no-print mb-5 flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 cursor-pointer"
        >
          <ArrowLeft className="h-4 w-4" />
          New Scan
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={copyShareLink} className={toolBtnCls}>
            <Copy className="h-3.5 w-3.5" />
            {copiedLink ? 'Copied URL!' : 'Copy Report Link'}
          </button>

          <button type="button" onClick={downloadJson} className={toolBtnCls}>
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>

          <button type="button" onClick={() => window.print()} className={toolBtnCls}>
            <Printer className="h-3.5 w-3.5" />
            Print / PDF
          </button>

          <button
            type="button"
            onClick={onRescan}
            disabled={rescanning}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 disabled:opacity-60 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`} />
            {rescanning ? 'Rescanning...' : 'Force Rescan'}
          </button>
        </div>
      </div>

      {/* Executive Summary Banner */}
      <div className={`rounded-2xl border p-6 shadow-sm ${style.banner}`}>
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-4">
            <div className="rounded-xl bg-white/85 p-3 shadow-sm dark:bg-slate-900/90">{style.icon}</div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${style.badge}`}>
                  {style.label}
                </span>
                {report.deepScan?.completed ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-white/85 px-2.5 py-0.5 text-xs font-semibold text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300">
                    <Radar className="h-3 w-3" />
                    Deep Scan ({report.deepScan.totalRequestsExecuted} checks •{' '}
                    {(report.deepScan.totalBytesAnalyzed / 1024).toFixed(1)} KB)
                  </span>
                ) : (
                  onRunDeepScan && (
                    <button
                      type="button"
                      disabled={rescanning}
                      onClick={onRunDeepScan}
                      className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-white/90 px-2.5 py-0.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200 cursor-pointer"
                    >
                      <Radar className={`h-3 w-3 ${scanPhase === 'deep' ? 'animate-spin' : ''}`} />
                      {scanPhase === 'deep' ? 'Running Deep Crawl...' : 'Run Deep Multi-Page Crawl'}
                    </button>
                  )
                )}
                {report.cached && (
                  <span className="rounded-full border border-slate-300 bg-white/80 px-2.5 py-0.5 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900/80 dark:text-slate-300">
                    Cached (&lt;5m)
                  </span>
                )}
                {!report.isPublic && (
                  <span className="rounded-full border border-slate-300 bg-white/80 px-2.5 py-0.5 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900/80 dark:text-slate-300">
                    Unlisted Report
                  </span>
                )}
              </div>
              <h2 className="mt-2 text-2xl font-bold tracking-tight">{report.summary.statusTitle}</h2>
              <p className="mt-1 text-sm opacity-90">{report.summary.statusSubtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-4 self-start rounded-xl border border-black/10 bg-white/90 px-4 py-3 text-slate-900 shadow-sm dark:border-white/10 dark:bg-slate-900/90 dark:text-slate-100 md:self-center">
            <div
              className={`flex h-14 w-14 items-center justify-center rounded-xl text-2xl font-extrabold shadow-inner ${style.gradeBg}`}
            >
              {report.summary.grade}
            </div>
            <div>
              <div className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Security Score
              </div>
              <div className="text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
                {report.summary.score}
                <span className="text-sm font-normal text-slate-500 dark:text-slate-400"> / 100</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Scanned in {(report.scanDurationMs / 1000).toFixed(2)}s
              </div>
            </div>
          </div>
        </div>

        {/* Target Metadata Strip */}
        <div className="mt-6 grid gap-3 border-t border-black/10 pt-4 text-xs dark:border-white/10 sm:grid-cols-2 lg:grid-cols-4">
          <MetaItem label="Scanned Domain" value={report.hostname} mono />
          <MetaItem
            label="Final URL"
            value={report.finalUrl}
            mono
            sub={report.http.statusCode ? `HTTP ${report.http.statusCode}` : report.http.fetchError ?? 'Unreachable'}
          />
          <MetaItem
            label="Server IP / Hosting"
            value={report.resolvedIp ?? 'Unresolved'}
            mono
            sub={
              report.ipInfo?.org
                ? `${report.ipInfo.org}${report.ipInfo.country ? ` (${report.ipInfo.country})` : ''}`
                : undefined
            }
          />
          <MetaItem
            label="CMS & Timestamp"
            value={report.software.cms ? `${report.software.cms.name} ${report.software.cms.version ?? ''}`.trim() : 'Custom / Unknown'}
            sub={new Date(report.scannedAt).toLocaleString()}
          />
        </div>
      </div>

      {/* Sucuri-Style 4 Quadrant Status Cards */}
      <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <QuadrantCard
          title="Website Malware"
          icon={<Bug className="h-5 w-5" />}
          ok={report.malware.findings.length === 0 && report.http.reachable}
          statusText={
            !report.http.reachable
              ? 'Site Unreachable'
              : report.malware.findings.length === 0
                ? 'No Malware Found'
                : `${report.malware.findings.length} Threat(s) Found`
          }
          detail={`Crawled ${report.deepScan?.pagesCrawled.length ?? 1} page(s) (${((report.deepScan?.totalBytesAnalyzed ?? report.http.htmlBytes) / 1024).toFixed(1)} KB) & ${report.http.scannedScriptsCount} script(s)`}
          onClick={() => setActiveTab('malware')}
        />
        <QuadrantCard
          title="Blacklist Status"
          icon={<ShieldAlert className="h-5 w-5" />}
          ok={report.blacklists.hitCount === 0}
          statusText={
            report.blacklists.hitCount === 0
              ? 'Site is Not Blacklisted'
              : `Flagged on ${report.blacklists.hitCount} Engine(s)`
          }
          detail={`Verified across ${report.blacklists.checkedCount} live threat authorities`}
          onClick={() => setActiveTab('blacklists')}
        />
        <QuadrantCard
          title="Website Firewall"
          icon={report.waf.detected ? <Shield className="h-5 w-5" /> : <ShieldOff className="h-5 w-5" />}
          ok={report.waf.detected}
          warn={!report.waf.detected}
          statusText={report.waf.detected ? 'WAF Detected' : 'No WAF Detected'}
          detail={report.waf.provider ?? 'Consider Cloudflare WAF or Sucuri CloudProxy'}
          onClick={() => setActiveTab('waf-dns')}
        />
        <QuadrantCard
          title="SSL & Hardening"
          icon={<Lock className="h-5 w-5" />}
          ok={report.ssl.valid && report.headers.score >= 70 && report.summary.hardeningIssues === 0}
          warn={report.ssl.valid && (report.headers.score < 70 || report.summary.hardeningIssues > 0)}
          statusText={report.ssl.valid ? `SSL Valid • Headers ${report.headers.score}%` : 'SSL / TLS Issue'}
          detail={
            report.ssl.daysRemaining !== null
              ? `Cert expires in ${report.ssl.daysRemaining} day(s) • ${report.summary.hardeningIssues} hardening warning(s)`
              : `${report.summary.hardeningIssues} hardening warning(s)`
          }
          onClick={() => setActiveTab('headers-hardening')}
        />
      </div>

      {/* Prioritized Remediation Queue */}
      {report.recommendations.length > 0 && (
        <div className="mt-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Wrench className="h-4 w-4 text-slate-600 dark:text-slate-400" />
            Prioritized Security Recommendations ({report.recommendations.length})
          </div>
          <div className="mt-3 grid gap-2.5 md:grid-cols-2">
            {report.recommendations.slice(0, 6).map((rec, i) => (
              <div
                key={`${rec.category}-${i}`}
                className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-800/50"
              >
                <div className="mt-0.5 shrink-0">{severityBadge(rec.priority)}</div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{rec.title}</div>
                  <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                    <InlineCodeText text={rec.detail} />
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Detailed Inspection Tabs */}
      <div className="mt-8">
        <div className="no-print flex flex-wrap gap-1.5 border-b border-slate-200 pb-2 dark:border-slate-800">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white shadow-sm dark:bg-emerald-600 dark:text-white'
                    : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-50 hover:text-slate-900 dark:bg-slate-900 dark:text-slate-300 dark:border-slate-800 dark:hover:bg-slate-800 dark:hover:text-white'
                }`}
              >
                <span>{tab.label}</span>
                {tab.badge && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[10px] tabular-nums ${
                      active
                        ? 'bg-white/20 text-white'
                        : tab.alert
                          ? 'bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300'
                          : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                    }`}
                  >
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        <div className="mt-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900 sm:p-6">
          {activeTab === 'malware' && <MalwareTab report={report} />}
          {activeTab === 'blacklists' && <BlacklistsTab report={report} />}
          {activeTab === 'ssl' && <SslTab report={report} />}
          {activeTab === 'waf-dns' && <WafDnsTab report={report} />}
          {activeTab === 'headers-hardening' && (
            <HeadersHardeningTab
              report={report}
              recommendedNginxHeaders={recommendedNginxHeaders}
              copiedConfig={copiedConfig}
              onCopyConfig={async () => {
                await navigator.clipboard.writeText(recommendedNginxHeaders).catch(() => {});
                setCopiedConfig(true);
                setTimeout(() => setCopiedConfig(false), 2000);
              }}
            />
          )}
          {activeTab === 'software' && <SoftwareTab report={report} />}
        </div>
      </div>

      {/* Transparent Remote Scanner Disclosure */}
      <div className="mt-6 rounded-xl border border-slate-200 bg-slate-100/70 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-400">
        <strong className="text-slate-800 dark:text-slate-200">Remote Scanner Scope:</strong> SiteCheck inspects
        publicly accessible HTTP/HTTPS responses, client-side JavaScript, TLS handshakes, DNS/RDAP records, and
        public threat-intelligence feeds. Like all external scanners, it cannot inspect private server files, internal
        databases, or authenticated backend code.
      </div>
    </div>
  );
}

function MetaItem({
  label,
  value,
  sub,
  mono,
}: {
  label: string;
  value: string;
  sub?: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <div className="text-[11px] font-medium uppercase tracking-wider opacity-70">{label}</div>
      <div className={`mt-0.5 truncate font-semibold ${mono ? 'font-mono text-xs' : 'text-xs'}`} title={value}>
        {value}
      </div>
      {sub && (
        <div className="truncate text-[11px] opacity-75" title={sub}>
          {sub}
        </div>
      )}
    </div>
  );
}

function QuadrantCard({
  title,
  icon,
  ok,
  warn,
  statusText,
  detail,
  onClick,
}: {
  title: string;
  icon: React.ReactNode;
  ok: boolean;
  warn?: boolean;
  statusText: string;
  detail: string;
  onClick: () => void;
}) {
  const accent = ok
    ? 'border-emerald-200 bg-white hover:border-emerald-300 dark:border-emerald-800/70 dark:bg-slate-900 dark:hover:border-emerald-700'
    : warn
      ? 'border-amber-200 bg-amber-50/40 hover:border-amber-300 dark:border-amber-800/70 dark:bg-amber-950/20 dark:hover:border-amber-700'
      : 'border-rose-200 bg-rose-50/40 hover:border-rose-300 dark:border-rose-800/70 dark:bg-rose-950/20 dark:hover:border-rose-700';

  const iconColor = ok
    ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400'
    : warn
      ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400'
      : 'bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-400';

  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-2xl border p-4 text-left shadow-sm transition cursor-pointer ${accent}`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          {title}
        </span>
        <div className={`rounded-lg p-1.5 ${iconColor}`}>{icon}</div>
      </div>
      <div className="mt-2.5 text-base font-bold text-slate-900 dark:text-white">{statusText}</div>
      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 line-clamp-2">{detail}</p>
    </button>
  );
}

function MalwareTab({ report }: { report: SiteCheckReport }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">Malware, Virus &amp; Injection Scan</h3>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Analyzed main HTML document, inline JavaScript, iframes, credential forms, external scripts, and
          Googlebot conditional cloaking behavior.
        </p>
      </div>

      {!report.http.reachable && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/40 dark:text-rose-200">
          Target website could not be reached ({report.http.fetchError || 'connection failed'}). HTML and script
          malware checks could not run.
        </div>
      )}

      {report.http.reachable && report.malware.findings.length === 0 && (
        <div className="flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-emerald-950 dark:border-emerald-800/80 dark:bg-emerald-950/35 dark:text-emerald-100">
          <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <div>
            <div className="text-sm font-bold">No Known Malware Signatures or Suspicious Injections Found</div>
            <p className="mt-0.5 text-xs text-emerald-800 dark:text-emerald-300">
              Deeply inspected {report.deepScan?.pagesCrawled.length ?? 1} page(s) (
              {((report.deepScan?.totalBytesAnalyzed ?? report.http.htmlBytes) / 1024).toFixed(1)} KB total),{' '}
              {report.http.scannedScriptsCount} external script file(s),{' '}
              {report.deepScan?.thirdPartyDomains.length ?? 0} third-party domain(s), and{' '}
              {report.http.iframes.length} iframe(s).
            </p>
          </div>
        </div>
      )}

      {report.malware.findings.length > 0 && (
        <div className="space-y-3">
          {report.malware.findings.map((f) => (
            <div
              key={f.id}
              className="rounded-xl border border-rose-200 bg-rose-50/40 p-4 dark:border-rose-800/80 dark:bg-rose-950/25"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {severityBadge(f.severity)}
                  <span className="rounded bg-slate-200/80 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                    {f.category}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{f.ruleId}</span>
                </div>
              </div>
              <h4 className="mt-2 text-sm font-bold text-slate-900 dark:text-white">{f.title}</h4>
              <p className="mt-1 text-xs text-slate-700 dark:text-slate-300">{f.description}</p>
              <div className="mt-2.5 rounded-lg border border-slate-200 bg-slate-950 p-3 text-xs text-rose-200 dark:border-slate-800">
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Location: {f.location}
                </div>
                <code className="block break-all font-mono">{f.evidence}</code>
              </div>
              <div className="mt-2.5 text-xs text-slate-700 dark:text-slate-300">
                <strong className="text-slate-900 dark:text-white">Remediation:</strong> {f.remediation}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Cloaking & Redirect Telemetry */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Googlebot Cloaking Check
          </div>
          <div className="mt-2 flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            {report.http.cloakingCheck.diverged ? (
              <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400" />
            ) : (
              <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            )}
            <span>
              {report.http.cloakingCheck.diverged ? 'Cloaking Divergence Detected' : 'No Cloaking Detected'}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{report.http.cloakingCheck.summary}</p>
        </div>

        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            HTTP Redirect Chain ({report.http.redirectChain.length} hop(s))
          </div>
          {report.http.redirectChain.length === 0 ? (
            <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">Direct response at {report.finalUrl}</p>
          ) : (
            <ul className="mt-2 space-y-1 text-xs font-mono text-slate-700 dark:text-slate-300">
              {report.http.redirectChain.map((hop, idx) => (
                <li key={`${hop.url}-${idx}`} className="truncate">
                  [{hop.status}] {hop.url} → {hop.location}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Deep Crawl Audit Log: Pages Crawled, JS Assets, Third-Party CDN Domains */}
      {report.deepScan && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
            <div>
              <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                Deep Crawl &amp; Asset Inspection Audit Log
              </h4>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {report.deepScan.totalRequestsExecuted} total network checks executed •{' '}
                robots.txt: {report.deepScan.robotsTxtFound ? 'Found' : 'Absent'} •{' '}
                sitemap.xml: {report.deepScan.sitemapFound ? 'Found' : 'Absent'}
              </p>
            </div>
          </div>

          {report.deepScan.pagesCrawled.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Crawled Page</th>
                    <th className="px-3.5 py-2.5">HTTP</th>
                    <th className="px-3.5 py-2.5">Size</th>
                    <th className="px-3.5 py-2.5">Threats</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.deepScan.pagesCrawled.map((p) => (
                    <tr key={p.url}>
                      <td className="px-3.5 py-2 font-mono text-slate-800 dark:text-slate-200">
                        <div className="truncate max-w-md" title={p.url}>
                          {p.path || '/'}
                        </div>
                        {p.title && (
                          <div className="font-sans text-[11px] text-slate-400 truncate max-w-md">
                            {p.title}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-2 tabular-nums">
                        <span
                          className={`rounded px-1.5 py-0.5 font-semibold ${
                            p.status && p.status < 400
                              ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300'
                              : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                          }`}
                        >
                          {p.status ?? 'ERR'}
                        </span>
                      </td>
                      <td className="px-3.5 py-2 tabular-nums text-slate-600 dark:text-slate-400">
                        {(p.bytes / 1024).toFixed(1)} KB
                      </td>
                      <td className="px-3.5 py-2 tabular-nums">
                        <span
                          className={
                            p.findingsCount > 0
                              ? 'font-bold text-rose-700 dark:text-rose-400'
                              : 'text-emerald-700 dark:text-emerald-400'
                          }
                        >
                          {p.findingsCount === 0 ? 'Clean' : `${p.findingsCount} found`}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {report.deepScan.scriptsInspected.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Inspected JavaScript File</th>
                    <th className="px-3.5 py-2.5">Size</th>
                    <th className="px-3.5 py-2.5">SRI</th>
                    <th className="px-3.5 py-2.5">Obfuscation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.deepScan.scriptsInspected.map((s) => (
                    <tr key={s.url}>
                      <td className="px-3.5 py-2 font-mono text-slate-700 dark:text-slate-300">
                        <div className="truncate max-w-md" title={s.url}>
                          {s.url}
                        </div>
                      </td>
                      <td className="px-3.5 py-2 tabular-nums text-slate-600 dark:text-slate-400">
                        {(s.bytes / 1024).toFixed(1)} KB
                      </td>
                      <td className="px-3.5 py-2">
                        {s.externalDomain ? (
                          s.hasSri ? (
                            <span className="text-emerald-700 dark:text-emerald-400 font-semibold">Protected</span>
                          ) : (
                            <span className="text-amber-700 dark:text-amber-400">Missing</span>
                          )
                        ) : (
                          <span className="text-slate-400">First-party</span>
                        )}
                      </td>
                      <td className="px-3.5 py-2 tabular-nums">
                        <span
                          className={
                            s.obfuscationScore >= 50
                              ? 'font-bold text-rose-700 dark:text-rose-400'
                              : s.obfuscationScore >= 20
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-emerald-700 dark:text-emerald-400'
                          }
                        >
                          {s.obfuscationScore}/100
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {report.deepScan.thirdPartyDomains.length > 0 && (
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Third-Party Resource Domain</th>
                    <th className="px-3.5 py-2.5">Role</th>
                    <th className="px-3.5 py-2.5">Reputation</th>
                    <th className="px-3.5 py-2.5">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.deepScan.thirdPartyDomains.map((tp) => (
                    <tr key={tp.domain}>
                      <td className="px-3.5 py-2 font-mono font-semibold text-slate-800 dark:text-slate-200">
                        {tp.domain}
                      </td>
                      <td className="px-3.5 py-2 uppercase text-[11px] text-slate-500 dark:text-slate-400">
                        {tp.role}
                      </td>
                      <td className="px-3.5 py-2">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            tp.status === 'blacklisted'
                              ? 'bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300'
                              : tp.status === 'clean'
                                ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300'
                                : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                          }`}
                        >
                          {tp.status}
                        </span>
                      </td>
                      <td className="px-3.5 py-2 text-slate-600 dark:text-slate-400">{tp.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* External Scripts & Iframes */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <FileCode2 className="h-4 w-4" />
            External Scripts Found ({report.http.externalScripts.length})
          </div>
          {report.http.externalScripts.length === 0 ? (
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              No external &lt;script src&gt; references detected.
            </p>
          ) : (
            <ul className="mt-2 max-h-48 space-y-1 overflow-y-auto text-xs font-mono text-slate-700 dark:text-slate-300">
              {report.http.externalScripts.map((src) => (
                <li key={src} className="truncate" title={src}>
                  {src}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Embedded iFrames ({report.http.iframes.length})
          </div>
          {report.http.iframes.length === 0 ? (
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">No &lt;iframe&gt; elements detected.</p>
          ) : (
            <ul className="mt-2 max-h-48 space-y-1.5 overflow-y-auto text-xs font-mono text-slate-700 dark:text-slate-300">
              {report.http.iframes.map((f, idx) => (
                <li key={`${f.src}-${idx}`} className="flex items-center gap-2 truncate">
                  {f.hidden && (
                    <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-sans font-semibold text-rose-700 dark:bg-rose-950 dark:text-rose-300">
                      HIDDEN
                    </span>
                  )}
                  <span className="truncate" title={f.src}>
                    {f.src}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

function BlacklistsTab({ report }: { report: SiteCheckReport }) {
  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">
          Blacklist &amp; Threat Intelligence Verification
        </h3>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Real-time reputation checks against security DNS filters, live phishing blocklists, and botnet C2 IP feeds.
        </p>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
            <tr>
              <th className="px-4 py-3 font-semibold">Authority / Engine</th>
              <th className="px-4 py-3 font-semibold">Category</th>
              <th className="px-4 py-3 font-semibold">Status</th>
              <th className="px-4 py-3 font-semibold">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {report.blacklists.engines.map((engine) => (
              <tr key={engine.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                <td className="px-4 py-3 font-semibold text-slate-900 dark:text-slate-100">
                  <div className="flex items-center gap-1.5">
                    <span>{engine.name}</span>
                    {engine.referenceUrl && (
                      <a
                        href={engine.referenceUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        title="Provider reference"
                      >
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                </td>
                <td className="px-4 py-3 text-slate-600 dark:text-slate-400">{engine.category}</td>
                <td className="px-4 py-3">
                  {engine.status === 'clean' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                      <CheckCircle2 className="h-3.5 w-3.5" /> Clean
                    </span>
                  )}
                  {engine.status === 'blacklisted' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-0.5 font-semibold text-rose-800 dark:bg-rose-950/70 dark:text-rose-300">
                      <XCircle className="h-3.5 w-3.5" /> Blacklisted
                    </span>
                  )}
                  {engine.status === 'warning' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                      <AlertTriangle className="h-3.5 w-3.5" /> Warning
                    </span>
                  )}
                  {engine.status === 'unavailable' && (
                    <span className="inline-flex rounded-full bg-slate-100 px-2.5 py-0.5 font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-400">
                      Unavailable
                    </span>
                  )}
                  {engine.status === 'unconfigured' && (
                    <span className="inline-flex rounded-full bg-slate-100 px-2.5 py-0.5 font-medium text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                      Optional Key Needed
                    </span>
                  )}
                </td>
                <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                  {engine.detail}
                  {engine.durationMs !== undefined && (
                    <span className="ml-2 text-[11px] text-slate-400 dark:text-slate-500">
                      ({engine.durationMs}ms)
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SslTab({ report }: { report: SiteCheckReport }) {
  const { ssl } = report;
  return (
    <div className="space-y-5">
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">
          SSL / TLS Certificate &amp; HTTPS Security
        </h3>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Inspected live TLS certificate chain, validity dates, hostname matching, HTTP→HTTPS redirect, and mixed content.
        </p>
      </div>

      {ssl.issues.length > 0 && (
        <div className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-950 dark:border-amber-800/80 dark:bg-amber-950/30 dark:text-amber-200">
          <div className="font-bold">SSL / HTTPS Notices:</div>
          <ul className="list-disc pl-5 space-y-1">
            {ssl.issues.map((issue) => (
              <li key={issue}>{issue}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <InfoTile label="HTTPS Enabled" value={ssl.enabled ? 'Yes' : 'No'} />
        <InfoTile label="Certificate Trust" value={ssl.valid ? 'Valid & Trusted' : 'Invalid / Failed'} />
        <InfoTile
          label="Days Remaining"
          value={ssl.daysRemaining !== null ? `${ssl.daysRemaining} day(s)` : 'Unknown'}
        />
        <InfoTile label="Common Name / Subject" value={ssl.subject ?? 'Not exposed'} mono />
        <InfoTile label="Issuer CA" value={ssl.issuer ?? 'Unknown'} />
        <InfoTile
          label="HTTP → HTTPS Redirect"
          value={report.http.redirectsHttps ? 'Enforced' : 'Not Enforced'}
        />
        <InfoTile
          label="Valid From"
          value={ssl.validFrom ? new Date(ssl.validFrom).toUTCString() : 'Unavailable'}
        />
        <InfoTile
          label="Valid Until"
          value={ssl.validTo ? new Date(ssl.validTo).toUTCString() : 'Unavailable'}
        />
        <InfoTile label="Inspection Source" value={ssl.source.toUpperCase()} />
      </div>

      {ssl.sans.length > 0 && (
        <div>
          <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Subject Alternative Names ({ssl.sans.length})
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {ssl.sans.map((san) => (
              <span
                key={san}
                className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                {san}
              </span>
            ))}
          </div>
        </div>
      )}

      {ssl.mixedContentUrls.length > 0 && (
        <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-4 dark:border-amber-800/80 dark:bg-amber-950/25">
          <div className="text-xs font-bold text-amber-900 dark:text-amber-300">
            Mixed Content References ({ssl.mixedContentUrls.length})
          </div>
          <ul className="mt-2 space-y-1 font-mono text-xs text-amber-800 dark:text-amber-200">
            {ssl.mixedContentUrls.map((u) => (
              <li key={u} className="truncate">
                {u}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function WafDnsTab({ report }: { report: SiteCheckReport }) {
  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <Shield className="h-4 w-4" />
            Website Application Firewall (WAF)
          </div>
          <div className="mt-2 text-base font-bold text-slate-900 dark:text-white">
            {report.waf.detected ? report.waf.provider : 'No Recognized WAF Detected'}
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            {report.waf.detected
              ? `Confidence: ${report.waf.confidence}${report.waf.cdnDetected ? ` • CDN: ${report.waf.cdnDetected}` : ''}`
              : 'Direct origin exposure increases vulnerability to automated exploit scans and DDoS traffic.'}
          </p>
          {report.waf.evidence.length > 0 && (
            <ul className="mt-2 space-y-1 font-mono text-xs text-slate-700 dark:text-slate-300">
              {report.waf.evidence.map((ev) => (
                <li key={ev}>• {ev}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <Globe className="h-4 w-4" />
            Domain Registration (RDAP) &amp; DNSSEC
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs dark:text-slate-200">
            <div>
              <span className="text-slate-500 dark:text-slate-400">DNSSEC:</span>{' '}
              <strong className={report.dns.dnssec ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-700 dark:text-slate-300'}>
                {report.dns.dnssec ? 'Enabled (AD)' : 'Disabled / Unsigned'}
              </strong>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Registrar:</span>{' '}
              <strong>{report.dns.rdap?.registrar ?? 'Unavailable'}</strong>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Created:</span>{' '}
              <strong>
                {report.dns.rdap?.createdAt
                  ? `${new Date(report.dns.rdap.createdAt).toLocaleDateString()} (${report.dns.rdap.domainAgeDays ?? '?'}d)`
                  : 'Unknown'}
              </strong>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Expires:</span>{' '}
              <strong>
                {report.dns.rdap?.expiresAt
                  ? new Date(report.dns.rdap.expiresAt).toLocaleDateString()
                  : 'Unknown'}
              </strong>
            </div>
          </div>
        </div>
      </div>

      {/* Email Security (SPF / DMARC) */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <span>SPF Email Authentication</span>
            <span className={report.dns.spf.valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'}>
              {report.dns.spf.valid ? 'Valid' : report.dns.spf.present ? 'Needs Hardening' : 'Missing'}
            </span>
          </div>
          {report.dns.spf.record && (
            <code className="mt-2 block break-all rounded bg-slate-100 p-2 font-mono text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">
              {report.dns.spf.record}
            </code>
          )}
          {report.dns.spf.issue && (
            <p className="mt-2 text-xs text-amber-800 dark:text-amber-300">{report.dns.spf.issue}</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
          <div className="flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <span>DMARC Anti-Spoofing Policy</span>
            <span className={report.dns.dmarc.valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'}>
              {report.dns.dmarc.valid
                ? `Enforced (${report.dns.dmarc.policy})`
                : report.dns.dmarc.present
                  ? `Weak (${report.dns.dmarc.policy ?? 'invalid'})`
                  : 'Missing'}
            </span>
          </div>
          {report.dns.dmarc.record && (
            <code className="mt-2 block break-all rounded bg-slate-100 p-2 font-mono text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">
              {report.dns.dmarc.record}
            </code>
          )}
          {report.dns.dmarc.issue && (
            <p className="mt-2 text-xs text-amber-800 dark:text-amber-300">{report.dns.dmarc.issue}</p>
          )}
        </div>
      </div>

      {/* DNS Records */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <InfoTile label="A Records (IPv4)" value={report.dns.a.join(', ') || 'None'} mono />
        <InfoTile label="AAAA Records (IPv6)" value={report.dns.aaaa.join(', ') || 'None'} mono />
        <InfoTile label="Nameservers (NS)" value={report.dns.ns.join(', ') || 'None'} mono />
        <InfoTile
          label="Mail Exchangers (MX)"
          value={report.dns.mx.map((m) => `${m.priority} ${m.exchange}`).join(', ') || 'None'}
          mono
        />
        <InfoTile label="CAA Records" value={report.dns.caa.join(', ') || 'None'} mono />
      </div>
    </div>
  );
}

function HeadersHardeningTab({
  report,
  recommendedNginxHeaders,
  copiedConfig,
  onCopyConfig,
}: {
  report: SiteCheckReport;
  recommendedNginxHeaders: string;
  copiedConfig: boolean;
  onCopyConfig: () => void;
}) {
  return (
    <div className="space-y-6">
      {/* Hardening Probes */}
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">
          Server Hardening &amp; Sensitive Exposure Probes (Score: {report.hardening.score}/100)
        </h3>
        <div className="mt-3 space-y-2">
          {report.hardening.checks.map((chk) => (
            <div
              key={chk.id}
              className="flex flex-col gap-1 rounded-xl border border-slate-200 p-3.5 dark:border-slate-800 dark:bg-slate-950/40 sm:flex-row sm:items-center sm:justify-between"
            >
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  {chk.status === 'pass' && <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />}
                  {chk.status === 'warn' && <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" />}
                  {chk.status === 'fail' && <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400" />}
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">{chk.title}</span>
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                    {chk.path}
                  </code>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{chk.detail}</p>
              </div>
              <span
                className={`self-start rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase sm:self-center ${
                  chk.status === 'pass'
                    ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300'
                    : chk.status === 'warn'
                      ? 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300'
                      : 'bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300'
                }`}
              >
                {chk.status}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Security Headers Scorecard */}
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">
          HTTP Security Headers Scorecard ({report.headers.score} / {report.headers.maxScore})
        </h3>
        <div className="mt-3 overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Header</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Configured Value / Guidance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {report.headers.checks.map((hc) => (
                <tr key={hc.header}>
                  <td className="px-4 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {hc.header}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        hc.status === 'pass'
                          ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300'
                          : hc.status === 'warn'
                            ? 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300'
                            : 'bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300'
                      }`}
                    >
                      {hc.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                    {hc.value && (
                      <code className="mb-1 block break-all rounded bg-slate-100 px-2 py-1 font-mono text-[11px] text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                        {hc.value}
                      </code>
                    )}
                    <span>
                      <InlineCodeText text={hc.recommendation} />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {(report.headers.infoLeaks.length > 0 || report.headers.cookieIssues.length > 0) && (
        <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-4 text-xs text-amber-950 dark:border-amber-800/80 dark:bg-amber-950/25 dark:text-amber-200">
          <div className="font-bold">Header &amp; Cookie Hardening Warnings:</div>
          <ul className="mt-2 space-y-1">
            {report.headers.infoLeaks.map((leak) => (
              <li key={leak.header}>
                • <strong>{leak.header}:</strong> <code>{leak.value}</code> — {leak.recommendation}
              </li>
            ))}
            {report.headers.cookieIssues.map((ci) => (
              <li key={ci}>
                • <InlineCodeText text={ci} />
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Copyable Hardening Snippet */}
      <div className="rounded-xl border border-slate-200 bg-slate-950 p-4 text-slate-100 dark:border-slate-800">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-300">
            Recommended Security Header Snippet (Nginx / Reverse Proxy)
          </span>
          <button
            type="button"
            onClick={onCopyConfig}
            className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            <Copy className="h-3 w-3" />
            {copiedConfig ? 'Copied!' : 'Copy'}
          </button>
        </div>
        <pre className="mt-2 overflow-x-auto font-mono text-xs text-emerald-300">
          {recommendedNginxHeaders}
        </pre>
      </div>
    </div>
  );
}

function SoftwareTab({ report }: { report: SiteCheckReport }) {
  const { software } = report;
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-base font-bold text-slate-900 dark:text-white">
          CMS, Plugins &amp; Technology Stack
        </h3>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Detected web platform, server runtime, CMS plugins/themes, and known outdated library versions.
        </p>
      </div>

      {software.cms && (
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-800/50">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Server className="h-5 w-5 text-slate-700 dark:text-slate-300" />
              <span className="text-base font-bold text-slate-900 dark:text-white">
                {software.cms.name} {software.cms.version ?? ''}
              </span>
            </div>
            {software.cms.outdated ? (
              <span className="rounded-full bg-rose-100 px-2.5 py-0.5 text-xs font-semibold text-rose-800 dark:bg-rose-950/80 dark:text-rose-300">
                Outdated (Latest: {software.cms.latestVersion})
              </span>
            ) : (
              <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-semibold text-emerald-800 dark:bg-emerald-950/80 dark:text-emerald-300">
                Up to date / Monitored
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{software.cms.evidence}</p>
        </div>
      )}

      {software.technologies.length === 0 ? (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          No specific CMS or server software fingerprints were exposed.
        </p>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          {software.technologies.map((tech) => (
            <div
              key={`${tech.name}-${tech.version}`}
              className="rounded-xl border border-slate-200 p-3.5 dark:border-slate-800 dark:bg-slate-950/40"
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-bold text-slate-900 dark:text-white">
                  {tech.name} {tech.version ? `v${tech.version}` : ''}
                </span>
                <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  {tech.category}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{tech.evidence}</p>
              {tech.advisory && (
                <p className="mt-2 rounded bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-800 dark:bg-rose-950/60 dark:text-rose-300">
                  {tech.advisory}
                </p>
              )}
            </div>
          ))}
        </div>
      )}

      {(software.wpPlugins.length > 0 || software.wpThemes.length > 0) && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              WordPress Plugins Detected ({software.wpPlugins.length})
            </div>
            <ul className="mt-2 space-y-1 font-mono text-xs text-slate-700 dark:text-slate-300">
              {software.wpPlugins.map((p) => (
                <li key={p.slug}>
                  {p.slug} {p.version ? `(v${p.version})` : ''}
                </li>
              ))}
            </ul>
          </div>

          <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              WordPress Themes Detected ({software.wpThemes.length})
            </div>
            <ul className="mt-2 space-y-1 font-mono text-xs text-slate-700 dark:text-slate-300">
              {software.wpThemes.map((t) => (
                <li key={t.slug}>
                  {t.slug} {t.version ? `(v${t.version})` : ''}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

function InfoTile({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/50">
      <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
        {label}
      </div>
      <div
        className={`mt-1 break-all text-xs font-semibold text-slate-900 dark:text-slate-100 ${mono ? 'font-mono' : ''}`}
      >
        {value}
      </div>
    </div>
  );
}
