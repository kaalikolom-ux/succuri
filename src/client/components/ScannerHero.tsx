import { useEffect, useState } from 'react';
import {
  Search,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Globe,
  EyeOff,
  Loader2,
  CheckCircle2,
  Sparkles,
  Radar,
  Clock,
} from 'lucide-react';
import type { PlatformStats } from '../../shared/types';

export type ScanPhase = 'idle' | 'core' | 'deep';

interface ScannerHeroProps {
  initialUrl?: string;
  scanPhase: ScanPhase;
  error: string | null;
  stats: PlatformStats | null;
  onScan: (url: string, opts: { force: boolean; isPublic: boolean; deep: boolean }) => void;
}

const CORE_STAGES = [
  'Phase 1/2: Resolving DNS, RDAP & IP reputation...',
  'Phase 1/2: Performing live TLS X.509 certificate handshake...',
  'Phase 1/2: Crawling homepage, Googlebot cloaking & 7 blacklists...',
];

const DEEP_STAGES = [
  'Phase 2/2: Parsing robots.txt & sitemap.xml for attack surface...',
  'Phase 2/2: Deep-crawling internal pages (/checkout, /login, /contact)...',
  'Phase 2/2: Inspecting external JS scripts, SRI & 3rd-party CDN domains...',
  'Phase 2/2: Running 17 server exposure probes (.git, .env, debug.log, sql)...',
];

const QUICK_SAMPLES = ['example.com', 'wordpress.org', 'quraan.bd'];

export function ScannerHero({
  initialUrl = '',
  scanPhase,
  error,
  stats,
  onScan,
}: ScannerHeroProps) {
  const [url, setUrl] = useState(initialUrl);
  const [allowCache, setAllowCache] = useState(false);
  const [deep, setDeep] = useState(true);
  const [isPublic, setIsPublic] = useState(true);
  const [subStep, setSubStep] = useState(0);

  const scanning = scanPhase !== 'idle';
  const activeStages = scanPhase === 'deep' ? DEEP_STAGES : CORE_STAGES;

  useEffect(() => {
    if (scanPhase === 'idle') {
      setSubStep(0);
      return;
    }
    setSubStep(0);
    const timer = setInterval(() => {
      setSubStep((prev) => (prev < activeStages.length - 1 ? prev + 1 : prev));
    }, 950);
    return () => clearInterval(timer);
  }, [scanPhase, activeStages.length]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim() || scanning) return;
    onScan(url.trim(), { force: !allowCache, isPublic, deep });
  };

  return (
    <section className="relative overflow-hidden border-b border-slate-200 bg-gradient-to-b from-slate-900 via-slate-900 to-slate-800 text-white dark:border-slate-800 dark:from-slate-950 dark:via-slate-900 dark:to-slate-950">
      <div
        className="pointer-events-none absolute inset-0 opacity-20"
        style={{
          backgroundImage:
            'radial-gradient(circle at 20% 20%, #10b981 0%, transparent 45%), radial-gradient(circle at 80% 10%, #0ea5e9 0%, transparent 40%)',
        }}
      />

      <div className="relative mx-auto max-w-5xl px-4 py-12 sm:px-6 sm:py-16">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
            <Sparkles className="h-3.5 w-3.5" />
            Real-time Multi-Page Deep Malware, Blacklist &amp; Vulnerability Scanner
          </div>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl lg:text-5xl">
            Free Website Security &amp; Malware Scanner
          </h1>
          <p className="mt-3 text-sm text-slate-300 sm:text-base">
            Deeply crawls landing and internal pages, inspects external scripts &amp; third-party CDNs,
            checks 7+ live threat blacklists, verifies TLS certificates, and tests 17 server exposure paths.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mx-auto mt-8 max-w-3xl">
          <div className="flex flex-col gap-2.5 rounded-2xl border border-slate-700/80 bg-slate-950/75 p-2 shadow-2xl backdrop-blur sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-5 w-5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="Enter website URL or domain (e.g. https://example.com)"
                aria-label="Website URL or domain"
                disabled={scanning}
                className="w-full rounded-xl bg-transparent py-3.5 pl-11 pr-4 text-sm text-white placeholder:text-slate-400 focus:outline-none sm:text-base"
              />
            </div>
            <button
              type="submit"
              disabled={scanning || !url.trim()}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-6 py-3.5 text-sm font-semibold text-white shadow-lg shadow-emerald-900/30 transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {scanPhase === 'deep' ? 'Deep Crawling...' : 'Scanning...'}
                </>
              ) : (
                <>
                  <Search className="h-4 w-4" />
                  {deep ? 'Deep Scan Website' : 'Scan Website'}
                </>
              )}
            </button>
          </div>

          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3 px-1 text-xs text-slate-300">
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-1.5 cursor-pointer hover:text-white">
                <input
                  type="checkbox"
                  checked={deep}
                  onChange={(e) => setDeep(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-800 accent-emerald-500"
                />
                <Radar className="h-3.5 w-3.5 text-emerald-400" />
                <span>Deep multi-page crawl &amp; 3rd-party JS audit</span>
              </label>

              <label className="inline-flex items-center gap-1.5 cursor-pointer hover:text-white">
                <input
                  type="checkbox"
                  checked={!isPublic}
                  onChange={(e) => setIsPublic(!e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-800 accent-emerald-500"
                />
                <EyeOff className="h-3.5 w-3.5 text-slate-400" />
                <span>Hide from public list</span>
              </label>

              <label className="inline-flex items-center gap-1.5 cursor-pointer hover:text-white">
                <input
                  type="checkbox"
                  checked={allowCache}
                  onChange={(e) => setAllowCache(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-800 accent-emerald-500"
                />
                <Clock className="h-3.5 w-3.5 text-slate-400" />
                <span>Use recent cache (&lt;5m)</span>
              </label>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="text-slate-400">Try:</span>
              {QUICK_SAMPLES.map((sample) => (
                <button
                  key={sample}
                  type="button"
                  disabled={scanning}
                  onClick={() => {
                    setUrl(sample);
                    onScan(sample, { force: !allowCache, isPublic, deep });
                  }}
                  className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-xs text-slate-200 transition hover:border-emerald-500/60 hover:text-emerald-300 cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </div>

          {scanning && (
            <div className="mt-5 rounded-xl border border-emerald-500/30 bg-slate-950/85 p-4 text-left">
              <div className="flex items-center justify-between text-xs font-medium text-emerald-300">
                <span className="flex items-center gap-2">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  {activeStages[subStep]}
                </span>
                <span className="tabular-nums text-slate-400">
                  {scanPhase === 'core' ? 'Stage 1 / 2' : 'Stage 2 / 2'}
                </span>
              </div>
              <div className="mt-2.5 grid grid-cols-7 gap-1.5">
                {Array.from({ length: 7 }).map((_, idx) => {
                  const globalProgress = scanPhase === 'core' ? subStep : 3 + subStep;
                  return (
                    <div
                      key={idx}
                      className={`h-1.5 rounded-full transition-all duration-300 ${
                        idx <= globalProgress ? 'bg-emerald-500' : 'bg-slate-800'
                      }`}
                    />
                  );
                })}
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-sm text-rose-200"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}
        </form>

        {stats && (
          <div className="mx-auto mt-10 grid max-w-4xl grid-cols-2 gap-3 sm:grid-cols-4">
            <StatTile
              icon={<Globe className="h-4 w-4 text-sky-400" />}
              label="Sites Scanned"
              value={stats.totalScans.toLocaleString()}
            />
            <StatTile
              icon={<ShieldCheck className="h-4 w-4 text-emerald-400" />}
              label="Clean Reports"
              value={stats.cleanSites.toLocaleString()}
            />
            <StatTile
              icon={<ShieldAlert className="h-4 w-4 text-rose-400" />}
              label="Malware Detected"
              value={stats.threatsDetected.toLocaleString()}
            />
            <StatTile
              icon={<Lock className="h-4 w-4 text-amber-400" />}
              label="Threat Indicators"
              value={stats.cachedThreatIndicators.toLocaleString()}
            />
          </div>
        )}

        <div className="mx-auto mt-8 grid max-w-4xl gap-3 text-xs text-slate-300 sm:grid-cols-3">
          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3.5 py-2.5">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>Multi-page crawl + JS obfuscation, skimmers &amp; cloaking</span>
          </div>
          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3.5 py-2.5">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>Target + 3rd-party script domains checked vs 7 blacklists</span>
          </div>
          <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3.5 py-2.5">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>X.509 TLS inspection, WAF &amp; 17 exposure probes</span>
          </div>
        </div>
      </div>
    </section>
  );
}

function StatTile({
  icon,
  label,
  value,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
}) {
  return (
    <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 px-4 py-3">
      <div className="flex items-center gap-2 text-xs text-slate-400">
        {icon}
        <span>{label}</span>
      </div>
      <div className="mt-1 text-xl font-bold tabular-nums text-white">{value}</div>
    </div>
  );
}
