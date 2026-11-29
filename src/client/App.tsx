import { useCallback, useEffect, useState } from 'react';
import { Loader2, ShieldAlert } from 'lucide-react';
import type { PlatformStats, SiteCheckReport } from '../shared/types';
import { ApiDocsView } from './components/ApiDocsView';
import { HistoryView } from './components/HistoryView';
import { type ActiveRoute, Navbar, type ThemeMode } from './components/Navbar';
import { ReportView } from './components/ReportView';
import { ScannerHero, type ScanPhase } from './components/ScannerHero';
import {
  fetchPlatformStats,
  fetchScanById,
  runDeepScanStageRequest,
  runSiteScanRequest,
} from './lib/api';

function parsePath(pathname: string): { route: ActiveRoute; scanId?: string } {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/history') return { route: 'history' };
  if (clean === '/api-docs') return { route: 'api-docs' };
  const scanMatch = clean.match(/^\/scan\/([a-zA-Z0-9_-]+)$/);
  if (scanMatch) return { route: 'report', scanId: scanMatch[1] };
  return { route: 'scanner' };
}

function getInitialTheme(): ThemeMode {
  if (typeof document !== 'undefined' && document.documentElement.classList.contains('dark')) {
    return 'dark';
  }
  return 'light';
}

export function App() {
  const [locationState, setLocationState] = useState(() => parsePath(window.location.pathname));
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [report, setReport] = useState<SiteCheckReport | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [scanPhase, setScanPhase] = useState<ScanPhase>('idle');
  const [error, setError] = useState<string | null>(null);
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [historyRefresh, setHistoryRefresh] = useState(0);

  const scanning = scanPhase !== 'idle';

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === 'dark' ? 'light' : 'dark';
      document.documentElement.classList.toggle('dark', next === 'dark');
      document.documentElement.style.colorScheme = next;
      try {
        localStorage.setItem('sitecheck-theme', next);
      } catch {
        // ignore storage restrictions
      }
      return next;
    });
  }, []);

  const loadStats = useCallback(() => {
    fetchPlatformStats()
      .then(setStats)
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  useEffect(() => {
    const onPopState = () => {
      setLocationState(parsePath(window.location.pathname));
      setError(null);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (locationState.route !== 'report' || !locationState.scanId) return;
    if (report && report.id === locationState.scanId) return;

    let cancelled = false;
    setLoadingReport(true);
    setError(null);
    fetchScanById(locationState.scanId)
      .then((data) => {
        if (!cancelled) setReport(data);
      })
      .catch((err) => {
        if (!cancelled) {
          setReport(null);
          setError(err instanceof Error ? err.message : 'Scan report not found.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingReport(false);
      });

    return () => {
      cancelled = true;
    };
  }, [locationState.route, locationState.scanId, report]);

  const navigate = useCallback((path: string) => {
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
    setLocationState(parsePath(path));
    setError(null);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleScan = useCallback(
    async (url: string, opts: { force: boolean; isPublic: boolean; deep: boolean }) => {
      setScanPhase('core');
      setError(null);
      try {
        let res = await runSiteScanRequest({
          url,
          force: opts.force,
          isPublic: opts.isPublic,
        });

        if (opts.deep && !res.deepScan?.completed) {
          setScanPhase('deep');
          try {
            res = await runDeepScanStageRequest(res.id);
          } catch {
            // Keep Stage 1 report if deep crawl encounters a transient upstream error
          }
        }

        setReport(res);
        setHistoryRefresh((n) => n + 1);
        loadStats();
        const targetPath = `/scan/${res.id}`;
        if (window.location.pathname !== targetPath) {
          window.history.pushState({}, '', targetPath);
        }
        setLocationState({ route: 'report', scanId: res.id });
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Scan failed. Please check the URL and try again.');
      } finally {
        setScanPhase('idle');
      }
    },
    [loadStats],
  );

  const handleRunDeepOnReport = useCallback(async () => {
    if (!report || scanPhase !== 'idle') return;
    setScanPhase('deep');
    try {
      const updated = await runDeepScanStageRequest(report.id);
      setReport(updated);
      setHistoryRefresh((n) => n + 1);
      loadStats();
    } catch {
      // ignore transient error
    } finally {
      setScanPhase('idle');
    }
  }, [report, scanPhase, loadStats]);

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 transition-colors">
      <Navbar
        activeRoute={locationState.route}
        onNavigate={navigate}
        stats={stats}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      <main className="flex-1">
        {locationState.route === 'scanner' && (
          <>
            <ScannerHero scanPhase={scanPhase} error={error} stats={stats} onScan={handleScan} />
            <HistoryView
              compact
              refreshTrigger={historyRefresh}
              onSelectScan={(id) => navigate(`/scan/${id}`)}
            />
          </>
        )}

        {locationState.route === 'report' && (
          <>
            {loadingReport && (
              <div className="mx-auto flex max-w-3xl items-center justify-center gap-3 px-4 py-24 text-sm text-slate-600 dark:text-slate-300">
                <Loader2 className="h-5 w-5 animate-spin text-emerald-600 dark:text-emerald-400" />
                Loading security report...
              </div>
            )}
            {!loadingReport && error && (
              <div className="mx-auto max-w-xl px-4 py-20 text-center">
                <div className="inline-flex rounded-full bg-rose-100 p-3 text-rose-600 dark:bg-rose-950/60 dark:text-rose-400">
                  <ShieldAlert className="h-6 w-6" />
                </div>
                <h2 className="mt-3 text-lg font-bold text-slate-900 dark:text-white">Report Unavailable</h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{error}</p>
                <button
                  type="button"
                  onClick={() => navigate('/')}
                  className="mt-5 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 cursor-pointer"
                >
                  Back to Scanner
                </button>
              </div>
            )}
            {!loadingReport && report && (
              <ReportView
                report={report}
                rescanning={scanning}
                scanPhase={scanPhase}
                onRunDeepScan={handleRunDeepOnReport}
                onRescan={() =>
                  handleScan(report.normalizedUrl, { force: true, isPublic: report.isPublic, deep: true })
                }
                onBack={() => navigate('/')}
              />
            )}
          </>
        )}

        {locationState.route === 'history' && (
          <HistoryView
            refreshTrigger={historyRefresh}
            onSelectScan={(id) => navigate(`/scan/${id}`)}
          />
        )}

        {locationState.route === 'api-docs' && <ApiDocsView />}
      </main>

      <footer className="no-print border-t border-slate-200 bg-white py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400 transition-colors">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>SiteCheck Security Scanner — Remote Malware, Blacklist &amp; Hardening Inspector</span>
          <span>Powered by Cloudflare Workers &amp; D1 SQLite • sitecheck.quraan.bd</span>
        </div>
      </footer>
    </div>
  );
}

export default App;
