import { History, Terminal, Activity, Sun, Moon, ShieldCheck } from 'lucide-react';
import type { PlatformStats } from '../../shared/types';
import { BrandLogo } from './BrandLogo';

export type ActiveRoute = 'scanner' | 'report' | 'history' | 'api-docs';
export type ThemeMode = 'light' | 'dark';

interface NavbarProps {
  activeRoute: ActiveRoute;
  onNavigate: (path: string) => void;
  stats: PlatformStats | null;
  theme: ThemeMode;
  onToggleTheme: () => void;
}

export function Navbar({ activeRoute, onNavigate, stats, theme, onToggleTheme }: NavbarProps) {
  const navBtn = (route: ActiveRoute, path: string, label: string, icon: React.ReactNode) => {
    const isActive = activeRoute === route || (route === 'scanner' && activeRoute === 'report');
    return (
      <button
        type="button"
        onClick={() => onNavigate(path)}
        className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 sm:px-3 py-1.5 text-sm font-medium transition-colors cursor-pointer ${
          isActive
            ? 'bg-emerald-50 text-emerald-800 border border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800/80'
            : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 border border-transparent dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
        }`}
      >
        {icon}
        <span>{label}</span>
      </button>
    );
  };

  return (
    <header className="no-print sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95 transition-colors">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <button
          type="button"
          onClick={() => onNavigate('/')}
          className="flex items-center gap-2.5 text-left cursor-pointer group shrink-0"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-600 to-teal-700 text-white shadow-sm group-hover:from-emerald-500 group-hover:to-teal-600 transition-all">
            <BrandLogo className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white">
                SiteCheck
              </span>
              <span className="hidden sm:inline-block rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 dark:border dark:border-emerald-800/60">
                Security Scanner
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 hidden md:block">
              Remote Malware, Virus, Blacklist &amp; Threat Inspection
            </p>
          </div>
        </button>

        <nav className="flex items-center gap-1 sm:gap-2">
          {navBtn('scanner', '/', 'Scanner', <ShieldCheck className="h-4 w-4" />)}
          {navBtn('history', '/history', 'Recent Scans', <History className="h-4 w-4" />)}
          {navBtn('api-docs', '/api-docs', 'API', <Terminal className="h-4 w-4" />)}

          {stats && (
            <div
              title="Active threat-intelligence indicators synced in Cloudflare D1"
              className="hidden lg:inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300"
            >
              <Activity className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              <span className="tabular-nums">{stats.cachedThreatIndicators.toLocaleString()}</span>
              <span>feeds live</span>
            </div>
          )}

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 dark:hover:text-white cursor-pointer"
          >
            {theme === 'dark' ? (
              <>
                <Sun className="h-4 w-4 text-amber-400" />
                <span className="hidden sm:inline">Light</span>
              </>
            ) : (
              <>
                <Moon className="h-4 w-4 text-slate-600" />
                <span className="hidden sm:inline">Dark</span>
              </>
            )}
          </button>
        </nav>
      </div>
    </header>
  );
}
