import { Download, Menu, Moon, Sun, Upload } from 'lucide-react';
import type { WorkspaceView } from './Sidebar';

interface TopBarProps {
  activeView: WorkspaceView;
  datasetLabel: string;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenMobileNav: () => void;
  onExport: (format: 'csv' | 'ndjson') => void;
  onGoIngest: () => void;
}

const VIEW_TITLES: Record<WorkspaceView, string> = {
  overview: 'Overview & Telemetry',
  explorer: 'Unified Log Explorer',
  geomap: 'GeoIP Connection Map',
  correlations: 'Cross-Engine Correlations',
  topology: 'Network Flow Topology',
  signatures: 'Signatures & Rule Hits',
  capture: 'PCAP Dissection & Live Tap',
  connectors: 'Plug & Play Tool Connectors',
  ingest: 'Paste & Upload Logs',
};

export function TopBar({
  activeView,
  datasetLabel,
  theme,
  onToggleTheme,
  onOpenMobileNav,
  onExport,
  onGoIngest,
}: TopBarProps) {
  return (
    <header className="h-14 shrink-0 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 -ml-2 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          <Menu className="h-5 w-5" />
        </button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-500 dark:text-slate-400 truncate max-w-[180px] hidden sm:inline">
            {datasetLabel}
          </span>
          <span className="text-slate-400 dark:text-slate-600 hidden sm:inline" aria-hidden="true">
            /
          </span>
          <h1 className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
            {VIEW_TITLES[activeView]}
          </h1>
        </nav>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          className="h-9 w-9 inline-flex items-center justify-center rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <button
          type="button"
          onClick={() => onExport('ndjson')}
          className="hidden sm:inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          <Download className="h-3.5 w-3.5" />
          <span>Export ECS</span>
        </button>

        <button
          type="button"
          onClick={() => onExport('csv')}
          className="hidden md:inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          <span>CSV</span>
        </button>

        <button
          type="button"
          onClick={onGoIngest}
          className="inline-flex items-center gap-1.5 h-9 px-4 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 text-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
        >
          <Upload className="h-3.5 w-3.5" />
          <span>Ingest Logs</span>
        </button>
      </div>
    </header>
  );
}
