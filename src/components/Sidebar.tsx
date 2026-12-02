import {
  Activity,
  FileSearch,
  GitCompareArrows,
  Globe,
  Network,
  Plug,
  Radio,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type { DatasetSummary, EngineType } from '../shared/types';

export type WorkspaceView =
  | 'overview'
  | 'explorer'
  | 'geomap'
  | 'correlations'
  | 'topology'
  | 'signatures'
  | 'capture'
  | 'ingest'
  | 'connectors';

interface SidebarProps {
  activeView: WorkspaceView;
  onSelectView: (view: WorkspaceView) => void;
  datasets: DatasetSummary[];
  selectedDatasetId: string;
  onSelectDataset: (id: string) => void;
  engineTotals: Record<EngineType, number>;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: WorkspaceView;
  label: string;
  icon: typeof Activity;
}> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'explorer', label: 'Log Explorer', icon: FileSearch },
  { id: 'geomap', label: 'Geo Map', icon: Globe },
  { id: 'correlations', label: 'Correlations', icon: GitCompareArrows },
  { id: 'topology', label: 'Flow Topology', icon: Network },
  { id: 'signatures', label: 'Signatures', icon: ShieldAlert },
  { id: 'capture', label: 'PCAP & Live Tap', icon: Radio },
  { id: 'connectors', label: 'Tool Connectors', icon: Plug },
  { id: 'ingest', label: 'Paste / Upload', icon: Upload },
];

export function Sidebar({
  activeView,
  onSelectView,
  datasets,
  selectedDatasetId,
  onSelectDataset,
  engineTotals,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const totalEvents = engineTotals.zeek + engineTotals.suricata + engineTotals.snort;

  const content = (
    <div className="flex h-full flex-col bg-white dark:bg-[#111827] border-r border-slate-200 dark:border-slate-800">
      <div className="flex h-14 items-center px-5 border-b border-slate-200 dark:border-slate-800">
        <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
          Malcolm NSM
        </span>
      </div>

      <nav aria-label="Primary" className="px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelectView(item.id);
                onCloseMobile();
              }}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                active
                  ? 'bg-sky-500/10 text-sky-600 dark:text-sky-400'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="px-4 py-4 border-t border-slate-200 dark:border-slate-800 flex-1 overflow-y-auto">
        <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2.5">
          Capture Scope
        </div>
        <div className="space-y-1">
          <button
            type="button"
            onClick={() => {
              onSelectDataset('all');
              onCloseMobile();
            }}
            className={`w-full flex items-center justify-between px-2.5 py-2 text-xs rounded-md transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              selectedDatasetId === 'all'
                ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100 font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/70 dark:hover:bg-slate-800/40'
            }`}
          >
            <span className="truncate pr-2">All Captures</span>
            <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
              {totalEvents}
            </span>
          </button>

          {datasets.map((ds) => {
            const selected = selectedDatasetId === ds.id;
            return (
              <button
                key={ds.id}
                type="button"
                onClick={() => {
                  onSelectDataset(ds.id);
                  onCloseMobile();
                }}
                className={`w-full flex items-center justify-between px-2.5 py-2 text-xs rounded-md transition-colors text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                  selected
                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100 font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/70 dark:hover:bg-slate-800/40'
                }`}
              >
                <span className="truncate pr-2">{ds.name}</span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                  {ds.eventCount}
                </span>
              </button>
            );
          })}
        </div>

        <div className="mt-6 pt-4 border-t border-slate-200 dark:border-slate-800">
          <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2.5">
            Sensor Telemetry
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between text-slate-700 dark:text-slate-300">
              <span className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-xs bg-sky-500" aria-hidden="true" />
                <span>Zeek</span>
              </span>
              <span className="font-mono tabular-nums">{engineTotals.zeek}</span>
            </div>
            <div className="flex items-center justify-between text-slate-700 dark:text-slate-300">
              <span className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-xs bg-amber-500" aria-hidden="true" />
                <span>Suricata</span>
              </span>
              <span className="font-mono tabular-nums">{engineTotals.suricata}</span>
            </div>
            <div className="flex items-center justify-between text-slate-700 dark:text-slate-300">
              <span className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-xs bg-rose-500" aria-hidden="true" />
                <span>Snort</span>
              </span>
              <span className="font-mono tabular-nums">{engineTotals.snort}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-[248px] shrink-0 h-screen sticky top-0">
        {content}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[260px] h-full">{content}</aside>
        </div>
      )}
    </>
  );
}
