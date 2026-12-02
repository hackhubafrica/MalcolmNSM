import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from 'lucide-react';
import type { EventsQueryResponse, UnifiedLogEvent } from '../shared/types';
import { ENGINE_META, SEVERITY_META, formatBytes, formatTimestamp } from '../utils/format';

interface LogExplorerViewProps {
  data: EventsQueryResponse | null;
  loading: boolean;
  logTypeFilter: string;
  onLogTypeFilterChange: (val: string) => void;
  protocolFilter: string;
  onProtocolFilterChange: (val: string) => void;
  sortField: string;
  sortDir: 'asc' | 'desc';
  onSortChange: (field: string) => void;
  page: number;
  onPageChange: (page: number) => void;
  onSelectEvent: (event: UnifiedLogEvent) => void;
  selectedEventId: string | null;
}

export function LogExplorerView({
  data,
  loading,
  logTypeFilter,
  onLogTypeFilterChange,
  protocolFilter,
  onProtocolFilterChange,
  sortField,
  sortDir,
  onSortChange,
  page,
  onPageChange,
  onSelectEvent,
  selectedEventId,
}: LogExplorerViewProps) {
  const events = data?.events ?? [];
  const total = data?.total ?? 0;
  const pageSize = data?.pageSize ?? 50;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const renderSortIcon = (field: string) => {
    if (sortField !== field) return null;
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 inline ml-1" />
    ) : (
      <ArrowDown className="h-3 w-3 inline ml-1" />
    );
  };

  return (
    <div className="p-4 lg:p-6 flex flex-col xl:flex-row gap-5">
      {/* Facet Rail */}
      <aside className="xl:w-56 shrink-0 space-y-5">
        <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="flex items-center justify-between mb-2.5">
            <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Log Types
            </h2>
            {logTypeFilter !== 'all' && (
              <button
                type="button"
                onClick={() => onLogTypeFilterChange('all')}
                className="text-xs text-sky-600 dark:text-sky-400 hover:underline"
              >
                All
              </button>
            )}
          </div>
          <div className="space-y-1">
            {(data?.facets.logTypes ?? []).map((item) => {
              const active = logTypeFilter === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => onLogTypeFilterChange(active ? 'all' : item.key)}
                  className={`w-full flex items-center justify-between px-2 py-1.5 text-xs rounded transition-colors ${
                    active
                      ? 'bg-sky-500/10 text-sky-600 dark:text-sky-400 font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <span className="font-mono truncate pr-2">{item.key}</span>
                  <span className="font-mono tabular-nums">{item.count}</span>
                </button>
              );
            })}
            {(data?.facets.logTypes ?? []).length === 0 && (
              <div className="text-xs text-slate-400 py-1">No facets</div>
            )}
          </div>
        </div>

        <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="flex items-center justify-between mb-2.5">
            <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Transport Protocol
            </h2>
            {protocolFilter !== 'all' && (
              <button
                type="button"
                onClick={() => onProtocolFilterChange('all')}
                className="text-xs text-sky-600 dark:text-sky-400 hover:underline"
              >
                All
              </button>
            )}
          </div>
          <div className="space-y-1">
            {(data?.facets.protocols ?? []).map((item) => {
              const active = protocolFilter === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => onProtocolFilterChange(active ? 'all' : item.key)}
                  className={`w-full flex items-center justify-between px-2 py-1.5 text-xs rounded transition-colors ${
                    active
                      ? 'bg-sky-500/10 text-sky-600 dark:text-sky-400 font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <span className="font-mono uppercase">{item.key}</span>
                  <span className="font-mono tabular-nums">{item.count}</span>
                </button>
              );
            })}
          </div>
        </div>
      </aside>

      {/* Main High-Density Data Grid */}
      <div className="flex-1 min-w-0 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden flex flex-col">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
            {loading ? 'Querying events...' : `${total.toLocaleString()} matching records`}
          </div>

          <div className="flex items-center gap-2 text-xs">
            <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
              Page {page} of {totalPages}
            </span>
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => onPageChange(page - 1)}
              aria-label="Previous page"
              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => onPageChange(page + 1)}
              aria-label="Next page"
              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => onSortChange('timestamp')} className="hover:text-slate-900 dark:hover:text-slate-100">
                    Time (UTC){renderSortIcon('timestamp')}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => onSortChange('engine')} className="hover:text-slate-900 dark:hover:text-slate-100">
                    Engine / Type{renderSortIcon('engine')}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => onSortChange('severity')} className="hover:text-slate-900 dark:hover:text-slate-100">
                    Severity{renderSortIcon('severity')}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => onSortChange('srcIp')} className="hover:text-slate-900 dark:hover:text-slate-100">
                    Source{renderSortIcon('srcIp')}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => onSortChange('dstIp')} className="hover:text-slate-900 dark:hover:text-slate-100">
                    Destination{renderSortIcon('dstIp')}
                  </button>
                </th>
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">Proto</th>
                <th className="py-2.5 px-3 font-medium">Summary / Signature</th>
                <th className="py-2.5 px-3 font-medium text-right whitespace-nowrap">Bytes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {events.map((ev) => {
                const eng = ENGINE_META[ev.engine];
                const sev = SEVERITY_META[ev.severity];
                const isSelected = selectedEventId === ev.id;
                const totalBytes = (ev.origBytes ?? 0) + (ev.respBytes ?? 0);
                return (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-sky-500/10'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap text-slate-600 dark:text-slate-400">
                      {formatTimestamp(ev.timestamp)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`font-semibold ${eng.textClass}`}>{eng.label}</span>
                      <span className="text-slate-400 mx-1" aria-hidden="true">/</span>
                      <span className="font-mono text-slate-600 dark:text-slate-300">{ev.logType}</span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-xs ${sev.markerClass}`} aria-hidden="true" />
                        <span className={sev.textClass}>{sev.label}</span>
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap text-slate-800 dark:text-slate-200">
                      {ev.srcIp}
                      {ev.srcPort !== null ? `:${ev.srcPort}` : ''}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap text-slate-800 dark:text-slate-200">
                      {ev.dstIp}
                      {ev.dstPort !== null ? `:${ev.dstPort}` : ''}
                    </td>
                    <td className="py-2.5 px-3 font-mono uppercase whitespace-nowrap text-slate-500 dark:text-slate-400">
                      {ev.protocol}
                      {ev.service ? `/${ev.service}` : ''}
                    </td>
                    <td className="py-2.5 px-3 max-w-[420px] truncate text-slate-800 dark:text-slate-200">
                      {ev.summary}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right whitespace-nowrap text-slate-500 dark:text-slate-400">
                      {totalBytes > 0 ? formatBytes(totalBytes) : '—'}
                    </td>
                  </tr>
                );
              })}

              {!loading && events.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-10 px-4 text-center text-slate-500 dark:text-slate-400">
                    No log events matched your filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
