import { Search, X } from 'lucide-react';
import type { EngineType, SeverityLevel } from '../shared/types';

interface FilterToolbarProps {
  queryInput: string;
  onQueryInputChange: (val: string) => void;
  onApplyQuery: () => void;
  engineFilter: EngineType | 'all';
  onEngineFilterChange: (val: EngineType | 'all') => void;
  severityFilter: SeverityLevel | 'all';
  onSeverityFilterChange: (val: SeverityLevel | 'all') => void;
  alertsOnly: boolean;
  onAlertsOnlyChange: (val: boolean) => void;
  onResetFilters: () => void;
  hasActiveFilters: boolean;
}

const EXAMPLE_QUERIES = [
  'src.ip:10.42.10.24',
  'dst.port:445 OR dst.port:5985',
  'direction:incoming',
  'country:DE',
  'engine:suricata AND severity:critical',
];

export function FilterToolbar({
  queryInput,
  onQueryInputChange,
  onApplyQuery,
  engineFilter,
  onEngineFilterChange,
  severityFilter,
  onSeverityFilterChange,
  alertsOnly,
  onAlertsOnlyChange,
  onResetFilters,
  hasActiveFilters,
}: FilterToolbarProps) {
  return (
    <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#0D131F] px-4 lg:px-6 py-3 space-y-2.5">
      <div className="flex flex-col xl:flex-row xl:items-center gap-2.5">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onApplyQuery();
          }}
          className="relative flex-1 flex items-center"
        >
          <Search className="h-4 w-4 text-slate-400 absolute left-3 pointer-events-none" />
          <input
            type="text"
            value={queryInput}
            onChange={(e) => onQueryInputChange(e.target.value)}
            placeholder='Filter with KQL (e.g. src.ip:10.42.10.24 AND engine:zeek, dst.port:443, "Cobalt Strike")'
            aria-label="KQL log search query"
            className="w-full h-9 pl-9 pr-24 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
          {queryInput && (
            <button
              type="button"
              onClick={() => {
                onQueryInputChange('');
              }}
              aria-label="Clear query text"
              className="absolute right-16 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
          <button
            type="submit"
            className="absolute right-1.5 h-7 px-2.5 text-xs font-medium rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
          >
            Search
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Engine filter"
            className="inline-flex items-center p-0.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
          >
            {(['all', 'zeek', 'suricata', 'snort'] as const).map((eng) => {
              const active = engineFilter === eng;
              return (
                <button
                  key={eng}
                  type="button"
                  onClick={() => onEngineFilterChange(eng)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-sky-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {eng === 'all' ? 'All Engines' : eng.charAt(0).toUpperCase() + eng.slice(1)}
                </button>
              );
            })}
          </div>

          <select
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value as SeverityLevel | 'all')}
            aria-label="Filter by severity"
            className="h-9 px-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-sky-500"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <button
            type="button"
            onClick={() => onAlertsOnlyChange(!alertsOnly)}
            aria-pressed={alertsOnly}
            className={`h-9 px-3 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
              alertsOnly
                ? 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400'
                : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            Alerts Only
          </button>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={onResetFilters}
              className="h-9 px-2.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
        <span>Quick queries:</span>
        {EXAMPLE_QUERIES.map((ex) => (
          <button
            key={ex}
            type="button"
            onClick={() => {
              onQueryInputChange(ex);
            }}
            className="font-mono hover:text-sky-600 dark:hover:text-sky-400 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-2 transition-colors"
          >
            {ex}
          </button>
        ))}
      </div>
    </div>
  );
}
