import { useState } from 'react';
import { ChevronDown, ChevronRight, Filter } from 'lucide-react';
import type { CorrelationGroup, UnifiedLogEvent } from '../shared/types';
import {
  ENGINE_META,
  SEVERITY_META,
  formatBytes,
  formatTimestamp,
} from '../utils/format';

interface CorrelationViewProps {
  correlations: CorrelationGroup[];
  focusedCommunityId: string | null;
  onSelectEvent: (event: UnifiedLogEvent) => void;
  onPivotQuery: (query: string) => void;
}

export function CorrelationView({
  correlations,
  focusedCommunityId,
  onSelectEvent,
  onPivotQuery,
}: CorrelationViewProps) {
  const [multiEngineOnly, setMultiEngineOnly] = useState(true);
  const [expandedId, setExpandedId] = useState<string | null>(focusedCommunityId);

  const visible = multiEngineOnly
    ? correlations.filter((c) => c.engines.length >= 2)
    : correlations;

  return (
    <div className="p-4 lg:p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Community ID Session Stitching
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Automatically joins Zeek network telemetry with Suricata EVE and Snort IDS alerts sharing identical 5-tuple hashes.
          </p>
        </div>

        <div className="inline-flex items-center p-0.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900">
          <button
            type="button"
            onClick={() => setMultiEngineOnly(true)}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
              multiEngineOnly
                ? 'bg-sky-600 text-white'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Cross-Engine ({correlations.filter((c) => c.engines.length >= 2).length})
          </button>
          <button
            type="button"
            onClick={() => setMultiEngineOnly(false)}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
              !multiEngineOnly
                ? 'bg-sky-600 text-white'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            All Flows ({correlations.length})
          </button>
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="p-8 text-center rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111827] text-xs text-slate-500 dark:text-slate-400">
          No correlated sessions match the active filter.
        </div>
      ) : (
        <div className="space-y-3">
          {visible.map((grp) => {
            const isOpen = expandedId === grp.communityId || focusedCommunityId === grp.communityId;
            const sev = SEVERITY_META[grp.maxSeverity];
            return (
              <div
                key={grp.communityId}
                className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden"
              >
                <div className="px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isOpen ? null : grp.communityId)}
                    className="flex items-start lg:items-center gap-3 text-left min-w-0 flex-1"
                  >
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-slate-400 shrink-0 mt-0.5 lg:mt-0" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-400 shrink-0 mt-0.5 lg:mt-0" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                        <span className="inline-flex items-center gap-1.5">
                          <span className={`h-2 w-2 rounded-xs ${sev.markerClass}`} aria-hidden="true" />
                          <span className={sev.textClass}>{sev.label}</span>
                        </span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                          {grp.srcIp}:{grp.srcPort ?? '*'} → {grp.dstIp}:{grp.dstPort ?? '*'}
                        </span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="font-mono uppercase text-slate-500 dark:text-slate-400">
                          {grp.protocol}
                        </span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="font-medium text-slate-700 dark:text-slate-300">
                          {grp.engines.map((e) => ENGINE_META[e].label).join(' + ')}
                        </span>
                      </div>
                      <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono truncate">
                        {grp.communityId} · {grp.eventCount} events · {formatBytes(grp.totalBytes)}
                        {grp.signatures.length > 0 ? ` · ${grp.signatures[0]}` : ''}
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onPivotQuery(`community_id:${grp.communityId}`)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0 self-start lg:self-center"
                  >
                    <Filter className="h-3 w-3" />
                    <span>Open in Explorer</span>
                  </button>
                </div>

                {isOpen && (
                  <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0D131F] divide-y divide-slate-200/70 dark:divide-slate-800/70">
                    {grp.events.map((ev) => {
                      const eng = ENGINE_META[ev.engine];
                      const evSev = SEVERITY_META[ev.severity];
                      return (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => onSelectEvent(ev)}
                          className="w-full px-5 py-2.5 text-left flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-slate-100/70 dark:hover:bg-slate-800/40 transition-colors text-xs"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                              {formatTimestamp(ev.timestamp)}
                            </span>
                            <span className={`font-semibold w-16 shrink-0 ${eng.textClass}`}>
                              {eng.label}
                            </span>
                            <span className="font-mono text-slate-500 dark:text-slate-400 w-20 shrink-0">
                              {ev.logType}
                            </span>
                            <span className="text-slate-800 dark:text-slate-200 truncate">
                              {ev.summary}
                            </span>
                          </div>
                          <span className={`shrink-0 ${evSev.textClass}`}>{evSev.label}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
