import { ArrowUpRight } from 'lucide-react';
import type { AnalyticsResponse, UnifiedLogEvent } from '../shared/types';
import {
  ENGINE_META,
  SEVERITY_META,
  formatBytes,
} from '../utils/format';
import { TimelineChart } from './TimelineChart';

interface OverviewViewProps {
  analytics: AnalyticsResponse | null;
  loading: boolean;
  onPivotQuery: (query: string) => void;
  onOpenCorrelation: (communityId: string) => void;
  onSelectEvent: (event: UnifiedLogEvent) => void;
}

export function OverviewView({
  analytics,
  loading,
  onPivotQuery,
  onOpenCorrelation,
  onSelectEvent,
}: OverviewViewProps) {
  if (loading && !analytics) {
    return (
      <div className="p-6 space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div
              key={i}
              className="h-24 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse"
            />
          ))}
        </div>
        <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />
      </div>
    );
  }

  if (!analytics || analytics.totalEvents === 0) {
    return (
      <div className="p-8 text-center border border-dashed border-slate-300 dark:border-slate-700 rounded-lg m-6 bg-white dark:bg-[#111827]">
        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
          No telemetry matches the current filter
        </h2>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Adjust your KQL filter, clear active constraints, or ingest new Zeek, Suricata, and Snort logs.
        </p>
      </div>
    );
  }

  const maxSrcCount = Math.max(1, ...analytics.topSrcIps.map((x) => x.count));
  const maxDstCount = Math.max(1, ...analytics.topDstIps.map((x) => x.count));

  return (
    <div className="p-4 lg:p-6 space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Normalized Events
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {analytics.totalEvents.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Zeek {analytics.engineBreakdown.zeek} · Suricata {analytics.engineBreakdown.suricata} · Snort {analytics.engineBreakdown.snort}
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Security Alerts &amp; Notices
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-red-600 dark:text-red-400">
            {analytics.totalAlerts.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Critical {analytics.severityBreakdown.critical} · High {analytics.severityBreakdown.high} · Medium {analytics.severityBreakdown.medium}
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Cross-Engine Correlations
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-sky-600 dark:text-sky-400">
            {analytics.crossEngineCorrelations.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Across {analytics.uniqueCommunityIds} unique Community IDs
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Observed Byte Volume
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {formatBytes(analytics.totalBytes)}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {analytics.uniqueSourceIps} src hosts · {analytics.uniqueDestIps} dst hosts
          </div>
        </div>
      </div>

      {/* Unified Timeline */}
      <section className="p-4 lg:p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Unified Sensor Timeline
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
            ECS timestamp histogram
          </span>
        </div>
        <TimelineChart buckets={analytics.timeline} />
      </section>

      {/* Top Talkers & Services */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <section className="p-4 lg:p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Top Source Hosts
          </h2>
          <div className="space-y-2.5">
            {analytics.topSrcIps.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => onPivotQuery(`src.ip:${item.key}`)}
                className="w-full text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded"
              >
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono text-slate-800 dark:text-slate-200 group-hover:text-sky-600 dark:group-hover:text-sky-400 transition-colors">
                    {item.key}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {item.count} events{item.alerts > 0 ? ` · ${item.alerts} alerts` : ''}
                  </span>
                </div>
                <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                  <div
                    className={`h-full ${item.alerts > 0 ? 'bg-amber-500' : 'bg-sky-500'}`}
                    style={{ width: `${Math.max(6, (item.count / maxSrcCount) * 100)}%` }}
                  />
                </div>
              </button>
            ))}
          </div>
        </section>

        <section className="p-4 lg:p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Top Destination Hosts
          </h2>
          <div className="space-y-2.5">
            {analytics.topDstIps.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => onPivotQuery(`dst.ip:${item.key}`)}
                className="w-full text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded"
              >
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono text-slate-800 dark:text-slate-200 group-hover:text-sky-600 dark:group-hover:text-sky-400 transition-colors">
                    {item.key}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {item.count} events · {formatBytes(item.bytes)}
                  </span>
                </div>
                <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                  <div
                    className="h-full bg-sky-500"
                    style={{ width: `${Math.max(6, (item.count / maxDstCount) * 100)}%` }}
                  />
                </div>
              </button>
            ))}
          </div>
        </section>

        <section className="p-4 lg:p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Destination Ports &amp; Domains
          </h2>
          <div className="space-y-2 text-xs">
            {analytics.topPorts.slice(0, 5).map((p) => (
              <button
                key={p.port}
                type="button"
                onClick={() => onPivotQuery(`dst.port:${p.port}`)}
                className="w-full flex items-center justify-between py-1 border-b border-slate-100 dark:border-slate-800/70 hover:text-sky-600 dark:hover:text-sky-400 transition-colors"
              >
                <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                  {p.port}/{p.service}
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {p.count} hits{p.alerts > 0 ? ` · ${p.alerts} alerts` : ''}
                </span>
              </button>
            ))}

            {analytics.topDomains.slice(0, 3).map((d) => (
              <button
                key={d.domain}
                type="button"
                onClick={() => onPivotQuery(`"${d.domain}"`)}
                className="w-full flex items-center justify-between py-1 text-left hover:text-sky-600 dark:hover:text-sky-400 transition-colors"
              >
                <span className="font-mono truncate pr-2 text-slate-700 dark:text-slate-300">
                  {d.domain}
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                  {d.count}
                </span>
              </button>
            ))}
          </div>
        </section>
      </div>

      {/* Multi-Engine Correlated Sessions */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-4 lg:px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Highest-Confidence Correlated Flows
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Sessions linked by deterministic Community ID across Zeek, Suricata, and Snort
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-900/50">
                <th className="py-2.5 px-4 font-medium">Severity</th>
                <th className="py-2.5 px-4 font-medium">Flow Endpoint</th>
                <th className="py-2.5 px-4 font-medium">Corroborating Engines</th>
                <th className="py-2.5 px-4 font-medium">Triggered Signatures</th>
                <th className="py-2.5 px-4 font-medium text-right">Events</th>
                <th className="py-2.5 px-4 font-medium text-right">Volume</th>
                <th className="py-2.5 px-4 font-medium text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {analytics.correlations.slice(0, 6).map((grp) => {
                const sev = SEVERITY_META[grp.maxSeverity];
                const primaryEvent = grp.events[grp.events.length - 1];
                return (
                  <tr
                    key={grp.communityId}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-xs ${sev.markerClass}`} aria-hidden="true" />
                        <span className={sev.textClass}>{sev.label}</span>
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap text-slate-800 dark:text-slate-200">
                      {grp.srcIp}:{grp.srcPort ?? '*'} → {grp.dstIp}:{grp.dstPort ?? '*'}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        {grp.engines.map((e) => ENGINE_META[e].label).join(' · ')}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 max-w-[340px] truncate text-slate-600 dark:text-slate-300">
                      {grp.signatures.length > 0
                        ? grp.signatures[0]
                        : grp.services.length > 0
                          ? `Service telemetry (${grp.services.join(', ')})`
                          : primaryEvent?.summary ?? 'Flow telemetry'}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {grp.eventCount}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {formatBytes(grp.totalBytes)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onOpenCorrelation(grp.communityId)}
                        className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline font-medium mr-3"
                      >
                        <span>Chain</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </button>
                      {primaryEvent && (
                        <button
                          type="button"
                          onClick={() => onSelectEvent(primaryEvent)}
                          className="text-slate-600 dark:text-slate-300 hover:underline"
                        >
                          Raw
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
