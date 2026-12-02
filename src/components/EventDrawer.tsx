import { useEffect, useState } from 'react';
import { Copy, Check, Filter, X } from 'lucide-react';
import type { EventsQueryResponse, UnifiedLogEvent } from '../shared/types';
import {
  ENGINE_META,
  SEVERITY_META,
  formatBytes,
  formatDuration,
  formatFullTimestamp,
  formatTimestamp,
} from '../utils/format';

interface EventDrawerProps {
  event: UnifiedLogEvent | null;
  onClose: () => void;
  onPivotQuery: (query: string) => void;
  onSelectEvent: (event: UnifiedLogEvent) => void;
}

type DrawerTab = 'normalized' | 'fields' | 'raw' | 'correlated';

export function EventDrawer({
  event,
  onClose,
  onPivotQuery,
  onSelectEvent,
}: EventDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>('normalized');
  const [copied, setCopied] = useState(false);
  const [correlated, setCorrelated] = useState<UnifiedLogEvent[]>([]);
  const [loadingCorr, setLoadingCorr] = useState(false);

  useEffect(() => {
    if (!event) return;
    setTab('normalized');
    setLoadingCorr(true);
    fetch(`/api/events?communityId=${encodeURIComponent(event.communityId)}&pageSize=50`)
      .then((r) => r.json())
      .then((data: EventsQueryResponse) => {
        setCorrelated(data.events ?? []);
      })
      .catch(() => setCorrelated([]))
      .finally(() => setLoadingCorr(false));
  }, [event?.id, event?.communityId]);

  if (!event) return null;

  const sev = SEVERITY_META[event.severity];
  const eng = ENGINE_META[event.engine];

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-slate-950/50"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        role="dialog"
        aria-label="Normalized Event Inspector"
        className="relative z-10 w-full max-w-2xl bg-white dark:bg-[#111827] border-l border-slate-200 dark:border-slate-800 h-full flex flex-col shadow-2xl"
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className={`font-semibold ${eng.textClass}`}>{eng.label}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{event.logType}</span>
              <span aria-hidden="true">·</span>
              <span className={sev.textClass}>{sev.label}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatFullTimestamp(event.timestamp)}</span>
            </div>
            <h2 className="mt-1.5 font-display text-base font-semibold text-slate-900 dark:text-slate-100 break-words">
              {event.summary}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Sub-tabs */}
        <div className="px-5 py-2 border-b border-slate-200 dark:border-slate-800 flex items-center gap-1 bg-slate-50 dark:bg-[#0D131F]">
          {(
            [
              { id: 'normalized', label: 'Normalized ECS' },
              { id: 'fields', label: 'Engine Payload' },
              { id: 'raw', label: 'Raw Line' },
              { id: 'correlated', label: `Correlated (${correlated.length})` },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                tab === t.id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {tab === 'normalized' && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Source Endpoint</div>
                  <div className="mt-1 flex items-center justify-between gap-2">
                    <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100 font-medium">
                      {event.srcIp}
                      {event.srcPort !== null ? `:${event.srcPort}` : ''}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        onPivotQuery(`src.ip:${event.srcIp}`);
                        onClose();
                      }}
                      className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline"
                    >
                      <Filter className="h-3 w-3" />
                      <span>Filter</span>
                    </button>
                  </div>
                </div>

                <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Destination Endpoint</div>
                  <div className="mt-1 flex items-center justify-between gap-2">
                    <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100 font-medium">
                      {event.dstIp}
                      {event.dstPort !== null ? `:${event.dstPort}` : ''}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        onPivotQuery(`dst.ip:${event.dstIp}`);
                        onClose();
                      }}
                      className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline"
                    >
                      <Filter className="h-3 w-3" />
                      <span>Filter</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                <table className="w-full text-xs border-collapse">
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                    {[
                      {
                        label: 'network.community_id',
                        value: event.communityId,
                        pivot: `community_id:${event.communityId}`,
                      },
                      { label: 'event.dataset', value: event.datasetName },
                      { label: 'network.transport', value: event.protocol.toUpperCase() },
                      {
                        label: 'network.direction',
                        value: event.enrichment?.direction ?? '—',
                        pivot: event.enrichment?.direction
                          ? `direction:${event.enrichment.direction}`
                          : undefined,
                      },
                      {
                        label: 'geo.country',
                        value:
                          [
                            event.enrichment?.srcCountryName
                              ? `Src: ${event.enrichment.srcCountryName} (${event.enrichment.srcCountryCode})`
                              : null,
                            event.enrichment?.dstCountryName
                              ? `Dst: ${event.enrichment.dstCountryName} (${event.enrichment.dstCountryCode})`
                              : null,
                          ]
                            .filter(Boolean)
                            .join(' · ') || 'Local / RFC1918',
                        pivot:
                          event.enrichment?.srcCountryCode || event.enrichment?.dstCountryCode
                            ? `country:${event.enrichment.srcCountryCode ?? event.enrichment.dstCountryCode}`
                            : undefined,
                      },
                      { label: 'network.protocol', value: event.service ?? '—' },
                      { label: 'event.action', value: event.action ?? '—' },
                      { label: 'source.bytes / dest.bytes', value: `${formatBytes(event.origBytes)} / ${formatBytes(event.respBytes)}` },
                      { label: 'event.duration', value: formatDuration(event.duration) },
                      { label: 'event.id / uid', value: event.uid ?? event.id },
                      {
                        label: 'rule.id / signature',
                        value: event.signatureId
                          ? `${event.signatureId}${event.signature ? ` — ${event.signature}` : ''}`
                          : '—',
                        pivot: event.signatureId ? `sid:${event.signatureId}` : undefined,
                      },
                      { label: 'rule.category', value: event.category ?? '—' },
                      { label: 'dns.question.name', value: event.dnsQuery ?? '—' },
                      {
                        label: 'http.request',
                        value:
                          event.httpMethod || event.httpHost || event.httpUri
                            ? `${event.httpMethod ?? ''} ${event.httpHost ?? ''}${event.httpUri ?? ''} (${event.httpStatus ?? '-'})`
                            : '—',
                      },
                      { label: 'tls.client.server_name', value: event.tlsSni ?? '—' },
                      {
                        label: 'host.name / tags',
                        value: `${event.enrichment?.nodeName ?? '—'} · ${event.tags.join(', ') || '—'}`,
                      },
                      {
                        label: 'enrichment.oui_vendor',
                        value:
                          [event.enrichment?.ouiVendorSrc, event.enrichment?.ouiVendorDst]
                            .filter(Boolean)
                            .join(' -> ') || '—',
                      },
                      {
                        label: 'enrichment.frequency_score',
                        value:
                          event.enrichment?.frequencyScore !== undefined
                            ? `${event.enrichment.frequencyScore}/100 (entropy ${event.enrichment.entropyScore ?? 0})`
                            : '—',
                      },
                      {
                        label: 'zeek.intel_match',
                        value: event.enrichment?.intelMatch ?? '—',
                      },
                      {
                        label: 'zeek.ics_ot',
                        value: event.enrichment?.icsProtocol ?? '—',
                      },
                    ].map((row) => (
                      <tr key={row.label} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                        <td className="py-2 px-3 font-mono text-slate-500 dark:text-slate-400 w-48 align-top">
                          {row.label}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-800 dark:text-slate-200 break-all">
                          <div className="flex items-start justify-between gap-2">
                            <span>{row.value}</span>
                            {row.pivot && (
                              <button
                                type="button"
                                onClick={() => {
                                  onPivotQuery(row.pivot!);
                                  onClose();
                                }}
                                className="text-sky-600 dark:text-sky-400 hover:underline shrink-0"
                              >
                                Pivot
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === 'fields' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  Parsed {eng.label} fields
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(JSON.stringify(event.fields, null, 2))}
                  className="inline-flex items-center gap-1 text-xs text-sky-600 dark:text-sky-400 hover:underline"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy JSON'}</span>
                </button>
              </div>
              <pre className="p-3.5 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
                {JSON.stringify(event.fields, null, 2)}
              </pre>
            </div>
          )}

          {tab === 'raw' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  Original ingested log record
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(event.raw)}
                  className="inline-flex items-center gap-1 text-xs text-sky-600 dark:text-sky-400 hover:underline"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy Raw'}</span>
                </button>
              </div>
              <pre className="p-3.5 rounded-md bg-slate-950 text-slate-100 text-xs font-mono whitespace-pre-wrap break-all leading-relaxed">
                {event.raw}
              </pre>
            </div>
          )}

          {tab === 'correlated' && (
            <div className="space-y-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                All events sharing Community ID <span className="font-mono text-slate-700 dark:text-slate-200">{event.communityId}</span>
              </div>

              {loadingCorr ? (
                <div className="text-xs text-slate-400 py-4">Loading correlated flow records...</div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                  {correlated.map((item) => {
                    const cEng = ENGINE_META[item.engine];
                    const cSev = SEVERITY_META[item.severity];
                    const isSelf = item.id === event.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => onSelectEvent(item)}
                        className={`w-full text-left p-3 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40 ${
                          isSelf ? 'bg-sky-500/5' : ''
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2">
                            <span className={`font-semibold ${cEng.textClass}`}>{cEng.label}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono text-slate-500 dark:text-slate-400">{item.logType}</span>
                            <span aria-hidden="true">·</span>
                            <span className={cSev.textClass}>{cSev.label}</span>
                          </div>
                          <span className="font-mono tabular-nums text-slate-400">
                            {formatTimestamp(item.timestamp)}
                          </span>
                        </div>
                        <div className="mt-1 text-xs text-slate-800 dark:text-slate-200">
                          {item.summary}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
