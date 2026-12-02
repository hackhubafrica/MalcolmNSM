import { ArrowUpRight, Ban, Filter } from 'lucide-react';
import type { SignatureSummary } from '../shared/types';
import { ENGINE_META, SEVERITY_META, formatTimestamp } from '../utils/format';

interface SignaturesViewProps {
  signatures: SignatureSummary[];
  onPivotQuery: (query: string) => void;
  onOpenCorrelation: (communityId: string) => void;
  onDisableSuricataSid: (signatureId: string) => void;
}

export function SignaturesView({
  signatures,
  onPivotQuery,
  onOpenCorrelation,
  onDisableSuricataSid,
}: SignaturesViewProps) {
  return (
    <div className="p-4 lg:p-6 space-y-4">
      <div>
        <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
          Triggered Signatures &amp; Zeek Notices
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Aggregated Suricata SIDs, Snort GID:SID rules, and Zeek Notice detections. Suricata rules can be suppressed directly via Malcolm Setting #25.
        </p>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-medium">Severity</th>
                <th className="py-2.5 px-4 font-medium">Engine</th>
                <th className="py-2.5 px-4 font-medium">Rule / SID</th>
                <th className="py-2.5 px-4 font-medium">Signature Name</th>
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium text-right">Hits</th>
                <th className="py-2.5 px-4 font-medium text-right">Src / Dst</th>
                <th className="py-2.5 px-4 font-medium text-right">Last Seen</th>
                <th className="py-2.5 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {signatures.map((sig) => {
                const eng = ENGINE_META[sig.engine];
                const sev = SEVERITY_META[sig.severity];
                return (
                  <tr
                    key={`${sig.engine}-${sig.signatureId}-${sig.signature}`}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`h-2 w-2 rounded-xs ${sev.markerClass}`} aria-hidden="true" />
                        <span className={sev.textClass}>{sev.label}</span>
                      </span>
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={`font-semibold ${eng.textClass}`}>{eng.label}</span>
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap text-slate-700 dark:text-slate-300">
                      {sig.signatureId}
                    </td>
                    <td className="py-2.5 px-4 max-w-[300px] truncate font-medium text-slate-900 dark:text-slate-100">
                      {sig.signature}
                    </td>
                    <td className="py-2.5 px-4 max-w-[180px] truncate text-slate-500 dark:text-slate-400">
                      {sig.category}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800 dark:text-slate-200">
                      {sig.hits}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {sig.uniqueSources} / {sig.uniqueTargets}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums whitespace-nowrap text-slate-500 dark:text-slate-400">
                      {formatTimestamp(sig.lastSeen)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onPivotQuery(`sid:${sig.signatureId}`)}
                        className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline mr-2.5"
                      >
                        <Filter className="h-3 w-3" />
                        <span>Logs</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenCorrelation(sig.sampleCommunityId)}
                        className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:underline mr-2.5"
                      >
                        <span>Chain</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </button>
                      {sig.engine === 'suricata' && (
                        <button
                          type="button"
                          onClick={() => onDisableSuricataSid(sig.signatureId)}
                          className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 hover:underline"
                          title="Suppress this SID in Setting #25 (Disabled Suricata SIDs)"
                        >
                          <Ban className="h-3 w-3" />
                          <span>Silence SID</span>
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}

              {signatures.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-10 px-4 text-center text-slate-500 dark:text-slate-400">
                    No IDS signatures or Zeek notices present in the current filter scope.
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
