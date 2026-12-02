import { useState, type ChangeEvent, type DragEvent } from 'react';
import { RefreshCw, Trash2, Upload } from 'lucide-react';
import type {
  DatasetSummary,
  IngestResponse,
  ParserFormatHint,
} from '../shared/types';

interface ScenarioInfo {
  id: string;
  name: string;
  description: string;
  files: string[];
}

interface IngestViewProps {
  datasets: DatasetSummary[];
  availableScenarios: ScenarioInfo[];
  onIngested: () => Promise<void>;
  onSelectDatasetAndExplore: (datasetId: string) => void;
}

const SAMPLE_SNIPPETS: Record<'zeek' | 'suricata' | 'snort', { hint: ParserFormatHint; name: string; content: string }> = {
  zeek: {
    hint: 'zeek_tsv',
    name: 'Custom Zeek conn.log',
    content: [
      '#separator \\x09',
      '#path\tconn',
      '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state',
      '1796213500.120400\tCZeekDemo01\t10.42.18.99\t55120\t45.33.32.156\t22\ttcp\tssh\t4.12\t1920\t4210\tSF',
      '1796213505.481000\tCZeekDemo02\t10.42.18.99\t55124\t45.33.32.156\t4444\ttcp\t-\t12.80\t840\t16384\tSF',
    ].join('\n'),
  },
  suricata: {
    hint: 'suricata_eve',
    name: 'Custom Suricata eve.json',
    content: JSON.stringify({
      timestamp: '2026-12-02T12:11:45.481000+0000',
      flow_id: 991288412,
      event_type: 'alert',
      src_ip: '10.42.18.99',
      src_port: 55124,
      dest_ip: '45.33.32.156',
      dest_port: 4444,
      proto: 'TCP',
      alert: {
        action: 'allowed',
        gid: 1,
        signature_id: 2028812,
        rev: 2,
        signature: 'ET TROJAN Reverse Shell Outbound TCP/4444 Detected',
        category: 'A Network Trojan was detected',
        severity: 1,
      },
    }),
  },
  snort: {
    hint: 'snort_fast',
    name: 'Custom Snort alert.fast',
    content:
      '12/02-12:11:45.612000  [**] [1:2028812:2] ET TROJAN Outbound Metasploit Reverse Shell [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 10.42.18.99:55124 -> 45.33.32.156:4444',
  },
};

export function IngestView({
  datasets,
  availableScenarios,
  onIngested,
  onSelectDatasetAndExplore,
}: IngestViewProps) {
  const [captureName, setCaptureName] = useState('');
  const [formatHint, setFormatHint] = useState<ParserFormatHint>('auto');
  const [rawContent, setRawContent] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const submitIngest = async (payload: {
    name: string;
    content: string;
    formatHint: ParserFormatHint;
    source: 'upload' | 'paste';
    filename?: string;
  }) => {
    setSubmitting(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch('/api/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error ?? 'Failed to parse log input.');
        return;
      }
      const parsed = data as IngestResponse;
      setStatusMsg(
        `Ingested ${parsed.parsedCount} normalized events into "${parsed.dataset.name}" (${parsed.detectedFormats.join(', ') || 'auto'}).`,
      );
      setRawContent('');
      setCaptureName('');
      await onIngested();
    } catch {
      setErrorMsg('Network error while submitting logs.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const file = files[0];
    const text = await file.text();
    await submitIngest({
      name: captureName.trim() || file.name,
      content: text,
      formatHint,
      source: 'upload',
      filename: file.name,
    });
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    await handleFiles(e.dataTransfer.files);
  };

  const handleFileInput = async (e: ChangeEvent<HTMLInputElement>) => {
    await handleFiles(e.target.files);
    e.target.value = '';
  };

  const handleSeedScenario = async (scenarioId: string) => {
    setSubmitting(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch('/api/datasets/seed', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId }),
      });
      if (!res.ok) {
        setErrorMsg('Failed to load scenario dataset.');
        return;
      }
      setStatusMsg(
        scenarioId === 'all'
          ? 'Restored all default NSM incident capture batches.'
          : 'Loaded scenario batch into unified workspace.',
      );
      await onIngested();
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteDataset = async (id: string) => {
    setSubmitting(true);
    try {
      await fetch(`/api/datasets/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await onIngested();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="p-4 lg:p-6 space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Raw Log Upload & Paste Workbench */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-4">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Ingest Zeek, Suricata, or Snort Logs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Upload `.log`, `.json`, `.ndjson`, or `.fast` files, or paste raw sensor lines directly. Records are normalized to ECS and stamped with Community ID v1 hashes.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="capture-name"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Capture Name
              </label>
              <input
                id="capture-name"
                type="text"
                value={captureName}
                onChange={(e) => setCaptureName(e.target.value)}
                placeholder="e.g. DMZ Sensor Batch 04"
                className="w-full h-9 px-3 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div>
              <label
                htmlFor="parser-format"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Parser Engine
              </label>
              <select
                id="parser-format"
                value={formatHint}
                onChange={(e) => setFormatHint(e.target.value as ParserFormatHint)}
                className="w-full h-9 px-3 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              >
                <option value="auto">Auto-detect (Zeek / Suricata / Snort)</option>
                <option value="zeek_tsv">Zeek TSV (#fields header)</option>
                <option value="zeek_json">Zeek NDJSON</option>
                <option value="suricata_eve">Suricata eve.json</option>
                <option value="snort_fast">Snort alert_fast</option>
                <option value="snort_json">Snort 3 alert_json</option>
              </select>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            className={`border border-dashed rounded-md p-5 text-center transition-colors ${
              dragActive
                ? 'border-sky-500 bg-sky-500/5'
                : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/40'
            }`}
          >
            <Upload className="h-5 w-5 mx-auto text-slate-400 mb-2" />
            <div className="text-xs text-slate-600 dark:text-slate-300">
              Drag and drop a Zeek, Suricata, or Snort log file here, or{' '}
              <label className="text-sky-600 dark:text-sky-400 font-medium cursor-pointer hover:underline">
                browse local files
                <input
                  type="file"
                  accept=".log,.json,.ndjson,.txt,.fast,.csv"
                  onChange={handleFileInput}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Paste Raw Log Lines
              </span>
              <div className="flex items-center gap-3 text-xs">
                {(['zeek', 'suricata', 'snort'] as const).map((k) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => {
                      const sample = SAMPLE_SNIPPETS[k];
                      setFormatHint(sample.hint);
                      setCaptureName(sample.name);
                      setRawContent(sample.content);
                    }}
                    className="text-sky-600 dark:text-sky-400 hover:underline capitalize"
                  >
                    Load {k} sample
                  </button>
                ))}
              </div>
            </div>

            <textarea
              rows={7}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              placeholder="Paste Zeek TSV/JSON, Suricata eve.json, or Snort alert lines..."
              className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          {errorMsg && (
            <div className="p-3 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-red-600 dark:text-red-400">
              {errorMsg}
            </div>
          )}

          {statusMsg && (
            <div className="p-3 rounded-md border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-700 dark:text-emerald-400">
              {statusMsg}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={submitting || !rawContent.trim()}
              onClick={() =>
                submitIngest({
                  name: captureName || 'Pasted Log Batch',
                  content: rawContent,
                  formatHint,
                  source: 'paste',
                })
              }
              className="h-9 px-4 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors"
            >
              {submitting ? 'Parsing...' : 'Parse & Ingest Logs'}
            </button>
          </div>
        </section>

        {/* Loaded Capture Batches & Scenario Library */}
        <section className="space-y-5">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Active Capture Batches ({datasets.length})
              </h2>
              <button
                type="button"
                disabled={submitting}
                onClick={() => handleSeedScenario('all')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>Restore Default Captures</span>
              </button>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {datasets.map((ds) => (
                <div key={ds.id} className="py-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => onSelectDatasetAndExplore(ds.id)}
                      className="text-xs font-semibold text-slate-900 dark:text-slate-100 hover:text-sky-600 dark:hover:text-sky-400 text-left"
                    >
                      {ds.name}
                    </button>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {ds.description}
                    </p>
                    <div className="mt-1 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {ds.eventCount} events · {ds.alertCount} alerts · Zeek {ds.engines.zeek} / Suricata {ds.engines.suricata} / Snort {ds.engines.snort}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeleteDataset(ds.id)}
                    aria-label={`Remove ${ds.name}`}
                    className="p-1.5 rounded text-slate-400 hover:text-red-500 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}

              {datasets.length === 0 && (
                <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                  No capture batches loaded. Ingest a log file or load a reference scenario below.
                </div>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Reference Multi-Sensor Scenarios
            </h2>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {availableScenarios.map((scn) => (
                <div key={scn.id} className="py-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {scn.name}
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {scn.description}
                    </p>
                    <div className="mt-1 text-xs font-mono text-slate-400">
                      {scn.files.join(' · ')}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => handleSeedScenario(scn.id)}
                    className="px-3 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                  >
                    Load
                  </button>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
