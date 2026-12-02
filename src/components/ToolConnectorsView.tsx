import { useState } from 'react';
import { Check, Copy, FolderSync, Play, RotateCcw } from 'lucide-react';
import type { PipelineConfig, WatcherStatus } from '../shared/types';
import { formatBytes, formatTimestamp } from '../utils/format';

interface ToolConnectorsViewProps {
  config: PipelineConfig;
  watcher: WatcherStatus | null;
  onUpdateConfig: (patch: Partial<PipelineConfig>) => Promise<void>;
  onResetConfig: () => Promise<void>;
  onRefresh: () => Promise<void>;
}

export function ToolConnectorsView({
  config,
  watcher,
  onUpdateConfig,
  onResetConfig,
  onRefresh,
}: ToolConnectorsViewProps) {
  const [zeekPath, setZeekPath] = useState(config.zeekWatchPath);
  const [suriPath, setSuriPath] = useState(config.suricataWatchPath);
  const [snortPath, setSnortPath] = useState(config.snortWatchPath);
  const [pcapDir, setPcapDir] = useState(config.pcapWatchDir);
  const [sensorName, setSensorName] = useState(config.sensorName);
  const [disabledSidsInput, setDisabledSidsInput] = useState(config.disabledSids.join(', '));

  const [testingWatch, setTestingWatch] = useState(false);
  const [watchMsg, setWatchMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    });
  };

  const handleSavePaths = async () => {
    await onUpdateConfig({
      sensorName,
      zeekWatchPath: zeekPath,
      suricataWatchPath: suriPath,
      snortWatchPath: snortPath,
      pcapWatchDir: pcapDir,
      disabledSids: disabledSidsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    });
    setWatchMsg('Connector paths and analyzer settings saved.');
  };

  const handleTestWatchDrop = async () => {
    setTestingWatch(true);
    setWatchMsg(null);
    try {
      const res = await fetch('/api/connectors/test-watch', { method: 'POST' });
      const data = await res.json();
      if (res.ok) {
        setWatchMsg(
          `Wrote ${data.filesWritten?.length ?? 4} live files into ./watch/ and analyzed them on the fly.`,
        );
        await onRefresh();
      }
    } finally {
      setTestingWatch(false);
    }
  };

  const pipeCommands = [
    {
      id: 'suri-tail',
      label: 'Stream Suricata eve.json on the fly',
      cmd: `tail -F /var/log/suricata/eve.json | while read line; do curl -s -X POST "${origin}/api/stream/ingest?engine=suricata" -H "Content-Type: text/plain" --data-binary "$line" >/dev/null; done`,
    },
    {
      id: 'snort-tail',
      label: 'Stream Snort alert_fast on the fly',
      cmd: `tail -F /var/log/snort/alert_fast.txt | while read line; do curl -s -X POST "${origin}/api/stream/ingest?engine=snort" -H "Content-Type: text/plain" --data-binary "$line" >/dev/null; done`,
    },
    {
      id: 'zeek-tail',
      label: 'Stream Zeek conn.log (or point Zeek watch folder directly)',
      cmd: `curl -s -X POST "${origin}/api/stream/ingest?engine=zeek" -H "Content-Type: text/plain" --data-binary @/usr/local/zeek/logs/current/conn.log`,
    },
    {
      id: 'tshark-drop',
      label: 'Rotate Wireshark/tshark PCAPs into watched folder',
      cmd: `tshark -i eth0 -b duration:15 -w ./watch/pcap/capture.pcap`,
    },
  ];

  return (
    <div className="p-4 lg:p-6 space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Plug &amp; Play Tool Connectors
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Point this hub at your existing Zeek, Suricata, Snort, or Wireshark/tshark outputs—or stream lines via HTTP for instant on-the-fly analysis.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={testingWatch}
            onClick={handleTestWatchDrop}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white whitespace-nowrap shrink-0"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{testingWatch ? 'Testing...' : 'Test Watch Pipeline'}</span>
          </button>

          <button
            type="button"
            onClick={onResetConfig}
            className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {watchMsg && (
        <div className="p-3 rounded-md border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-700 dark:text-emerald-400">
          {watchMsg}
        </div>
      )}

      {/* Host Binaries Detected */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Host Environment Tools
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Auto-detected binaries on this machine
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 text-xs">
          {(watcher?.hostTools ?? []).map((tool) => (
            <div
              key={tool.name}
              className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {tool.name}
                </span>
                <span
                  className={
                    tool.installed
                      ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                      : 'text-slate-400 dark:text-slate-500'
                  }
                >
                  {tool.installed ? 'Detected' : 'Not on host'}
                </span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {tool.path ?? 'Use file watch or HTTP stream'}
              </div>
            </div>
          ))}
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Directory & File Watchers */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Watched Log &amp; PCAP Paths
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Tailed incrementally every 1.5s; new lines and dropped PCAPs analyze automatically.
              </p>
            </div>

            <button
              type="button"
              onClick={() => onUpdateConfig({ watchEnabled: !config.watchEnabled })}
              className={`inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium rounded border transition-colors ${
                config.watchEnabled
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  : 'border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              <FolderSync className="h-3.5 w-3.5" />
              <span>{config.watchEnabled ? 'Watching' : 'Paused'}</span>
            </button>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label htmlFor="zeek-path" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Zeek Logs Directory or File
              </label>
              <input
                id="zeek-path"
                type="text"
                value={zeekPath}
                onChange={(e) => setZeekPath(e.target.value)}
                className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div>
              <label htmlFor="suri-path" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Suricata eve.json Path
              </label>
              <input
                id="suri-path"
                type="text"
                value={suriPath}
                onChange={(e) => setSuriPath(e.target.value)}
                className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div>
              <label htmlFor="snort-path" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Snort Alert Log Path (fast or JSON)
              </label>
              <input
                id="snort-path"
                type="text"
                value={snortPath}
                onChange={(e) => setSnortPath(e.target.value)}
                className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div>
              <label htmlFor="pcap-dir" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                PCAP Drop Folder (Wireshark / tshark / tcpdump)
              </label>
              <input
                id="pcap-dir"
                type="text"
                value={pcapDir}
                onChange={(e) => setPcapDir(e.target.value)}
                className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>
          </div>

          {/* Live Watcher Telemetry */}
          <div className="border-t border-slate-200 dark:border-slate-800 pt-3 space-y-2">
            <div className="text-xs font-semibold text-slate-600 dark:text-slate-300">
              Active Tailer State
            </div>
            {(watcher?.watchedFiles ?? []).map((wf) => (
              <div
                key={wf.engine}
                className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono py-1 border-b border-slate-100 dark:border-slate-800/60 last:border-0"
              >
                <span className="text-slate-800 dark:text-slate-200 uppercase w-20">
                  {wf.engine}
                </span>
                <span className="text-slate-500 dark:text-slate-400 truncate flex-1">
                  {wf.exists ? 'Mounted' : 'Waiting for path'}
                </span>
                <span className="tabular-nums text-slate-500 dark:text-slate-400">
                  {formatBytes(wf.bytesRead)} · {wf.eventsIngested} ev
                  {wf.lastActivity ? ` · ${formatTimestamp(wf.lastActivity)}` : ''}
                </span>
              </div>
            ))}
          </div>
        </section>

        {/* On-the-Fly Analyzer Controls & Stream Pipe Commands */}
        <section className="space-y-6">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-4">
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              On-the-Fly Pipeline Rules
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label htmlFor="sensor-node" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Sensor / Node Label
                </label>
                <input
                  id="sensor-node"
                  type="text"
                  value={sensorName}
                  onChange={(e) => setSensorName(e.target.value)}
                  className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label htmlFor="disabled-sids" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Suppressed SIDs (comma-separated)
                </label>
                <input
                  id="disabled-sids"
                  type="text"
                  value={disabledSidsInput}
                  onChange={(e) => setDisabledSidsInput(e.target.value)}
                  placeholder="e.g. 2029041, 2027758"
                  className="w-full h-9 px-3 font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              {(
                [
                  { key: 'enableZeek', label: 'Enable Zeek Analysis' },
                  { key: 'enableSuricata', label: 'Enable Suricata Analysis' },
                  { key: 'enableSnort', label: 'Enable Snort Analysis' },
                  { key: 'enrichCommunityId', label: 'Community ID Correlation' },
                  { key: 'enrichOui', label: 'MAC OUI Vendor Lookup' },
                  { key: 'enrichFrequencyScoring', label: 'DNS / SNI Entropy Scoring' },
                  { key: 'enableIcsAnalyzers', label: 'ICS / OT Protocol Dissection' },
                  { key: 'enableThreatIntel', label: 'Threat Intel IOC Matching' },
                ] as const
              ).map((toggle) => {
                const enabled = config[toggle.key];
                return (
                  <button
                    key={toggle.key}
                    type="button"
                    onClick={() => onUpdateConfig({ [toggle.key]: !enabled })}
                    className="flex items-center justify-between px-3 py-2 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors text-left"
                  >
                    <span className="font-medium text-slate-800 dark:text-slate-200">
                      {toggle.label}
                    </span>
                    <span
                      className={
                        enabled
                          ? 'font-mono font-semibold text-emerald-600 dark:text-emerald-400'
                          : 'font-mono text-slate-400'
                      }
                    >
                      {enabled ? 'ON' : 'OFF'}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleSavePaths}
                className="h-9 px-4 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 text-white"
              >
                Save Connector Settings
              </button>
            </div>
          </div>

          {/* Copy-Ready Pipe One-Liners */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-3">
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Pipe Existing Tools Directly Over HTTP
            </h3>
            <div className="space-y-3">
              {pipeCommands.map((item) => (
                <div key={item.id} className="space-y-1">
                  <div className="text-xs text-slate-600 dark:text-slate-400">{item.label}</div>
                  <div className="flex items-center justify-between gap-2 p-2.5 rounded bg-slate-950 text-slate-100 text-xs font-mono">
                    <span className="truncate">{item.cmd}</span>
                    <button
                      type="button"
                      onClick={() => copyText(item.id, item.cmd)}
                      aria-label={`Copy ${item.label}`}
                      className="text-sky-400 hover:text-sky-300 shrink-0"
                    >
                      {copiedId === item.id ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
