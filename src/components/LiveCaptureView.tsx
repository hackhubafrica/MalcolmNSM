import { useCallback, useEffect, useState, type ChangeEvent, type DragEvent } from 'react';
import { Check, Copy, Download, Play, Radio, Square, Upload } from 'lucide-react';
import type {
  PcapIngestResponse,
  PipelineConfig,
  UnifiedLogEvent,
  WatcherStatus,
} from '../shared/types';
import { ENGINE_META, SEVERITY_META, formatTimestamp } from '../utils/format';

interface LiveCaptureViewProps {
  config: PipelineConfig;
  watcher: WatcherStatus | null;
  onUpdateConfig: (patch: Partial<PipelineConfig>) => Promise<void>;
  onCapturedData: () => Promise<void>;
  onSelectEvent: (event: UnifiedLogEvent) => void;
  onExploreDataset: (datasetId: string) => void;
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function LiveCaptureView({
  config,
  watcher,
  onUpdateConfig,
  onCapturedData,
  onSelectEvent,
  onExploreDataset,
}: LiveCaptureViewProps) {
  const [pcapName, setPcapName] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [pcapResult, setPcapResult] = useState<PcapIngestResponse | null>(null);
  const [pcapError, setPcapError] = useState<string | null>(null);

  const [selectedIface, setSelectedIface] = useState('');
  const [captureErr, setCaptureErr] = useState<string | null>(null);

  const [liveEvents, setLiveEvents] = useState<UnifiedLogEvent[]>([]);
  const [totalLive, setTotalLive] = useState(0);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const hasHostCaptureTool = Boolean(
    watcher?.hostTools.some((t) => (t.name === 'tshark' || t.name === 'tcpdump') && t.installed),
  );

  useEffect(() => {
    if (!selectedIface && watcher?.interfaces?.length) {
      const nonLoop = watcher.interfaces.find((i) => i.name !== 'lo');
      setSelectedIface((nonLoop ?? watcher.interfaces[0]).name);
    }
  }, [watcher, selectedIface]);

  const fetchLiveStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/capture/status');
      const data = await res.json();
      setLiveEvents(data.recentEvents ?? []);
      setTotalLive(data.totalLiveEvents ?? 0);
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  useEffect(() => {
    fetchLiveStatus();
    if (!config.captureLiveTap) return;
    const timer = setInterval(fetchLiveStatus, 3000);
    return () => clearInterval(timer);
  }, [config.captureLiveTap, fetchLiveStatus]);

  const submitPcapFile = async (file: File) => {
    setUploading(true);
    setPcapError(null);
    setPcapResult(null);
    try {
      const buf = await file.arrayBuffer();
      const base64 = arrayBufferToBase64(buf);
      const res = await fetch('/api/ingest/pcap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: pcapName.trim() || file.name,
          filename: file.name,
          base64,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setPcapError(data.error ?? 'Failed to dissect PCAP file.');
        return;
      }
      setPcapResult(data as PcapIngestResponse);
      setPcapName('');
      await onCapturedData();
    } catch {
      setPcapError('Network error while uploading PCAP file.');
    } finally {
      setUploading(false);
    }
  };

  const handleAnalyzeSamplePcap = async () => {
    setUploading(true);
    setPcapError(null);
    setPcapResult(null);
    try {
      const res = await fetch('/api/pcap/analyze-sample', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        setPcapError(data.error ?? 'Failed to analyze sample PCAP.');
        return;
      }
      setPcapResult(data as PcapIngestResponse);
      await onCapturedData();
    } finally {
      setUploading(false);
    }
  };

  const handleStartHostCapture = async () => {
    setCaptureErr(null);
    const res = await fetch('/api/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interfaceName: selectedIface }),
    });
    const data = await res.json();
    if (!res.ok) {
      setCaptureErr(data.error ?? 'Could not start host capture.');
    }
    await onCapturedData();
  };

  const handleStopHostCapture = async () => {
    await fetch('/api/capture/stop', { method: 'POST' });
    await onCapturedData();
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) await submitPcapFile(file);
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) await submitPcapFile(file);
    e.target.value = '';
  };

  const handleSendTestLivePacket = async () => {
    await fetch('/api/capture/packet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        srcIp: '10.42.10.24',
        srcPort: 54218,
        dstIp: '172.16.4.10',
        dstPort: 8080,
        protocol: 'tcp',
        service: 'http',
        httpMethod: 'GET',
        httpHost: 'api-edge-01.dmz.corp.local',
        httpUri: '/v1/health?probe=tshark-feed',
        bytes: 412,
        sourceLabel: 'live-probe',
      }),
    });
    await fetchLiveStatus();
    await onCapturedData();
  };

  const copyCommand = (id: string, cmd: string) => {
    navigator.clipboard.writeText(cmd).then(() => {
      setCopiedCmd(id);
      setTimeout(() => setCopiedCmd(null), 1500);
    });
  };

  const tsharkCaptureCmd = 'tshark -i eth0 -b duration:15 -w ./watch/pcap/cap.pcap';

  return (
    <div className="p-4 lg:p-6 space-y-6">
      {/* Host Live Interface Capture Bar (activates automatically when tshark/tcpdump is on host) */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Host Interface Packet Capture ({hasHostCaptureTool ? 'tshark/tcpdump ready' : 'Host binary not detected'})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {hasHostCaptureTool
              ? 'Select a network interface to capture live rotating .pcap chunks directly into the watched pipeline.'
              : 'This runtime has no local tshark/tcpdump binary installed; drop .pcap/.pcapng files below or point external tshark to ./watch/pcap.'}
          </p>
          {captureErr && (
            <p className="text-xs text-red-500 mt-1">{captureErr}</p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <select
            value={selectedIface}
            onChange={(e) => setSelectedIface(e.target.value)}
            aria-label="Network interface"
            className="h-9 px-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
          >
            {(watcher?.interfaces ?? []).map((iface) => (
              <option key={iface.name} value={iface.name}>
                {iface.name} ({iface.addresses[0] ?? 'no-ip'})
              </option>
            ))}
          </select>

          {watcher?.liveCaptureProcess.active ? (
            <button
              type="button"
              onClick={handleStopHostCapture}
              className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-semibold rounded-md bg-red-600 hover:bg-red-500 text-white"
            >
              <Square className="h-3.5 w-3.5" />
              <span>Stop Capture</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={!hasHostCaptureTool || !selectedIface}
              onClick={handleStartHostCapture}
              className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Start Interface Capture</span>
            </button>
          )}
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Binary PCAP / PCAPNG Analyzer */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-4">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              On-the-Fly PCAP / PCAPNG Dissector
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Drop any Wireshark, <span className="font-mono">tshark</span>, or <span className="font-mono">tcpdump</span> capture file to dissect Ethernet/OUI, IPv4, DNS, HTTP, TLS SNI, and Modbus/TCP ICS frames immediately.
            </p>
          </div>

          <div>
            <label
              htmlFor="pcap-capture-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              Capture Batch Label
            </label>
            <input
              id="pcap-capture-name"
              type="text"
              value={pcapName}
              onChange={(e) => setPcapName(e.target.value)}
              placeholder="e.g. Wireshark ETH0 Capture"
              className="w-full h-9 px-3 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            className={`border border-dashed rounded-md p-6 text-center transition-colors ${
              dragActive
                ? 'border-sky-500 bg-sky-500/5'
                : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/40'
            }`}
          >
            <Upload className="h-5 w-5 mx-auto text-slate-400 mb-2" />
            <div className="text-xs text-slate-600 dark:text-slate-300">
              Drop a binary <span className="font-mono">.pcap</span> / <span className="font-mono">.pcapng</span> file here, or{' '}
              <label className="text-sky-600 dark:text-sky-400 font-medium cursor-pointer hover:underline">
                browse local files
                <input
                  type="file"
                  accept=".pcap,.pcapng,.cap"
                  onChange={handleFileChange}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={uploading}
              onClick={handleAnalyzeSamplePcap}
              className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{uploading ? 'Dissecting PCAP...' : 'Analyze Sample Incident PCAP'}</span>
            </button>

            <button
              type="button"
              onClick={() => window.location.assign('/api/pcap/sample')}
              className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download Sample .pcap</span>
            </button>
          </div>

          {pcapError && (
            <div className="p-3 rounded-md border border-red-500/30 bg-red-500/10 text-xs text-red-600 dark:text-red-400">
              {pcapError}
            </div>
          )}

          {pcapResult && (
            <div className="p-3.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 text-xs space-y-1.5">
              <div className="font-semibold text-emerald-700 dark:text-emerald-400">
                Dissected {pcapResult.packetCount} packets → {pcapResult.parsedCount} normalized events
              </div>
              <div className="text-slate-600 dark:text-slate-300 font-mono">
                Protocols: {pcapResult.protocolsDetected.join(', ') || 'IP'} · ICS/OT packets: {pcapResult.icsPacketsDetected} · Intel IOC hits: {pcapResult.intelMatches}
              </div>
              <button
                type="button"
                onClick={() => onExploreDataset(pcapResult.dataset.id)}
                className="text-sky-600 dark:text-sky-400 font-medium hover:underline"
              >
                Open dissected events in Log Explorer →
              </button>
            </div>
          )}

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Auto-Feed with Local tshark Rotation
            </div>
            <div className="flex items-center justify-between gap-2 p-2.5 rounded bg-slate-950 text-slate-100 text-xs font-mono">
              <span className="truncate">{tsharkCaptureCmd}</span>
              <button
                type="button"
                onClick={() => copyCommand('cap', tsharkCaptureCmd)}
                className="text-sky-400 hover:text-sky-300 shrink-0"
                aria-label="Copy tshark capture command"
              >
                {copiedCmd === 'cap' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
        </section>

        {/* Live Sensor Traffic Tap */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-5 space-y-4 flex flex-col">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Live Packet &amp; Socket Tap
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Captures real incoming traffic and external <span className="font-mono">tshark</span> HTTP feeds on node <span className="font-mono text-slate-700 dark:text-slate-300">{config.sensorName}</span>.
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onUpdateConfig({ captureLiveTap: !config.captureLiveTap })}
                className={`inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium rounded border transition-colors ${
                  config.captureLiveTap
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                    : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 text-slate-500'
                }`}
              >
                <Radio className="h-3.5 w-3.5" />
                <span>{config.captureLiveTap ? 'Tap Active' : 'Tap Paused'}</span>
              </button>

              <button
                type="button"
                disabled={!config.captureLiveTap}
                onClick={handleSendTestLivePacket}
                className="h-8 px-3 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
              >
                Send Live Probe
              </button>
            </div>
          </div>

          <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-2">
            <span>Live tap events: {totalLive}</span>
            <span>Sensor: {config.sensorName}</span>
          </div>

          <div className="flex-1 overflow-y-auto max-h-[420px] divide-y divide-slate-100 dark:divide-slate-800/80 border border-slate-200 dark:border-slate-800 rounded-md">
            {liveEvents.map((ev) => {
              const eng = ENGINE_META[ev.engine];
              const sev = SEVERITY_META[ev.severity];
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => onSelectEvent(ev)}
                  className="w-full text-left px-3 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono">
                      <span className={`font-semibold ${eng.textClass}`}>{eng.label}</span>
                      <span className="text-slate-400">/</span>
                      <span className="text-slate-600 dark:text-slate-300">{ev.logType}</span>
                      <span className="text-slate-400">·</span>
                      <span className={sev.textClass}>{sev.label}</span>
                    </div>
                    <span className="font-mono tabular-nums text-slate-400">
                      {formatTimestamp(ev.timestamp)}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-slate-800 dark:text-slate-200 truncate">
                    {ev.srcIp}:{ev.srcPort ?? '*'} → {ev.dstIp}:{ev.dstPort ?? '*'} · {ev.summary}
                  </div>
                </button>
              );
            })}

            {liveEvents.length === 0 && (
              <div className="py-12 px-4 text-center text-xs text-slate-500 dark:text-slate-400">
                {config.captureLiveTap
                  ? 'Listening for incoming traffic or external tshark feeds. Click "Send Live Probe" to inject a test packet.'
                  : 'Live tap is paused.'}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
