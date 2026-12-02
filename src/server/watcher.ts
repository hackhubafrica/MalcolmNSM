import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  EngineType,
  HostBinaryStatus,
  ParserFormatHint,
  UnifiedLogEvent,
  WatcherStatus,
} from '../shared/types.ts';
import { configStore } from './configStore.ts';
import { buildSampleIncidentPcap } from './pcapParser.ts';

export interface WatchIngestCallback {
  onLogLines: (params: {
    engine: EngineType;
    filename: string;
    content: string;
    formatHint: ParserFormatHint;
    zeekHeaderBlock?: string;
  }) => UnifiedLogEvent[];
  onPcapFile: (params: {
    filename: string;
    buffer: Buffer;
  }) => UnifiedLogEvent[];
}

interface TailState {
  offset: number;
  zeekHeader: string;
  eventsIngested: number;
  lastActivity: string | null;
}

const TOOL_NAMES: Array<HostBinaryStatus['name']> = [
  'zeek',
  'suricata',
  'snort',
  'tshark',
  'tcpdump',
];

function checkBinary(name: string): Promise<{ installed: boolean; path: string | null }> {
  return new Promise((resolve) => {
    execFile('which', [name], { timeout: 1500 }, (err, stdout) => {
      if (err || !stdout.trim()) {
        resolve({ installed: false, path: null });
      } else {
        resolve({ installed: true, path: stdout.trim().split('\n')[0] });
      }
    });
  });
}

function resolveWatchTarget(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) return '';
  return path.isAbsolute(trimmed) ? path.normalize(trimmed) : path.resolve(process.cwd(), trimmed);
}

class ToolWatcher extends EventEmitter {
  private tailStates = new Map<string, TailState>();
  private processedPcaps = new Set<string>();
  private timer: NodeJS.Timeout | null = null;
  private hostTools: HostBinaryStatus[] = [];
  private callbacks: WatchIngestCallback | null = null;

  private liveProc: ChildProcess | null = null;
  private liveTool: 'tshark' | 'tcpdump' | null = null;
  private liveInterface: string | null = null;
  private livePacketsCaptured = 0;

  constructor() {
    super();
    this.ensureDefaultWatchDirs();
    this.refreshHostTools();
  }

  private ensureDefaultWatchDirs(): void {
    const base = path.resolve(process.cwd(), 'watch');
    for (const sub of ['zeek', 'suricata', 'snort', 'pcap']) {
      try {
        fs.mkdirSync(path.join(base, sub), { recursive: true });
      } catch {
        // Ignore if read-only
      }
    }
  }

  public async refreshHostTools(): Promise<HostBinaryStatus[]> {
    const results = await Promise.all(
      TOOL_NAMES.map(async (name) => {
        const res = await checkBinary(name);
        return { name, installed: res.installed, path: res.path };
      }),
    );
    this.hostTools = results;
    return results;
  }

  public getInterfaces(): Array<{ name: string; addresses: string[] }> {
    const raw = os.networkInterfaces();
    return Object.entries(raw).map(([name, addrs]) => ({
      name,
      addresses: (addrs ?? []).map((a) => a.address),
    }));
  }

  public start(callbacks: WatchIngestCallback): void {
    this.callbacks = callbacks;
    if (this.timer) clearInterval(this.timer);
    this.timer = setInterval(() => {
      this.pollOnce();
    }, 1500);
  }

  public broadcastEvents(events: UnifiedLogEvent[], source: string): void {
    if (events.length === 0) return;
    this.emit('events', { source, count: events.length, events: events.slice(0, 25) });
  }

  private pollOnce(): void {
    const cfg = configStore.getConfig();
    if (!cfg.watchEnabled || !this.callbacks) return;

    if (cfg.enableZeek && cfg.zeekWatchPath) {
      this.scanLogTarget('zeek', resolveWatchTarget(cfg.zeekWatchPath), 'auto');
    }
    if (cfg.enableSuricata && cfg.suricataWatchPath) {
      this.scanLogTarget('suricata', resolveWatchTarget(cfg.suricataWatchPath), 'suricata_eve');
    }
    if (cfg.enableSnort && cfg.snortWatchPath) {
      this.scanLogTarget('snort', resolveWatchTarget(cfg.snortWatchPath), 'auto');
    }
    if (cfg.pcapWatchDir) {
      this.scanPcapDir(resolveWatchTarget(cfg.pcapWatchDir));
    }
  }

  private scanLogTarget(engine: EngineType, targetPath: string, hint: ParserFormatHint): void {
    if (!targetPath || !fs.existsSync(targetPath)) return;
    try {
      const stat = fs.statSync(targetPath);
      if (stat.isDirectory()) {
        const entries = fs.readdirSync(targetPath);
        for (const entry of entries) {
          if (entry.endsWith('.log') || entry.endsWith('.json') || entry.endsWith('.fast') || entry.endsWith('.txt')) {
            this.tailFile(engine, path.join(targetPath, entry), hint);
          }
        }
      } else if (stat.isFile()) {
        this.tailFile(engine, targetPath, hint);
      }
    } catch {
      // Ignore transient file access/rotation race
    }
  }

  private tailFile(engine: EngineType, filePath: string, hint: ParserFormatHint): void {
    if (!this.callbacks) return;
    try {
      const stat = fs.statSync(filePath);
      const key = `${engine}:${filePath}`;
      let state = this.tailStates.get(key);
      if (!state) {
        state = { offset: 0, zeekHeader: '', eventsIngested: 0, lastActivity: null };
        this.tailStates.set(key, state);
      }

      // Handle log rotation / truncation
      if (stat.size < state.offset) {
        state.offset = 0;
        state.zeekHeader = '';
      }
      if (stat.size === state.offset) return;

      const bytesToRead = Math.min(stat.size - state.offset, 2 * 1024 * 1024);
      const fd = fs.openSync(filePath, 'r');
      const buf = Buffer.alloc(bytesToRead);
      try {
        fs.readSync(fd, buf, 0, bytesToRead, state.offset);
      } finally {
        fs.closeSync(fd);
      }

      const chunk = buf.toString('utf-8');
      const lastNewline = chunk.lastIndexOf('\n');
      if (lastNewline === -1 && stat.size - state.offset < 65536) {
        // Wait for line termination unless buffer is large
        return;
      }

      const completeText = lastNewline >= 0 ? chunk.slice(0, lastNewline + 1) : chunk;
      state.offset += Buffer.byteLength(completeText, 'utf-8');

      // Capture Zeek #header lines if present so subsequent appends stay parseable
      const lines = completeText.split(/\r?\n/);
      const headerLines = lines.filter((l) => l.startsWith('#'));
      if (headerLines.length > 0) {
        state.zeekHeader = headerLines.join('\n');
      }

      const payloadToParse =
        engine === 'zeek' && state.zeekHeader && !completeText.includes('#fields')
          ? `${state.zeekHeader}\n${completeText}`
          : completeText;

      const ingested = this.callbacks.onLogLines({
        engine,
        filename: path.basename(filePath),
        content: payloadToParse,
        formatHint: hint,
        zeekHeaderBlock: state.zeekHeader,
      });

      if (ingested.length > 0) {
        state.eventsIngested += ingested.length;
        state.lastActivity = new Date().toISOString();
        this.broadcastEvents(ingested, `watcher:${engine}`);
      }
    } catch {
      // Ignore transient read error
    }
  }

  private scanPcapDir(dirPath: string): void {
    if (!dirPath || !fs.existsSync(dirPath) || !this.callbacks) return;
    try {
      const stat = fs.statSync(dirPath);
      if (!stat.isDirectory()) return;

      const entries = fs.readdirSync(dirPath);
      for (const entry of entries) {
        if (!/\.(pcap|pcapng|cap)$/i.test(entry)) continue;
        const full = path.join(dirPath, entry);
        const fstat = fs.statSync(full);
        const sig = `${full}:${fstat.size}:${Math.floor(fstat.mtimeMs)}`;
        if (this.processedPcaps.has(sig) || fstat.size < 24) continue;

        this.processedPcaps.add(sig);
        const buffer = fs.readFileSync(full);
        const ingested = this.callbacks.onPcapFile({ filename: entry, buffer });
        if (ingested.length > 0) {
          this.livePacketsCaptured += ingested.length;
          this.broadcastEvents(ingested, 'watcher:pcap');
        }
      }
    } catch {
      // Ignore transient PCAP write locks
    }
  }

  public startHostCapture(interfaceName: string): { ok: boolean; error?: string } {
    if (this.liveProc) {
      return { ok: false, error: 'A host capture process is already running.' };
    }
    const validIfaces = this.getInterfaces().map((i) => i.name);
    if (!validIfaces.includes(interfaceName)) {
      return { ok: false, error: 'Invalid network interface selected.' };
    }

    const tshark = this.hostTools.find((t) => t.name === 'tshark' && t.installed);
    const tcpdump = this.hostTools.find((t) => t.name === 'tcpdump' && t.installed);
    const selectedTool = tshark ? 'tshark' : tcpdump ? 'tcpdump' : null;
    if (!selectedTool) {
      return {
        ok: false,
        error: 'Neither tshark nor tcpdump is installed on this host. Upload .pcap files or stream via HTTP instead.',
      };
    }

    const cfg = configStore.getConfig();
    const outDir = resolveWatchTarget(cfg.pcapWatchDir || './watch/pcap');
    fs.mkdirSync(outDir, { recursive: true });
    const outFile = path.join(outDir, `live-${Date.now()}.pcap`);

    const args =
      selectedTool === 'tshark'
        ? ['-i', interfaceName, '-b', 'duration:10', '-w', outFile]
        : ['-i', interfaceName, '-G', '10', '-w', outFile];

    try {
      const child = spawn(selectedTool, args, { stdio: 'ignore' });
      this.liveProc = child;
      this.liveTool = selectedTool;
      this.liveInterface = interfaceName;
      child.on('exit', () => {
        this.liveProc = null;
        this.liveTool = null;
        this.liveInterface = null;
      });
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to spawn packet capture tool.',
      };
    }
  }

  public stopHostCapture(): void {
    if (this.liveProc) {
      this.liveProc.kill('SIGTERM');
      this.liveProc = null;
      this.liveTool = null;
      this.liveInterface = null;
    }
  }

  /**
   * Writes real Zeek, Suricata, Snort, and PCAP files into the configured ./watch directories
   * so users can verify the live directory watcher & tailer end-to-end.
   */
  public triggerSampleDrop(): { filesWritten: string[] } {
    const base = path.resolve(process.cwd(), 'watch');
    this.ensureDefaultWatchDirs();

    const nowSec = (Date.now() / 1000).toFixed(6);
    const nowIso = new Date().toISOString().replace('Z', '+0000');
    const d = new Date();
    const snortTs = `${String(d.getUTCMonth() + 1).padStart(2, '0')}/${String(d.getUTCDate()).padStart(2, '0')}-${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}:${String(d.getUTCSeconds()).padStart(2, '0')}.102400`;

    const zeekFile = path.join(base, 'zeek', 'conn.log');
    const zeekNeedsHeader = !fs.existsSync(zeekFile) || fs.statSync(zeekFile).size === 0;
    const zeekHeader = zeekNeedsHeader
      ? '#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n'
      : '';
    const zeekLine = `${nowSec}\tCWatch${Math.floor(Math.random() * 9999)}\t10.42.10.24\t58120\t198.51.100.77\t443\ttcp\tssl\t2.40\t1840\t9210\tSF\n`;
    fs.appendFileSync(zeekFile, zeekHeader + zeekLine, 'utf-8');

    const suriFile = path.join(base, 'suricata', 'eve.json');
    const suriLine =
      JSON.stringify({
        timestamp: nowIso,
        flow_id: Math.floor(Math.random() * 900000000),
        event_type: 'alert',
        src_ip: '10.42.10.24',
        src_port: 58120,
        dest_ip: '198.51.100.77',
        dest_port: 443,
        proto: 'TCP',
        app_proto: 'tls',
        alert: {
          action: 'allowed',
          gid: 1,
          signature_id: 2029041,
          rev: 4,
          signature: 'ET MALWARE Cobalt Strike Beacon Observed (Watched File Stream)',
          category: 'A Network Trojan was detected',
          severity: 1,
        },
      }) + '\n';
    fs.appendFileSync(suriFile, suriLine, 'utf-8');

    const snortFile = path.join(base, 'snort', 'alert.fast');
    const snortLine = `${snortTs}  [**] [1:2029041:4] ET MALWARE Cobalt Strike TLS Watch Trigger [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 10.42.10.24:58120 -> 198.51.100.77:443\n`;
    fs.appendFileSync(snortFile, snortLine, 'utf-8');

    const pcapFile = path.join(base, 'pcap', `watched-capture-${Date.now()}.pcap`);
    fs.writeFileSync(pcapFile, buildSampleIncidentPcap());

    // Immediately poll so UI gets the SSE push right away
    this.pollOnce();

    return {
      filesWritten: [
        './watch/zeek/conn.log',
        './watch/suricata/eve.json',
        './watch/snort/alert.fast',
        `./watch/pcap/${path.basename(pcapFile)}`,
      ],
    };
  }

  public getStatus(): WatcherStatus {
    const cfg = configStore.getConfig();
    const targets: Array<{ engine: EngineType | 'pcap'; p: string }> = [
      { engine: 'zeek', p: resolveWatchTarget(cfg.zeekWatchPath) },
      { engine: 'suricata', p: resolveWatchTarget(cfg.suricataWatchPath) },
      { engine: 'snort', p: resolveWatchTarget(cfg.snortWatchPath) },
      { engine: 'pcap', p: resolveWatchTarget(cfg.pcapWatchDir) },
    ];

    const watchedFiles = targets.map(({ engine, p }) => {
      const exists = Boolean(p && fs.existsSync(p));
      let bytesRead = 0;
      let eventsIngested = 0;
      let lastActivity: string | null = null;
      for (const [k, st] of this.tailStates.entries()) {
        if (k.startsWith(`${engine}:`)) {
          bytesRead += st.offset;
          eventsIngested += st.eventsIngested;
          if (st.lastActivity && (!lastActivity || st.lastActivity > lastActivity)) {
            lastActivity = st.lastActivity;
          }
        }
      }
      return {
        engine,
        path: p || '(not configured)',
        exists,
        bytesRead,
        eventsIngested,
        lastActivity,
      };
    });

    return {
      running: cfg.watchEnabled,
      watchedFiles,
      hostTools: this.hostTools,
      interfaces: this.getInterfaces(),
      liveCaptureProcess: {
        active: Boolean(this.liveProc),
        tool: this.liveTool,
        interfaceName: this.liveInterface,
        packetsCaptured: this.livePacketsCaptured,
      },
    };
  }
}

export const toolWatcher = new ToolWatcher();
