import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AnalyticsResponse,
  CorrelationGroup,
  DatasetSummary,
  EngineType,
  EventsQueryResponse,
  GeoConnectionArc,
  GeoCountryStat,
  IngestResponse,
  ParserFormatHint,
  PcapIngestResponse,
  SeverityLevel,
  SignatureSummary,
  TimelineBucket,
  TopologyEdge,
  TopologyNode,
  UnifiedLogEvent,
} from '../shared/types.ts';
import { computeCommunityId } from './communityId.ts';
import { configStore } from './configStore.ts';
import { applyPipelineConfigToEvent, applyPipelineConfigToList } from './enrichment.ts';
import { LOCAL_HUB_COORDS, classifyTrafficDirection, lookupGeoIp } from './geoip.ts';
import { matchesKqlFilter, parseRawLogs, SEVERITY_RANK } from './parsers.ts';
import { dissectAndAnalyzePcap } from './pcapParser.ts';
import { NSM_SCENARIOS } from './sampleScenarios.ts';

interface PersistedStore {
  datasets: DatasetSummary[];
  events: UnifiedLogEvent[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_FILE = path.resolve(DATA_DIR, 'nsm_store.json');

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip === '127.0.0.1' ||
    ip === '::1'
  );
}

class NsmStore {
  private datasets: DatasetSummary[] = [];
  private events: UnifiedLogEvent[] = [];

  constructor() {
    this.loadOrSeed();
  }

  private loadOrSeed(): void {
    try {
      ensureDataDir();
      if (fs.existsSync(STORE_FILE)) {
        const raw = fs.readFileSync(STORE_FILE, 'utf-8');
        const parsed = JSON.parse(raw) as PersistedStore;
        if (Array.isArray(parsed.datasets) && Array.isArray(parsed.events)) {
          this.datasets = parsed.datasets;
          this.events = parsed.events;
          return;
        }
      }
    } catch {
      // Fall back to clean seed
    }
    this.seedAllScenarios();
  }

  private persist(): void {
    try {
      ensureDataDir();
      const payload: PersistedStore = {
        datasets: this.datasets,
        events: this.events,
      };
      fs.writeFileSync(STORE_FILE, JSON.stringify(payload), 'utf-8');
    } catch {
      // Non-fatal in read-only environments
    }
  }

  public seedAllScenarios(): DatasetSummary[] {
    this.datasets = [];
    this.events = [];
    for (const scn of NSM_SCENARIOS) {
      this.ingestScenario(scn.id);
    }
    return this.listDatasets();
  }

  public ingestScenario(scenarioId: string): IngestResponse | null {
    const scn = NSM_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scn) return null;

    this.datasets = this.datasets.filter((d) => d.id !== scn.id);
    this.events = this.events.filter((e) => e.datasetId !== scn.id);

    const parsedEvents: UnifiedLogEvent[] = [];
    const formats = new Set<string>();
    const warnings: string[] = [];
    let skipped = 0;

    for (const chunk of scn.rawChunks) {
      const res = parseRawLogs(chunk.content, {
        datasetId: scn.id,
        datasetName: scn.name,
        formatHint: 'auto',
        filename: chunk.filename,
      });
      parsedEvents.push(...res.events);
      skipped += res.skippedCount;
      res.detectedFormats.forEach((f) => formats.add(f));
      warnings.push(...res.warnings);
    }

    const summary = this.buildDatasetSummary(scn.id, scn.name, scn.description, 'scenario', parsedEvents);
    this.datasets.push(summary);
    this.events.push(...parsedEvents);
    this.events.sort((a, b) => b.timestampMs - a.timestampMs);
    this.persist();

    return {
      dataset: summary,
      parsedCount: parsedEvents.length,
      skippedCount: skipped,
      detectedFormats: Array.from(formats),
      warnings,
    };
  }

  public ingestRaw(params: {
    name: string;
    description?: string;
    content: string;
    formatHint: ParserFormatHint;
    source: 'upload' | 'paste';
    filename?: string;
  }): IngestResponse {
    const id = `ds-${crypto.randomBytes(4).toString('hex')}`;
    const cleanName = params.name.trim() || params.filename || `Capture ${id}`;
    const res = parseRawLogs(params.content, {
      datasetId: id,
      datasetName: cleanName,
      formatHint: params.formatHint,
      filename: params.filename,
    });

    const summary = this.buildDatasetSummary(
      id,
      cleanName,
      params.description?.trim() || `Ingested ${res.events.length} events via ${params.source}`,
      params.source,
      res.events,
    );

    if (res.events.length > 0) {
      this.datasets.unshift(summary);
      this.events.push(...res.events);
      this.events.sort((a, b) => b.timestampMs - a.timestampMs);
      this.persist();
    }

    const cfg = configStore.getConfig();
    const enforced = applyPipelineConfigToList(res.events, cfg);

    return {
      dataset: summary,
      parsedCount: res.events.length,
      skippedCount: res.skippedCount,
      detectedFormats: res.detectedFormats,
      warnings: res.warnings,
      suppressedByConfig: res.events.length - enforced.length,
    };
  }

  public ingestPcapBuffer(params: {
    name: string;
    buffer: Buffer;
    filename?: string;
  }): PcapIngestResponse {
    const cfg = configStore.getConfig();
    const id = `pcap-${crypto.randomBytes(4).toString('hex')}`;
    const cleanName = params.name.trim() || params.filename || `PCAP ${id}`;

    const dissected = dissectAndAnalyzePcap(params.buffer, {
      datasetId: id,
      datasetName: cleanName,
      config: cfg,
    });

    const summary = this.buildDatasetSummary(
      id,
      cleanName,
      `Dissected ${dissected.packets.length} binary packets (${dissected.protocolsDetected.join(', ') || 'IP'})`,
      'pcap',
      dissected.events,
    );

    if (dissected.events.length > 0) {
      this.datasets.unshift(summary);
      this.events.push(...dissected.events);
      this.events.sort((a, b) => b.timestampMs - a.timestampMs);
      this.persist();
    }

    const enforced = applyPipelineConfigToList(dissected.events, cfg);
    const intelMatches = enforced.filter((e) => Boolean(e.enrichment?.intelMatch)).length;

    return {
      dataset: summary,
      parsedCount: dissected.events.length,
      skippedCount: 0,
      detectedFormats: ['pcap_binary'],
      warnings: dissected.warnings,
      suppressedByConfig: dissected.events.length - enforced.length,
      packetCount: dissected.packets.length,
      protocolsDetected: dissected.protocolsDetected,
      icsPacketsDetected: dissected.icsPacketsDetected,
      intelMatches,
    };
  }

  public ingestStreamLines(params: {
    engine?: EngineType;
    filename: string;
    content: string;
    formatHint: ParserFormatHint;
    sourceLabel?: string;
  }): UnifiedLogEvent[] {
    const label = params.sourceLabel ?? (params.engine ? `Watched ${params.engine.toUpperCase()}` : 'Live Stream');
    const datasetId = params.engine ? `watch-${params.engine}` : 'live-stream-feed';

    const res = parseRawLogs(params.content, {
      datasetId,
      datasetName: label,
      formatHint: params.formatHint,
      filename: params.filename,
    });
    if (res.events.length === 0) return [];

    // Cap watcher/stream dataset buffer to latest 500 events per stream
    const others = this.events.filter((e) => e.datasetId !== datasetId);
    const currentStream = this.events.filter((e) => e.datasetId === datasetId).slice(0, 499);
    const mergedStream = [...res.events, ...currentStream].slice(0, 500);
    this.events = [...mergedStream, ...others].sort((a, b) => b.timestampMs - a.timestampMs);

    const summary = this.buildDatasetSummary(
      datasetId,
      label,
      `On-the-fly stream from ${params.filename}`,
      'watcher',
      mergedStream,
    );
    const exists = this.datasets.some((d) => d.id === datasetId);
    this.datasets = exists
      ? this.datasets.map((d) => (d.id === datasetId ? summary : d))
      : [summary, ...this.datasets];

    this.persist();
    return applyPipelineConfigToList(res.events, configStore.getConfig());
  }

  public recordLivePacket(pkt: {
    srcIp: string;
    srcPort?: number | null;
    dstIp: string;
    dstPort?: number | null;
    protocol?: string;
    service?: string | null;
    httpMethod?: string | null;
    httpHost?: string | null;
    httpUri?: string | null;
    httpStatus?: number | null;
    bytes?: number | null;
    summary?: string;
    sourceLabel?: string;
  }): UnifiedLogEvent | null {
    const cfg = configStore.getConfig();
    if (!cfg.captureLiveTap) return null;

    const liveDatasetId = 'live-sensor-tap';
    const liveDatasetName = `Live Tap (${cfg.sensorName || 'local-sensor'})`;
    const now = Date.now();
    const protocol = (pkt.protocol ?? 'tcp').toLowerCase();
    const srcPort = pkt.srcPort ?? null;
    const dstPort = pkt.dstPort ?? null;
    const cid = computeCommunityId(pkt.srcIp, pkt.dstIp, protocol, srcPort, dstPort);

    const isSuspiciousUri =
      Boolean(pkt.httpUri) &&
      (pkt.httpUri!.includes('..') ||
        pkt.httpUri!.toLowerCase().includes('jndi:') ||
        pkt.httpUri!.toLowerCase().includes('union select'));

    const ev: UnifiedLogEvent = {
      id: crypto.randomBytes(8).toString('hex'),
      datasetId: liveDatasetId,
      datasetName: liveDatasetName,
      timestamp: new Date(now).toISOString(),
      timestampMs: now,
      engine: isSuspiciousUri ? 'suricata' : 'zeek',
      logType: isSuspiciousUri ? 'alert' : pkt.httpMethod ? 'http' : 'conn',
      severity: isSuspiciousUri ? 'high' : 'info',
      communityId: cid,
      srcIp: pkt.srcIp,
      srcPort,
      dstIp: pkt.dstIp,
      dstPort,
      protocol,
      service: pkt.service ?? (pkt.httpMethod ? 'http' : null),
      action: isSuspiciousUri ? 'allowed' : 'logged',
      summary:
        pkt.summary ??
        (pkt.httpMethod
          ? `Live HTTP ${pkt.httpMethod} ${pkt.httpHost ?? pkt.dstIp}${pkt.httpUri ?? '/'}`
          : `Live flow ${pkt.srcIp}:${srcPort ?? '*'} -> ${pkt.dstIp}:${dstPort ?? '*'}`),
      uid: `CLive${crypto.randomBytes(4).toString('hex')}`,
      signature: isSuspiciousUri ? 'ET WEB Live Sensor Suspicious URI Probe' : null,
      signatureId: isSuspiciousUri ? '1:9900101:1' : null,
      category: isSuspiciousUri ? 'Web Application Attack' : 'Live Sensor Tap',
      origBytes: pkt.bytes ?? 128,
      respBytes: null,
      duration: null,
      dnsQuery: null,
      httpMethod: pkt.httpMethod ?? null,
      httpHost: pkt.httpHost ?? null,
      httpUri: pkt.httpUri ?? null,
      httpStatus: pkt.httpStatus ?? null,
      tlsSni: null,
      tags: ['live-capture', pkt.sourceLabel ?? 'sensor-tap'],
      fields: {
        sensor_node: cfg.sensorName,
        source: pkt.sourceLabel ?? 'http-socket-tap',
      },
      raw: `${new Date(now).toISOString()} [${cfg.sensorName}] ${pkt.srcIp}:${srcPort ?? '-'} -> ${pkt.dstIp}:${dstPort ?? '-'} ${pkt.httpMethod ?? protocol} ${pkt.httpUri ?? ''}`.trim(),
    };

    const nonLive = this.events.filter((e) => e.datasetId !== liveDatasetId);
    const liveOnly = this.events.filter((e) => e.datasetId === liveDatasetId).slice(0, 199);
    this.events = [ev, ...liveOnly, ...nonLive].sort((a, b) => b.timestampMs - a.timestampMs);

    const existingDs = this.datasets.find((d) => d.id === liveDatasetId);
    const liveAll = this.events.filter((e) => e.datasetId === liveDatasetId);
    const summary = this.buildDatasetSummary(
      liveDatasetId,
      liveDatasetName,
      `Live network telemetry & tshark feed on ${cfg.sensorName}`,
      'live',
      liveAll,
    );
    if (existingDs) {
      this.datasets = this.datasets.map((d) => (d.id === liveDatasetId ? summary : d));
    } else {
      this.datasets.unshift(summary);
    }

    return applyPipelineConfigToEvent(ev, cfg);
  }

  private buildDatasetSummary(
    id: string,
    name: string,
    description: string,
    source: DatasetSummary['source'],
    events: UnifiedLogEvent[],
  ): DatasetSummary {
    const engines: Record<EngineType, number> = { zeek: 0, suricata: 0, snort: 0 };
    let alertCount = 0;
    for (const ev of events) {
      engines[ev.engine]++;
      if (
        ev.severity === 'critical' ||
        ev.severity === 'high' ||
        ev.logType.includes('alert') ||
        ev.logType === 'notice'
      ) {
        alertCount++;
      }
    }
    return {
      id,
      name,
      description,
      source,
      createdAt: new Date().toISOString(),
      eventCount: events.length,
      alertCount,
      engines,
    };
  }

  public listDatasets(): DatasetSummary[] {
    const cfg = configStore.getConfig();
    return this.datasets.map((ds) => {
      const dsEvents = applyPipelineConfigToList(
        this.events.filter((e) => e.datasetId === ds.id),
        cfg,
      );
      return {
        ...ds,
        eventCount: dsEvents.length,
        alertCount: dsEvents.filter(
          (ev) =>
            ev.severity === 'critical' ||
            ev.severity === 'high' ||
            ev.logType.includes('alert') ||
            ev.logType === 'notice',
        ).length,
        engines: {
          zeek: dsEvents.filter((e) => e.engine === 'zeek').length,
          suricata: dsEvents.filter((e) => e.engine === 'suricata').length,
          snort: dsEvents.filter((e) => e.engine === 'snort').length,
        },
      };
    });
  }

  public deleteDataset(datasetId: string): boolean {
    const prevLen = this.datasets.length;
    this.datasets = this.datasets.filter((d) => d.id !== datasetId);
    this.events = this.events.filter((e) => e.datasetId !== datasetId);
    if (this.datasets.length !== prevLen) {
      this.persist();
      return true;
    }
    return false;
  }

  public clearAll(): void {
    this.datasets = [];
    this.events = [];
    this.persist();
  }

  public filterEvents(filters: {
    datasetId?: string;
    engine?: string;
    logType?: string;
    severity?: string;
    protocol?: string;
    communityId?: string;
    q?: string;
    alertsOnly?: boolean;
  }): UnifiedLogEvent[] {
    const cfg = configStore.getConfig();
    const pipelineEvents = applyPipelineConfigToList(this.events, cfg);

    return pipelineEvents.filter((ev) => {
      if (filters.datasetId && filters.datasetId !== 'all' && ev.datasetId !== filters.datasetId) {
        return false;
      }
      if (filters.engine && filters.engine !== 'all' && ev.engine !== filters.engine) {
        return false;
      }
      if (filters.logType && filters.logType !== 'all' && ev.logType !== filters.logType) {
        return false;
      }
      if (filters.severity && filters.severity !== 'all' && ev.severity !== filters.severity) {
        return false;
      }
      if (filters.protocol && filters.protocol !== 'all' && ev.protocol !== filters.protocol.toLowerCase()) {
        return false;
      }
      if (filters.communityId && ev.communityId !== filters.communityId) {
        return false;
      }
      if (filters.alertsOnly) {
        const isAlert =
          ev.severity === 'critical' ||
          ev.severity === 'high' ||
          ev.logType.includes('alert') ||
          ev.logType === 'notice' ||
          ev.logType === 'anomaly';
        if (!isAlert) return false;
      }
      if (filters.q && !matchesKqlFilter(ev, filters.q)) {
        return false;
      }
      return true;
    });
  }

  public queryEvents(params: {
    datasetId?: string;
    engine?: string;
    logType?: string;
    severity?: string;
    protocol?: string;
    communityId?: string;
    q?: string;
    alertsOnly?: boolean;
    sortField?: string;
    sortDir?: 'asc' | 'desc';
    page?: number;
    pageSize?: number;
  }): EventsQueryResponse {
    const filtered = this.filterEvents(params);

    const engineCounts: Record<EngineType, number> = { zeek: 0, suricata: 0, snort: 0 };
    const logTypeMap = new Map<string, number>();
    const sevCounts: Record<SeverityLevel, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    const protoMap = new Map<string, number>();

    for (const ev of filtered) {
      engineCounts[ev.engine]++;
      logTypeMap.set(ev.logType, (logTypeMap.get(ev.logType) ?? 0) + 1);
      sevCounts[ev.severity]++;
      protoMap.set(ev.protocol, (protoMap.get(ev.protocol) ?? 0) + 1);
    }

    const dir = params.sortDir === 'asc' ? 1 : -1;
    const sortField = params.sortField ?? 'timestamp';
    const sorted = [...filtered].sort((a, b) => {
      if (sortField === 'severity') {
        return (SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]) * dir;
      }
      if (sortField === 'engine') {
        return a.engine.localeCompare(b.engine) * dir;
      }
      if (sortField === 'srcIp') {
        return a.srcIp.localeCompare(b.srcIp) * dir;
      }
      if (sortField === 'dstIp') {
        return a.dstIp.localeCompare(b.dstIp) * dir;
      }
      return (a.timestampMs - b.timestampMs) * dir;
    });

    const pageSize = Math.min(Math.max(params.pageSize ?? 50, 10), 200);
    const page = Math.max(params.page ?? 1, 1);
    const offset = (page - 1) * pageSize;

    return {
      events: sorted.slice(offset, offset + pageSize),
      total: sorted.length,
      page,
      pageSize,
      facets: {
        engines: (['zeek', 'suricata', 'snort'] as EngineType[]).map((key) => ({
          key,
          count: engineCounts[key],
        })),
        logTypes: Array.from(logTypeMap.entries())
          .map(([key, count]) => ({ key, count }))
          .sort((a, b) => b.count - a.count),
        severities: (['critical', 'high', 'medium', 'low', 'info'] as SeverityLevel[]).map((key) => ({
          key,
          count: sevCounts[key],
        })),
        protocols: Array.from(protoMap.entries())
          .map(([key, count]) => ({ key, count }))
          .sort((a, b) => b.count - a.count),
      },
    };
  }

  public getAnalytics(params: {
    datasetId?: string;
    engine?: string;
    severity?: string;
    q?: string;
    alertsOnly?: boolean;
  }): AnalyticsResponse {
    const events = this.filterEvents(params);

    const engineBreakdown: Record<EngineType, number> = { zeek: 0, suricata: 0, snort: 0 };
    const severityBreakdown: Record<SeverityLevel, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    const srcMap = new Map<string, { count: number; alerts: number; bytes: number }>();
    const dstMap = new Map<string, { count: number; alerts: number; bytes: number }>();
    const portMap = new Map<number, { service: string; count: number; alerts: number }>();
    const domainMap = new Map<string, { count: number; alerts: number }>();
    const sigMap = new Map<
      string,
      {
        signatureId: string;
        signature: string;
        engine: EngineType;
        category: string;
        severity: SeverityLevel;
        hits: number;
        sources: Set<string>;
        targets: Set<string>;
        lastSeenMs: number;
        sampleCommunityId: string;
      }
    >();
    const corrMap = new Map<string, UnifiedLogEvent[]>();
    const srcIpSet = new Set<string>();
    const dstIpSet = new Set<string>();

    let totalAlerts = 0;
    let totalBytes = 0;

    for (const ev of events) {
      engineBreakdown[ev.engine]++;
      severityBreakdown[ev.severity]++;
      srcIpSet.add(ev.srcIp);
      dstIpSet.add(ev.dstIp);

      const evBytes = (ev.origBytes ?? 0) + (ev.respBytes ?? 0);
      totalBytes += evBytes;

      const isAlert =
        ev.severity === 'critical' ||
        ev.severity === 'high' ||
        ev.logType.includes('alert') ||
        ev.logType === 'notice';
      if (isAlert) totalAlerts++;

      const srcEntry = srcMap.get(ev.srcIp) ?? { count: 0, alerts: 0, bytes: 0 };
      srcEntry.count++;
      if (isAlert) srcEntry.alerts++;
      srcEntry.bytes += evBytes;
      srcMap.set(ev.srcIp, srcEntry);

      const dstEntry = dstMap.get(ev.dstIp) ?? { count: 0, alerts: 0, bytes: 0 };
      dstEntry.count++;
      if (isAlert) dstEntry.alerts++;
      dstEntry.bytes += evBytes;
      dstMap.set(ev.dstIp, dstEntry);

      if (ev.dstPort !== null) {
        const pEntry = portMap.get(ev.dstPort) ?? {
          service: ev.service ?? ev.protocol,
          count: 0,
          alerts: 0,
        };
        pEntry.count++;
        if (isAlert) pEntry.alerts++;
        if (ev.service && pEntry.service === ev.protocol) pEntry.service = ev.service;
        portMap.set(ev.dstPort, pEntry);
      }

      const domain = ev.dnsQuery ?? ev.tlsSni ?? ev.httpHost;
      if (domain && domain !== ev.dstIp) {
        const dEntry = domainMap.get(domain) ?? { count: 0, alerts: 0 };
        dEntry.count++;
        if (isAlert) dEntry.alerts++;
        domainMap.set(domain, dEntry);
      }

      if (ev.signature) {
        const sigKey = `${ev.engine}:${ev.signatureId ?? ev.signature}`;
        const existingSig = sigMap.get(sigKey);
        if (existingSig) {
          existingSig.hits++;
          existingSig.sources.add(ev.srcIp);
          existingSig.targets.add(ev.dstIp);
          if (ev.timestampMs > existingSig.lastSeenMs) {
            existingSig.lastSeenMs = ev.timestampMs;
            existingSig.sampleCommunityId = ev.communityId;
          }
          if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[existingSig.severity]) {
            existingSig.severity = ev.severity;
          }
        } else {
          sigMap.set(sigKey, {
            signatureId: ev.signatureId ?? ev.logType,
            signature: ev.signature,
            engine: ev.engine,
            category: ev.category ?? 'Detection',
            severity: ev.severity,
            hits: 1,
            sources: new Set([ev.srcIp]),
            targets: new Set([ev.dstIp]),
            lastSeenMs: ev.timestampMs,
            sampleCommunityId: ev.communityId,
          });
        }
      }

      if (ev.communityId !== 'disabled-by-config') {
        const list = corrMap.get(ev.communityId) ?? [];
        list.push(ev);
        corrMap.set(ev.communityId, list);
      }
    }

    const timeline: TimelineBucket[] = [];
    if (events.length > 0) {
      let minMs = Infinity;
      let maxMs = -Infinity;
      for (const ev of events) {
        if (ev.timestampMs < minMs) minMs = ev.timestampMs;
        if (ev.timestampMs > maxMs) maxMs = ev.timestampMs;
      }
      const span = Math.max(maxMs - minMs, 60_000);
      const bucketCount = 16;
      const bucketSize = Math.ceil(span / bucketCount);

      for (let b = 0; b < bucketCount; b++) {
        const start = minMs + b * bucketSize;
        const d = new Date(start);
        const label = `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
        timeline.push({
          bucketStart: d.toISOString(),
          label,
          zeek: 0,
          suricata: 0,
          snort: 0,
          alerts: 0,
          total: 0,
        });
      }

      for (const ev of events) {
        const idx = Math.min(
          bucketCount - 1,
          Math.max(0, Math.floor((ev.timestampMs - minMs) / bucketSize)),
        );
        const bucket = timeline[idx];
        bucket[ev.engine]++;
        bucket.total++;
        if (
          ev.severity === 'critical' ||
          ev.severity === 'high' ||
          ev.logType.includes('alert') ||
          ev.logType === 'notice'
        ) {
          bucket.alerts++;
        }
      }
    }

    const correlations: CorrelationGroup[] = [];
    for (const [communityId, groupEvents] of corrMap.entries()) {
      const sortedEvs = [...groupEvents].sort((a, b) => a.timestampMs - b.timestampMs);
      const enginesSet = new Set<EngineType>();
      const sigSet = new Set<string>();
      const svcSet = new Set<string>();
      let maxSev: SeverityLevel = 'info';
      let alertCount = 0;
      let groupBytes = 0;

      for (const ev of sortedEvs) {
        enginesSet.add(ev.engine);
        if (ev.signature) sigSet.add(ev.signature);
        if (ev.service) svcSet.add(ev.service);
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[maxSev]) maxSev = ev.severity;
        if (
          ev.severity === 'critical' ||
          ev.severity === 'high' ||
          ev.logType.includes('alert') ||
          ev.logType === 'notice'
        ) {
          alertCount++;
        }
        groupBytes += (ev.origBytes ?? 0) + (ev.respBytes ?? 0);
      }

      const first = sortedEvs[0];
      const last = sortedEvs[sortedEvs.length - 1];
      correlations.push({
        communityId,
        srcIp: first.srcIp,
        srcPort: first.srcPort,
        dstIp: first.dstIp,
        dstPort: first.dstPort,
        protocol: first.protocol,
        engines: Array.from(enginesSet),
        eventCount: sortedEvs.length,
        alertCount,
        maxSeverity: maxSev,
        firstSeen: first.timestamp,
        lastSeen: last.timestamp,
        totalBytes: groupBytes,
        signatures: Array.from(sigSet),
        services: Array.from(svcSet),
        events: sortedEvs,
      });
    }

    correlations.sort((a, b) => {
      if (b.engines.length !== a.engines.length) return b.engines.length - a.engines.length;
      if (SEVERITY_RANK[b.maxSeverity] !== SEVERITY_RANK[a.maxSeverity]) {
        return SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity];
      }
      return b.eventCount - a.eventCount;
    });

    const nodeMap = new Map<string, TopologyNode>();
    const edgeMap = new Map<string, TopologyEdge>();

    for (const ev of events) {
      const isAlert =
        ev.severity === 'critical' ||
        ev.severity === 'high' ||
        ev.logType.includes('alert') ||
        ev.logType === 'notice';
      const evBytes = (ev.origBytes ?? 0) + (ev.respBytes ?? 0);

      for (const [ip, isSrc] of [
        [ev.srcIp, true],
        [ev.dstIp, false],
      ] as Array<[string, boolean]>) {
        const existing = nodeMap.get(ip);
        if (existing) {
          existing.totalEvents++;
          if (isAlert) existing.alertCount++;
          if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[existing.maxSeverity]) {
            existing.maxSeverity = ev.severity;
          }
          if (isSrc) existing.bytesOut += ev.origBytes ?? 0;
          else existing.bytesIn += ev.respBytes ?? 0;
          if (!existing.engines.includes(ev.engine)) existing.engines.push(ev.engine);
        } else {
          const role = !isPrivateIp(ip)
            ? 'external'
            : ip.startsWith('10.42.5.') ||
                ip.startsWith('10.42.20.') ||
                ip.startsWith('10.50.') ||
                ip.startsWith('172.16.')
              ? 'server'
              : 'internal';
          nodeMap.set(ip, {
            id: ip,
            ip,
            role,
            totalEvents: 1,
            alertCount: isAlert ? 1 : 0,
            maxSeverity: ev.severity,
            bytesOut: isSrc ? (ev.origBytes ?? 0) : 0,
            bytesIn: isSrc ? 0 : (ev.respBytes ?? 0),
            engines: [ev.engine],
          });
        }
      }

      const edgeKey = `${ev.srcIp}->${ev.dstIp}`;
      const existingEdge = edgeMap.get(edgeKey);
      if (existingEdge) {
        existingEdge.eventCount++;
        if (isAlert) existingEdge.alertCount++;
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[existingEdge.maxSeverity]) {
          existingEdge.maxSeverity = ev.severity;
        }
        existingEdge.totalBytes += evBytes;
        if (!existingEdge.protocols.includes(ev.protocol)) existingEdge.protocols.push(ev.protocol);
        if (ev.dstPort !== null && !existingEdge.ports.includes(ev.dstPort)) {
          existingEdge.ports.push(ev.dstPort);
        }
        if (!existingEdge.communityIds.includes(ev.communityId)) {
          existingEdge.communityIds.push(ev.communityId);
        }
      } else {
        edgeMap.set(edgeKey, {
          id: edgeKey,
          source: ev.srcIp,
          target: ev.dstIp,
          protocols: [ev.protocol],
          ports: ev.dstPort !== null ? [ev.dstPort] : [],
          eventCount: 1,
          alertCount: isAlert ? 1 : 0,
          maxSeverity: ev.severity,
          totalBytes: evBytes,
          communityIds: [ev.communityId],
        });
      }
    }

    const topSignatures: SignatureSummary[] = Array.from(sigMap.values())
      .map((s) => ({
        signatureId: s.signatureId,
        signature: s.signature,
        engine: s.engine,
        category: s.category,
        severity: s.severity,
        hits: s.hits,
        uniqueSources: s.sources.size,
        uniqueTargets: s.targets.size,
        lastSeen: new Date(s.lastSeenMs).toISOString(),
        sampleCommunityId: s.sampleCommunityId,
      }))
      .sort((a, b) => {
        if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
          return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
        }
        return b.hits - a.hits;
      });

    // GeoIP Incoming / Outgoing Map Aggregation
    const directionTotals = {
      incoming: 0,
      outgoing: 0,
      internal: 0,
      external: 0,
    };
    const countryAggMap = new Map<
      string,
      {
        countryCode: string;
        countryName: string;
        lat: number;
        lon: number;
        incomingCount: number;
        outgoingCount: number;
        totalEvents: number;
        alertCount: number;
        totalBytes: number;
        ips: Set<string>;
        engines: Set<EngineType>;
        maxSeverity: SeverityLevel;
      }
    >();
    const arcAggMap = new Map<
      string,
      {
        id: string;
        direction: 'incoming' | 'outgoing';
        fromLat: number;
        fromLon: number;
        toLat: number;
        toLon: number;
        countryCode: string;
        countryName: string;
        city: string;
        asn: string;
        externalIp: string;
        internalIp: string;
        eventCount: number;
        alertCount: number;
        maxSeverity: SeverityLevel;
        totalBytes: number;
        protocols: Set<string>;
        ports: Set<number>;
      }
    >();

    for (const ev of events) {
      const dir = ev.enrichment?.direction ?? classifyTrafficDirection(ev.srcIp, ev.dstIp);
      directionTotals[dir]++;

      if (dir !== 'incoming' && dir !== 'outgoing') {
        continue;
      }

      const externalIp = dir === 'incoming' ? ev.srcIp : ev.dstIp;
      const internalIp = dir === 'incoming' ? ev.dstIp : ev.srcIp;
      const geo = lookupGeoIp(externalIp);
      if (!geo) continue;

      const isAlert =
        ev.severity === 'critical' ||
        ev.severity === 'high' ||
        ev.logType.includes('alert') ||
        ev.logType === 'notice';
      const evBytes = (ev.origBytes ?? 0) + (ev.respBytes ?? 0);

      const cExisting = countryAggMap.get(geo.countryCode);
      if (cExisting) {
        cExisting.totalEvents++;
        if (dir === 'incoming') cExisting.incomingCount++;
        else cExisting.outgoingCount++;
        if (isAlert) cExisting.alertCount++;
        cExisting.totalBytes += evBytes;
        cExisting.ips.add(externalIp);
        cExisting.engines.add(ev.engine);
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[cExisting.maxSeverity]) {
          cExisting.maxSeverity = ev.severity;
        }
      } else {
        countryAggMap.set(geo.countryCode, {
          countryCode: geo.countryCode,
          countryName: geo.countryName,
          lat: geo.lat,
          lon: geo.lon,
          incomingCount: dir === 'incoming' ? 1 : 0,
          outgoingCount: dir === 'outgoing' ? 1 : 0,
          totalEvents: 1,
          alertCount: isAlert ? 1 : 0,
          totalBytes: evBytes,
          ips: new Set([externalIp]),
          engines: new Set([ev.engine]),
          maxSeverity: ev.severity,
        });
      }

      const arcId = `${dir}:${externalIp}->${internalIp}`;
      const arcExisting = arcAggMap.get(arcId);
      if (arcExisting) {
        arcExisting.eventCount++;
        if (isAlert) arcExisting.alertCount++;
        arcExisting.totalBytes += evBytes;
        if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[arcExisting.maxSeverity]) {
          arcExisting.maxSeverity = ev.severity;
        }
        arcExisting.protocols.add(ev.protocol.toUpperCase());
        if (ev.dstPort !== null) arcExisting.ports.add(ev.dstPort);
      } else {
        arcAggMap.set(arcId, {
          id: arcId,
          direction: dir,
          fromLat: dir === 'incoming' ? geo.lat : LOCAL_HUB_COORDS.lat,
          fromLon: dir === 'incoming' ? geo.lon : LOCAL_HUB_COORDS.lon,
          toLat: dir === 'incoming' ? LOCAL_HUB_COORDS.lat : geo.lat,
          toLon: dir === 'incoming' ? LOCAL_HUB_COORDS.lon : geo.lon,
          countryCode: geo.countryCode,
          countryName: geo.countryName,
          city: geo.city,
          asn: geo.asn,
          externalIp,
          internalIp,
          eventCount: 1,
          alertCount: isAlert ? 1 : 0,
          maxSeverity: ev.severity,
          totalBytes: evBytes,
          protocols: new Set([ev.protocol.toUpperCase()]),
          ports: ev.dstPort !== null ? new Set([ev.dstPort]) : new Set(),
        });
      }
    }

    const geoCountries: GeoCountryStat[] = Array.from(countryAggMap.values())
      .map((c) => ({
        countryCode: c.countryCode,
        countryName: c.countryName,
        lat: c.lat,
        lon: c.lon,
        incomingCount: c.incomingCount,
        outgoingCount: c.outgoingCount,
        totalEvents: c.totalEvents,
        alertCount: c.alertCount,
        totalBytes: c.totalBytes,
        uniqueIps: Array.from(c.ips),
        engines: Array.from(c.engines),
        maxSeverity: c.maxSeverity,
      }))
      .sort((a, b) => b.totalEvents - a.totalEvents);

    const geoArcs: GeoConnectionArc[] = Array.from(arcAggMap.values())
      .map((a) => ({
        id: a.id,
        direction: a.direction,
        fromLat: a.fromLat,
        fromLon: a.fromLon,
        toLat: a.toLat,
        toLon: a.toLon,
        countryCode: a.countryCode,
        countryName: a.countryName,
        city: a.city,
        asn: a.asn,
        externalIp: a.externalIp,
        internalIp: a.internalIp,
        eventCount: a.eventCount,
        alertCount: a.alertCount,
        maxSeverity: a.maxSeverity,
        totalBytes: a.totalBytes,
        protocols: Array.from(a.protocols),
        ports: Array.from(a.ports).sort((x, y) => x - y),
      }))
      .sort((a, b) => {
        if (b.alertCount !== a.alertCount) return b.alertCount - a.alertCount;
        return b.eventCount - a.eventCount;
      })
      .slice(0, 60);

    return {
      totalEvents: events.length,
      totalAlerts,
      uniqueCommunityIds: corrMap.size,
      crossEngineCorrelations: correlations.filter((c) => c.engines.length >= 2).length,
      totalBytes,
      uniqueSourceIps: srcIpSet.size,
      uniqueDestIps: dstIpSet.size,
      engineBreakdown,
      severityBreakdown,
      timeline,
      topSrcIps: Array.from(srcMap.entries())
        .map(([key, v]) => ({ key, ...v }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      topDstIps: Array.from(dstMap.entries())
        .map(([key, v]) => ({ key, ...v }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      topPorts: Array.from(portMap.entries())
        .map(([port, v]) => ({ port, ...v }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      topSignatures,
      topDomains: Array.from(domainMap.entries())
        .map(([domain, v]) => ({ domain, ...v }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      correlations: correlations.slice(0, 40),
      topology: {
        nodes: Array.from(nodeMap.values()).slice(0, 28),
        edges: Array.from(edgeMap.values()).slice(0, 48),
      },
      geoMap: {
        localHub: LOCAL_HUB_COORDS,
        directionTotals,
        countries: geoCountries,
        arcs: geoArcs,
      },
    };
  }
}

export const nsmStore = new NsmStore();
