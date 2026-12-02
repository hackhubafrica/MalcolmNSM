export type EngineType = 'zeek' | 'suricata' | 'snort';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ParserFormatHint =
  | 'auto'
  | 'zeek_tsv'
  | 'zeek_json'
  | 'suricata_eve'
  | 'snort_fast'
  | 'snort_json';

export interface EventEnrichment {
  nodeName: string;
  direction: 'incoming' | 'outgoing' | 'internal' | 'external';
  srcCountryCode?: string;
  srcCountryName?: string;
  dstCountryCode?: string;
  dstCountryName?: string;
  ouiVendorSrc?: string;
  ouiVendorDst?: string;
  frequencyScore?: number;
  entropyScore?: number;
  intelMatch?: string;
  icsProtocol?: string;
}

export interface UnifiedLogEvent {
  id: string;
  datasetId: string;
  datasetName: string;
  timestamp: string;
  timestampMs: number;
  engine: EngineType;
  logType: string;
  severity: SeverityLevel;
  communityId: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  protocol: string;
  service: string | null;
  action: string | null;
  summary: string;
  uid: string | null;
  signature: string | null;
  signatureId: string | null;
  category: string | null;
  origBytes: number | null;
  respBytes: number | null;
  duration: number | null;
  dnsQuery: string | null;
  httpMethod: string | null;
  httpHost: string | null;
  httpUri: string | null;
  httpStatus: number | null;
  tlsSni: string | null;
  srcMac?: string | null;
  dstMac?: string | null;
  tags: string[];
  enrichment?: EventEnrichment;
  fields: Record<string, unknown>;
  raw: string;
}

export interface PipelineConfig {
  darkMode: boolean;
  sensorName: string;
  enableZeek: boolean;
  enableSuricata: boolean;
  enableSnort: boolean;
  disabledSids: string[];
  enrichCommunityId: boolean;
  enrichOui: boolean;
  enrichFrequencyScoring: boolean;
  enableIcsAnalyzers: boolean;
  enableThreatIntel: boolean;
  captureLiveTap: boolean;
  watchEnabled: boolean;
  zeekWatchPath: string;
  suricataWatchPath: string;
  snortWatchPath: string;
  pcapWatchDir: string;
}

export interface HostBinaryStatus {
  name: 'zeek' | 'suricata' | 'snort' | 'tshark' | 'tcpdump';
  installed: boolean;
  path: string | null;
}

export interface WatcherStatus {
  running: boolean;
  watchedFiles: Array<{
    engine: EngineType | 'pcap';
    path: string;
    exists: boolean;
    bytesRead: number;
    eventsIngested: number;
    lastActivity: string | null;
  }>;
  hostTools: HostBinaryStatus[];
  interfaces: Array<{ name: string; addresses: string[] }>;
  liveCaptureProcess: {
    active: boolean;
    tool: 'tshark' | 'tcpdump' | null;
    interfaceName: string | null;
    packetsCaptured: number;
  };
}

export interface DatasetSummary {
  id: string;
  name: string;
  description: string;
  source: 'scenario' | 'upload' | 'paste' | 'pcap' | 'live' | 'watcher';
  createdAt: string;
  eventCount: number;
  alertCount: number;
  engines: Record<EngineType, number>;
}

export interface EventsQueryResponse {
  events: UnifiedLogEvent[];
  total: number;
  page: number;
  pageSize: number;
  facets: {
    engines: Array<{ key: EngineType; count: number }>;
    logTypes: Array<{ key: string; count: number }>;
    severities: Array<{ key: SeverityLevel; count: number }>;
    protocols: Array<{ key: string; count: number }>;
  };
}

export interface TimelineBucket {
  bucketStart: string;
  label: string;
  zeek: number;
  suricata: number;
  snort: number;
  alerts: number;
  total: number;
}

export interface CorrelationGroup {
  communityId: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  protocol: string;
  engines: EngineType[];
  eventCount: number;
  alertCount: number;
  maxSeverity: SeverityLevel;
  firstSeen: string;
  lastSeen: string;
  totalBytes: number;
  signatures: string[];
  services: string[];
  events: UnifiedLogEvent[];
}

export interface TopologyNode {
  id: string;
  ip: string;
  role: 'internal' | 'external' | 'server';
  totalEvents: number;
  alertCount: number;
  maxSeverity: SeverityLevel;
  bytesOut: number;
  bytesIn: number;
  engines: EngineType[];
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  protocols: string[];
  ports: number[];
  eventCount: number;
  alertCount: number;
  maxSeverity: SeverityLevel;
  totalBytes: number;
  communityIds: string[];
}

export interface SignatureSummary {
  signatureId: string;
  signature: string;
  engine: EngineType;
  category: string;
  severity: SeverityLevel;
  hits: number;
  uniqueSources: number;
  uniqueTargets: number;
  lastSeen: string;
  sampleCommunityId: string;
}

export interface GeoCountryStat {
  countryCode: string;
  countryName: string;
  lat: number;
  lon: number;
  incomingCount: number;
  outgoingCount: number;
  totalEvents: number;
  alertCount: number;
  totalBytes: number;
  uniqueIps: string[];
  engines: EngineType[];
  maxSeverity: SeverityLevel;
}

export interface GeoConnectionArc {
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
  protocols: string[];
  ports: number[];
}

export interface GeoConnectionMapData {
  localHub: {
    label: string;
    countryCode: string;
    countryName: string;
    lat: number;
    lon: number;
  };
  directionTotals: {
    incoming: number;
    outgoing: number;
    internal: number;
    external: number;
  };
  countries: GeoCountryStat[];
  arcs: GeoConnectionArc[];
}

export interface AnalyticsResponse {
  totalEvents: number;
  totalAlerts: number;
  uniqueCommunityIds: number;
  crossEngineCorrelations: number;
  totalBytes: number;
  uniqueSourceIps: number;
  uniqueDestIps: number;
  engineBreakdown: Record<EngineType, number>;
  severityBreakdown: Record<SeverityLevel, number>;
  timeline: TimelineBucket[];
  topSrcIps: Array<{ key: string; count: number; alerts: number; bytes: number }>;
  topDstIps: Array<{ key: string; count: number; alerts: number; bytes: number }>;
  topPorts: Array<{ port: number; service: string; count: number; alerts: number }>;
  topSignatures: SignatureSummary[];
  topDomains: Array<{ domain: string; count: number; alerts: number }>;
  correlations: CorrelationGroup[];
  topology: {
    nodes: TopologyNode[];
    edges: TopologyEdge[];
  };
  geoMap: GeoConnectionMapData;
}

export interface IngestResponse {
  dataset: DatasetSummary;
  parsedCount: number;
  skippedCount: number;
  detectedFormats: string[];
  warnings: string[];
  suppressedByConfig?: number;
}

export interface PcapIngestResponse extends IngestResponse {
  packetCount: number;
  protocolsDetected: string[];
  icsPacketsDetected: number;
  intelMatches: number;
}
