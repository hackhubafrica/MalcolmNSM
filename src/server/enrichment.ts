import type {
  EventEnrichment,
  PipelineConfig,
  UnifiedLogEvent,
} from '../shared/types.ts';
import { classifyTrafficDirection, lookupGeoIp } from './geoip.ts';

const OUI_PREFIXES: Record<string, string> = {
  '00:50:56': 'VMware, Inc.',
  '00:0c:29': 'VMware, Inc.',
  '52:54:00': 'QEMU / KVM Virtual NIC',
  '00:15:5d': 'Microsoft Hyper-V',
  '08:00:27': 'Oracle VirtualBox',
  '00:1b:21': 'Intel Corporate',
  '3c:fd:fe': 'Intel Corporate',
  'a4:4c:c8': 'Dell Inc.',
  '00:1a:a0': 'Dell Inc.',
  'f4:8e:38': 'Cisco Systems, Inc',
  '00:1e:13': 'Cisco Systems, Inc',
  'b8:27:eb': 'Raspberry Pi Foundation',
  'dc:a6:32': 'Raspberry Pi Trading',
  'ac:de:48': 'Private / IEEE Local',
  '02:42:ac': 'Docker Bridge Container NIC',
};

const THREAT_INTEL_IOCS: Array<{ indicator: string; label: string }> = [
  { indicator: '198.51.100.77', label: 'C2 IP (Cobalt Strike Malleable)' },
  { indicator: '192.0.2.155', label: 'Rogue DNS Tunnel Nameserver' },
  { indicator: '203.0.113.45', label: 'Active Exploitation Scanner' },
  { indicator: 'ns-tunnel.example', label: 'DNS Exfiltration Domain IOC' },
  { indicator: 'cdn-metrics-edge.example', label: 'C2 Fronting SNI IOC' },
  { indicator: '72a589da586844d7f0818ce684948eea', label: 'JA3 Cobalt Strike Fingerprint' },
];

const ICS_PORTS: Record<number, string> = {
  502: 'modbus',
  102: 's7comm',
  20000: 'dnp3',
  44818: 'enip',
  47808: 'bacnet',
  4840: 'opcua',
};

export function lookupOuiVendor(mac: string | null | undefined): string | undefined {
  if (!mac) return undefined;
  const norm = mac.toLowerCase().replace(/-/g, ':').slice(0, 8);
  return OUI_PREFIXES[norm];
}

export function computeShannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function computeFrequencyScore(domain: string): number {
  const clean = domain.toLowerCase().trim();
  const label = clean.split('.')[0] ?? clean;
  const entropy = computeShannonEntropy(label);
  const commonDomains = ['ubuntu.com', 'microsoft.com', 'corp.local', 'google.com', 'github.com'];
  if (commonDomains.some((d) => clean.endsWith(d))) return 92;

  let score = 78;
  if (label.length > 20) score -= 28;
  else if (label.length > 14) score -= 14;
  if (entropy > 3.6) score -= 35;
  else if (entropy > 3.0) score -= 18;
  if (/^[0-9a-f]{12,}$/i.test(label)) score -= 30;
  return Math.max(1, Math.min(99, score));
}

export function extractSidNumber(signatureId: string | null): string | null {
  if (!signatureId) return null;
  const parts = signatureId.split(':');
  if (parts.length === 3) return parts[1];
  return signatureId;
}

export function applyPipelineConfigToEvent(
  event: UnifiedLogEvent,
  cfg: PipelineConfig,
): UnifiedLogEvent | null {
  if (event.engine === 'zeek' && !cfg.enableZeek) return null;
  if (event.engine === 'suricata' && !cfg.enableSuricata) return null;
  if (event.engine === 'snort' && !cfg.enableSnort) return null;

  if (cfg.disabledSids.length > 0 && event.signatureId) {
    const bareSid = extractSidNumber(event.signatureId);
    if (
      cfg.disabledSids.includes(event.signatureId) ||
      (bareSid && cfg.disabledSids.includes(bareSid))
    ) {
      return null;
    }
  }

  const tags = [...event.tags];
  const direction = classifyTrafficDirection(event.srcIp, event.dstIp);
  const srcGeo = lookupGeoIp(event.srcIp);
  const dstGeo = lookupGeoIp(event.dstIp);

  const enrichment: EventEnrichment = {
    nodeName: cfg.sensorName || 'local-sensor',
    direction,
    srcCountryCode: srcGeo?.countryCode,
    srcCountryName: srcGeo?.countryName,
    dstCountryCode: dstGeo?.countryCode,
    dstCountryName: dstGeo?.countryName,
  };

  if (cfg.enrichOui) {
    const srcMac = event.srcMac ?? (event.fields.src_mac ? String(event.fields.src_mac) : undefined);
    const dstMac = event.dstMac ?? (event.fields.dst_mac ? String(event.fields.dst_mac) : undefined);
    const srcVendor = lookupOuiVendor(srcMac);
    const dstVendor = lookupOuiVendor(dstMac);
    if (srcVendor) enrichment.ouiVendorSrc = srcVendor;
    if (dstVendor) enrichment.ouiVendorDst = dstVendor;
  }

  const hostCandidate = event.dnsQuery ?? event.tlsSni ?? event.httpHost;
  if (cfg.enrichFrequencyScoring && hostCandidate) {
    enrichment.frequencyScore = computeFrequencyScore(hostCandidate);
    enrichment.entropyScore = computeShannonEntropy(hostCandidate.split('.')[0] ?? hostCandidate);
    if (enrichment.frequencyScore < 30 && !tags.includes('low-freq-anomaly')) {
      tags.push('low-freq-anomaly');
    }
  }

  let service = event.service;
  if (cfg.enableIcsAnalyzers && event.dstPort !== null && ICS_PORTS[event.dstPort]) {
    enrichment.icsProtocol = ICS_PORTS[event.dstPort];
    if (!service) service = ICS_PORTS[event.dstPort];
    if (!tags.includes('ics-ot')) tags.push('ics-ot');
  }

  if (cfg.enableThreatIntel) {
    const rawStr = `${event.srcIp} ${event.dstIp} ${event.dnsQuery ?? ''} ${event.tlsSni ?? ''} ${event.raw}`.toLowerCase();
    const matchedIoc = THREAT_INTEL_IOCS.find((ioc) => rawStr.includes(ioc.indicator.toLowerCase()));
    if (matchedIoc) {
      enrichment.intelMatch = matchedIoc.label;
      if (!tags.includes('intel-hit')) tags.push('intel-hit');
    }
  }

  const communityId = cfg.enrichCommunityId ? event.communityId : 'disabled';

  return {
    ...event,
    service,
    communityId,
    tags,
    enrichment,
  };
}

export function applyPipelineConfigToList(
  events: UnifiedLogEvent[],
  cfg: PipelineConfig,
): UnifiedLogEvent[] {
  const out: UnifiedLogEvent[] = [];
  for (const ev of events) {
    const processed = applyPipelineConfigToEvent(ev, cfg);
    if (processed) out.push(processed);
  }
  return out;
}
