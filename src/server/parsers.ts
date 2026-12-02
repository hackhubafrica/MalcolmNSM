import crypto from 'node:crypto';
import type {
  EngineType,
  ParserFormatHint,
  SeverityLevel,
  UnifiedLogEvent,
} from '../shared/types.ts';
import { computeCommunityId } from './communityId.ts';
import { classifyTrafficDirection, lookupGeoIp } from './geoip.ts';

export interface ParseOutput {
  events: UnifiedLogEvent[];
  skippedCount: number;
  detectedFormats: string[];
  warnings: string[];
}

function makeEventId(raw: string, index: number): string {
  return crypto
    .createHash('sha1')
    .update(`${index}:${raw}`)
    .digest('hex')
    .slice(0, 16);
}

function parsePort(val: unknown): number | null {
  if (val === null || val === undefined || val === '' || val === '-') return null;
  const num = Number(val);
  if (!Number.isInteger(num) || num < 0 || num > 65535) return null;
  return num;
}

function parseNumber(val: unknown): number | null {
  if (val === null || val === undefined || val === '' || val === '-') return null;
  const num = Number(val);
  return Number.isFinite(num) ? num : null;
}

function normalizeTimestamp(ts: unknown): { iso: string; ms: number } {
  if (typeof ts === 'number' && Number.isFinite(ts)) {
    const ms = ts < 1e12 ? Math.round(ts * 1000) : Math.round(ts);
    return { iso: new Date(ms).toISOString(), ms };
  }
  if (typeof ts === 'string') {
    const trimmed = ts.trim();
    if (/^\d+(\.\d+)?$/.test(trimmed)) {
      const num = Number(trimmed);
      const ms = num < 1e12 ? Math.round(num * 1000) : Math.round(num);
      return { iso: new Date(ms).toISOString(), ms };
    }
    // Snort fast timestamp: MM/DD-HH:MM:SS.microseconds
    const snortMatch = trimmed.match(
      /^(\d{2})\/(\d{2})(?:\/(\d{2,4}))?-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$/,
    );
    if (snortMatch) {
      const [, mm, dd, yy, hh, mi, ss, frac] = snortMatch;
      const year = yy ? (yy.length === 2 ? 2000 + Number(yy) : Number(yy)) : new Date().getUTCFullYear();
      const msFrac = frac ? Number(frac.slice(0, 3).padEnd(3, '0')) : 0;
      const dt = Date.UTC(year, Number(mm) - 1, Number(dd), Number(hh), Number(mi), Number(ss), msFrac);
      return { iso: new Date(dt).toISOString(), ms: dt };
    }
    // Suricata timestamps like 2026-12-02T10:14:22.481920+0000
    const normalizedStr = trimmed.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
    const parsed = Date.parse(normalizedStr);
    if (!Number.isNaN(parsed)) {
      return { iso: new Date(parsed).toISOString(), ms: parsed };
    }
  }
  const now = Date.now();
  return { iso: new Date(now).toISOString(), ms: now };
}

function mapSuricataSeverity(sev: unknown, eventType: string): SeverityLevel {
  if (eventType === 'anomaly') return 'medium';
  if (eventType !== 'alert') return 'info';
  const n = Number(sev);
  if (n === 1) return 'critical';
  if (n === 2) return 'high';
  if (n === 3) return 'medium';
  if (n >= 4) return 'low';
  return 'medium';
}

function mapSnortPriority(prio: unknown): SeverityLevel {
  const n = Number(prio);
  if (n === 1) return 'critical';
  if (n === 2) return 'high';
  if (n === 3) return 'medium';
  if (n >= 4) return 'low';
  return 'medium';
}

function inferPortService(port: number | null, proto: string): string | null {
  if (!port) return null;
  const p = proto.toLowerCase();
  if (port === 53) return 'dns';
  if (port === 80 || port === 8080 || port === 8000) return 'http';
  if (port === 443 || port === 8443) return 'ssl';
  if (port === 22) return 'ssh';
  if (port === 445 || port === 139) return 'smb';
  if (port === 3389) return 'rdp';
  if (port === 5985 || port === 5986) return 'winrm';
  if (port === 25 || port === 587) return 'smtp';
  if (port === 21) return 'ftp';
  if (port === 123 && p === 'udp') return 'ntp';
  return null;
}

function normalizeZeekRecord(
  rec: Record<string, unknown>,
  logTypeHint: string,
  raw: string,
  datasetId: string,
  datasetName: string,
  idx: number,
): UnifiedLogEvent | null {
  const srcIp = String(rec['id.orig_h'] ?? rec['id_orig_h'] ?? rec.src ?? rec.orig_h ?? '');
  const dstIp = String(rec['id.resp_h'] ?? rec['id_resp_h'] ?? rec.dst ?? rec.resp_h ?? '');
  if (!srcIp && !dstIp && !rec.uid && !rec.note) return null;

  const srcPort = parsePort(rec['id.orig_p'] ?? rec['id_orig_p'] ?? rec.p);
  const dstPort = parsePort(rec['id.resp_p'] ?? rec['id_resp_p']);
  const protocol = String(rec.proto ?? 'tcp').toLowerCase();
  const { iso, ms } = normalizeTimestamp(rec.ts);

  let logType = logTypeHint;
  if (!logType || logType === 'unknown') {
    if (rec.note !== undefined) logType = 'notice';
    else if (rec.query !== undefined) logType = 'dns';
    else if (rec.method !== undefined || rec.uri !== undefined) logType = 'http';
    else if (rec.server_name !== undefined || rec.ja3 !== undefined) logType = 'ssl';
    else if (rec.mime_type !== undefined || rec.fuid !== undefined) logType = 'files';
    else logType = 'conn';
  }

  const service =
    rec.service && rec.service !== '-'
      ? String(rec.service).toLowerCase()
      : logType === 'dns' || logType === 'http' || logType === 'ssl'
        ? logType
        : inferPortService(dstPort, protocol);

  const origBytes = parseNumber(rec.orig_bytes ?? rec.request_body_len ?? rec.seen_bytes);
  const respBytes = parseNumber(rec.resp_bytes ?? rec.response_body_len);
  const duration = parseNumber(rec.duration);
  const dnsQuery = rec.query && rec.query !== '-' ? String(rec.query) : null;
  const httpMethod = rec.method && rec.method !== '-' ? String(rec.method) : null;
  const httpHost = rec.host && rec.host !== '-' ? String(rec.host) : null;
  const httpUri = rec.uri && rec.uri !== '-' ? String(rec.uri) : null;
  const httpStatus = parseNumber(rec.status_code);
  const tlsSni = rec.server_name && rec.server_name !== '-' ? String(rec.server_name) : null;

  const connState = rec.conn_state && rec.conn_state !== '-' ? String(rec.conn_state) : null;
  const note = rec.note && rec.note !== '-' ? String(rec.note) : null;
  const msg = rec.msg && rec.msg !== '-' ? String(rec.msg) : null;

  let severity: SeverityLevel = 'info';
  if (logType === 'notice') {
    const noteLower = (note ?? '').toLowerCase();
    if (noteLower.includes('exploit') || noteLower.includes('c2') || noteLower.includes('malware')) {
      severity = 'high';
    } else if (noteLower.includes('scan') || noteLower.includes('tunnel') || noteLower.includes('ja3')) {
      severity = 'medium';
    } else {
      severity = 'low';
    }
  } else if (connState === 'S0' || connState === 'REJ') {
    severity = 'low';
  }

  let summary = '';
  if (logType === 'notice') {
    summary = `${note ?? 'Zeek Notice'}${msg ? ` — ${msg}` : ''}`;
  } else if (logType === 'dns') {
    const qtype = rec.qtype_name && rec.qtype_name !== '-' ? String(rec.qtype_name) : 'A';
    const rcode = rec.rcode_name && rec.rcode_name !== '-' ? String(rec.rcode_name) : '';
    summary = `DNS ${qtype} ${dnsQuery ?? '-'}${rcode ? ` (${rcode})` : ''}`;
  } else if (logType === 'http') {
    summary = `HTTP ${httpMethod ?? 'REQ'} ${httpHost ?? dstIp}${httpUri ?? '/'}${httpStatus ? ` -> ${httpStatus}` : ''}`;
  } else if (logType === 'ssl') {
    summary = `TLS ${rec.version ?? ''} SNI ${tlsSni ?? dstIp}${rec.ja3 ? ` [JA3 ${String(rec.ja3).slice(0, 8)}]` : ''}`.trim();
  } else if (logType === 'files') {
    summary = `File transfer ${rec.mime_type ?? 'binary'} (${origBytes ?? 0} B)${rec.sha256 ? ` sha256:${String(rec.sha256).slice(0, 12)}` : ''}`;
  } else {
    summary = `Connection ${srcIp}:${srcPort ?? '-'} -> ${dstIp}:${dstPort ?? '-'} (${protocol.toUpperCase()}${service ? `/${service}` : ''}, ${connState ?? 'OK'})`;
  }

  const effectiveSrcIp = srcIp || '0.0.0.0';
  const effectiveDstIp = dstIp || '0.0.0.0';
  const communityId =
    rec.community_id && rec.community_id !== '-'
      ? String(rec.community_id)
      : computeCommunityId(effectiveSrcIp, effectiveDstIp, protocol, srcPort, dstPort);

  return {
    id: makeEventId(raw, idx),
    datasetId,
    datasetName,
    timestamp: iso,
    timestampMs: ms,
    engine: 'zeek',
    logType,
    severity,
    communityId,
    srcIp: effectiveSrcIp,
    srcPort,
    dstIp: effectiveDstIp,
    dstPort,
    protocol,
    service,
    action: connState ?? (logType === 'notice' ? 'notice' : 'logged'),
    summary,
    uid: rec.uid && rec.uid !== '-' ? String(rec.uid) : null,
    signature: note,
    signatureId: note,
    category: logType === 'notice' ? 'Zeek Notice' : `Zeek ${logType.toUpperCase()}`,
    origBytes,
    respBytes,
    duration,
    dnsQuery,
    httpMethod,
    httpHost,
    httpUri,
    httpStatus,
    tlsSni,
    tags: logType === 'notice' ? ['zeek-notice'] : [`zeek-${logType}`],
    fields: rec,
    raw,
  };
}

function normalizeSuricataRecord(
  rec: Record<string, unknown>,
  raw: string,
  datasetId: string,
  datasetName: string,
  idx: number,
): UnifiedLogEvent | null {
  const eventType = String(rec.event_type ?? 'event').toLowerCase();
  const srcIp = String(rec.src_ip ?? '0.0.0.0');
  const dstIp = String(rec.dest_ip ?? rec.dst_ip ?? '0.0.0.0');
  const srcPort = parsePort(rec.src_port);
  const dstPort = parsePort(rec.dest_port ?? rec.dst_port);
  const protocol = String(rec.proto ?? 'tcp').toLowerCase();
  const { iso, ms } = normalizeTimestamp(rec.timestamp);

  const alertObj = (rec.alert && typeof rec.alert === 'object' ? rec.alert : null) as Record<string, unknown> | null;
  const httpObj = (rec.http && typeof rec.http === 'object' ? rec.http : null) as Record<string, unknown> | null;
  const dnsObj = (rec.dns && typeof rec.dns === 'object' ? rec.dns : null) as Record<string, unknown> | null;
  const tlsObj = (rec.tls && typeof rec.tls === 'object' ? rec.tls : null) as Record<string, unknown> | null;
  const flowObj = (rec.flow && typeof rec.flow === 'object' ? rec.flow : null) as Record<string, unknown> | null;

  const signature = alertObj?.signature ? String(alertObj.signature) : null;
  const gid = alertObj?.gid ?? 1;
  const sid = alertObj?.signature_id ? String(alertObj.signature_id) : null;
  const rev = alertObj?.rev ?? 1;
  const signatureId = sid ? `${gid}:${sid}:${rev}` : null;
  const category = alertObj?.category ? String(alertObj.category) : `Suricata ${eventType}`;
  const severity = mapSuricataSeverity(alertObj?.severity, eventType);

  const dnsQuery = dnsObj?.rrname ? String(dnsObj.rrname) : null;
  const httpMethod = httpObj?.http_method ? String(httpObj.http_method) : null;
  const httpHost = httpObj?.hostname ? String(httpObj.hostname) : null;
  const httpUri = httpObj?.url ? String(httpObj.url) : null;
  const httpStatus = parseNumber(httpObj?.status);
  const tlsSni = tlsObj?.sni ? String(tlsObj.sni) : null;

  const origBytes = parseNumber(flowObj?.bytes_toserver);
  const respBytes = parseNumber(flowObj?.bytes_toclient);

  let service = rec.app_proto ? String(rec.app_proto).toLowerCase() : null;
  if (!service || service === 'failed') {
    service = inferPortService(dstPort, protocol);
  }

  let summary = '';
  if (eventType === 'alert' && signature) {
    summary = `${signature} [${signatureId ?? 'SID'}]`;
  } else if (eventType === 'dns' && dnsQuery) {
    summary = `Suricata DNS ${dnsObj?.type ?? 'query'} ${dnsQuery}`;
  } else if (eventType === 'http') {
    summary = `Suricata HTTP ${httpMethod ?? 'REQ'} ${httpHost ?? dstIp}${httpUri ?? '/'}`;
  } else if (eventType === 'tls') {
    summary = `Suricata TLS ${tlsObj?.version ?? ''} SNI ${tlsSni ?? dstIp}`.trim();
  } else if (eventType === 'anomaly') {
    const anom = (rec.anomaly && typeof rec.anomaly === 'object' ? rec.anomaly : {}) as Record<string, unknown>;
    summary = `Protocol anomaly: ${anom.event ?? anom.type ?? 'unexpected frame'}`;
  } else {
    summary = `Suricata ${eventType} ${srcIp}:${srcPort ?? '-'} -> ${dstIp}:${dstPort ?? '-'}`;
  }

  const communityId = rec.community_id
    ? String(rec.community_id)
    : computeCommunityId(srcIp, dstIp, protocol, srcPort, dstPort);

  return {
    id: makeEventId(raw, idx),
    datasetId,
    datasetName,
    timestamp: iso,
    timestampMs: ms,
    engine: 'suricata',
    logType: eventType,
    severity,
    communityId,
    srcIp,
    srcPort,
    dstIp,
    dstPort,
    protocol,
    service,
    action: alertObj?.action ? String(alertObj.action) : eventType === 'alert' ? 'allowed' : 'logged',
    summary,
    uid: rec.flow_id ? String(rec.flow_id) : null,
    signature,
    signatureId,
    category,
    origBytes,
    respBytes,
    duration: null,
    dnsQuery,
    httpMethod,
    httpHost,
    httpUri,
    httpStatus,
    tlsSni,
    tags: eventType === 'alert' ? ['ids-alert', 'suricata-eve'] : ['suricata-eve'],
    fields: rec,
    raw,
  };
}

function parseAddressPort(ap: string): { ip: string; port: number | null } {
  const trimmed = ap.trim();
  if (trimmed.startsWith('[')) {
    const m = trimmed.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (m) return { ip: m[1], port: m[2] ? parsePort(m[2]) : null };
  }
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0 && trimmed.indexOf(':') === lastColon) {
    return {
      ip: trimmed.slice(0, lastColon),
      port: parsePort(trimmed.slice(lastColon + 1)),
    };
  }
  return { ip: trimmed, port: null };
}

function normalizeSnortJsonRecord(
  rec: Record<string, unknown>,
  raw: string,
  datasetId: string,
  datasetName: string,
  idx: number,
): UnifiedLogEvent | null {
  const srcParsed = rec.src_ap
    ? parseAddressPort(String(rec.src_ap))
    : { ip: String(rec.src_addr ?? rec.src_ip ?? '0.0.0.0'), port: parsePort(rec.src_port) };
  const dstParsed = rec.dst_ap
    ? parseAddressPort(String(rec.dst_ap))
    : { ip: String(rec.dst_addr ?? rec.dst_ip ?? '0.0.0.0'), port: parsePort(rec.dst_port) };

  const protocol = String(rec.proto ?? 'tcp').toLowerCase();
  const { iso, ms } = normalizeTimestamp(rec.timestamp ?? rec.seconds);
  const gid = rec.gid ?? 1;
  const sid = rec.sid ?? rec.rule_id;
  const rev = rec.rev ?? 1;
  const signatureId = sid ? `${gid}:${sid}:${rev}` : rec.rule ? String(rec.rule) : null;
  const signature = String(rec.msg ?? rec.message ?? 'Snort Alert');
  const category = rec.class ? String(rec.class) : rec.classification ? String(rec.classification) : 'Snort Detection';
  const severity = mapSnortPriority(rec.priority);
  const action = rec.action ? String(rec.action) : 'alert';
  const service = rec.service ? String(rec.service).toLowerCase() : inferPortService(dstParsed.port, protocol);
  const communityId = rec.community_id
    ? String(rec.community_id)
    : computeCommunityId(srcParsed.ip, dstParsed.ip, protocol, srcParsed.port, dstParsed.port);

  return {
    id: makeEventId(raw, idx),
    datasetId,
    datasetName,
    timestamp: iso,
    timestampMs: ms,
    engine: 'snort',
    logType: 'alert_json',
    severity,
    communityId,
    srcIp: srcParsed.ip,
    srcPort: srcParsed.port,
    dstIp: dstParsed.ip,
    dstPort: dstParsed.port,
    protocol,
    service,
    action,
    summary: `${signature}${signatureId ? ` [${signatureId}]` : ''}`,
    uid: rec.pkt_num ? `snort-${rec.pkt_num}` : null,
    signature,
    signatureId,
    category,
    origBytes: parseNumber(rec.pkt_len),
    respBytes: null,
    duration: null,
    dnsQuery: null,
    httpMethod: null,
    httpHost: null,
    httpUri: null,
    httpStatus: null,
    tlsSni: null,
    tags: ['ids-alert', 'snort-3'],
    fields: rec,
    raw,
  };
}

function parseSnortFastLine(
  line: string,
  datasetId: string,
  datasetName: string,
  idx: number,
): UnifiedLogEvent | null {
  // Format: 12/02-10:14:22.481920  [**] [1:2019401:3] ET MALWARE ... [**] [Classification: ...] [Priority: 1] {TCP} 10.42.0.15:54122 -> 185.220.101.44:443
  const fastRegex =
    /^(\S+)\s+\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.+?)\s+\[\*\*\]\s+(?:\[Classification:\s*([^\]]*)\]\s*)?(?:\[Priority:\s*(\d+)\]\s*)?\{([A-Za-z0-9_-]+)\}\s+(\S+)\s+->\s+(\S+)\s*$/;
  const m = line.match(fastRegex);
  if (!m) return null;

  const [, tsRaw, sidStr, msg, classification, prio, protoRaw, srcRaw, dstRaw] = m;
  const { iso, ms } = normalizeTimestamp(tsRaw);
  const src = parseAddressPort(srcRaw);
  const dst = parseAddressPort(dstRaw);
  const protocol = protoRaw.toLowerCase();
  const severity = mapSnortPriority(prio);
  const service = inferPortService(dst.port, protocol);
  const communityId = computeCommunityId(src.ip, dst.ip, protocol, src.port, dst.port);

  return {
    id: makeEventId(line, idx),
    datasetId,
    datasetName,
    timestamp: iso,
    timestampMs: ms,
    engine: 'snort',
    logType: 'alert_fast',
    severity,
    communityId,
    srcIp: src.ip,
    srcPort: src.port,
    dstIp: dst.ip,
    dstPort: dst.port,
    protocol,
    service,
    action: 'alert',
    summary: `${msg.trim()} [${sidStr}]`,
    uid: null,
    signature: msg.trim(),
    signatureId: sidStr,
    category: classification?.trim() || 'Snort Fast Alert',
    origBytes: null,
    respBytes: null,
    duration: null,
    dnsQuery: null,
    httpMethod: null,
    httpHost: null,
    httpUri: null,
    httpStatus: null,
    tlsSni: null,
    tags: ['ids-alert', 'snort-fast'],
    fields: {
      gid_sid_rev: sidStr,
      msg: msg.trim(),
      classification: classification?.trim() || null,
      priority: prio ? Number(prio) : null,
      proto: protocol,
    },
    raw: line,
  };
}

export function detectLineFormat(line: string, hint: ParserFormatHint): ParserFormatHint {
  if (hint !== 'auto') return hint;
  const trimmed = line.trim();
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      if ('event_type' in obj || 'dest_ip' in obj || 'alert' in obj) return 'suricata_eve';
      if ('gid' in obj || 'sid' in obj || 'src_ap' in obj || 'pkt_num' in obj) return 'snort_json';
      if ('id.orig_h' in obj || 'id_orig_h' in obj || 'uid' in obj || 'conn_state' in obj) return 'zeek_json';
    } catch {
      // fall through
    }
  }
  if (trimmed.includes('[**]') && trimmed.includes('->')) return 'snort_fast';
  if (trimmed.startsWith('#') || trimmed.includes('\t')) return 'zeek_tsv';
  return 'zeek_tsv';
}

export function parseRawLogs(
  content: string,
  options: {
    datasetId: string;
    datasetName: string;
    formatHint?: ParserFormatHint;
    filename?: string;
  },
): ParseOutput {
  const hint = options.formatHint ?? 'auto';
  const lines = content.split(/\r?\n/);

  const events: UnifiedLogEvent[] = [];
  const warnings: string[] = [];
  const formatSet = new Set<string>();
  let skippedCount = 0;

  let zeekSeparator = '\t';
  let zeekFields: string[] | null = null;
  let zeekUnset = '-';
  let zeekEmpty = '(empty)';
  let zeekPath = 'conn';

  if (options.filename) {
    const base = options.filename.toLowerCase();
    if (base.includes('dns')) zeekPath = 'dns';
    else if (base.includes('http')) zeekPath = 'http';
    else if (base.includes('ssl') || base.includes('tls')) zeekPath = 'ssl';
    else if (base.includes('notice')) zeekPath = 'notice';
    else if (base.includes('files')) zeekPath = 'files';
  }

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Handle Zeek TSV headers
    if (trimmed.startsWith('#')) {
      if (trimmed.startsWith('#separator ')) {
        const sepRaw = trimmed.slice('#separator '.length);
        zeekSeparator = sepRaw === '\\x09' ? '\t' : sepRaw;
      } else if (trimmed.startsWith('#unset_field')) {
        zeekUnset = trimmed.split(zeekSeparator)[1] ?? '-';
      } else if (trimmed.startsWith('#empty_field')) {
        zeekEmpty = trimmed.split(zeekSeparator)[1] ?? '(empty)';
      } else if (trimmed.startsWith('#path')) {
        zeekPath = trimmed.split(zeekSeparator)[1]?.trim() ?? zeekPath;
      } else if (trimmed.startsWith('#fields')) {
        zeekFields = trimmed.split(zeekSeparator).slice(1);
      }
      continue;
    }

    const fmt = detectLineFormat(trimmed, hint);
    formatSet.add(fmt);

    if (fmt === 'suricata_eve' || fmt === 'zeek_json' || fmt === 'snort_json') {
      try {
        const obj = JSON.parse(trimmed) as Record<string, unknown>;
        let ev: UnifiedLogEvent | null = null;
        if (fmt === 'suricata_eve') {
          ev = normalizeSuricataRecord(obj, rawLine, options.datasetId, options.datasetName, i);
        } else if (fmt === 'snort_json') {
          ev = normalizeSnortJsonRecord(obj, rawLine, options.datasetId, options.datasetName, i);
        } else {
          ev = normalizeZeekRecord(obj, 'unknown', rawLine, options.datasetId, options.datasetName, i);
        }
        if (ev) events.push(ev);
        else skippedCount++;
      } catch {
        skippedCount++;
        if (warnings.length < 5) {
          warnings.push(`Line ${i + 1}: Malformed JSON object skipped.`);
        }
      }
      continue;
    }

    if (fmt === 'snort_fast') {
      const ev = parseSnortFastLine(trimmed, options.datasetId, options.datasetName, i);
      if (ev) events.push(ev);
      else {
        skippedCount++;
        if (warnings.length < 5) {
          warnings.push(`Line ${i + 1}: Could not match Snort fast alert syntax.`);
        }
      }
      continue;
    }

    // Zeek TSV
    if (fmt === 'zeek_tsv') {
      const cols = rawLine.split(zeekSeparator);
      const fields = zeekFields ?? [
        'ts',
        'uid',
        'id.orig_h',
        'id.orig_p',
        'id.resp_h',
        'id.resp_p',
        'proto',
        'service',
        'duration',
        'orig_bytes',
        'resp_bytes',
        'conn_state',
      ];
      if (cols.length < 4) {
        skippedCount++;
        continue;
      }
      const rec: Record<string, unknown> = {};
      for (let c = 0; c < fields.length && c < cols.length; c++) {
        const val = cols[c];
        if (val === zeekUnset) rec[fields[c]] = null;
        else if (val === zeekEmpty) rec[fields[c]] = '';
        else rec[fields[c]] = val;
      }
      const ev = normalizeZeekRecord(rec, zeekPath, rawLine, options.datasetId, options.datasetName, i);
      if (ev) events.push(ev);
      else skippedCount++;
    }
  }

  return {
    events,
    skippedCount,
    detectedFormats: Array.from(formatSet),
    warnings,
  };
}

/**
 * Evaluates a KQL-style query expression against a UnifiedLogEvent.
 * Examples:
 * - engine:suricata AND severity:critical
 * - src.ip:10.42.10.24 OR dst.port:445
 * - NOT protocol:udp cobalt
 */
export function matchesKqlFilter(event: UnifiedLogEvent, query: string): boolean {
  const trimmed = query.trim();
  if (!trimmed) return true;

  // Split by OR at top level first
  const orGroups = trimmed.split(/\s+OR\s+/i);
  return orGroups.some((group) => {
    const tokens = group.match(/(?:[^\s"]+|"[^"]*")+/g) ?? [];
    let negateNext = false;

    for (const rawTok of tokens) {
      if (rawTok.toUpperCase() === 'AND') continue;
      if (rawTok.toUpperCase() === 'NOT') {
        negateNext = true;
        continue;
      }

      let token = rawTok;
      let localNegate = negateNext;
      negateNext = false;

      if (token.startsWith('-') && token.includes(':')) {
        localNegate = !localNegate;
        token = token.slice(1);
      }

      let matched = false;
      const colonIdx = token.indexOf(':');
      if (colonIdx > 0) {
        const field = token.slice(0, colonIdx).toLowerCase();
        const val = token.slice(colonIdx + 1).replace(/^"|"$/g, '').toLowerCase();

        switch (field) {
          case 'engine':
            matched = event.engine.toLowerCase() === val;
            break;
          case 'log_type':
          case 'logtype':
          case 'type':
            matched = event.logType.toLowerCase() === val;
            break;
          case 'severity':
          case 'sev':
            matched = event.severity.toLowerCase() === val;
            break;
          case 'src.ip':
          case 'src_ip':
          case 'src':
            matched = event.srcIp.toLowerCase().includes(val);
            break;
          case 'dst.ip':
          case 'dst_ip':
          case 'dst':
            matched = event.dstIp.toLowerCase().includes(val);
            break;
          case 'ip':
            matched = event.srcIp.toLowerCase().includes(val) || event.dstIp.toLowerCase().includes(val);
            break;
          case 'src.port':
          case 'src_port':
            matched = String(event.srcPort ?? '') === val;
            break;
          case 'dst.port':
          case 'dst_port':
          case 'port':
            matched = String(event.dstPort ?? '') === val || String(event.srcPort ?? '') === val;
            break;
          case 'proto':
          case 'protocol':
            matched = event.protocol.toLowerCase() === val;
            break;
          case 'service':
            matched = (event.service ?? '').toLowerCase().includes(val);
            break;
          case 'community_id':
          case 'communityid':
            matched = event.communityId.toLowerCase() === val;
            break;
          case 'sid':
          case 'signature_id':
            matched = (event.signatureId ?? '').toLowerCase().includes(val);
            break;
          case 'signature':
          case 'sig':
            matched = (event.signature ?? '').toLowerCase().includes(val);
            break;
          case 'dns':
          case 'query':
            matched = (event.dnsQuery ?? '').toLowerCase().includes(val);
            break;
          case 'dataset':
            matched = event.datasetId.toLowerCase() === val || event.datasetName.toLowerCase().includes(val);
            break;
          case 'direction':
          case 'dir': {
            const dir =
              event.enrichment?.direction ?? classifyTrafficDirection(event.srcIp, event.dstIp);
            matched = dir.toLowerCase() === val;
            break;
          }
          case 'country': {
            const srcGeo = lookupGeoIp(event.srcIp);
            const dstGeo = lookupGeoIp(event.dstIp);
            const srcCode = (event.enrichment?.srcCountryCode ?? srcGeo?.countryCode ?? '').toLowerCase();
            const srcName = (event.enrichment?.srcCountryName ?? srcGeo?.countryName ?? '').toLowerCase();
            const dstCode = (event.enrichment?.dstCountryCode ?? dstGeo?.countryCode ?? '').toLowerCase();
            const dstName = (event.enrichment?.dstCountryName ?? dstGeo?.countryName ?? '').toLowerCase();
            matched =
              srcCode === val ||
              dstCode === val ||
              srcName.includes(val) ||
              dstName.includes(val);
            break;
          }
          default: {
            const fieldVal = event.fields[field];
            matched = fieldVal !== undefined && String(fieldVal).toLowerCase().includes(val);
          }
        }
      } else {
        const needle = token.replace(/^"|"$/g, '').toLowerCase();
        const haystack = [
          event.engine,
          event.logType,
          event.srcIp,
          String(event.srcPort ?? ''),
          event.dstIp,
          String(event.dstPort ?? ''),
          event.protocol,
          event.service ?? '',
          event.summary,
          event.signature ?? '',
          event.signatureId ?? '',
          event.category ?? '',
          event.dnsQuery ?? '',
          event.httpHost ?? '',
          event.httpUri ?? '',
          event.tlsSni ?? '',
          event.communityId,
          event.uid ?? '',
        ]
          .join(' ')
          .toLowerCase();
        matched = haystack.includes(needle);
      }

      if (localNegate ? matched : !matched) {
        return false;
      }
    }
    return true;
  });
}

export const ENGINE_PRIORITY: Record<EngineType, number> = {
  suricata: 3,
  snort: 2,
  zeek: 1,
};

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};
