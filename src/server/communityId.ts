import crypto from 'node:crypto';

const PROTO_NUMBERS: Record<string, number> = {
  icmp: 1,
  tcp: 6,
  udp: 17,
  icmpv6: 58,
  sctp: 132,
};

function parseIPv4(ip: string): Buffer | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  const bytes = Buffer.alloc(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    bytes[i] = n;
  }
  return bytes;
}

function parseIPv6(ip: string): Buffer | null {
  if (!ip.includes(':')) return null;
  const clean = ip.split('%')[0];
  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;

  const groups = [
    ...left,
    ...Array.from({ length: halves.length === 2 ? missing : 0 }, () => '0'),
    ...right,
  ];
  if (groups.length !== 8) return null;

  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
    buf.writeUInt16BE(val, i * 2);
  }
  return buf;
}

function ipToBuffer(ip: string): Buffer | null {
  return parseIPv4(ip) ?? parseIPv6(ip);
}

/**
 * Computes a deterministic Corelight/Zeek/Suricata Community ID v1 hash (`1:<base64>`)
 * from a 5-tuple so flows across Zeek, Suricata, and Snort correlate identically.
 */
export function computeCommunityId(
  srcIp: string,
  dstIp: string,
  protocol: string,
  srcPort: number | null,
  dstPort: number | null,
  seed = 0,
): string {
  const protoNum = PROTO_NUMBERS[protocol.toLowerCase()] ?? 0;
  const srcBuf = ipToBuffer(srcIp);
  const dstBuf = ipToBuffer(dstIp);

  if (!srcBuf || !dstBuf) {
    const fallback = crypto
      .createHash('sha1')
      .update(`${srcIp}|${dstIp}|${protoNum}|${srcPort ?? 0}|${dstPort ?? 0}`)
      .digest('base64');
    return `1:${fallback}`;
  }

  const sPort = srcPort ?? 0;
  const dPort = dstPort ?? 0;
  const cmp = Buffer.compare(srcBuf, dstBuf);
  const swap = cmp > 0 || (cmp === 0 && sPort > dPort);

  const aBuf = swap ? dstBuf : srcBuf;
  const bBuf = swap ? srcBuf : dstBuf;
  const aPort = swap ? dPort : sPort;
  const bPort = swap ? sPort : dPort;

  const seedBuf = Buffer.alloc(2);
  seedBuf.writeUInt16BE(seed & 0xffff, 0);

  const metaBuf = Buffer.alloc(2);
  metaBuf.writeUInt8(protoNum, 0);
  metaBuf.writeUInt8(0, 1);

  const portBuf = Buffer.alloc(4);
  portBuf.writeUInt16BE(aPort & 0xffff, 0);
  portBuf.writeUInt16BE(bPort & 0xffff, 2);

  const hash = crypto
    .createHash('sha1')
    .update(seedBuf)
    .update(aBuf)
    .update(bBuf)
    .update(metaBuf)
    .update(portBuf)
    .digest('base64');

  return `1:${hash}`;
}
