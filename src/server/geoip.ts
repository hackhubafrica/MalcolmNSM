export interface GeoLocationInfo {
  countryCode: string;
  countryName: string;
  city: string;
  lat: number;
  lon: number;
  asn: string;
}

export type TrafficDirection = 'incoming' | 'outgoing' | 'internal' | 'external';

export const LOCAL_HUB_COORDS = {
  label: 'Local Sensor Network (RFC1918)',
  countryCode: 'LOC',
  countryName: 'Local Network',
  lat: 39.0,
  lon: -77.5,
};

// Exact IP / /24 mappings for realistic NSM scenarios & common public resolvers
const EXACT_GEO_PREFIXES: Array<{ prefix: string; geo: GeoLocationInfo }> = [
  {
    prefix: '198.51.100.',
    geo: {
      countryCode: 'DE',
      countryName: 'Germany',
      city: 'Frankfurt',
      lat: 50.11,
      lon: 8.68,
      asn: 'AS24940 Hetzner Online',
    },
  },
  {
    prefix: '192.0.2.',
    geo: {
      countryCode: 'RU',
      countryName: 'Russia',
      city: 'Moscow',
      lat: 55.75,
      lon: 37.62,
      asn: 'AS12389 Rostelecom',
    },
  },
  {
    prefix: '203.0.113.',
    geo: {
      countryCode: 'CN',
      countryName: 'China',
      city: 'Shanghai',
      lat: 31.23,
      lon: 121.47,
      asn: 'AS4134 ChinaNet',
    },
  },
  {
    prefix: '45.33.32.',
    geo: {
      countryCode: 'US',
      countryName: 'United States',
      city: 'Fremont, CA',
      lat: 37.55,
      lon: -121.98,
      asn: 'AS63949 Akamai / Linode',
    },
  },
  {
    prefix: '91.189.',
    geo: {
      countryCode: 'GB',
      countryName: 'United Kingdom',
      city: 'London',
      lat: 51.51,
      lon: -0.13,
      asn: 'AS41231 Canonical Ltd',
    },
  },
  {
    prefix: '185.220.',
    geo: {
      countryCode: 'NL',
      countryName: 'Netherlands',
      city: 'Amsterdam',
      lat: 52.37,
      lon: 4.9,
      asn: 'AS205100 Emerald Onion',
    },
  },
  {
    prefix: '1.1.1.',
    geo: {
      countryCode: 'AU',
      countryName: 'Australia',
      city: 'Sydney',
      lat: -33.87,
      lon: 151.21,
      asn: 'AS13335 Cloudflare',
    },
  },
  {
    prefix: '8.8.8.',
    geo: {
      countryCode: 'US',
      countryName: 'United States',
      city: 'Mountain View',
      lat: 37.39,
      lon: -122.08,
      asn: 'AS15169 Google LLC',
    },
  },
  {
    prefix: '13.',
    geo: {
      countryCode: 'US',
      countryName: 'United States',
      city: 'Ashburn, VA',
      lat: 39.04,
      lon: -77.49,
      asn: 'AS16509 Amazon AWS',
    },
  },
  {
    prefix: '52.',
    geo: {
      countryCode: 'IE',
      countryName: 'Ireland',
      city: 'Dublin',
      lat: 53.35,
      lon: -6.26,
      asn: 'AS16509 Amazon AWS EU',
    },
  },
];

// RIR first-octet / region fallback so any public IPv4 captured via tshark/Zeek maps meaningfully
const RIR_FALLBACK_GEO: GeoLocationInfo[] = [
  { countryCode: 'US', countryName: 'United States', city: 'New York', lat: 40.71, lon: -74.01, asn: 'ARIN Region' },
  { countryCode: 'GB', countryName: 'United Kingdom', city: 'London', lat: 51.51, lon: -0.13, asn: 'RIPE NCC' },
  { countryCode: 'DE', countryName: 'Germany', city: 'Frankfurt', lat: 50.11, lon: 8.68, asn: 'RIPE NCC' },
  { countryCode: 'NL', countryName: 'Netherlands', city: 'Amsterdam', lat: 52.37, lon: 4.9, asn: 'RIPE NCC' },
  { countryCode: 'FR', countryName: 'France', city: 'Paris', lat: 48.86, lon: 2.35, asn: 'RIPE NCC' },
  { countryCode: 'SG', countryName: 'Singapore', city: 'Singapore', lat: 1.35, lon: 103.82, asn: 'APNIC Region' },
  { countryCode: 'JP', countryName: 'Japan', city: 'Tokyo', lat: 35.68, lon: 139.69, asn: 'APNIC Region' },
  { countryCode: 'BR', countryName: 'Brazil', city: 'Sao Paulo', lat: -23.55, lon: -46.63, asn: 'LACNIC Region' },
  { countryCode: 'ZA', countryName: 'South Africa', city: 'Johannesburg', lat: -26.2, lon: 28.05, asn: 'AFRINIC Region' },
  { countryCode: 'CA', countryName: 'Canada', city: 'Toronto', lat: 43.65, lon: -79.38, asn: 'ARIN Region' },
  { countryCode: 'IN', countryName: 'India', city: 'Mumbai', lat: 19.08, lon: 72.88, asn: 'APNIC Region' },
  { countryCode: 'KR', countryName: 'South Korea', city: 'Seoul', lat: 37.57, lon: 126.98, asn: 'APNIC Region' },
];

export function isPrivateOrLocalIp(ip: string): boolean {
  if (!ip) return true;
  if (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip === '127.0.0.1' ||
    ip.startsWith('169.254.') ||
    ip === '::1' ||
    ip.startsWith('fe80:') ||
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip === '0.0.0.0'
  ) {
    return true;
  }
  return false;
}

export function lookupGeoIp(ip: string): GeoLocationInfo | null {
  if (!ip || isPrivateOrLocalIp(ip)) return null;

  for (const entry of EXACT_GEO_PREFIXES) {
    if (ip.startsWith(entry.prefix)) {
      return entry.geo;
    }
  }

  const parts = ip.split('.');
  if (parts.length === 4) {
    const first = Number(parts[0]) || 0;
    const second = Number(parts[1]) || 0;
    // Broad RIR heuristic for real captured public IPs
    if (first >= 1 && first <= 56) {
      return RIR_FALLBACK_GEO[0]; // ARIN / US
    }
    if (first >= 77 && first <= 95) {
      return RIR_FALLBACK_GEO[1 + (second % 4)]; // RIPE / Europe
    }
    if (first >= 101 && first <= 126) {
      return RIR_FALLBACK_GEO[5 + (second % 2)]; // APNIC / APAC
    }
    if (first >= 177 && first <= 191) {
      return RIR_FALLBACK_GEO[7]; // LACNIC / Brazil
    }
    if (first === 41 || first === 102 || first === 105 || first === 197) {
      return RIR_FALLBACK_GEO[8]; // AFRINIC
    }
    return RIR_FALLBACK_GEO[(first + second) % RIR_FALLBACK_GEO.length];
  }

  return RIR_FALLBACK_GEO[0];
}

export function classifyTrafficDirection(srcIp: string, dstIp: string): TrafficDirection {
  const srcLocal = isPrivateOrLocalIp(srcIp);
  const dstLocal = isPrivateOrLocalIp(dstIp);
  if (!srcLocal && dstLocal) return 'incoming';
  if (srcLocal && !dstLocal) return 'outgoing';
  if (srcLocal && dstLocal) return 'internal';
  return 'external';
}
