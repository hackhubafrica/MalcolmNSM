import { useMemo, useState } from 'react';
import { ArrowDownLeft, ArrowUpRight, Filter, Globe, ShieldAlert } from 'lucide-react';
import type { GeoConnectionArc, GeoConnectionMapData, GeoCountryStat } from '../shared/types';
import { ENGINE_META, SEVERITY_META, formatBytes } from '../utils/format';

interface GeoMapViewProps {
  geoMap: GeoConnectionMapData | null;
  onPivotQuery: (query: string) => void;
}

type DirectionFilter = 'all' | 'incoming' | 'outgoing' | 'alerts';

function projectLonLat(lon: number, lat: number): [number, number] {
  const x = ((lon + 180) / 360) * 1000;
  const y = ((90 - lat) / 180) * 500;
  return [Number(x.toFixed(1)), Number(y.toFixed(1))];
}

function toPolygonPoints(coords: Array<[number, number]>): string {
  return coords.map(([lon, lat]) => projectLonLat(lon, lat).join(',')).join(' ');
}

const WORLD_CONTINENTS: Array<{ name: string; points: string }> = [
  {
    name: 'North America',
    points: toPolygonPoints([
      [-168, 65], [-162, 70], [-140, 70], [-125, 71], [-95, 74], [-80, 72],
      [-65, 62], [-53, 47], [-66, 44], [-75, 35], [-81, 25], [-87, 21],
      [-83, 10], [-78, 8], [-85, 11], [-92, 15], [-105, 20], [-112, 30],
      [-122, 37], [-125, 49], [-136, 58], [-152, 60], [-166, 59],
    ]),
  },
  {
    name: 'Greenland',
    points: toPolygonPoints([
      [-52, 60], [-42, 60], [-22, 70], [-18, 81], [-45, 83], [-70, 78], [-58, 68],
    ]),
  },
  {
    name: 'South America',
    points: toPolygonPoints([
      [-78, 9], [-72, 12], [-61, 10], [-50, 1], [-35, -6], [-39, -15],
      [-41, -22], [-52, -33], [-64, -42], [-68, -55], [-74, -52], [-73, -38],
      [-71, -18], [-81, -5],
    ]),
  },
  {
    name: 'Europe',
    points: toPolygonPoints([
      [-9, 37], [-9, 43], [-2, 43], [-5, 48], [2, 51], [8, 54], [9, 58],
      [5, 61], [15, 69], [28, 71], [42, 67], [58, 68], [60, 55], [45, 45],
      [37, 45], [29, 41], [23, 37], [18, 40], [12, 44], [15, 38], [9, 44],
      [3, 43], [-5, 36],
    ]),
  },
  {
    name: 'Great Britain',
    points: toPolygonPoints([
      [-6, 50], [1, 51], [-2, 58], [-6, 57],
    ]),
  },
  {
    name: 'Ireland',
    points: toPolygonPoints([
      [-10, 52], [-6, 52], [-6, 55], [-10, 54],
    ]),
  },
  {
    name: 'Africa',
    points: toPolygonPoints([
      [-17, 15], [-13, 28], [-6, 36], [10, 37], [12, 33], [25, 32], [32, 31],
      [40, 20], [51, 12], [49, 4], [41, -2], [40, -11], [35, -24], [28, -33],
      [18, -35], [14, -22], [12, -12], [9, 4], [3, 6], [-8, 5], [-16, 11],
    ]),
  },
  {
    name: 'Madagascar',
    points: toPolygonPoints([
      [44, -25], [47, -25], [50, -13], [48, -12], [44, -17],
    ]),
  },
  {
    name: 'Asia',
    points: toPolygonPoints([
      [27, 41], [36, 37], [35, 31], [43, 13], [59, 22], [56, 26], [49, 30],
      [58, 25], [67, 25], [73, 18], [77, 8], [82, 16], [89, 22], [96, 16],
      [100, 13], [104, 2], [104, 10], [109, 13], [107, 21], [121, 24],
      [122, 31], [119, 38], [126, 38], [129, 35], [131, 42], [141, 52],
      [160, 60], [178, 66], [170, 70], [135, 72], [105, 76], [70, 72],
      [60, 68], [60, 55], [45, 45], [37, 45], [29, 41],
    ]),
  },
  {
    name: 'Japan',
    points: toPolygonPoints([
      [130, 32], [136, 34], [141, 38], [145, 44], [140, 42], [136, 36], [130, 34],
    ]),
  },
  {
    name: 'Indonesia West',
    points: toPolygonPoints([
      [96, 5], [105, -6], [114, -8], [106, -5], [99, 2],
    ]),
  },
  {
    name: 'Borneo',
    points: toPolygonPoints([
      [109, 2], [117, 6], [118, -3], [111, -3],
    ]),
  },
  {
    name: 'Australia',
    points: toPolygonPoints([
      [114, -22], [122, -17], [131, -12], [136, -15], [142, -11], [149, -20],
      [153, -28], [148, -37], [138, -35], [129, -32], [115, -34], [113, -26],
    ]),
  },
  {
    name: 'New Zealand',
    points: toPolygonPoints([
      [167, -46], [173, -41], [178, -37], [174, -36], [171, -43],
    ]),
  },
];

function buildCurvedArcPath(
  fromLon: number,
  fromLat: number,
  toLon: number,
  toLat: number,
  direction: 'incoming' | 'outgoing',
): string {
  const [x1, y1] = projectLonLat(fromLon, fromLat);
  const [x2, y2] = projectLonLat(toLon, toLat);
  const mx = (x1 + x2) / 2;
  const my = (y1 + y2) / 2;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy);
  const lift = Math.min(95, Math.max(24, dist * 0.24));
  // Offset incoming arcs slightly higher and outgoing arcs slightly lower so bidirectional flows never overlap completely
  const sign = direction === 'incoming' ? -1 : 1;
  const cy = Math.max(18, Math.min(482, my + sign * lift * 0.6 - lift * 0.45));
  const cx = mx;
  return `M ${x1} ${y1} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2} ${y2}`;
}

export function GeoMapView({ geoMap, onPivotQuery }: GeoMapViewProps) {
  const [directionFilter, setDirectionFilter] = useState<DirectionFilter>('all');
  const [selectedCountryCode, setSelectedCountryCode] = useState<string | null>(null);
  const [hoveredArcId, setHoveredArcId] = useState<string | null>(null);

  const visibleArcs = useMemo(() => {
    if (!geoMap) return [];
    return geoMap.arcs.filter((arc) => {
      if (directionFilter === 'incoming' && arc.direction !== 'incoming') return false;
      if (directionFilter === 'outgoing' && arc.direction !== 'outgoing') return false;
      if (directionFilter === 'alerts' && arc.alertCount === 0) return false;
      return true;
    });
  }, [geoMap, directionFilter]);

  const visibleCountries = useMemo(() => {
    if (!geoMap) return [];
    return geoMap.countries.filter((c) => {
      if (directionFilter === 'incoming' && c.incomingCount === 0) return false;
      if (directionFilter === 'outgoing' && c.outgoingCount === 0) return false;
      if (directionFilter === 'alerts' && c.alertCount === 0) return false;
      return true;
    });
  }, [geoMap, directionFilter]);

  const activeCountry: GeoCountryStat | null = useMemo(() => {
    if (!geoMap || !selectedCountryCode) return null;
    return geoMap.countries.find((c) => c.countryCode === selectedCountryCode) ?? null;
  }, [geoMap, selectedCountryCode]);

  const inspectedArcs: GeoConnectionArc[] = useMemo(() => {
    if (selectedCountryCode) {
      return visibleArcs.filter((a) => a.countryCode === selectedCountryCode);
    }
    return visibleArcs.slice(0, 12);
  }, [visibleArcs, selectedCountryCode]);

  const hoveredArc = useMemo(
    () => visibleArcs.find((a) => a.id === hoveredArcId) ?? null,
    [visibleArcs, hoveredArcId],
  );

  if (!geoMap) {
    return (
      <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
        Loading GeoIP telemetry...
      </div>
    );
  }

  const [hubX, hubY] = projectLonLat(geoMap.localHub.lon, geoMap.localHub.lat);

  return (
    <div className="p-4 lg:p-6 space-y-5">
      {/* KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => onPivotQuery('direction:incoming')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 hover:border-emerald-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Incoming External Flows</span>
            <ArrowDownLeft className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {geoMap.directionTotals.incoming.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            External → Local Sensor · Click to pivot
          </div>
        </button>

        <button
          type="button"
          onClick={() => onPivotQuery('direction:outgoing')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 hover:border-sky-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Outgoing External Flows</span>
            <ArrowUpRight className="h-4 w-4 text-sky-500" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {geoMap.directionTotals.outgoing.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Local Host → External · Click to pivot
          </div>
        </button>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Countries of Origin</span>
            <Globe className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {geoMap.countries.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {geoMap.countries.filter((c) => c.alertCount > 0).length} with IDS/notice alerts
          </div>
        </div>

        <button
          type="button"
          onClick={() => onPivotQuery('direction:internal')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 hover:border-slate-400 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Internal RFC1918 Lateral</span>
            <ShieldAlert className="h-4 w-4 text-slate-400" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {geoMap.directionTotals.internal.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            East-west local subnet events
          </div>
        </button>
      </section>

      {/* Main World Map + Country/Flow Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <section className="xl:col-span-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Global Incoming &amp; Outgoing Connections
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Directional arcs link public GeoIP origins and destinations to {geoMap.localHub.label}. Click a country marker to inspect.
              </p>
            </div>

            <div
              role="group"
              aria-label="Map connection direction filter"
              className="inline-flex items-center p-0.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
            >
              {(
                [
                  { id: 'all', label: 'All External' },
                  { id: 'incoming', label: 'Incoming' },
                  { id: 'outgoing', label: 'Outgoing' },
                  { id: 'alerts', label: 'Alerts Only' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setDirectionFilter(opt.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    directionFilter === opt.id
                      ? 'bg-sky-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* Explicit Direction & Severity Legend */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400 pb-1">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <ArrowDownLeft className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                <span>Incoming (External → Local)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ArrowUpRight className="h-3.5 w-3.5 text-sky-500" aria-hidden="true" />
                <span>Outgoing (Local → External)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-xs bg-red-500" aria-hidden="true" />
                <span>Alerted Connection</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-xs bg-amber-400 border border-slate-700" aria-hidden="true" />
                <span>Local Sensor Hub</span>
              </span>
            </div>
            {selectedCountryCode && (
              <button
                type="button"
                onClick={() => setSelectedCountryCode(null)}
                className="text-sky-600 dark:text-sky-400 hover:underline font-medium"
              >
                Clear country selection ({selectedCountryCode})
              </button>
            )}
          </div>

          {/* Interactive SVG Equirectangular World Map */}
          <div className="relative rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#090E17] overflow-hidden">
            <svg
              viewBox="0 0 1000 500"
              className="w-full h-auto block select-none"
              role="img"
              aria-label="World map showing incoming and outgoing network connections by country"
            >
              <defs>
                <marker
                  id="arrow-incoming"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#10B981" />
                </marker>
                <marker
                  id="arrow-outgoing"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#0EA5E9" />
                </marker>
                <marker
                  id="arrow-alert"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5.5"
                  markerHeight="5.5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#EF4444" />
                </marker>
              </defs>

              {/* Latitude & Longitude Grid */}
              {[-60, -30, 0, 30, 60].map((lat) => {
                const [, y] = projectLonLat(0, lat);
                return (
                  <line
                    key={`lat-${lat}`}
                    x1={0}
                    y1={y}
                    x2={1000}
                    y2={y}
                    className="stroke-slate-200/80 dark:stroke-slate-800/70"
                    strokeWidth={lat === 0 ? 0.9 : 0.5}
                    strokeDasharray={lat === 0 ? undefined : '3 3'}
                  />
                );
              })}
              {[-120, -60, 0, 60, 120].map((lon) => {
                const [x] = projectLonLat(lon, 0);
                return (
                  <line
                    key={`lon-${lon}`}
                    x1={x}
                    y1={0}
                    x2={x}
                    y2={500}
                    className="stroke-slate-200/80 dark:stroke-slate-800/70"
                    strokeWidth={0.5}
                    strokeDasharray="3 3"
                  />
                );
              })}

              {/* World Continents */}
              <g>
                {WORLD_CONTINENTS.map((land) => (
                  <polygon
                    key={land.name}
                    points={land.points}
                    className="fill-slate-200 dark:fill-[#162033] stroke-slate-300 dark:stroke-slate-700"
                    strokeWidth={0.9}
                    strokeLinejoin="round"
                  />
                ))}
              </g>

              {/* Connection Arcs */}
              <g>
                {visibleArcs.map((arc) => {
                  const isAlert = arc.alertCount > 0;
                  const isDimmed =
                    Boolean(selectedCountryCode) && arc.countryCode !== selectedCountryCode;
                  const isHovered = hoveredArcId === arc.id;
                  const strokeColor = isAlert
                    ? '#EF4444'
                    : arc.direction === 'incoming'
                      ? '#10B981'
                      : '#0EA5E9';
                  const markerId = isAlert
                    ? 'url(#arrow-alert)'
                    : arc.direction === 'incoming'
                      ? 'url(#arrow-incoming)'
                      : 'url(#arrow-outgoing)';
                  const d = buildCurvedArcPath(
                    arc.fromLon,
                    arc.fromLat,
                    arc.toLon,
                    arc.toLat,
                    arc.direction,
                  );

                  return (
                    <path
                      key={arc.id}
                      d={d}
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth={isHovered ? 2.8 : Math.min(2.6, 1.2 + Math.log2(arc.eventCount + 1) * 0.45)}
                      strokeOpacity={isDimmed ? 0.14 : isHovered ? 0.95 : 0.72}
                      strokeDasharray={arc.direction === 'outgoing' ? '5 3' : undefined}
                      markerEnd={markerId}
                      className="cursor-pointer transition-opacity"
                      onMouseEnter={() => setHoveredArcId(arc.id)}
                      onMouseLeave={() => setHoveredArcId(null)}
                      onClick={() => setSelectedCountryCode(arc.countryCode)}
                    />
                  );
                })}
              </g>

              {/* Local Sensor Hub Marker */}
              <g transform={`translate(${hubX}, ${hubY})`}>
                <circle
                  r={11}
                  className="fill-amber-400/20 stroke-amber-400"
                  strokeWidth={1.2}
                />
                <circle r={4.5} className="fill-amber-400 stroke-slate-900" strokeWidth={1.2} />
                <text
                  x={0}
                  y={18}
                  textAnchor="middle"
                  className="fill-amber-700 dark:fill-amber-300 text-[9px] font-mono font-semibold"
                >
                  LOCAL SENSOR
                </text>
              </g>

              {/* Country Markers */}
              {visibleCountries.map((country) => {
                const [cx, cy] = projectLonLat(country.lon, country.lat);
                const isSelected = selectedCountryCode === country.countryCode;
                const hasAlerts = country.alertCount > 0;
                const radius = Math.min(11, 4.5 + Math.log2(country.totalEvents + 1) * 1.4);
                const fillHex = hasAlerts
                  ? '#EF4444'
                  : country.incomingCount >= country.outgoingCount
                    ? '#10B981'
                    : '#0EA5E9';

                return (
                  <g
                    key={country.countryCode}
                    transform={`translate(${cx}, ${cy})`}
                    onClick={() =>
                      setSelectedCountryCode(isSelected ? null : country.countryCode)
                    }
                    className="cursor-pointer"
                  >
                    {isSelected && (
                      <circle
                        r={radius + 5}
                        fill="none"
                        stroke="#F8FAFC"
                        strokeWidth={1.5}
                      />
                    )}
                    <circle
                      r={radius}
                      fill={fillHex}
                      fillOpacity={0.85}
                      stroke="#0F172A"
                      strokeWidth={1.2}
                    />
                    <text
                      x={0}
                      y={-radius - 4}
                      textAnchor="middle"
                      className="fill-slate-800 dark:fill-slate-100 text-[10px] font-mono font-semibold"
                    >
                      {country.countryCode} ({country.totalEvents})
                    </text>
                  </g>
                );
              })}
            </svg>

            {hoveredArc && (
              <div className="border-t border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-950/95 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-slate-800 dark:text-slate-200">
                  <span className="font-semibold uppercase">
                    {hoveredArc.direction === 'incoming' ? '↓ INCOMING' : '↑ OUTGOING'}
                  </span>
                  <span className="mx-2 text-slate-400">·</span>
                  <span>
                    {hoveredArc.countryName} ({hoveredArc.city})
                  </span>
                  <span className="mx-2 text-slate-400">·</span>
                  <span>
                    {hoveredArc.direction === 'incoming'
                      ? `${hoveredArc.externalIp} → ${hoveredArc.internalIp}`
                      : `${hoveredArc.internalIp} → ${hoveredArc.externalIp}`}
                  </span>
                </div>
                <div className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {hoveredArc.eventCount} events · {hoveredArc.alertCount} alerts ·{' '}
                  {formatBytes(hoveredArc.totalBytes)}
                </div>
              </div>
            )}
          </div>

          {visibleArcs.length === 0 && (
            <div className="text-center py-4 text-xs text-slate-500 dark:text-slate-400">
              No external connections match the selected direction/alert filter.
            </div>
          )}
        </section>

        {/* Right Side Inspector */}
        <aside className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 flex flex-col gap-4">
          {activeCountry ? (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Country of Origin / Peer
                  </div>
                  <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    {activeCountry.countryName} ({activeCountry.countryCode})
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => onPivotQuery(`country:${activeCountry.countryCode}`)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-sky-600 text-white hover:bg-sky-500 shrink-0"
                >
                  <Filter className="h-3 w-3" />
                  <span>Filter Logs</span>
                </button>
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Incoming / Outgoing</div>
                  <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                    {activeCountry.incomingCount} ↓ / {activeCountry.outgoingCount} ↑
                  </div>
                </div>
                <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Alerts / Volume</div>
                  <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                    {activeCountry.alertCount} / {formatBytes(activeCountry.totalBytes)}
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                  External IPs ({activeCountry.uniqueIps.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {activeCountry.uniqueIps.map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => onPivotQuery(`ip:${ip}`)}
                      className="px-2 py-1 text-xs font-mono rounded border border-slate-200 dark:border-slate-700 text-sky-600 dark:text-sky-400 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      {ip}
                    </button>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                External Flow Feed
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Click any country on the map or in the table below to focus its directional arcs and external IPs.
              </p>
            </div>
          )}

          <div className="border-t border-slate-200 dark:border-slate-800 pt-3 flex-1 min-h-0">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
              {activeCountry
                ? `Connections for ${activeCountry.countryCode} (${inspectedArcs.length})`
                : `Top External Connections (${inspectedArcs.length})`}
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-72 overflow-y-auto pr-1">
              {inspectedArcs.map((arc) => {
                const sev = SEVERITY_META[arc.maxSeverity];
                return (
                  <div key={arc.id} className="py-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                        {arc.direction === 'incoming' ? (
                          <span className="text-emerald-600 dark:text-emerald-400">↓ IN</span>
                        ) : (
                          <span className="text-sky-600 dark:text-sky-400">↑ OUT</span>
                        )}{' '}
                        · {arc.countryCode} ({arc.city})
                      </span>
                      <span className={sev.textClass}>{sev.label}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-slate-600 dark:text-slate-300 break-all">
                      {arc.direction === 'incoming'
                        ? `${arc.externalIp} → ${arc.internalIp}`
                        : `${arc.internalIp} → ${arc.externalIp}`}
                    </div>
                    <div className="mt-0.5 flex items-center justify-between text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      <span>
                        {arc.protocols.join(',')} [{arc.ports.slice(0, 3).join(', ') || '*'}] ·{' '}
                        {arc.eventCount} ev
                      </span>
                      <button
                        type="button"
                        onClick={() => onPivotQuery(`ip:${arc.externalIp}`)}
                        className="text-sky-600 dark:text-sky-400 hover:underline font-sans"
                      >
                        Pivot IP
                      </button>
                    </div>
                  </div>
                );
              })}
              {inspectedArcs.length === 0 && (
                <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                  No directional external flows for this selection.
                </div>
              )}
            </div>
          </div>
        </aside>
      </div>

      {/* Countries of Origin Summary Table */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Countries of Origin &amp; Destination Summary
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Aggregated incoming vs. outgoing events, IDS alerts, and byte transfers across all matched sensors.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {visibleCountries.length} countries
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#0D131F]">
                <th className="py-2.5 px-4 font-semibold">Country</th>
                <th className="py-2.5 px-4 font-semibold text-right">Incoming ↓</th>
                <th className="py-2.5 px-4 font-semibold text-right">Outgoing ↑</th>
                <th className="py-2.5 px-4 font-semibold text-right">Alerts</th>
                <th className="py-2.5 px-4 font-semibold text-right">Traffic</th>
                <th className="py-2.5 px-4 font-semibold">Observed External IPs</th>
                <th className="py-2.5 px-4 font-semibold">Sensors</th>
                <th className="py-2.5 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {visibleCountries.map((country) => {
                const isSelected = selectedCountryCode === country.countryCode;
                return (
                  <tr
                    key={country.countryCode}
                    onClick={() =>
                      setSelectedCountryCode(isSelected ? null : country.countryCode)
                    }
                    className={`cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40 ${
                      isSelected ? 'bg-sky-500/5' : ''
                    }`}
                  >
                    <td className="py-2.5 px-4 font-medium text-slate-900 dark:text-slate-100">
                      <span className="font-mono text-slate-500 dark:text-slate-400 mr-2">
                        {country.countryCode}
                      </span>
                      <span>{country.countryName}</span>
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-emerald-600 dark:text-emerald-400 font-medium">
                      {country.incomingCount}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-sky-600 dark:text-sky-400 font-medium">
                      {country.outgoingCount}
                    </td>
                    <td
                      className={`py-2.5 px-4 text-right font-mono tabular-nums ${
                        country.alertCount > 0
                          ? 'text-red-600 dark:text-red-400 font-semibold'
                          : 'text-slate-400'
                      }`}
                    >
                      {country.alertCount}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {formatBytes(country.totalBytes)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300">
                      {country.uniqueIps.slice(0, 3).join(', ')}
                      {country.uniqueIps.length > 3 ? ` +${country.uniqueIps.length - 3}` : ''}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300">
                      {country.engines.map((eng) => ENGINE_META[eng].label).join(' · ')}
                    </td>
                    <td
                      className="py-2.5 px-4 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => onPivotQuery(`country:${country.countryCode}`)}
                        className="text-sky-600 dark:text-sky-400 hover:underline font-medium"
                      >
                        Filter Country
                      </button>
                    </td>
                  </tr>
                );
              })}
              {visibleCountries.length === 0 && (
                <tr>
                  <td
                    colSpan={8}
                    className="py-8 text-center text-slate-500 dark:text-slate-400"
                  >
                    No external country connections in the current filter scope.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
