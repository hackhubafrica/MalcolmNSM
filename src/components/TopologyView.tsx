import { useMemo, useState } from 'react';
import { Filter } from 'lucide-react';
import type { TopologyEdge, TopologyNode } from '../shared/types';
import { SEVERITY_META, formatBytes } from '../utils/format';

interface TopologyViewProps {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  onPivotQuery: (query: string) => void;
}

export function TopologyView({ nodes, edges, onPivotQuery }: TopologyViewProps) {
  const [selectedIp, setSelectedIp] = useState<string | null>(null);

  const layout = useMemo(() => {
    const external = nodes.filter((n) => n.role === 'external');
    const internal = nodes.filter((n) => n.role === 'internal');
    const server = nodes.filter((n) => n.role === 'server');

    const width = 920;
    const height = Math.max(440, Math.max(external.length, internal.length, server.length) * 74 + 80);

    const pos = new Map<string, { x: number; y: number }>();

    const placeCol = (list: TopologyNode[], x: number) => {
      const step = height / (list.length + 1);
      list.forEach((n, idx) => {
        pos.set(n.ip, { x, y: step * (idx + 1) });
      });
    };

    placeCol(external, 140);
    placeCol(internal, 460);
    placeCol(server, 780);

    return { width, height, pos };
  }, [nodes]);

  const activeNode = nodes.find((n) => n.ip === selectedIp) ?? null;
  const connectedEdges = selectedIp
    ? edges.filter((e) => e.source === selectedIp || e.target === selectedIp)
    : [];

  if (nodes.length === 0) {
    return (
      <div className="p-8 text-center rounded-lg border border-dashed border-slate-300 dark:border-slate-700 m-6 bg-white dark:bg-[#111827] text-xs text-slate-500 dark:text-slate-400">
        No network hosts available to render topology.
      </div>
    );
  }

  return (
    <div className="p-4 lg:p-6 grid grid-cols-1 xl:grid-cols-3 gap-5">
      <section className="xl:col-span-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Host Communication Topology
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Click any host node to inspect lateral paths, IDS alerts, and byte flow.
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-red-500" aria-hidden="true" />
              <span>Alerted Path</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-sky-500" aria-hidden="true" />
              <span>Flow Path</span>
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="w-full min-w-[640px] h-auto select-none"
            role="img"
            aria-label="Network communication topology graph"
          >
            {/* Column Headers */}
            <text x="140" y="24" textAnchor="middle" className="fill-slate-400 dark:fill-slate-500 text-[11px] font-semibold">
              External Hosts
            </text>
            <text x="460" y="24" textAnchor="middle" className="fill-slate-400 dark:fill-slate-500 text-[11px] font-semibold">
              Internal Endpoints
            </text>
            <text x="780" y="24" textAnchor="middle" className="fill-slate-400 dark:fill-slate-500 text-[11px] font-semibold">
              Internal Servers &amp; DMZ
            </text>

            {/* Edges */}
            {edges.map((edge) => {
              const p1 = layout.pos.get(edge.source);
              const p2 = layout.pos.get(edge.target);
              if (!p1 || !p2) return null;

              const isHighlighted =
                !selectedIp || edge.source === selectedIp || edge.target === selectedIp;
              const isAlert = edge.alertCount > 0;
              const midX = (p1.x + p2.x) / 2;
              const curveOffset = p1.x === p2.x ? 70 : 0;
              const pathD =
                curveOffset > 0
                  ? `M ${p1.x} ${p1.y} Q ${p1.x + curveOffset} ${(p1.y + p2.y) / 2} ${p2.x} ${p2.y}`
                  : `M ${p1.x} ${p1.y} C ${midX} ${p1.y}, ${midX} ${p2.y}, ${p2.x} ${p2.y}`;

              return (
                <path
                  key={edge.id}
                  d={pathD}
                  fill="none"
                  stroke={isAlert ? '#EF4444' : '#0EA5E9'}
                  strokeOpacity={isHighlighted ? (isAlert ? 0.75 : 0.45) : 0.1}
                  strokeWidth={Math.min(4, 1.2 + Math.log2(edge.eventCount + 1) * 0.6)}
                />
              );
            })}

            {/* Nodes */}
            {nodes.map((node) => {
              const p = layout.pos.get(node.ip);
              if (!p) return null;
              const isSelected = selectedIp === node.ip;
              const hasAlert = node.alertCount > 0;
              const strokeColor = isSelected
                ? '#38BDF8'
                : hasAlert
                  ? '#EF4444'
                  : '#475569';

              return (
                <g
                  key={node.ip}
                  transform={`translate(${p.x}, ${p.y})`}
                  onClick={() => setSelectedIp(isSelected ? null : node.ip)}
                  className="cursor-pointer"
                >
                  <rect
                    x={-72}
                    y={-20}
                    width={144}
                    height={40}
                    rx={6}
                    className="fill-white dark:fill-slate-900"
                    stroke={strokeColor}
                    strokeWidth={isSelected ? 2 : 1.25}
                  />
                  <text
                    x={0}
                    y={-2}
                    textAnchor="middle"
                    className="fill-slate-900 dark:fill-slate-100 text-[11px] font-mono font-medium"
                  >
                    {node.ip}
                  </text>
                  <text
                    x={0}
                    y={13}
                    textAnchor="middle"
                    className={`text-[10px] font-mono ${
                      hasAlert ? 'fill-red-500' : 'fill-slate-400 dark:fill-slate-500'
                    }`}
                  >
                    {node.totalEvents} ev{node.alertCount > 0 ? ` · ${node.alertCount} alerts` : ''}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </section>

      {/* Node Inspector */}
      <aside className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-4 space-y-4">
        {activeNode ? (
          <>
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 capitalize">
                  {activeNode.role} Host
                </div>
                <h3 className="font-mono text-base font-semibold text-slate-900 dark:text-slate-100">
                  {activeNode.ip}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onPivotQuery(`ip:${activeNode.ip}`)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded bg-sky-600 text-white hover:bg-sky-500"
              >
                <Filter className="h-3 w-3" />
                <span>Filter Logs</span>
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Events / Alerts</div>
                <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                  {activeNode.totalEvents} / {activeNode.alertCount}
                </div>
              </div>
              <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Out / In Bytes</div>
                <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                  {formatBytes(activeNode.bytesOut)} / {formatBytes(activeNode.bytesIn)}
                </div>
              </div>
            </div>

            <div>
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                Connected Peers ({connectedEdges.length})
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-72 overflow-y-auto">
                {connectedEdges.map((edge) => {
                  const sev = SEVERITY_META[edge.maxSeverity];
                  return (
                    <div key={edge.id} className="py-2 text-xs">
                      <div className="flex items-center justify-between font-mono">
                        <span className="text-slate-800 dark:text-slate-200">
                          {edge.source} → {edge.target}
                        </span>
                        <span className={sev.textClass}>{sev.label}</span>
                      </div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                        {edge.protocols.join(',').toUpperCase()} ports [{edge.ports.join(', ') || '*'}] · {edge.eventCount} events
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </>
        ) : (
          <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
            Select any host node in the topology graph to inspect its peer connections, ports, and IDS alert activity.
          </div>
        )}
      </aside>
    </div>
  );
}
