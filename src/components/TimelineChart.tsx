import { useState } from 'react';
import type { TimelineBucket } from '../shared/types';

interface TimelineChartProps {
  buckets: TimelineBucket[];
}

export function TimelineChart({ buckets }: TimelineChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  if (buckets.length === 0) {
    return (
      <div className="h-44 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
        No events available for timeline distribution.
      </div>
    );
  }

  const maxTotal = Math.max(1, ...buckets.map((b) => b.total));
  const chartHeight = 148;
  const chartWidth = 800;
  const padLeft = 36;
  const padRight = 12;
  const padTop = 12;
  const padBottom = 24;
  const plotW = chartWidth - padLeft - padRight;
  const plotH = chartHeight - padTop - padBottom;
  const colW = plotW / buckets.length;
  const barW = Math.max(10, Math.min(28, colW * 0.62));

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] : null;

  return (
    <div className="relative">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-sky-500" aria-hidden="true" />
            <span>Zeek</span>
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-amber-500" aria-hidden="true" />
            <span>Suricata</span>
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-rose-500" aria-hidden="true" />
            <span>Snort</span>
          </span>
        </div>

        <div className="h-5 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300">
          {hovered ? (
            <span>
              {hovered.label} UTC · Total {hovered.total} (Zeek {hovered.zeek} / Suricata {hovered.suricata} / Snort {hovered.snort} · {hovered.alerts} alerts)
            </span>
          ) : (
            <span className="text-slate-400 dark:text-slate-500">
              Hover bars to inspect bucket counts
            </span>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${chartWidth} ${chartHeight}`}
        className="w-full h-44 select-none"
        role="img"
        aria-label="Event volume timeline across Zeek, Suricata, and Snort"
      >
        {[0, 0.5, 1].map((frac) => {
          const y = padTop + plotH * (1 - frac);
          const tickVal = Math.round(maxTotal * frac);
          return (
            <g key={frac}>
              <line
                x1={padLeft}
                y1={y}
                x2={chartWidth - padRight}
                y2={y}
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeWidth="1"
              />
              <text
                x={padLeft - 6}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
              >
                {tickVal}
              </text>
            </g>
          );
        })}

        {buckets.map((b, i) => {
          const cx = padLeft + i * colW + colW / 2;
          const x = cx - barW / 2;

          const zeekH = (b.zeek / maxTotal) * plotH;
          const suriH = (b.suricata / maxTotal) * plotH;
          const snortH = (b.snort / maxTotal) * plotH;

          const yZeek = padTop + plotH - zeekH;
          const ySuri = yZeek - suriH;
          const ySnort = ySuri - snortH;

          const isHovered = hoveredIdx === i;

          return (
            <g
              key={b.bucketStart}
              onMouseEnter={() => setHoveredIdx(i)}
              onMouseLeave={() => setHoveredIdx(null)}
              className="cursor-pointer"
            >
              <rect
                x={padLeft + i * colW}
                y={padTop}
                width={colW}
                height={plotH}
                fill={isHovered ? 'rgba(148, 163, 184, 0.08)' : 'transparent'}
              />
              {b.zeek > 0 && (
                <rect x={x} y={yZeek} width={barW} height={zeekH} fill="#0EA5E9" rx={1} />
              )}
              {b.suricata > 0 && (
                <rect x={x} y={ySuri} width={barW} height={suriH} fill="#F59E0B" rx={1} />
              )}
              {b.snort > 0 && (
                <rect x={x} y={ySnort} width={barW} height={snortH} fill="#F43F5E" rx={1} />
              )}
              {(i === 0 || i === buckets.length - 1 || i % 3 === 0) && (
                <text
                  x={cx}
                  y={chartHeight - 6}
                  textAnchor="middle"
                  className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
                >
                  {b.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
