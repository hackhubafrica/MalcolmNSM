import type { EngineType, SeverityLevel } from '../shared/types';

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  const ms = String(d.getUTCMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatFullTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').replace('Z', ' UTC');
}

export function formatDuration(sec: number | null | undefined): string {
  if (sec === null || sec === undefined || !Number.isFinite(sec)) return '—';
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  return `${sec.toFixed(2)} s`;
}

export const ENGINE_META: Record<
  EngineType,
  { label: string; textClass: string; barHex: string; dotClass: string }
> = {
  zeek: {
    label: 'Zeek',
    textClass: 'text-sky-600 dark:text-sky-400',
    barHex: '#0EA5E9',
    dotClass: 'bg-sky-500',
  },
  suricata: {
    label: 'Suricata',
    textClass: 'text-amber-600 dark:text-amber-400',
    barHex: '#F59E0B',
    dotClass: 'bg-amber-500',
  },
  snort: {
    label: 'Snort',
    textClass: 'text-rose-600 dark:text-rose-400',
    barHex: '#F43F5E',
    dotClass: 'bg-rose-500',
  },
};

export const SEVERITY_META: Record<
  SeverityLevel,
  { label: string; textClass: string; markerClass: string }
> = {
  critical: {
    label: 'Critical',
    textClass: 'text-red-600 dark:text-red-400 font-semibold',
    markerClass: 'bg-red-600 dark:bg-red-500',
  },
  high: {
    label: 'High',
    textClass: 'text-orange-600 dark:text-orange-400 font-medium',
    markerClass: 'bg-orange-500',
  },
  medium: {
    label: 'Medium',
    textClass: 'text-amber-600 dark:text-amber-400 font-medium',
    markerClass: 'bg-amber-500',
  },
  low: {
    label: 'Low',
    textClass: 'text-slate-600 dark:text-slate-300',
    markerClass: 'bg-slate-400',
  },
  info: {
    label: 'Info',
    textClass: 'text-slate-500 dark:text-slate-400',
    markerClass: 'bg-slate-300 dark:bg-slate-600',
  },
};
