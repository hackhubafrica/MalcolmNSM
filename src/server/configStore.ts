import fs from 'node:fs';
import path from 'node:path';
import type { PipelineConfig } from '../shared/types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const CONFIG_FILE = path.resolve(DATA_DIR, 'pipeline_config.json');

export const DEFAULT_PIPELINE_CONFIG: PipelineConfig = {
  darkMode: true,
  sensorName: 'local-sensor',
  enableZeek: true,
  enableSuricata: true,
  enableSnort: true,
  disabledSids: [],
  enrichCommunityId: true,
  enrichOui: true,
  enrichFrequencyScoring: true,
  enableIcsAnalyzers: true,
  enableThreatIntel: true,
  captureLiveTap: true,
  watchEnabled: true,
  zeekWatchPath: './watch/zeek',
  suricataWatchPath: './watch/suricata/eve.json',
  snortWatchPath: './watch/snort/alert.fast',
  pcapWatchDir: './watch/pcap',
};

function sanitizeStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val
    .map((x) => String(x).trim())
    .filter(Boolean)
    .slice(0, 100);
}

class ConfigStore {
  private config: PipelineConfig = { ...DEFAULT_PIPELINE_CONFIG };

  constructor() {
    this.load();
  }

  private load(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      if (fs.existsSync(CONFIG_FILE)) {
        const raw = fs.readFileSync(CONFIG_FILE, 'utf-8');
        const parsed = JSON.parse(raw) as Partial<PipelineConfig>;
        this.config = { ...DEFAULT_PIPELINE_CONFIG, ...parsed };
      }
    } catch {
      this.config = { ...DEFAULT_PIPELINE_CONFIG };
    }
  }

  private persist(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      fs.writeFileSync(CONFIG_FILE, JSON.stringify(this.config, null, 2), 'utf-8');
    } catch {
      // Non-fatal in read-only environments
    }
  }

  public getConfig(): PipelineConfig {
    return { ...this.config };
  }

  public updateConfig(patch: Partial<PipelineConfig>): PipelineConfig {
    const next: PipelineConfig = { ...this.config };

    if (typeof patch.darkMode === 'boolean') next.darkMode = patch.darkMode;
    if (typeof patch.sensorName === 'string') {
      next.sensorName = patch.sensorName.trim().slice(0, 64) || 'local-sensor';
    }
    if (typeof patch.enableZeek === 'boolean') next.enableZeek = patch.enableZeek;
    if (typeof patch.enableSuricata === 'boolean') next.enableSuricata = patch.enableSuricata;
    if (typeof patch.enableSnort === 'boolean') next.enableSnort = patch.enableSnort;
    if (patch.disabledSids !== undefined) next.disabledSids = sanitizeStringArray(patch.disabledSids);
    if (typeof patch.enrichCommunityId === 'boolean') next.enrichCommunityId = patch.enrichCommunityId;
    if (typeof patch.enrichOui === 'boolean') next.enrichOui = patch.enrichOui;
    if (typeof patch.enrichFrequencyScoring === 'boolean') {
      next.enrichFrequencyScoring = patch.enrichFrequencyScoring;
    }
    if (typeof patch.enableIcsAnalyzers === 'boolean') next.enableIcsAnalyzers = patch.enableIcsAnalyzers;
    if (typeof patch.enableThreatIntel === 'boolean') next.enableThreatIntel = patch.enableThreatIntel;
    if (typeof patch.captureLiveTap === 'boolean') next.captureLiveTap = patch.captureLiveTap;
    if (typeof patch.watchEnabled === 'boolean') next.watchEnabled = patch.watchEnabled;
    if (typeof patch.zeekWatchPath === 'string') next.zeekWatchPath = patch.zeekWatchPath.trim().slice(0, 260);
    if (typeof patch.suricataWatchPath === 'string') {
      next.suricataWatchPath = patch.suricataWatchPath.trim().slice(0, 260);
    }
    if (typeof patch.snortWatchPath === 'string') next.snortWatchPath = patch.snortWatchPath.trim().slice(0, 260);
    if (typeof patch.pcapWatchDir === 'string') next.pcapWatchDir = patch.pcapWatchDir.trim().slice(0, 260);

    this.config = next;
    this.persist();
    return this.getConfig();
  }

  public reset(): PipelineConfig {
    this.config = { ...DEFAULT_PIPELINE_CONFIG };
    this.persist();
    return this.getConfig();
  }
}

export const configStore = new ConfigStore();
