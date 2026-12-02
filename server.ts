import express from 'express';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import type { ParserFormatHint, PipelineConfig } from './src/shared/types.ts';
import { configStore } from './src/server/configStore.ts';
import { applyPipelineConfigToList } from './src/server/enrichment.ts';
import { buildSampleIncidentPcap } from './src/server/pcapParser.ts';
import { NSM_SCENARIOS } from './src/server/sampleScenarios.ts';
import { nsmStore } from './src/server/store.ts';
import { toolWatcher } from './src/server/watcher.ts';

const PORT = 3000;
const VALID_FORMATS = new Set<ParserFormatHint>([
  'auto',
  'zeek_tsv',
  'zeek_json',
  'suricata_eve',
  'snort_fast',
  'snort_json',
]);

function csvCell(val: unknown): string {
  const s = val === null || val === undefined ? '' : String(val);
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function normalizeClientIp(raw: string | undefined): string {
  if (!raw) return '127.0.0.1';
  if (raw.startsWith('::ffff:')) return raw.slice(7);
  return raw;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '20mb' }));
  app.use(express.text({ type: ['text/plain', 'application/x-ndjson'], limit: '10mb' }));

  // Start directory & file watchers for Zeek, Suricata, Snort, and PCAP drop folder
  toolWatcher.start({
    onLogLines: ({ engine, filename, content, formatHint }) => {
      return nsmStore.ingestStreamLines({ engine, filename, content, formatHint });
    },
    onPcapFile: ({ filename, buffer }) => {
      const res = nsmStore.ingestPcapBuffer({
        name: `Watched PCAP (${filename})`,
        buffer,
        filename,
      });
      return applyPipelineConfigToList(
        nsmStore.filterEvents({ datasetId: res.dataset.id }),
        configStore.getConfig(),
      );
    },
  });

  // Live HTTP socket tap
  app.use((req, _res, next) => {
    const cfg = configStore.getConfig();
    if (
      cfg.captureLiveTap &&
      !req.path.startsWith('/api/events') &&
      !req.path.startsWith('/api/analytics') &&
      !req.path.startsWith('/api/datasets') &&
      !req.path.startsWith('/api/connectors') &&
      !req.path.startsWith('/api/stream') &&
      !req.path.startsWith('/api/capture') &&
      !req.path.startsWith('/src/') &&
      !req.path.startsWith('/@') &&
      !req.path.startsWith('/node_modules')
    ) {
      const forwarded =
        typeof req.headers['x-forwarded-for'] === 'string'
          ? req.headers['x-forwarded-for'].split(',')[0].trim()
          : undefined;
      const srcIp = normalizeClientIp(forwarded || req.socket.remoteAddress);
      const ev = nsmStore.recordLivePacket({
        srcIp,
        srcPort: req.socket.remotePort ?? null,
        dstIp: normalizeClientIp(req.socket.localAddress) || '127.0.0.1',
        dstPort: req.socket.localPort ?? PORT,
        protocol: 'tcp',
        service: 'http',
        httpMethod: req.method,
        httpHost: req.headers.host ?? 'localhost:3000',
        httpUri: req.originalUrl,
        bytes: Number(req.headers['content-length'] ?? 256),
        sourceLabel: 'http-socket-tap',
      });
      if (ev) toolWatcher.broadcastEvents([ev], 'live:http-tap');
    }
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', datasets: nsmStore.listDatasets().length });
  });

  // Real-time Server-Sent Events stream for on-the-fly dashboard updates
  app.get('/api/stream/live', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'listening' })}\n\n`);

    const onEvents = (payload: unknown) => {
      res.write(`event: events\ndata: ${JSON.stringify(payload)}\n\n`);
    };

    toolWatcher.on('events', onEvents);
    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      toolWatcher.off('events', onEvents);
    });
  });

  // Direct text/NDJSON/log-line streaming endpoint for `tail -F ... | curl -X POST`
  app.post('/api/stream/ingest', (req, res) => {
    const rawText =
      typeof req.body === 'string'
        ? req.body
        : typeof req.body?.content === 'string'
          ? req.body.content
          : '';
    if (!rawText.trim()) {
      res.status(400).json({ error: 'Non-empty raw log text or JSON lines required.' });
      return;
    }

    const engineParam = typeof req.query.engine === 'string' ? req.query.engine : undefined;
    const engine =
      engineParam === 'zeek' || engineParam === 'suricata' || engineParam === 'snort'
        ? engineParam
        : undefined;

    const events = nsmStore.ingestStreamLines({
      engine,
      filename: typeof req.query.source === 'string' ? req.query.source : 'http-stream',
      content: rawText,
      formatHint: 'auto',
      sourceLabel: engine ? `Streamed ${engine.toUpperCase()}` : 'HTTP Log Stream',
    });

    toolWatcher.broadcastEvents(events, `stream:${engine ?? 'auto'}`);
    res.status(201).json({ ingested: events.length });
  });

  // Plug & Play Connectors + Pipeline Configuration
  app.get('/api/connectors', async (_req, res) => {
    await toolWatcher.refreshHostTools();
    res.json({
      config: configStore.getConfig(),
      watcher: toolWatcher.getStatus(),
    });
  });

  app.put('/api/connectors', (req, res) => {
    const patch = req.body as Partial<PipelineConfig> | undefined;
    if (!patch || typeof patch !== 'object') {
      res.status(400).json({ error: 'Invalid configuration payload.' });
      return;
    }
    const updated = configStore.updateConfig(patch);
    res.json({
      config: updated,
      watcher: toolWatcher.getStatus(),
    });
  });

  app.post('/api/connectors/reset', (_req, res) => {
    const config = configStore.reset();
    res.json({ config, watcher: toolWatcher.getStatus() });
  });

  app.post('/api/connectors/test-watch', (_req, res) => {
    const out = toolWatcher.triggerSampleDrop();
    res.json({
      ok: true,
      filesWritten: out.filesWritten,
      watcher: toolWatcher.getStatus(),
    });
  });

  // Host tshark / tcpdump capture controls (when installed on host)
  app.post('/api/capture/start', (req, res) => {
    const iface = typeof req.body?.interfaceName === 'string' ? req.body.interfaceName : '';
    const result = toolWatcher.startHostCapture(iface);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ ok: true, watcher: toolWatcher.getStatus() });
  });

  app.post('/api/capture/stop', (_req, res) => {
    toolWatcher.stopHostCapture();
    res.json({ ok: true, watcher: toolWatcher.getStatus() });
  });

  // Datasets & Scenarios
  app.get('/api/datasets', (_req, res) => {
    res.json({
      datasets: nsmStore.listDatasets(),
      availableScenarios: NSM_SCENARIOS.map((s) => ({
        id: s.id,
        name: s.name,
        description: s.description,
        files: s.rawChunks.map((c) => c.filename),
      })),
    });
  });

  app.post('/api/datasets/seed', (req, res) => {
    const scenarioId = typeof req.body?.scenarioId === 'string' ? req.body.scenarioId : 'all';
    if (scenarioId === 'all') {
      const datasets = nsmStore.seedAllScenarios();
      res.json({ datasets });
      return;
    }
    const result = nsmStore.ingestScenario(scenarioId);
    if (!result) {
      res.status(404).json({ error: 'Unknown scenario ID.' });
      return;
    }
    res.json(result);
  });

  app.delete('/api/datasets/:id', (req, res) => {
    const deleted = nsmStore.deleteDataset(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Dataset not found.' });
      return;
    }
    res.json({ deleted: true, datasets: nsmStore.listDatasets() });
  });

  app.delete('/api/events', (_req, res) => {
    nsmStore.clearAll();
    res.json({ cleared: true });
  });

  // Ad-hoc Text/JSON Log Ingestion
  app.post('/api/ingest', (req, res) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body.content !== 'string' || !body.content.trim()) {
      res.status(400).json({ error: 'Log content must be a non-empty string.' });
      return;
    }
    const formatHint =
      typeof body.formatHint === 'string' && VALID_FORMATS.has(body.formatHint as ParserFormatHint)
        ? (body.formatHint as ParserFormatHint)
        : 'auto';
    const name = typeof body.name === 'string' ? body.name.slice(0, 120) : 'Custom Capture';
    const description = typeof body.description === 'string' ? body.description.slice(0, 300) : undefined;
    const filename = typeof body.filename === 'string' ? body.filename.slice(0, 120) : undefined;
    const source = body.source === 'upload' ? 'upload' : 'paste';

    const result = nsmStore.ingestRaw({
      name,
      description,
      content: body.content,
      formatHint,
      source,
      filename,
    });

    if (result.parsedCount === 0) {
      res.status(422).json({
        error: 'No valid Zeek, Suricata, or Snort log records could be parsed from the input.',
        warnings: result.warnings,
      });
      return;
    }

    toolWatcher.broadcastEvents(
      nsmStore.filterEvents({ datasetId: result.dataset.id }),
      `ingest:${source}`,
    );
    res.status(201).json(result);
  });

  // Binary PCAP / PCAPNG Ingestion (Wireshark / tshark / tcpdump)
  app.post('/api/ingest/pcap', (req, res) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body.base64 !== 'string' || !body.base64.trim()) {
      res.status(400).json({ error: 'Base64-encoded .pcap or .pcapng payload is required.' });
      return;
    }
    const buffer = Buffer.from(body.base64, 'base64');
    const name = typeof body.name === 'string' ? body.name.slice(0, 120) : 'Uploaded PCAP';
    const filename = typeof body.filename === 'string' ? body.filename.slice(0, 120) : 'capture.pcap';

    const result = nsmStore.ingestPcapBuffer({ name, buffer, filename });
    if (result.packetCount === 0) {
      res.status(422).json({
        error: result.warnings[0] ?? 'Could not dissect Ethernet/IPv4 packets from PCAP file.',
        warnings: result.warnings,
      });
      return;
    }
    toolWatcher.broadcastEvents(
      nsmStore.filterEvents({ datasetId: result.dataset.id }),
      'ingest:pcap',
    );
    res.status(201).json(result);
  });

  app.get('/api/pcap/sample', (_req, res) => {
    const pcapBuf = buildSampleIncidentPcap();
    res.setHeader('Content-Type', 'application/vnd.tcpdump.pcap');
    res.setHeader('Content-Disposition', 'attachment; filename="incident-sample.pcap"');
    res.send(pcapBuf);
  });

  app.post('/api/pcap/analyze-sample', (_req, res) => {
    const pcapBuf = buildSampleIncidentPcap();
    const result = nsmStore.ingestPcapBuffer({
      name: 'Wireshark Sample PCAP (Enterprise + ICS)',
      buffer: pcapBuf,
      filename: 'incident-sample.pcap',
    });
    toolWatcher.broadcastEvents(
      nsmStore.filterEvents({ datasetId: result.dataset.id }),
      'pcap:sample',
    );
    res.status(201).json(result);
  });

  // Live Capture Status & External tshark Packet Feed
  app.get('/api/capture/status', (_req, res) => {
    const cfg = configStore.getConfig();
    const liveData = nsmStore.queryEvents({ datasetId: 'live-sensor-tap', pageSize: 25 });
    res.json({
      enabled: cfg.captureLiveTap,
      sensorName: cfg.sensorName,
      recentEvents: liveData.events,
      totalLiveEvents: liveData.total,
      watcher: toolWatcher.getStatus(),
    });
  });

  app.post('/api/capture/packet', (req, res) => {
    const cfg = configStore.getConfig();
    if (!cfg.captureLiveTap) {
      res.status(409).json({
        error: 'Live traffic tap is disabled in Tool Connectors.',
      });
      return;
    }
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body.srcIp !== 'string' || typeof body.dstIp !== 'string') {
      res.status(400).json({ error: 'srcIp and dstIp are required.' });
      return;
    }
    const ev = nsmStore.recordLivePacket({
      srcIp: body.srcIp,
      srcPort: typeof body.srcPort === 'number' ? body.srcPort : null,
      dstIp: body.dstIp,
      dstPort: typeof body.dstPort === 'number' ? body.dstPort : null,
      protocol: typeof body.protocol === 'string' ? body.protocol : 'tcp',
      service: typeof body.service === 'string' ? body.service : null,
      httpMethod: typeof body.httpMethod === 'string' ? body.httpMethod : null,
      httpHost: typeof body.httpHost === 'string' ? body.httpHost : null,
      httpUri: typeof body.httpUri === 'string' ? body.httpUri : null,
      bytes: typeof body.bytes === 'number' ? body.bytes : 128,
      summary: typeof body.summary === 'string' ? body.summary : undefined,
      sourceLabel: typeof body.sourceLabel === 'string' ? body.sourceLabel : 'tshark-feed',
    });
    if (ev) toolWatcher.broadcastEvents([ev], 'live:tshark');
    res.status(201).json({ event: ev });
  });

  // Querying, Analytics & ECS Export
  app.get('/api/events', (req, res) => {
    const page = Number(req.query.page ?? 1);
    const pageSize = Number(req.query.pageSize ?? 50);
    const alertsOnly = req.query.alertsOnly === 'true';

    const result = nsmStore.queryEvents({
      datasetId: typeof req.query.datasetId === 'string' ? req.query.datasetId : undefined,
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      logType: typeof req.query.logType === 'string' ? req.query.logType : undefined,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      protocol: typeof req.query.protocol === 'string' ? req.query.protocol : undefined,
      communityId: typeof req.query.communityId === 'string' ? req.query.communityId : undefined,
      q: typeof req.query.q === 'string' ? req.query.q : undefined,
      alertsOnly,
      sortField: typeof req.query.sortField === 'string' ? req.query.sortField : 'timestamp',
      sortDir: req.query.sortDir === 'asc' ? 'asc' : 'desc',
      page: Number.isFinite(page) ? page : 1,
      pageSize: Number.isFinite(pageSize) ? pageSize : 50,
    });
    res.json(result);
  });

  app.get('/api/analytics', (req, res) => {
    const analytics = nsmStore.getAnalytics({
      datasetId: typeof req.query.datasetId === 'string' ? req.query.datasetId : undefined,
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      q: typeof req.query.q === 'string' ? req.query.q : undefined,
      alertsOnly: req.query.alertsOnly === 'true',
    });
    res.json(analytics);
  });

  app.get('/api/events/export', (req, res) => {
    const format = req.query.format === 'csv' ? 'csv' : 'ndjson';
    const events = nsmStore.filterEvents({
      datasetId: typeof req.query.datasetId === 'string' ? req.query.datasetId : undefined,
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      q: typeof req.query.q === 'string' ? req.query.q : undefined,
      alertsOnly: req.query.alertsOnly === 'true',
    });

    if (format === 'csv') {
      const headers = [
        'timestamp',
        'engine',
        'log_type',
        'severity',
        'community_id',
        'src_ip',
        'src_port',
        'dst_ip',
        'dst_port',
        'protocol',
        'service',
        'signature_id',
        'signature',
        'summary',
      ];
      const rows = [
        headers.join(','),
        ...events.map((e) =>
          [
            e.timestamp,
            e.engine,
            e.logType,
            e.severity,
            e.communityId,
            e.srcIp,
            e.srcPort,
            e.dstIp,
            e.dstPort,
            e.protocol,
            e.service,
            e.signatureId,
            e.signature,
            e.summary,
          ]
            .map(csvCell)
            .join(','),
        ),
      ];
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="nsm-export.csv"');
      res.send(rows.join('\n'));
      return;
    }

    const ndjson = events
      .map((e) =>
        JSON.stringify({
          '@timestamp': e.timestamp,
          host: { name: e.enrichment?.nodeName },
          event: {
            module: e.engine,
            dataset: `${e.engine}.${e.logType}`,
            severity_label: e.severity,
            action: e.action,
            category: e.category,
          },
          network: {
            community_id: e.communityId,
            transport: e.protocol,
            protocol: e.service,
          },
          source: { ip: e.srcIp, port: e.srcPort, bytes: e.origBytes },
          destination: { ip: e.dstIp, port: e.dstPort, bytes: e.respBytes },
          rule: e.signature ? { id: e.signatureId, name: e.signature } : undefined,
          tags: e.tags,
          enrichment: e.enrichment,
          message: e.summary,
        }),
      )
      .join('\n');

    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="nsm-ecs.ndjson"');
    res.send(ndjson);
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NSM Workbench listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NSM server:', err);
  process.exit(1);
});
