import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AnalyticsResponse,
  DatasetSummary,
  EngineType,
  EventsQueryResponse,
  PipelineConfig,
  SeverityLevel,
  UnifiedLogEvent,
  WatcherStatus,
} from './shared/types';
import { CorrelationView } from './components/CorrelationView';
import { EventDrawer } from './components/EventDrawer';
import { FilterToolbar } from './components/FilterToolbar';
import { GeoMapView } from './components/GeoMapView';
import { IngestView } from './components/IngestView';
import { LiveCaptureView } from './components/LiveCaptureView';
import { LogExplorerView } from './components/LogExplorerView';
import { OverviewView } from './components/OverviewView';
import { Sidebar, type WorkspaceView } from './components/Sidebar';
import { SignaturesView } from './components/SignaturesView';
import { ToolConnectorsView } from './components/ToolConnectorsView';
import { TopologyView } from './components/TopologyView';
import { TopBar } from './components/TopBar';

interface ScenarioMeta {
  id: string;
  name: string;
  description: string;
  files: string[];
}

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [activeView, setActiveView] = useState<WorkspaceView>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [pipelineConfig, setPipelineConfig] = useState<PipelineConfig | null>(null);
  const [watcherStatus, setWatcherStatus] = useState<WatcherStatus | null>(null);
  const [datasets, setDatasets] = useState<DatasetSummary[]>([]);
  const [availableScenarios, setAvailableScenarios] = useState<ScenarioMeta[]>([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState<string>('all');

  // Unified Filter State
  const [queryInput, setQueryInput] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const [engineFilter, setEngineFilter] = useState<EngineType | 'all'>('all');
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'all'>('all');
  const [logTypeFilter, setLogTypeFilter] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [sortField, setSortField] = useState<string>('timestamp');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState<number>(1);

  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [eventsData, setEventsData] = useState<EventsQueryResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const [selectedEvent, setSelectedEvent] = useState<UnifiedLogEvent | null>(null);
  const [focusedCommunityId, setFocusedCommunityId] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  const fetchConnectors = useCallback(async () => {
    const res = await fetch('/api/connectors');
    const data = await res.json();
    if (data.config) {
      const cfg = data.config as PipelineConfig;
      setPipelineConfig(cfg);
      setTheme(cfg.darkMode ? 'dark' : 'light');
    }
    if (data.watcher) {
      setWatcherStatus(data.watcher as WatcherStatus);
    }
  }, []);

  const fetchDatasets = useCallback(async () => {
    const res = await fetch('/api/datasets');
    const data = await res.json();
    setDatasets(data.datasets ?? []);
    setAvailableScenarios(data.availableScenarios ?? []);
  }, []);

  const fetchWorkspaceData = useCallback(async () => {
    setLoading(true);
    try {
      const commonParams = new URLSearchParams();
      if (selectedDatasetId !== 'all') commonParams.set('datasetId', selectedDatasetId);
      if (engineFilter !== 'all') commonParams.set('engine', engineFilter);
      if (severityFilter !== 'all') commonParams.set('severity', severityFilter);
      if (appliedQuery.trim()) commonParams.set('q', appliedQuery.trim());
      if (alertsOnly) commonParams.set('alertsOnly', 'true');

      const eventParams = new URLSearchParams(commonParams);
      if (logTypeFilter !== 'all') eventParams.set('logType', logTypeFilter);
      if (protocolFilter !== 'all') eventParams.set('protocol', protocolFilter);
      eventParams.set('sortField', sortField);
      eventParams.set('sortDir', sortDir);
      eventParams.set('page', String(page));
      eventParams.set('pageSize', '50');

      const [analyticsRes, eventsRes] = await Promise.all([
        fetch(`/api/analytics?${commonParams.toString()}`),
        fetch(`/api/events?${eventParams.toString()}`),
      ]);

      const [analyticsJson, eventsJson] = await Promise.all([
        analyticsRes.json() as Promise<AnalyticsResponse>,
        eventsRes.json() as Promise<EventsQueryResponse>,
      ]);

      setAnalytics(analyticsJson);
      setEventsData(eventsJson);
    } finally {
      setLoading(false);
    }
  }, [
    selectedDatasetId,
    engineFilter,
    severityFilter,
    appliedQuery,
    alertsOnly,
    logTypeFilter,
    protocolFilter,
    sortField,
    sortDir,
    page,
  ]);

  useEffect(() => {
    fetchConnectors();
    fetchDatasets();
  }, [fetchConnectors, fetchDatasets]);

  useEffect(() => {
    fetchWorkspaceData();
  }, [fetchWorkspaceData]);

  // Real-time SSE stream subscription for on-the-fly updates from watchers, PCAP drops, and HTTP pipes
  const refreshTimerRef = useRef<number | null>(null);
  useEffect(() => {
    const es = new EventSource('/api/stream/live');
    es.addEventListener('events', () => {
      if (refreshTimerRef.current) window.clearTimeout(refreshTimerRef.current);
      refreshTimerRef.current = window.setTimeout(() => {
        fetchDatasets();
        fetchConnectors();
        fetchWorkspaceData();
      }, 350);
    });
    return () => {
      es.close();
      if (refreshTimerRef.current) window.clearTimeout(refreshTimerRef.current);
    };
  }, [fetchConnectors, fetchDatasets, fetchWorkspaceData]);

  const handleUpdateConfig = async (patch: Partial<PipelineConfig>) => {
    const res = await fetch('/api/connectors', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (data.config) {
      const updated = data.config as PipelineConfig;
      setPipelineConfig(updated);
      setTheme(updated.darkMode ? 'dark' : 'light');
    }
    if (data.watcher) {
      setWatcherStatus(data.watcher as WatcherStatus);
    }
    await Promise.all([fetchDatasets(), fetchWorkspaceData()]);
  };

  const handleResetConfig = async () => {
    const res = await fetch('/api/connectors/reset', { method: 'POST' });
    const data = await res.json();
    if (data.config) {
      const updated = data.config as PipelineConfig;
      setPipelineConfig(updated);
      setTheme(updated.darkMode ? 'dark' : 'light');
    }
    if (data.watcher) {
      setWatcherStatus(data.watcher as WatcherStatus);
    }
    await Promise.all([fetchDatasets(), fetchWorkspaceData()]);
  };

  const handleDisableSuricataSid = async (signatureId: string) => {
    if (!pipelineConfig) return;
    const bare = signatureId.includes(':') ? signatureId.split(':')[1] : signatureId;
    const nextList = Array.from(new Set([...pipelineConfig.disabledSids, bare]));
    await handleUpdateConfig({ disabledSids: nextList });
  };

  const engineTotals = useMemo(() => {
    const totals: Record<EngineType, number> = { zeek: 0, suricata: 0, snort: 0 };
    for (const ds of datasets) {
      totals.zeek += ds.engines.zeek;
      totals.suricata += ds.engines.suricata;
      totals.snort += ds.engines.snort;
    }
    return totals;
  }, [datasets]);

  const activeDatasetLabel = useMemo(() => {
    if (selectedDatasetId === 'all') return 'All Captures';
    return datasets.find((d) => d.id === selectedDatasetId)?.name ?? 'Capture';
  }, [datasets, selectedDatasetId]);

  const hasActiveFilters = Boolean(
    appliedQuery.trim() ||
      engineFilter !== 'all' ||
      severityFilter !== 'all' ||
      logTypeFilter !== 'all' ||
      protocolFilter !== 'all' ||
      alertsOnly,
  );

  const handleResetFilters = () => {
    setQueryInput('');
    setAppliedQuery('');
    setEngineFilter('all');
    setSeverityFilter('all');
    setLogTypeFilter('all');
    setProtocolFilter('all');
    setAlertsOnly(false);
    setPage(1);
  };

  const handlePivotQuery = (query: string) => {
    setQueryInput(query);
    setAppliedQuery(query);
    setPage(1);
    setActiveView('explorer');
  };

  const handleOpenCorrelation = (communityId: string) => {
    setFocusedCommunityId(communityId);
    setActiveView('correlations');
  };

  const handleSortChange = (field: string) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
    setPage(1);
  };

  const handleExport = (format: 'csv' | 'ndjson') => {
    const params = new URLSearchParams();
    params.set('format', format);
    if (selectedDatasetId !== 'all') params.set('datasetId', selectedDatasetId);
    if (engineFilter !== 'all') params.set('engine', engineFilter);
    if (severityFilter !== 'all') params.set('severity', severityFilter);
    if (appliedQuery.trim()) params.set('q', appliedQuery.trim());
    if (alertsOnly) params.set('alertsOnly', 'true');
    window.location.assign(`/api/events/export?${params.toString()}`);
  };

  const showFilterToolbar =
    activeView !== 'ingest' && activeView !== 'connectors' && activeView !== 'capture';

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100">
      <Sidebar
        activeView={activeView}
        onSelectView={(v) => {
          setActiveView(v);
          if (v !== 'correlations') setFocusedCommunityId(null);
        }}
        datasets={datasets}
        selectedDatasetId={selectedDatasetId}
        onSelectDataset={(id) => {
          setSelectedDatasetId(id);
          setPage(1);
        }}
        engineTotals={engineTotals}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeView={activeView}
          datasetLabel={activeDatasetLabel}
          theme={theme}
          onToggleTheme={() => {
            const nextDark = theme !== 'dark';
            setTheme(nextDark ? 'dark' : 'light');
            handleUpdateConfig({ darkMode: nextDark });
          }}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onExport={handleExport}
          onGoIngest={() => setActiveView('ingest')}
        />

        {showFilterToolbar && (
          <FilterToolbar
            queryInput={queryInput}
            onQueryInputChange={setQueryInput}
            onApplyQuery={() => {
              setAppliedQuery(queryInput);
              setPage(1);
            }}
            engineFilter={engineFilter}
            onEngineFilterChange={(val) => {
              setEngineFilter(val);
              setPage(1);
            }}
            severityFilter={severityFilter}
            onSeverityFilterChange={(val) => {
              setSeverityFilter(val);
              setPage(1);
            }}
            alertsOnly={alertsOnly}
            onAlertsOnlyChange={(val) => {
              setAlertsOnly(val);
              setPage(1);
            }}
            onResetFilters={handleResetFilters}
            hasActiveFilters={hasActiveFilters}
          />
        )}

        <main className="flex-1 min-w-0">
          {activeView === 'overview' && (
            <OverviewView
              analytics={analytics}
              loading={loading}
              onPivotQuery={handlePivotQuery}
              onOpenCorrelation={handleOpenCorrelation}
              onSelectEvent={setSelectedEvent}
            />
          )}

          {activeView === 'explorer' && (
            <LogExplorerView
              data={eventsData}
              loading={loading}
              logTypeFilter={logTypeFilter}
              onLogTypeFilterChange={(val) => {
                setLogTypeFilter(val);
                setPage(1);
              }}
              protocolFilter={protocolFilter}
              onProtocolFilterChange={(val) => {
                setProtocolFilter(val);
                setPage(1);
              }}
              sortField={sortField}
              sortDir={sortDir}
              onSortChange={handleSortChange}
              page={page}
              onPageChange={setPage}
              onSelectEvent={setSelectedEvent}
              selectedEventId={selectedEvent?.id ?? null}
            />
          )}

          {activeView === 'geomap' && (
            <GeoMapView
              geoMap={analytics?.geoMap ?? null}
              onPivotQuery={handlePivotQuery}
            />
          )}

          {activeView === 'correlations' && (
            <CorrelationView
              correlations={analytics?.correlations ?? []}
              focusedCommunityId={focusedCommunityId}
              onSelectEvent={setSelectedEvent}
              onPivotQuery={handlePivotQuery}
            />
          )}

          {activeView === 'topology' && (
            <TopologyView
              nodes={analytics?.topology.nodes ?? []}
              edges={analytics?.topology.edges ?? []}
              onPivotQuery={handlePivotQuery}
            />
          )}

          {activeView === 'signatures' && (
            <SignaturesView
              signatures={analytics?.topSignatures ?? []}
              onPivotQuery={handlePivotQuery}
              onOpenCorrelation={handleOpenCorrelation}
              onDisableSuricataSid={handleDisableSuricataSid}
            />
          )}

          {activeView === 'capture' && pipelineConfig && (
            <LiveCaptureView
              config={pipelineConfig}
              watcher={watcherStatus}
              onUpdateConfig={handleUpdateConfig}
              onCapturedData={async () => {
                await fetchConnectors();
                await fetchDatasets();
                await fetchWorkspaceData();
              }}
              onSelectEvent={setSelectedEvent}
              onExploreDataset={(id) => {
                setSelectedDatasetId(id);
                setPage(1);
                setActiveView('explorer');
              }}
            />
          )}

          {activeView === 'connectors' && pipelineConfig && (
            <ToolConnectorsView
              config={pipelineConfig}
              watcher={watcherStatus}
              onUpdateConfig={handleUpdateConfig}
              onResetConfig={handleResetConfig}
              onRefresh={async () => {
                await fetchConnectors();
                await fetchDatasets();
                await fetchWorkspaceData();
              }}
            />
          )}

          {activeView === 'ingest' && (
            <IngestView
              datasets={datasets}
              availableScenarios={availableScenarios}
              onIngested={async () => {
                await fetchDatasets();
                await fetchWorkspaceData();
              }}
              onSelectDatasetAndExplore={(id) => {
                setSelectedDatasetId(id);
                setPage(1);
                setActiveView('explorer');
              }}
            />
          )}
        </main>
      </div>

      <EventDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onPivotQuery={handlePivotQuery}
        onSelectEvent={setSelectedEvent}
      />
    </div>
  );
}
