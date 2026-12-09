import { useEffect, useRef, useState } from 'react';
import { fetchExtension, fetchScan, listScans, waitForInstalledScan } from './api';
import type { ExtensionFinding, ScanRecord } from './types';

import Header from './components/Header';
import HeroSearch from './components/HeroSearch';
import ScanSummary from './components/ScanSummary';
import InventoryTable from './components/InventoryTable';
import ExtensionDetail from './components/ExtensionDetail';
import ReportExport from './components/ReportExport';
import EmptyState from './components/EmptyState';
import LoadingSkeleton from './components/LoadingSkeleton';
import AISettings, { getAIConfig } from './components/AISettings';
import CollusionGraph from './components/CollusionGraph';
import WatchlistPanel from './components/WatchlistPanel';

type Filters = {
  verdict: string;
  storeStatus: string;
  query: string;
};

function App({ onLockWorkspace }: { onLockWorkspace?: () => void }) {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [extensions, setExtensions] = useState<ExtensionFinding[]>([]);
  const [selectedExtension, setSelectedExtension] = useState<ExtensionFinding | null>(null);
  const [filters, setFilters] = useState<Filters>({ verdict: 'all', storeStatus: 'all', query: '' });
  const [enableAi, setEnableAi] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showAiSettings, setShowAiSettings] = useState(false);
  const [view, setView] = useState<'inventory' | 'graph' | 'watchlist'>('inventory');
  const [resumedScanStatus, setResumedScanStatus] = useState('');
  const detailRequest = useRef(0);
  const pendingAiOptIn = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    const installedScan = new URLSearchParams(window.location.hash.slice(1)).get('scan');
    const legacyScan = new URLSearchParams(window.location.search).get('scan');
    if (installedScan && /^[a-f0-9]{32}$/.test(installedScan)) {
      setResumedScanStatus('Waiting for the installed extension scan…');
      void waitForInstalledScan(installedScan, setResumedScanStatus, controller.signal)
        .then(() => {
          if (!controller.signal.aborted) return refreshScans(installedScan);
        })
        .catch(error => {
          if (!controller.signal.aborted) setError(error instanceof Error ? error.message : 'Could not resume the scan.');
        })
        .finally(() => {
          if (!controller.signal.aborted) setResumedScanStatus('');
        });
    } else {
      void refreshScans(legacyScan && /^[a-f0-9]{12,32}$/.test(legacyScan) ? legacyScan : undefined);
    }
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function refreshScans(preferredScanId?: string) {
    try {
      setError(null);
      const nextScans = await listScans();
      setScans(nextScans);

      const candidate = preferredScanId ?? activeScan?.scanId ?? nextScans[0]?.scanId;
      if (candidate) {
        await openScan(candidate);
      } else {
        setActiveScan(null);
        setExtensions([]);
        setSelectedExtension(null);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Failed to load scans.');
    }
  }

  async function openScan(scanId: string) {
    const requestId = ++detailRequest.current;
    try {
      setLoading(true);
      setError(null);
      setSelectedExtension(null);
      const detail = await fetchScan(scanId);
      if (requestId !== detailRequest.current) return;
      const url = new URL(window.location.href);
      url.searchParams.delete('scan');
      url.hash = detail.source === 'browser_inventory' ? `scan=${scanId}` : '';
      if (detail.source === 'online_scan' || detail.source === 'local_scan') {
        url.searchParams.set('scan', scanId);
      }
      window.history.replaceState(null, '', url);
      setActiveScan(detail);
      const nextExtensions = detail.extensions ?? [];
      setExtensions(nextExtensions);

      const preferredExtensionId = selectedExtension?.id;
      const fallback = nextExtensions.find(e => e.id === preferredExtensionId) ?? nextExtensions[0];
      if (fallback) {
        const fullDetail = await fetchExtension(scanId, fallback.id);
        if (requestId === detailRequest.current) setSelectedExtension(fullDetail);
      } else {
        setSelectedExtension(null);
      }
    } catch (caught) {
      if (requestId === detailRequest.current) setError(caught instanceof Error ? caught.message : 'Failed to open scan.');
    } finally {
      if (requestId === detailRequest.current) setLoading(false);
    }
  }

  async function handleSelectExtension(extensionId: string) {
    if (!activeScan || loading) return;
    const requestId = ++detailRequest.current;
    try {
      const detail = await fetchExtension(activeScan.scanId, extensionId);
      if (requestId === detailRequest.current) setSelectedExtension(detail);
    } catch (caught) {
      if (requestId === detailRequest.current) setError(caught instanceof Error ? caught.message : 'Failed to load extension details.');
    }
  }

  async function handleScanComplete(scanId: string) {
    setView('inventory');
    setFilters({ verdict: 'all', storeStatus: 'all', query: '' });
    await refreshScans(scanId);
  }

  return (
    <div className="app-shell">
      <Header
        scans={activeScan?.source === 'browser_inventory' ? [activeScan, ...scans] : scans}
        activeScanId={activeScan?.scanId ?? null}
        onSelectScan={id => void openScan(id)}
        onRefresh={() => void refreshScans()}
        loading={loading}
        onOpenAiSettings={() => setShowAiSettings(true)}
        onLockWorkspace={onLockWorkspace}
      />

      {error && <div className="error-banner audit-page-error" role="alert">{error}</div>}

      <HeroSearch
        enableAi={enableAi}
        onEnableAiChange={v => {
          if (v && !getAIConfig()) {
            pendingAiOptIn.current = true;
            setShowAiSettings(true);
            return;
          }
          setEnableAi(v);
        }}
        onScanComplete={id => void handleScanComplete(id)}
        resumedScanStatus={resumedScanStatus}
      />

      {loading && !activeScan && <LoadingSkeleton variant="summary" />}

      {activeScan && (
        <ScanSummary scan={activeScan} extensions={extensions} />
      )}

      <nav className="view-tabs" aria-label="Dashboard views">
        <button
          className={`view-tab ${view === 'inventory' ? 'active' : ''}`}
          aria-pressed={view === 'inventory'}
          onClick={() => setView('inventory')}
        >
          Inventory
        </button>
        {activeScan && (
          <button
            className={`view-tab ${view === 'graph' ? 'active' : ''}`}
            aria-pressed={view === 'graph'}
            onClick={() => setView('graph')}
          >
            Collusion Graph
          </button>
        )}
        <button
          className={`view-tab ${view === 'watchlist' ? 'active' : ''}`}
          aria-pressed={view === 'watchlist'}
          onClick={() => setView('watchlist')}
        >
          Watchlist
        </button>
      </nav>

      {activeScan && view === 'inventory' && (
        <div className="main-content">
          <InventoryTable
            extensions={extensions}
            filters={filters}
            onFilterChange={setFilters}
            onSelectExtension={id => void handleSelectExtension(id)}
            selectedExtensionId={selectedExtension?.id ?? null}
          />

          {selectedExtension ? (
            <ExtensionDetail
              extension={selectedExtension}
              scanId={activeScan.scanId}
              aiRequested={activeScan.options.enableAi}
              onClose={() => { detailRequest.current++; setSelectedExtension(null); }}
            />
          ) : (
            <EmptyState
              title="Select an extension"
              description="Pick an extension from the inventory to inspect its security evidence."
            />
          )}
        </div>
      )}

      {activeScan && view === 'graph' && (
        <div className="panel-card">
          <CollusionGraph
            extensions={extensions}
            onSelectExtension={id => {
              setView('inventory');
              void handleSelectExtension(id);
            }}
          />
        </div>
      )}

      {view === 'watchlist' && (
        <div className="panel-card">
          <WatchlistPanel />
        </div>
      )}

      {activeScan && view === 'inventory' && (
        <ReportExport scanId={activeScan.scanId} />
      )}

      {!activeScan && view !== 'watchlist' && !loading && !resumedScanStatus && !error && scans.length === 0 && (
        <p className="inventory-empty-note" role="status">Run a scan to populate the inventory.</p>
      )}

      <AISettings isOpen={showAiSettings} onClose={() => {
        setShowAiSettings(false);
        if (pendingAiOptIn.current) setEnableAi(Boolean(getAIConfig()));
        pendingAiOptIn.current = false;
      }} />
    </div>
  );
}

export default App;
