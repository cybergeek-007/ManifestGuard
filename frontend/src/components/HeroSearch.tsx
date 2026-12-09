import { useRef, useState } from 'react';
import { parseExtensionInput, scanSingleExtension, startInstalledScan, waitForInstalledScan } from '../api';
import { companionReady, readInstalledExtensions } from '../companion';

interface HeroSearchProps {
  enableAi: boolean;
  onEnableAiChange: (enabled: boolean) => void;
  onScanComplete: (scanId: string) => void;
  resumedScanStatus: string;
}

const QUICK_CHIPS = [
  { label: 'uBlock Origin', id: 'cjpalhdlnbpafiamejdnhcphjbkeiagm' },
  { label: 'Bitwarden', id: 'nngceckbapebfimnlniiiahkandclblb' },
  { label: 'Grammarly', id: 'kbfnbcaeplbcioakkpcpgfkobkghlhen' },
];

export default function HeroSearch({
  enableAi, onEnableAiChange, onScanComplete, resumedScanStatus,
}: HeroSearchProps) {
  const [input, setInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [installedStatus, setInstalledStatus] = useState('');
  const [storeError, setStoreError] = useState('');
  const [installedError, setInstalledError] = useState('');
  const [companion, setCompanion] = useState<'checking' | 'ready' | 'missing'>('checking');
  const consent = useRef<HTMLDialogElement>(null);
  const busy = scanning || Boolean(installedStatus || resumedScanStatus);

  async function handleScan(raw: string) {
    const extensionId = parseExtensionInput(raw);
    if (!extensionId) {
      setStoreError('Enter a Chrome Web Store link or a 32-character extension ID.');
      return;
    }
    setStoreError('');
    setScanning(true);
    try {
      const { scanId } = await scanSingleExtension(extensionId, enableAi);
      onScanComplete(scanId);
    } catch (error) {
      setStoreError(error instanceof Error ? error.message : 'The scan failed. Try again.');
    } finally {
      setScanning(false);
    }
  }

  async function checkCompanion() {
    setCompanion('checking');
    setCompanion(await companionReady() ? 'ready' : 'missing');
  }

  function showInstalledScan() {
    setInstalledError('');
    consent.current?.showModal();
    void checkCompanion();
  }

  async function scanInstalled() {
    consent.current?.close();
    setInstalledStatus('Reading browser inventory…');
    try {
      const extensions = await readInstalledExtensions();
      const { scanId } = await startInstalledScan(extensions, enableAi);
      const url = new URL(window.location.href);
      url.searchParams.delete('scan');
      url.hash = `scan=${scanId}`;
      window.history.replaceState(null, '', url);
      setInstalledStatus(`Analyzing ${extensions.length} extension${extensions.length === 1 ? '' : 's'}…`);
      await waitForInstalledScan(scanId, setInstalledStatus);
      onScanComplete(scanId);
    } catch (error) {
      setInstalledError(error instanceof Error ? error.message : 'The installed scan failed. Try again.');
    } finally {
      setInstalledStatus('');
    }
  }

  const progress = installedStatus || resumedScanStatus;

  return (
    <section className="hero audit-hero" aria-labelledby="audit-title">
      <div className="audit-heading">
        <h1 id="audit-title">Audit Chrome extensions</h1>
        <p>Inspect requested access, source-code findings, and threat intelligence in one report.</p>
      </div>
      <div className="audit-entrypoints">
        <div className="audit-card audit-store" aria-labelledby="audit-store-title">
          <h2 id="audit-store-title">Scan a store listing</h2>
          <label htmlFor="hero-search-input">Chrome Web Store link or extension ID</label>
          <form className="audit-search" onSubmit={event => { event.preventDefault(); void handleScan(input); }}>
            <input
              className="hero-input"
              id="hero-search-input"
              value={input}
              onChange={event => { setInput(event.target.value); setStoreError(''); }}
              placeholder="Paste link or ID"
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
            <button className="hero-btn" type="submit" disabled={busy || !input.trim()}>
              {scanning ? 'Scanning…' : 'Analyze'}
            </button>
          </form>
          {storeError && <p className="audit-error" role="alert">{storeError}</p>}
          <div className="audit-examples" aria-label="Example extensions">
            <span>Try</span>
            {QUICK_CHIPS.map(chip => (
              <button
                key={chip.id}
                className="chip"
                type="button"
                onClick={() => { setInput(chip.id); void handleScan(chip.id); }}
                disabled={busy}
              >
                {chip.label}
              </button>
            ))}
          </div>
        </div>

        <div className="audit-card audit-browser" aria-labelledby="audit-browser-title">
          <h2 id="audit-browser-title">Audit this browser</h2>
          <p>Use the Chrome companion to scan extensions in this browser profile, including disabled extensions.</p>
          <button className="hero-local-btn" id="hero-local-scan-btn" type="button" onClick={showInstalledScan} disabled={busy}>
            Scan installed extensions
          </button>
          {progress && <p className="audit-progress" role="status"><span className="spinner" aria-hidden="true" />{progress}</p>}
          {installedError && <p className="audit-error" role="alert">{installedError}</p>}
        </div>
      </div>

      <label className="hero-toggle audit-ai">
        <input type="checkbox" checked={enableAi} onChange={event => onEnableAiChange(event.target.checked)} disabled={busy} />
        Add AI explanations
        <span>Sends scan findings to your AI provider for explanation.</span>
      </label>

      <dialog className="permission-modal audit-dialog" ref={consent} aria-labelledby="companion-title">
        <h2 id="companion-title">Scan this Chrome profile</h2>
        {companion === 'checking' && <p role="status">Checking for ManifestGuard Companion…</p>}
        {companion === 'ready' && (
          <>
            <p>Chrome shares extension names, IDs, versions, and permissions with the scan server. The server samples available Chrome Web Store packages.</p>
            <p>The companion uses Chrome’s extension management permission. Hosted reports require workspace access.</p>
          </>
        )}
        {companion === 'missing' && (
          <>
            <p>Install or reload the latest ManifestGuard Companion, then open this dashboard in the same Chrome profile.</p>
            <ol>
              <li><a href="https://github.com/cybergeek-007/ManifestGuard/archive/refs/heads/main.zip">Download the source ZIP</a> and extract it.</li>
              <li>Open <code>chrome://extensions</code> and turn on Developer mode.</li>
              <li>Choose <strong>Load unpacked</strong>. Inside the extracted project, select the <code>extension</code> subfolder that contains <code>manifest.json</code>.</li>
            </ol>
          </>
        )}
        <div className="permission-actions">
          <button className="permission-cancel" type="button" onClick={() => consent.current?.close()}>Cancel</button>
          {companion === 'ready' && (
            <button className="permission-allow" type="button" onClick={() => void scanInstalled()}>Share inventory and scan</button>
          )}
          {companion === 'missing' && (
            <button className="permission-allow" type="button" onClick={() => void checkCompanion()}>Check again</button>
          )}
        </div>
      </dialog>
    </section>
  );
}
