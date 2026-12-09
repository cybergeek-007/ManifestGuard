import { useEffect, useState } from 'react';
import {
  listWatchlist,
  addToWatchlist,
  removeFromWatchlist,
  checkWatchedExtension,
  parseExtensionInput,
} from '../api';
import type { WatchEntry } from '../types';
import VerdictBadge from './VerdictBadge';

/**
 * Continuous-monitoring panel. Lets the user watch specific extensions and
 * re-check them for behavioral drift (new permissions, new domains,
 * obfuscation, verdict escalation) — the real-world attack vector behind
 * incidents like the "Great Suspender" takeover.
 */
export default function WatchlistPanel() {
  const [entries, setEntries] = useState<WatchEntry[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [loaded, setLoaded] = useState(false);

  async function refresh() {
    try {
      setEntries(await listWatchlist());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load watchlist.');
    } finally {
      setLoaded(true);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    const id = parseExtensionInput(input);
    if (!id) {
      setError('Enter a valid extension ID or Chrome Web Store URL.');
      return;
    }
    setBusy('add');
    setError(null);
    setNotice('');
    try {
      const result = await addToWatchlist(id);
      if (result.status === 'already_watching') setNotice('This extension is already on the watchlist.');
      setInput('');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add extension.');
    } finally {
      setBusy(null);
    }
  }

  async function handleCheck(id: string) {
    setBusy(`check:${id}`);
    setError(null);
    setNotice('');
    try {
      const result = await checkWatchedExtension(id);
      if (result.status === 'source_unavailable') setNotice('Source unavailable. Kept the previous source baseline.');
      else if (result.status === 'superseded') setNotice('Showing the result of a more recent check.');
      else setNotice(result.newAlerts.length ? 'New findings added to the watchlist.' : 'Check complete. No new findings.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Re-check failed.');
    } finally {
      setBusy(null);
    }
  }

  async function handleRemove(id: string) {
    setBusy(`remove:${id}`);
    setError(null);
    setNotice('');
    try {
      await removeFromWatchlist(id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove the extension.');
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="watchlist-panel" aria-label="Extension watchlist">
      <div className="watchlist__header">
        <div>
          <h2 className="watchlist__title">Watchlist</h2>
          <p className="watchlist__subtitle">
            Re-check a store extension to compare its version, permissions, and code findings.
          </p>
        </div>
      </div>

      <form className="watchlist__add" onSubmit={handleAdd}>
        <input
          className="watchlist__input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Extension ID or Chrome Web Store URL"
          aria-label="Extension ID or Chrome Web Store URL"
          spellCheck={false}
          disabled={busy !== null}
        />
        <button className="btn-primary" type="submit" disabled={busy !== null || !input.trim()}>
          {busy === 'add' ? 'Adding…' : 'Watch'}
        </button>
      </form>

      {error && <div className="error-banner" role="alert">{error}</div>}
      {notice && <p className="watchlist__notice" role="status">{notice}</p>}

      {!loaded && <p className="watchlist__empty" role="status">Loading watchlist…</p>}
      {loaded && entries.length === 0 && !error && (
        <p className="watchlist__empty">No extensions are being monitored yet.</p>
      )}

      <ul className="watchlist__list">
        {entries.map((entry) => (
          <li key={entry.extensionId} className="watchlist__item">
            <div className="watchlist__item-top">
              <div>
                <div className="watchlist__name">{entry.name}</div>
                <div className="watchlist__meta">
                  <VerdictBadge verdict={entry.lastVerdict ?? 'unknown'} size="sm" />
                  {entry.lastVersion && entry.lastVersion !== 'unknown' && <span>v{entry.lastVersion}</span>}
                  {entry.lastChecked && (
                    <time dateTime={entry.lastChecked}>Checked {new Date(entry.lastChecked).toLocaleDateString()}</time>
                  )}
                  {entry.lastCheckStatus === 'source_unavailable' && <span>Source unavailable on last check</span>}
                </div>
              </div>
              <div className="watchlist__actions">
                <button
                  className="btn-ghost"
                  onClick={() => void handleCheck(entry.extensionId)}
                  disabled={busy !== null}
                >
                  {busy === `check:${entry.extensionId}` ? 'Checking…' : 'Re-check'}
                </button>
                <button
                  className="btn-ghost"
                  onClick={() => void handleRemove(entry.extensionId)}
                  disabled={busy !== null}
                  aria-label={`Stop watching ${entry.name}`}
                >
                  {busy === `remove:${entry.extensionId}` ? 'Removing…' : 'Remove'}
                </button>
              </div>
            </div>
            {entry.alerts.length > 0 && (
              <ul className="watchlist__alerts">
                {entry.alerts.slice(0, 4).map(alert => (
                  <li key={`${alert.at}:${alert.type}`} className={`watchlist__alert watchlist__alert--${alert.severity}`}>
                    <span>{alert.message}</span>
                    <time className="watchlist__alert-time" dateTime={alert.at}>{new Date(alert.at).toLocaleDateString()}</time>
                  </li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
