import { useEffect, useState } from 'react';
import App from '../App';
import { ApiError, checkWorkspaceAccess, SESSION_EXPIRED_EVENT, setWorkspaceKey } from '../transport';

export default function WorkspaceAccess() {
  const [state, setState] = useState<'checking' | 'locked' | 'unavailable' | 'ready'>('checking');
  const [protectedWorkspace, setProtectedWorkspace] = useState(false);
  const [key, setKey] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    function lock() {
      setWorkspaceKey('');
      setKey('');
      setState('locked');
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, lock);
    void checkWorkspaceAccess(controller.signal).then(session => {
      if (controller.signal.aborted) return;
      setProtectedWorkspace(session.authenticated);
      setState('ready');
    }).catch(error => {
      if (controller.signal.aborted) return;
      setState(error instanceof ApiError && error.status === 401 ? 'locked' : 'unavailable');
    });
    return () => {
      controller.abort();
      window.removeEventListener(SESSION_EXPIRED_EVENT, lock);
    };
  }, [attempt]);

  async function unlock() {
    const candidate = key.trim();
    if (!candidate || submitting) return;
    setSubmitting(true);
    setError('');
    try {
      const session = await checkWorkspaceAccess(undefined, candidate);
      setWorkspaceKey(session.authenticated ? candidate : '');
      setProtectedWorkspace(session.authenticated);
      setKey('');
      setState('ready');
    } catch (error) {
      setError(error instanceof ApiError && error.status === 401 ? 'This access key is invalid.' : 'The workspace server is unavailable. Try again.');
    } finally {
      setSubmitting(false);
    }
  }

  if (state === 'ready') {
    return <App onLockWorkspace={protectedWorkspace ? () => {
      setWorkspaceKey('');
      setState('locked');
    } : undefined} />;
  }

  return (
    <main className="workspace-access">
      <section className="audit-card workspace-access__card" aria-labelledby="workspace-title">
        <div className="header-brand"><span className="header-logo" aria-hidden="true">MG</span>ManifestGuard</div>
        <h1 id="workspace-title">{state === 'locked' ? 'Unlock your workspace' : 'Connect to your workspace'}</h1>
        {state === 'checking' && <p role="status">Checking access…</p>}
        {state === 'unavailable' && (
          <>
            <p role="alert">The workspace server is unavailable.</p>
            <button type="button" className="btn-primary" onClick={() => {
              setState('checking');
              setAttempt(value => value + 1);
            }}>Retry</button>
          </>
        )}
        {state === 'locked' && (
          <form onSubmit={event => { event.preventDefault(); void unlock(); }}>
            <label htmlFor="workspace-key">Workspace access key</label>
            <input
              id="workspace-key"
              type="password"
              className="ai-input"
              autoComplete="off"
              maxLength={256}
              value={key}
              disabled={submitting}
              onChange={event => setKey(event.target.value)}
            />
            {error && <p className="audit-error" role="alert">{error}</p>}
            <button className="btn-primary" type="submit" disabled={submitting || !key.trim()}>
              {submitting ? 'Checking…' : 'Unlock workspace'}
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
