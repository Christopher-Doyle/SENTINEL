import { KeyRound, ShieldCheck } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { ApiError } from '../api/client';
import { useAuth } from '../lib/auth';

/** A static waveform drawn once: the product's "signal trace" motif, not data. */
function TraceArt() {
  const points: string[] = [];
  for (let i = 0; i <= 120; i++) {
    const x = (i / 120) * 600;
    const base = 70 + Math.sin(i / 6) * 6 + Math.sin(i / 2.3) * 3;
    const spike = i === 78 ? -48 : i === 79 ? 30 : i === 92 ? -22 : 0;
    points.push(`${x.toFixed(1)},${(base + spike).toFixed(1)}`);
  }
  return (
    <svg className="login-trace" viewBox="0 0 600 120" preserveAspectRatio="none" aria-hidden>
      <polyline points={points.join(' ')} fill="none" stroke="currentColor" strokeWidth="1.5" />
      <circle cx={390} cy={22} r="4" fill="var(--sev-high)" />
    </svg>
  );
}

export function LoginPage() {
  const { login, notice } = useAuth();
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) {
      setError('Enter the access token.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await login(token.trim());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign in failed.');
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <div className="ambient" aria-hidden />
      <div className="login-aside fluted">
        <div className="row" style={{ gap: 10 }}>
          <img src="/favicon.svg" width={28} height={28} alt="" />
          <span className="brand-name">SENTINEL</span>
        </div>
        <div>
          <h1>Every alert shows its working.</h1>
          <p>
            SENTINEL turns authentication and host telemetry into explainable detections and trackable incidents. It
            runs entirely on this machine and ships with a seeded, clearly labelled synthetic scenario for practice.
          </p>
        </div>
        <TraceArt />
      </div>
      <main className="login-main">
        <div className="stack-s">
          <ShieldCheck size={28} color="var(--accent-strong)" aria-hidden />
          <h2 style={{ fontSize: 'var(--fs-lg)' }}>Sign in to the workstation</h2>
          <p className="muted">
            Use the owner access token. It is printed in the server console at start-up, or set as{' '}
            <code>SENTINEL_ACCESS_TOKEN</code> in your <code>.env</code> file.
          </p>
        </div>
        {notice && (
          <div className="banner" data-tone="warn" role="status">
            <div className="banner-body">{notice}</div>
          </div>
        )}
        <form className="stack" onSubmit={submit} noValidate>
          <div className="field">
            <label className="label" htmlFor="token">
              Access token
            </label>
            <input
              id="token"
              className="input"
              type="password"
              autoComplete="current-password"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? 'token-error' : 'token-help'}
              maxLength={512}
              autoFocus
            />
            {error ? (
              <span className="field-error" id="token-error" role="alert">
                {error}
              </span>
            ) : (
              <span className="help" id="token-help">
                Five failed attempts per minute are allowed before sign-in is paused.
              </span>
            )}
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy} style={{ height: 38 }}>
            <KeyRound size={16} aria-hidden />
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        <p className="faint" style={{ fontSize: 'var(--fs-xs)' }}>
          Defensive lab software. Analyse only telemetry you are authorised to process.
        </p>
      </main>
    </div>
  );
}
