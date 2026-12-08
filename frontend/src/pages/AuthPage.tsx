import { useState } from 'react';
import { Loader2, Lock, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

interface AuthTokenResponse {
  token: string;
  mfa_required: boolean;
  recovery_codes?: string[];
}

export function AuthPage() {
  const { setSessionToken } = useAuth();
  const { pushToast } = useToast();

  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // MFA challenge state after password verification when mfa_required=true or TOTP setup is requested
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  async function handleCredentialSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const path = mode === 'login' ? '/api/v1/auth/login' : '/api/v1/auth/register';
      const body =
        mode === 'login'
          ? { email: email.trim(), password }
          : {
              email: email.trim(),
              password,
              organization_name: orgName.trim(),
              organization_slug: orgSlug.trim().toLowerCase(),
            };

      const res = await apiRequest<AuthTokenResponse>(path, { method: 'POST', body, token: null });
      if (res.mfa_required) {
        setPendingToken(res.token);
        pushToast({
          variant: 'info',
          title: 'MFA verification required',
          message: 'Enter your 6-digit authenticator code or setup TOTP to complete login.',
        });
      } else {
        setSessionToken(res.token);
        pushToast({
          variant: 'success',
          title: mode === 'login' ? 'Signed in to KawalOps' : 'Workspace initialized',
          message: 'Active RLS tenant session established.',
        });
      }
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'Authentication rejected',
        message: err instanceof Error ? err.message : 'Invalid credentials or workspace parameters',
      });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSetupTotp() {
    if (!pendingToken) return;
    setSubmitting(true);
    try {
      const res = await apiRequest<{ totp_secret: string }>('/api/v1/auth/mfa/setup', {
        method: 'POST',
        body: {},
        token: pendingToken,
      });
      setTotpSecret(res.totp_secret);
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'MFA setup unavailable',
        message: err instanceof Error ? err.message : 'Unable to start TOTP enrollment',
      });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyMfa(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingToken) return;
    setSubmitting(true);
    try {
      const res = await apiRequest<AuthTokenResponse>('/api/v1/auth/mfa/verify', {
        method: 'POST',
        body: { code: mfaCode.trim() },
        token: pendingToken,
      });
      if (res.recovery_codes && res.recovery_codes.length > 0) {
        setRecoveryCodes(res.recovery_codes);
      } else {
        setSessionToken(res.token);
      }
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'MFA verification failed',
        message: err instanceof Error ? err.message : 'Invalid TOTP or recovery code',
      });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4 py-12 text-ink">
      <div className="w-full max-w-md rounded-lg border border-line bg-surface p-6 shadow-2xl">
        <div className="flex items-center gap-3 border-b border-line pb-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-signal/40 bg-signal/10 text-signal">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-ink">KawalOps Security Plane</h1>
            <p className="text-xs text-muted">
              Multi-tenant posture monitoring & incident response
            </p>
          </div>
        </div>

        {recoveryCodes ? (
          <div className="mt-5 space-y-4 text-xs">
            <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 text-amber-300">
              Store these one-time recovery codes offline before entering the dashboard.
            </div>
            <div className="grid grid-cols-2 gap-2 rounded border border-line bg-elevated p-3 font-mono text-[11px] text-ink">
              {recoveryCodes.map((c) => (
                <div key={c}>{c}</div>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                setSessionToken(pendingToken);
                setPendingToken(null);
              }}
              className="w-full rounded-md bg-signal py-2 text-xs font-semibold text-slate-950 hover:opacity-90"
            >
              Continue to Control Plane
            </button>
          </div>
        ) : pendingToken ? (
          <form onSubmit={(e) => void handleVerifyMfa(e)} className="mt-5 space-y-4 text-xs">
            <div className="flex items-center gap-2 text-ink">
              <Lock className="h-4 w-4 text-signal" />
              <span className="font-semibold">Step 2 — Authenticator Verification</span>
            </div>

            {totpSecret ? (
              <div className="rounded border border-line bg-elevated p-3 font-mono text-[11px] text-ink">
                <p className="font-sans text-muted">TOTP Secret (add to your authenticator app):</p>
                <p className="mt-1 select-all break-all text-signal">{totpSecret}</p>
              </div>
            ) : (
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleSetupTotp()}
                className="text-left font-medium text-signal hover:underline"
              >
                First time signing in? Generate a TOTP enrollment secret
              </button>
            )}

            <div>
              <label htmlFor="mfa-code" className="block font-medium text-ink">
                6-digit TOTP or recovery code
              </label>
              <input
                id="mfa-code"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456"
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-sm text-ink focus:border-signal focus:outline-none"
              />
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setPendingToken(null);
                  setTotpSecret(null);
                  setMfaCode('');
                }}
                className="rounded-md border border-line bg-elevated px-3 py-2 text-xs font-medium text-muted hover:text-ink"
              >
                Back
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-md bg-signal px-3 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Verify & Enter
              </button>
            </div>
          </form>
        ) : (
          <>
            <div className="mt-4 grid grid-cols-2 rounded-md border border-line bg-elevated p-1 text-xs">
              <button
                type="button"
                onClick={() => setMode('login')}
                className={`rounded py-1.5 font-semibold transition-colors ${
                  mode === 'login' ? 'bg-surface text-ink shadow-sm' : 'text-muted hover:text-ink'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => setMode('register')}
                className={`rounded py-1.5 font-semibold transition-colors ${
                  mode === 'register' ? 'bg-surface text-ink shadow-sm' : 'text-muted hover:text-ink'
                }`}
              >
                Register Workspace
              </button>
            </div>

            <form onSubmit={(e) => void handleCredentialSubmit(e)} className="mt-5 space-y-3.5 text-xs">
              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="org-name" className="block font-medium text-ink">
                      Organization Name
                    </label>
                    <input
                      id="org-name"
                      required
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                      placeholder="PT Nusantara Digital"
                      className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
                    />
                  </div>
                  <div>
                    <label htmlFor="org-slug" className="block font-medium text-ink">
                      Workspace Slug
                    </label>
                    <input
                      id="org-slug"
                      required
                      value={orgSlug}
                      onChange={(e) => setOrgSlug(e.target.value)}
                      placeholder="nusantara-sec"
                      className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-ink focus:border-signal focus:outline-none"
                    />
                  </div>
                </>
              )}

              <div>
                <label htmlFor="auth-email" className="block font-medium text-ink">
                  Work Email
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="secops@company.id"
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="auth-password" className="block font-medium text-ink">
                  Password (min. 12 characters)
                </label>
                <input
                  id="auth-password"
                  type="password"
                  required
                  minLength={12}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-signal px-3.5 py-2.5 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {mode === 'login' ? 'Sign In' : 'Create Tenant & Continue'}
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
