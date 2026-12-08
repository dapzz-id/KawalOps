import { useMemo, useState } from 'react';
import { Check, Copy, Loader2, Lock, QrCode, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { buildQrSvgPath, buildTotpOtpAuthUri, encodeQrMatrix } from '../lib/qr';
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
  const [copiedSecret, setCopiedSecret] = useState(false);

  const otpauthUri = useMemo(() => {
    if (!totpSecret) return null;
    return buildTotpOtpAuthUri({
      email,
      secret: totpSecret,
      issuer: 'KawalOps',
    });
  }, [email, totpSecret]);

  const qrSvg = useMemo(() => {
    if (!otpauthUri) return null;
    try {
      return buildQrSvgPath(encodeQrMatrix(otpauthUri), 4);
    } catch {
      return null;
    }
  }, [otpauthUri]);

  async function requestTotpEnrollment(challengeToken: string): Promise<boolean> {
    try {
      const setup = await apiRequest<{ totp_secret: string }>('/api/v1/auth/mfa/setup', {
        method: 'POST',
        body: {},
        token: challengeToken,
      });
      setTotpSecret(setup.totp_secret);
      setCopiedSecret(false);
      return true;
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'MFA setup unavailable',
        message: err instanceof Error ? err.message : 'Unable to start TOTP enrollment',
      });
      return false;
    }
  }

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
        if (mode === 'register') {
          const setupOk = await requestTotpEnrollment(res.token);
          if (setupOk) {
            pushToast({
              variant: 'info',
              title: 'Kode QR siap dipindai',
              message: 'Pindai kode QR, lalu masukkan kode 6 digit.',
            });
          }
        } else {
          pushToast({
            variant: 'info',
            title: 'MFA verification required',
            message: 'Enter your 6-digit authenticator code or setup TOTP to complete login.',
          });
        }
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
      await requestTotpEnrollment(pendingToken);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCopySecret() {
    if (!totpSecret || typeof navigator === 'undefined' || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(totpSecret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 2000);
    } catch {
      // Clipboard unavailable in restricted context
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
    <main className="auth-shell grid min-h-dvh place-items-center px-3 py-6 text-ink sm:px-6 sm:py-12">
      <div className="w-full min-w-0 max-w-lg rounded-2xl border border-line bg-surface p-4 shadow-xl sm:p-8">
        <div className="flex items-center gap-3 border-b border-line pb-4">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-signal/40 bg-signal/10 text-signal">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-ink">KawalOps</h1>
            <p className="text-xs text-muted">
              Pantau kesehatan server dan temuan keamanan.
            </p>
          </div>
        </div>

        {recoveryCodes ? (
          <div className="mt-5 space-y-4 text-xs">
            <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 text-amber-300">
              Simpan kode pemulihan sekali pakai ini di tempat aman sebelum membuka dasbor.
            </div>
            <div className="grid grid-cols-2 gap-2 rounded border border-line bg-elevated p-3 font-mono text-[11px] text-ink">
              {recoveryCodes.map((c) => (
                <div key={c} className="break-all">{c}</div>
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
              Buka dasbor
            </button>
          </div>
        ) : pendingToken ? (
          <form onSubmit={(e) => void handleVerifyMfa(e)} className="mt-5 space-y-4 text-xs">
            <div className="flex items-center gap-2 text-ink">
              <Lock className="h-4 w-4 text-signal" />
              <span className="font-semibold">
                {totpSecret
                  ? 'Pindai kode QR untuk menyiapkan MFA'
                  : 'Verifikasi dua langkah (MFA)'}
              </span>
            </div>

            {totpSecret ? (
              <div className="space-y-3 rounded-md border border-line bg-elevated p-3.5">
                {qrSvg && (
                  <div className="flex flex-col items-center gap-2">
                    <div className="max-w-full rounded-lg bg-white p-2.5 shadow-sm">
                      <svg
                        role="img"
                        aria-label="TOTP Authenticator QR Code"
                        className="h-auto max-w-full"
                        width={184}
                        height={184}
                        viewBox={`0 0 ${qrSvg.viewBoxSize} ${qrSvg.viewBoxSize}`}
                        shapeRendering="crispEdges"
                      >
                        <rect
                          width={qrSvg.viewBoxSize}
                          height={qrSvg.viewBoxSize}
                          fill="#ffffff"
                        />
                        <path d={qrSvg.pathData} fill="#090d16" />
                      </svg>
                    </div>
                    <p className="text-center text-[11px] text-muted">
                      Pindai dengan Google Authenticator, Authy, atau 2FAS ({email.trim().toLowerCase() || 'KawalOps'})
                    </p>
                  </div>
                )}

                <div className="rounded border border-line/80 bg-surface p-2.5 font-mono text-[11px] text-ink">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-sans text-[10px] text-muted">
                      Kunci pengaturan manual
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopySecret()}
                      className="inline-flex shrink-0 items-center gap-1.5 rounded border border-line px-3 py-1 font-sans text-xs text-signal hover:bg-elevated"
                    >
                      {copiedSecret ? (
                        <>
                          <Check className="h-3 w-3" />
                          Tersalin
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          Salin
                        </>
                      )}
                    </button>
                  </div>
                  <p className="mt-1 select-all break-all text-signal">{totpSecret}</p>
                </div>
              </div>
            ) : (
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleSetupTotp()}
                className="inline-flex items-center gap-1.5 text-left font-medium text-signal hover:underline"
              >
                <QrCode className="h-3.5 w-3.5" />
                Tampilkan kode QR untuk menyiapkan MFA
              </button>
            )}

            <div>
              <label htmlFor="mfa-code" className="block font-medium text-ink">
                Kode 6 digit atau kode pemulihan
              </label>
              <input
                id="mfa-code"
                required
                autoFocus
                inputMode="numeric"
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
                  setCopiedSecret(false);
                }}
                className="rounded-md border border-line bg-elevated px-3 py-2 text-xs font-medium text-muted hover:text-ink"
              >
                Kembali
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-md bg-signal px-3 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Verifikasi dan masuk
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
                Masuk
              </button>
              <button
                type="button"
                onClick={() => setMode('register')}
                className={`rounded py-1.5 font-semibold transition-colors ${
                  mode === 'register' ? 'bg-surface text-ink shadow-sm' : 'text-muted hover:text-ink'
                }`}
              >
                Daftar organisasi
              </button>
            </div>

            <form onSubmit={(e) => void handleCredentialSubmit(e)} className="mt-5 space-y-3.5 text-xs">
              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="org-name" className="block font-medium text-ink">
                      Nama organisasi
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
                      ID organisasi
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
                  Email kerja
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
                  Kata sandi (minimal 12 karakter)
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
                {mode === 'login' ? 'Masuk ke KawalOps' : 'Buat organisasi dan lanjutkan'}
              </button>
            </form>
          </>
        )}
      </div>
    </main>
  );
}
