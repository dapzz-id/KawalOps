import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { ArrowLeft, Check, Copy, Loader2 } from 'lucide-react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { apiRequest } from '../lib/api';
import { buildQrSvgPath, buildTotpOtpAuthUri, encodeQrMatrix } from '../lib/qr';
import { useAuth } from '../context/AuthContext';
import { ProductBrand } from './LandingPage';
import './product-web.css';

type AuthMode = 'login' | 'register' | 'recovery';
type MfaStep = 'verify' | 'enroll' | 'recover';

interface AuthTokenResponse {
  token: string;
  mfa_required: boolean;
  mfa_step?: MfaStep | null;
  recovery_codes?: string[];
}

const pageTitles = {
  login: 'Masuk ke KawalOps',
  register: 'Daftar organisasi',
  recovery: 'Lanjutkan penyiapan MFA',
} satisfies Record<AuthMode, string>;

export function AuthPage({ mode = 'login', returnTo = '/dashboard' }: { mode?: AuthMode; returnTo?: string }) {
  const { setSessionToken } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [organizationSlug, setOrganizationSlug] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [challenge, setChallenge] = useState<{ step: MfaStep; token: string } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [codes, setCodes] = useState<{ token: string; values: string[] } | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [emailSent, setEmailSent] = useState(false);
  const [emailLink, setEmailLink] = useState(mode === 'recovery' ? location.hash.slice(1) : '');

  useEffect(() => {
    if (mode === 'recovery' && location.hash) {
      navigate({ pathname: location.pathname, search: location.search, hash: '' }, { replace: true });
    }
  }, [mode, location.hash, location.pathname, location.search, navigate]);

  const qr = useMemo(() => {
    if (!totpSecret) return null;
    try {
      const uri = buildTotpOtpAuthUri({ email, secret: totpSecret, issuer: 'KawalOps' });
      return buildQrSvgPath(encodeQrMatrix(uri), 4);
    } catch {
      return null;
    }
  }, [email, totpSecret]);

  async function run(action: () => Promise<void>, failure: string) {
    setSubmitting(true);
    setError('');
    try {
      await action();
    } catch {
      setError(failure);
    } finally {
      setSubmitting(false);
    }
  }

  function finish(token: string) {
    setSessionToken(token);
    navigate(returnTo, { replace: true });
  }

  async function fetchSetup(token: string) {
    const result = await apiRequest<{ totp_secret: string }>('/api/v1/auth/mfa/setup', {
      method: 'POST',
      body: {},
      token,
    });
    setTotpSecret(result.totp_secret);
    setCopiedSecret(false);
  }

  function submitCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const registering = mode === 'register';
    void run(async () => {
      const login = { email: email.trim(), password };
      const result = await apiRequest<AuthTokenResponse>(
        registering ? '/api/v1/auth/register' : '/api/v1/auth/login',
        {
          method: 'POST',
          body: registering
            ? { ...login, organization_name: organizationName.trim(), organization_slug: organizationSlug.trim().toLowerCase() }
            : login,
          token: null,
        },
      );
      setPassword('');
      if (!result.mfa_required) {
        finish(result.token);
        return;
      }

      if (registering && result.mfa_step !== 'enroll') throw new Error('Invalid enrollment authorization');
      const step = registering ? 'enroll' : result.mfa_step === 'recover' ? 'recover' : 'verify';
      setChallenge({ token: result.token, step });
      if (step === 'enroll') {
        try {
          await fetchSetup(result.token);
        } catch {
          setError('Kode QR belum tersedia. Coba kembali atau lanjutkan lewat login dan email jika sesi sudah kedaluwarsa.');
        }
      }
    }, registering
      ? 'Organisasi belum dapat dibuat. Periksa informasi Anda. Jika akun sudah terdaftar, masuk untuk melanjutkan.'
      : 'Gagal masuk. Periksa email dan kata sandi, lalu coba lagi.');
  }

  function submitCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!challenge || challenge.step === 'recover') return;
    void run(async () => {
      const result = await apiRequest<AuthTokenResponse>('/api/v1/auth/mfa/verify', {
        method: 'POST',
        body: { code: mfaCode.trim() },
        token: challenge.token,
      });
      setTotpSecret(null);
      setMfaCode('');
      if (result.recovery_codes?.length) {
        setCodes({ token: result.token, values: result.recovery_codes });
      } else {
        finish(result.token);
      }
    }, 'Kode tidak dapat diverifikasi. Periksa kodenya atau mulai masuk lagi jika sesi sudah kedaluwarsa.');
  }

  function sendRecoveryEmail() {
    if (challenge?.step !== 'recover') return;
    void run(async () => {
      await apiRequest('/api/v1/auth/mfa/recovery/email', {
        method: 'POST',
        body: {},
        token: challenge.token,
      });
      setEmailSent(true);
    }, 'Email belum dapat dikirim. Coba lagi atau hubungi pengelola KawalOps.');
  }

  function exchangeRecoveryLink() {
    if (!emailLink) return;
    void run(async () => {
      const result = await apiRequest<AuthTokenResponse>('/api/v1/auth/mfa/recovery/exchange', {
        method: 'POST',
        body: { token: emailLink },
        token: null,
      });
      setEmailLink('');
      if (result.mfa_step !== 'enroll') throw new Error('Invalid enrollment authorization');
      setChallenge({ token: result.token, step: 'enroll' });
      try {
        await fetchSetup(result.token);
      } catch {
        setError('Kode QR belum tersedia. Coba kembali atau mulai ulang melalui halaman masuk jika sesi sudah kedaluwarsa.');
      }
    }, 'Tautan tidak dapat digunakan. Masuk lagi untuk meminta tautan baru.');
  }

  function goBack() {
    setChallenge(null);
    setTotpSecret(null);
    setMfaCode('');
    setEmailSent(false);
    setError('');
    if (mode !== 'login') navigate('/masuk', { replace: true });
  }

  async function copySecret() {
    if (!totpSecret) return;
    try {
      await navigator.clipboard.writeText(totpSecret);
      setCopiedSecret(true);
    } catch {
      setError('Salin kunci secara manual dari panel penyiapan.');
    }
  }

  const heading = codes ? 'Simpan kode pemulihan'
    : challenge?.step === 'enroll' ? 'Siapkan autentikator'
    : challenge?.step === 'verify' ? 'Verifikasi dua langkah'
    : challenge?.step === 'recover' ? 'Lanjutkan penyiapan MFA'
    : pageTitles[mode];

  const nextLabel = submitting ? <><Loader2 className="animate-spin" size={17} aria-hidden="true" /> Memproses</> : null;

  return (
    <main className="auth-shell product-auth product-auth-layout text-ink">
      <aside className="product-auth-aside">
        <ProductBrand />
        <div className="product-auth-aside-copy">
          <p>Pusat pemantauan keamanan Anda.</p>
          <p>Pantau server dan tangani temuan dari satu ruang kerja.</p>
        </div>
      </aside>
      <div className="product-auth-main">
        {!challenge && !codes && <Link to="/" className="mb-5 inline-flex min-h-11 items-center gap-2 font-semibold text-signal"><ArrowLeft size={16} aria-hidden="true" /> Beranda</Link>}
        <h1>{heading}</h1>
        {error && <p role="alert" className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-300">{error}</p>}

        {codes ? (
          <div className="mt-4 space-y-4">
            <p className="text-muted">Simpan kode sekali pakai ini di tempat aman. Anda bisa memakainya jika perangkat autentikator hilang.</p>
            <ul className="grid grid-cols-2 gap-2 rounded-lg border border-line bg-elevated p-3 font-mono text-sm">
              {codes.values.map((code) => <li key={code} className="break-all">{code}</li>)}
            </ul>
            <button type="button" className="product-button product-button-primary" onClick={() => finish(codes.token)}>Buka dasbor</button>
          </div>
        ) : challenge?.step === 'recover' ? (
          <div className="mt-4 space-y-4">
            <p className="text-muted">Kami akan mengirim tautan sekali pakai ke email akun Anda. Tautan berlaku 10 menit.</p>
            {emailSent && <p role="status" className="rounded-lg border border-line bg-elevated p-3">Periksa kotak masuk dan folder spam, lalu buka tautan untuk menyiapkan autentikator.</p>}
            <button type="button" className="product-button product-button-primary" onClick={sendRecoveryEmail} disabled={submitting}>
              {nextLabel ?? (emailSent ? 'Kirim ulang tautan' : 'Kirim tautan ke email')}
            </button>
            <button type="button" className="product-button product-button-outline" onClick={goBack} disabled={submitting}>Kembali</button>
          </div>
        ) : challenge ? (
          <>
            <p className="text-muted">{challenge.step === 'verify'
              ? 'Masukkan kode dari aplikasi autentikator Anda atau salah satu kode pemulihan.'
              : 'Pindai kode QR menggunakan aplikasi autentikator, lalu masukkan kode 6 digit.'}</p>
            {challenge.step === 'enroll' && (
              totpSecret ? (
                <div className="mt-5 grid gap-4 rounded-xl border border-line bg-elevated p-4">
                  {qr && (
                    <svg role="img" aria-label="Kode QR autentikator" width={184} height={184} viewBox={'0 0 ' + qr.viewBoxSize + ' ' + qr.viewBoxSize} shapeRendering="crispEdges" className="mx-auto h-auto max-w-full rounded bg-white">
                      <rect width={qr.viewBoxSize} height={qr.viewBoxSize} fill="#fff" />
                      <path d={qr.pathData} fill="#090d16" />
                    </svg>
                  )}
                  <div className="rounded-lg border border-line bg-surface p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold">Kunci pengaturan manual</span>
                      <button
                        type="button"
                        className="inline-flex items-center gap-2 rounded-lg border border-line px-3 text-signal"
                        onClick={() => void copySecret()}
                      >
                        {copiedSecret ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
                        {copiedSecret ? 'Tersalin' : 'Salin'}
                      </button>
                    </div>
                    <p className="mt-2 select-all break-all font-mono text-signal">{totpSecret}</p>
                  </div>
                </div>
              ) : (
                <button type="button" disabled={submitting} className="product-button product-button-outline mt-4"
                  onClick={() => void run(() => fetchSetup(challenge.token), 'Sesi penyiapan mungkin telah berakhir. Mulai lagi melalui halaman masuk.')}>
                  {nextLabel ?? 'Muat ulang kode QR'}
                </button>
              )
            )}
            <form onSubmit={submitCode}>
              <div>
                <label htmlFor="mfa-code">{challenge.step === 'verify' ? 'Kode 6 digit atau kode pemulihan' : 'Kode 6 digit'}</label>
                <input id="mfa-code" required autoFocus={challenge.step === 'verify'} autoComplete="one-time-code" inputMode={challenge.step === 'enroll' ? 'numeric' : 'text'}
                  maxLength={64} value={mfaCode} onChange={(event) => setMfaCode(event.target.value)} />
              </div>
              <button className="product-button product-button-primary" type="submit" disabled={submitting || (challenge.step === 'enroll' && !totpSecret)}>
                {nextLabel ?? 'Verifikasi dan masuk'}
              </button>
              <button className="product-button product-button-outline" type="button" onClick={goBack} disabled={submitting}>Kembali</button>
            </form>
          </>
        ) : mode === 'recovery' ? (
          <div className="mt-4 space-y-4">
            <p className="text-muted">{emailLink
              ? 'Lanjutkan untuk menukar tautan email Anda dengan kode QR penyiapan.'
              : 'Buka tautan dari email KawalOps, atau masuk untuk meminta tautan baru.'}</p>
            {emailLink && <button type="button" className="product-button product-button-primary" disabled={submitting} onClick={exchangeRecoveryLink}>{nextLabel ?? 'Lanjutkan penyiapan'}</button>}
            <Link to="/masuk" className="product-button product-button-outline">Ke halaman masuk</Link>
          </div>
        ) : (
          <>
            <p className="text-muted">{mode === 'register'
              ? 'Buat ruang kerja untuk tim Anda, lalu aktifkan verifikasi dua langkah.'
              : 'Gunakan email kerja dan kata sandi akun KawalOps Anda.'}</p>
            <form onSubmit={submitCredentials}>
              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="org-name">Nama organisasi</label>
                    <input id="org-name" required maxLength={160} placeholder="PT Nusantara Digital" value={organizationName} onChange={(event) => setOrganizationName(event.target.value)} />
                  </div>
                  <div>
                    <label htmlFor="org-slug">ID organisasi</label>
                    <input id="org-slug" required maxLength={63} placeholder="nusantara-digital" value={organizationSlug}
                      aria-describedby="org-slug-hint" onChange={(event) => setOrganizationSlug(event.target.value)} />
                    <p id="org-slug-hint" className="mt-1 text-sm text-muted">Gunakan huruf kecil, angka, dan tanda hubung.</p>
                  </div>
                </>
              )}
              <div>
                <label htmlFor="auth-email">Email kerja</label>
                <input id="auth-email" type="email" autoComplete="username" required value={email} onChange={(event) => setEmail(event.target.value)} />
              </div>
              <div>
                <label htmlFor="auth-password">Kata sandi (minimal 12 karakter)</label>
                <input id="auth-password" type="password" autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                  required minLength={12} value={password} onChange={(event) => setPassword(event.target.value)} />
              </div>
              <button className="product-button product-button-primary" type="submit" disabled={submitting}>
                {nextLabel ?? (mode === 'register' ? 'Buat organisasi dan lanjutkan' : 'Masuk')}
              </button>
            </form>
            <p className="product-auth-switch">{mode === 'register' ? <>Sudah punya akun? <Link to="/masuk">Masuk</Link></> : <>Organisasi baru? <Link to="/daftar">Daftar organisasi</Link></>}</p>
          </>
        )}
      </div>
    </main>
  );
}
