import { useId, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, Loader2, Terminal } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../lib/api';

interface SshProfile {
  host: string;
  port: number;
  username: string;
  host_key_fingerprint: string;
}

interface SshStatus {
  configured: boolean;
  passphrase_set: boolean;
  active: boolean;
}

const fieldClass = 'mt-1 block w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus-visible:outline focus-visible:outline-signal';
const actionClass = 'inline-flex items-center gap-2 rounded border border-line bg-elevated px-3 py-2 font-medium text-ink hover:border-signal disabled:opacity-50';

export function ServerSshPanel({ assetId, enrollment = false }: { assetId: string; enrollment?: boolean }) {
  const { hasPermission } = useAuth();
  const titleId = useId();
  const [action, setAction] = useState<'configure' | 'profile' | 'open' | 'revoke' | null>(null);
  const [connection, setConnection] = useState<SshProfile | null>(null);
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error: boolean } | null>(null);
  const canManage = hasPermission('agent.revoke');
  const endpoint = `/api/v1/assets/${assetId}/ssh`;
  const status = useQuery({
    queryKey: ['server-ssh', assetId],
    queryFn: () => apiRequest<SshStatus>(endpoint),
    retry: false,
    enabled: !enrollment,
  });

  function choose(next: typeof action) {
    setConnection(null);
    setFeedback(null);
    setAction(next);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const mfa_code = String(data.get('mfa_code') ?? '');
    const passphrase = String(data.get('passphrase') ?? '');
    const profile: SshProfile | undefined = action === 'profile' ? {
      host: String(data.get('host')),
      port: Number(data.get('port')),
      username: String(data.get('username')),
      host_key_fingerprint: String(data.get('host_key_fingerprint')).trim(),
    } : undefined;
    form.reset();
    setPending(true);
    setFeedback(null);
    try {
      if (action === 'open') {
        const target = await apiRequest<SshProfile>(`${endpoint}/open`, { method: 'POST', body: { passphrase, mfa_code } });
        setConnection(target);
      } else if (action === 'revoke') {
        await apiRequest(`${endpoint}/revoke`, { method: 'POST', body: { mfa_code } });
        setFeedback({ text: 'Akses profil dari KawalOps dicabut.', error: false });
      } else {
        await apiRequest(endpoint, { method: 'PUT', body: { passphrase, mfa_code, profile } });
        setFeedback({ text: 'Pengaturan akses SSH tersimpan.', error: false });
      }
      setAction(null);
      if (!enrollment) await status.refetch();
    } catch (error) {
      setFeedback({ text: error instanceof Error ? error.message : 'Permintaan SSH gagal.', error: true });
    } finally {
      setPending(false);
    }
  }

  const configured = Boolean(status.data?.configured);
  const hostForUri = connection?.host.includes(':') ? `[${connection.host}]` : connection?.host;
  return (
    <section aria-labelledby={titleId} className="space-y-3 rounded-lg border border-line bg-surface p-4 text-xs">
      <h2 id={titleId} className="flex items-center gap-2 text-sm font-semibold text-ink">
        <Terminal aria-hidden="true" className="h-4 w-4 text-signal" /> Akses SSH
      </h2>
      <p className="text-muted">Koneksi langsung dari perangkat Anda. Gunakan akun SSH server dan jalur jaringan yang sudah diizinkan.</p>
      {status.isLoading && <div role="status" aria-label="Memuat status SSH" className="h-8 animate-pulse rounded bg-elevated" />}
      {status.isError && <button type="button" className={actionClass} onClick={() => void status.refetch()}>Muat ulang status SSH</button>}
      {!action && !connection && (status.data || enrollment) && (
        <div className="flex flex-wrap gap-2">
          {status.data?.active && status.data.passphrase_set && (
            <button type="button" className={actionClass} onClick={() => choose('open')}>Verifikasi akses SSH</button>
          )}
          {configured && (
            <button type="button" className={actionClass} onClick={() => choose('configure')}>
              {status.data?.passphrase_set ? 'Ganti passphrase panel' : 'Buat passphrase panel'}
            </button>
          )}
          {canManage && (
            <button type="button" className={actionClass} onClick={() => choose('profile')}>
              {configured ? 'Ubah profil SSH' : 'Siapkan akses SSH'}
            </button>
          )}
          {canManage && configured && (
            <button type="button" className={actionClass} onClick={() => choose('revoke')}>Cabut profil SSH</button>
          )}
        </div>
      )}
      {!enrollment && status.data && !configured && !canManage && <p className="text-muted">Minta admin server menyiapkan profil SSH.</p>}
      {!enrollment && status.data && !status.data.active && <p className="text-muted">Agent harus aktif untuk membuka profil koneksi.</p>}
      {action && (
        <form key={action} onSubmit={(event) => void submit(event)} className="space-y-3">
          {action === 'profile' && (
            <div className="grid gap-3 sm:grid-cols-2">
              <label>Host SSH<input required name="host" maxLength={253} autoCapitalize="none" className={fieldClass} /></label>
              <label>Port<input required name="port" type="number" min={1} max={65535} defaultValue={22} className={fieldClass} /></label>
              <label>Nama pengguna SSH<input required name="username" maxLength={64} autoCapitalize="none" className={fieldClass} /></label>
              <label>Fingerprint host key<input required name="host_key_fingerprint" placeholder="SHA256:…" maxLength={50} className={fieldClass} /></label>
            </div>
          )}
          {action === 'profile' && configured && <p className="text-muted">Perubahan profil menghapus passphrase panel yang terkait dengan profil sebelumnya.</p>}
          {action === 'revoke' && <p className="text-muted">Tindakan ini menghapus profil dan passphrase panel untuk semua operator.</p>}
          <div className="grid gap-3 sm:grid-cols-2">
            {action !== 'revoke' && (
              <label>{action === 'open' ? 'Passphrase panel' : 'Passphrase panel baru'}
                <input required name="passphrase" type="password" minLength={12} maxLength={256}
                  autoComplete={action === 'open' ? 'current-password' : 'new-password'} className={fieldClass} />
              </label>
            )}
            <label>Kode MFA baru<input required name="mfa_code" inputMode="numeric" pattern="[0-9]{6}"
              autoComplete="one-time-code" className={fieldClass} /></label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={pending} className={actionClass}>
              {pending && <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />}
              {action === 'open' ? 'Buka profil koneksi' : action === 'revoke' ? 'Konfirmasi pencabutan' : 'Simpan pengaturan SSH'}
            </button>
            <button type="button" disabled={pending} className={actionClass} onClick={() => choose(null)}>Batal</button>
          </div>
        </form>
      )}
      {connection && (
        <div className="space-y-3 border-t border-line pt-3">
          <dl className="grid gap-2 break-all sm:grid-cols-2">
            <div><dt className="text-muted">Host dan port</dt><dd className="font-mono">{hostForUri}:{connection.port}</dd></div>
            <div><dt className="text-muted">Nama pengguna</dt><dd className="font-mono">{connection.username}</dd></div>
            <div className="sm:col-span-2"><dt className="text-muted">Fingerprint host key</dt><dd className="font-mono">{connection.host_key_fingerprint}</dd></div>
          </dl>
          <p className="text-muted">Percayai host key ini di klien Anda. Hentikan koneksi jika fingerprint berbeda. KawalOps mencatat akses profil dan server mencatat login SSH.</p>
          <div className="flex flex-wrap gap-2">
            <a className={actionClass} href={`ssh://${connection.username}@${hostForUri}:${connection.port}`}>
              Buka di klien SSH <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
            </a>
            <button type="button" className={actionClass} onClick={() => choose(null)}>Tutup profil</button>
          </div>
          <label className="block">Perintah untuk klien lokal
            <input readOnly onFocus={(event) => event.currentTarget.select()} className={`${fieldClass} font-mono`}
              value={`ssh -o StrictHostKeyChecking=yes -p ${connection.port} ${connection.username}@${connection.host}`} />
          </label>
        </div>
      )}
      {feedback && <p role={feedback.error ? 'alert' : 'status'} className={feedback.error ? 'text-rose-400' : 'text-muted'}>{feedback.text}</p>}
    </section>
  );
}
