import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Loader2, ShieldAlert, Terminal, X } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { createManagedSshBundle, proveManagedSshBundle, type ManagedSshChallenge } from '../lib/managedSshDevice';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';
import type { AgentEnrollmentResponse, AssetRecord } from '../types/api';

export function AgentOnboardingModal({
  asset,
  onClose,
  update = false,
  registerManagedDevice = false,
}: {
  asset: (Pick<AssetRecord, 'id' | 'name'> & Partial<AssetRecord>) | null;
  onClose: () => void;
  update?: boolean;
  registerManagedDevice?: boolean;
}) {
  const { pushToast } = useToast();
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const [enrollment, setEnrollment] = useState<AgentEnrollmentResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [domainId, setDomainId] = useState('');
  const [issuing, setIssuing] = useState(false);
  const [managedSsh, setManagedSsh] = useState(registerManagedDevice);
  const [setupIssuer, setSetupIssuer] = useState(false);
  const canPrepareDomain = hasPermission('asset.verify');
  const domainChoices = useQuery({
    queryKey: ['assets', 'agent-nginx-domains'],
    queryFn: async () => (await apiRequest<AssetRecord[]>('/api/v1/assets'))
      .filter((domain) => domain.asset_type === 'domain' && domain.verification_status === 'verified'
        && !domain.identifier.startsWith('http://')),
    enabled: Boolean(asset) && canPrepareDomain && !registerManagedDevice,
  });

  if (!asset) return null;
  const assetId = asset.id;

  async function downloadDeviceKey(form: HTMLFormElement) {
    if (issuing) return;
    setIssuing(true);
    try {
      const passphrase = new FormData(form).get('ssh_passphrase');
      if (typeof passphrase !== 'string') return;
      const encrypted = await createManagedSshBundle(passphrase);
      const url = URL.createObjectURL(new Blob([encrypted], { type: 'application/json' }));
      const download = document.createElement('a');
      download.href = url;
      download.download = 'kawalops-ssh-device.json';
      download.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 3000);
    } catch (err) {
      pushToast({ variant: 'error', title: 'Key SSH gagal dibuat',
        message: err instanceof Error ? err.message : 'Periksa dukungan kriptografi browser.' });
    } finally {
      setIssuing(false);
    }
  }

  async function issueCommand(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (issuing) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    setIssuing(true);
    try {
      let credentials: Record<string, unknown> = {};
      if (!update) {
        const passphrase = String(data.get('ssh_passphrase') ?? '');
        credentials = { mfa_code: String(data.get('mfa_code') ?? '') };
        if (managedSsh) {
          const file = data.get('managed_ssh_bundle');
          if (!(file instanceof File) || !file.size || file.size > 4096) {
            throw new Error('Pilih berkas key SSH terenkripsi yang sudah Anda unduh.');
          }
          const challenge = await apiRequest<ManagedSshChallenge>(`/api/v1/assets/${assetId}/agent/ssh-device-challenge`, {
            method: 'POST',
          });
          credentials.managed_ssh = await proveManagedSshBundle(await file.text(), passphrase, challenge);
        } else {
          credentials.ssh_passphrase = passphrase;
        }
      }
      const body = { ...(domainId ? { domain_asset_id: domainId } : {}), ...credentials,
        ...(update && setupIssuer ? { setup_managed_ssh: true } : {}) };
      if (registerManagedDevice) {
        await apiRequest(`/api/v1/assets/${assetId}/ssh/devices`, { method: 'POST', body: credentials });
        form.reset();
        await queryClient.invalidateQueries({ queryKey: ['asset', assetId, 'ssh-devices'] });
        pushToast({ variant: 'success', title: 'Perangkat SSH terdaftar', message: 'Siapkan koneksi dan unduh profil untuk aplikasi penghubung.' });
        onClose();
        return;
      }
      const response = await apiRequest<AgentEnrollmentResponse>(`/api/v1/assets/${assetId}/agent/${update ? 'update-command' : 'enrollment-token'}`, {
        method: 'POST',
        body,
      });
      form.reset();
      setEnrollment(response);
      void queryClient.invalidateQueries({ queryKey: ['assets'] });
      pushToast({
        variant: 'success',
        title: update ? 'Perintah update siap' : 'Perintah enrollment siap',
        message: `Perintah berlaku ${Math.round(response.expires_in_seconds / 60)} menit.`,
      });
    } catch (err) {
      pushToast({
        variant: 'error',
        title: update ? 'Perintah update gagal dibuat' : 'Perintah enrollment gagal dibuat',
        message: err instanceof Error ? err.message : 'Periksa izin Anda dan coba lagi.',
      });
    } finally {
      setIssuing(false);
    }
  }

  async function copyCommand() {
    if (!enrollment) return;
    try {
      await navigator.clipboard.writeText(enrollment.install.one_line_command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      pushToast({
        variant: 'info',
        title: 'Copy manually',
        message: 'Clipboard access blocked by browser permissions.',
      });
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="agent-onboarding-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 backdrop-blur-sm sm:p-4"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-line bg-surface shadow-2xl">
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-line px-4 py-3 sm:px-5 sm:py-4">
          <div className="flex min-w-0 items-center gap-2">
            <Terminal className="h-4 w-4 shrink-0 text-signal" />
            <h3 id="agent-onboarding-title" className="truncate text-sm font-semibold text-ink">
              {registerManagedDevice ? 'Daftarkan perangkat SSH' : update ? 'Update KawalOps Agent' : 'Enroll KawalOps Agent'} — {asset.name}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="shrink-0 rounded p-1 text-muted hover:text-ink"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4 text-xs sm:p-5">
          {!registerManagedDevice && <div className="rounded border border-signal/30 bg-signal/5 p-3 text-muted">
            <p className="font-medium text-ink">{update ? 'Identitas dan mode agent dipertahankan' : 'Agent baru mulai dalam Read Only'}</p>
            <p className="mt-1 leading-relaxed">
              {update ? 'Jalankan perintah di server yang sudah terdaftar.'
                : 'Installer mengenali fingerprint SSH dari server. Jika siap menerima playbook remediasi, konfirmasikan izin lokal di terminal.'}
            </p>
          </div>}

          {!enrollment && !registerManagedDevice && canPrepareDomain && (
            <div className="rounded border border-line bg-elevated p-3">
              <label className="block font-medium text-ink">Siapkan origin Nginx saat menjalankan perintah
                <select value={domainId} onChange={(event) => setDomainId(event.target.value)}
                  disabled={issuing || domainChoices.isPending}
                  className="mt-2 block w-full rounded border border-line bg-surface px-3 py-2">
                  <option value="">Lewati pengaturan origin</option>
                  {domainChoices.data?.map((domain) => (
                    <option key={domain.id} value={domain.id}>{domain.identifier}</option>
                  ))}
                </select>
              </label>
              <p className="mt-2 text-muted">
                {domainChoices.isError ? 'Daftar domain gagal dimuat. Anda masih dapat membuat perintah tanpa pengaturan origin.'
                  : 'Pilih domain HTTPS terverifikasi. Installer meminta konfirmasi di terminal sebelum mengubah Nginx.'}
              </p>
            </div>
          )}

          {!enrollment ? (
            <form onSubmit={(event) => void issueCommand(event)} className="space-y-4 rounded border border-line bg-elevated p-4">
              {update && (
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={setupIssuer} disabled={issuing}
                    onChange={(event) => setSetupIssuer(event.target.checked)} />
                  Siapkan penerbit SSH terkelola dengan konfirmasi di VPS
                </label>
              )}
              {!update && (
                <div className="grid gap-3 sm:grid-cols-2">
                  {!registerManagedDevice && <label className="flex items-center gap-2 sm:col-span-2">
                    <input type="checkbox" checked={managedSsh} disabled={issuing}
                      onChange={(event) => setManagedSsh(event.target.checked)} />
                    Siapkan perangkat SSH terkelola (uji coba)
                  </label>}
                  <label className="font-medium text-ink">Passphrase SSH baru
                    <input className="mt-1 block w-full rounded border border-line bg-surface px-3 py-2" type="password"
                      name="ssh_passphrase" autoComplete="new-password" minLength={12} maxLength={256} required />
                  </label>
                  <label className="font-medium text-ink">Kode MFA baru
                    <input className="mt-1 block w-full rounded border border-line bg-surface px-3 py-2" name="mfa_code"
                      autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" required />
                  </label>
                  {managedSsh ? (
                    <div className="space-y-2 sm:col-span-2">
                      <button type="button" disabled={issuing}
                        onClick={(event) => { if (event.currentTarget.form) void downloadDeviceKey(event.currentTarget.form); }}
                        className="rounded border border-line px-3 py-2 text-signal">
                        Unduh key SSH terenkripsi
                      </button>
                      <label className="block font-medium">Pilih berkas key yang sudah diunduh
                        <input className="mt-1 block" type="file" accept="application/json,.json"
                          name="managed_ssh_bundle" required />
                      </label>
                      <p className="text-muted">Passphrase membuka key di perangkat ini. Pendaftaran ini menyiapkan key untuk aplikasi penghubung.</p>
                    </div>
                  ) : <p className="text-muted sm:col-span-2">Passphrase ini dipakai untuk membuka profil SSH di KawalOps.</p>}
                </div>
              )}
              <button
                type="submit"
                disabled={issuing}
                className="inline-flex items-center gap-2 rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {issuing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {registerManagedDevice ? 'Daftarkan perangkat' : update ? 'Buat Perintah Update' : 'Generate Enrollment Command'}
              </button>
            </form>
          ) : (
            <div className="space-y-3">
              {managedSsh && !update && (
                <p className="text-muted">Key perangkat terdaftar. Jalankan perintah di VPS dan konfirmasi akun OpenSSH non-root untuk mengaktifkan penerbit lokal.</p>
              )}
              <div className="grid grid-cols-1 gap-2 rounded border border-line bg-elevated p-3 text-[11px] sm:grid-cols-2">
                <div className="min-w-0">
                  <span className="block text-[10px] uppercase tracking-wider text-muted">
                    Control Plane Origin
                  </span>
                  <span
                    className="mt-0.5 block truncate font-mono text-ink"
                    title={enrollment.install.origin}
                  >
                    {enrollment.install.origin}
                  </span>
                </div>
                <div className="sm:text-right">
                  <span className="block text-[10px] uppercase tracking-wider text-muted">
                    Mode &amp; Expiry
                  </span>
                  <span className="mt-0.5 block font-mono text-emerald-400">
                    {update ? 'Mode lokal dipertahankan' : enrollment.install.mode} • v{enrollment.install.version} • expires in{' '}
                    {Math.round(enrollment.expires_in_seconds / 60)}m
                  </span>
                </div>
              </div>

              <div className="overflow-hidden rounded border border-line bg-canvas">
                <div className="flex items-center justify-between gap-2 border-b border-line bg-elevated px-3 py-2">
                  <span className="truncate text-[11px] font-medium text-muted">
                    One-line Linux installer (includes R2 Presigned URLs for x86_64 &amp; aarch64)
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyCommand()}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink hover:border-signal"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        Copy Command
                      </>
                    )}
                  </button>
                </div>
                <pre className="max-h-40 overflow-x-auto overflow-y-auto whitespace-pre-wrap break-all p-3 font-mono text-[11px] leading-relaxed text-ink">
                  {enrollment.install.one_line_command}
                </pre>
              </div>
              {enrollment.install.remediation_key_fingerprint && (
                <p className="break-all text-muted">
                  Fingerprint public key remediasi <span className="font-mono text-ink">{enrollment.install.remediation_key_fingerprint}</span>
                </p>
              )}

              <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-300">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  {update ? 'Jalankan perintah di terminal server yang terdaftar sebelum tautan rilis kedaluwarsa.'
                    : 'This enrollment token is single-use and cannot be retrieved again once you close this modal.'}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
