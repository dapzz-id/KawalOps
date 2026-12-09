import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Loader2, ShieldAlert, Terminal, X } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { ServerSshPanel } from './ServerSshPanel';
import type { AgentEnrollmentResponse, AssetRecord } from '../types/api';

export function AgentOnboardingModal({
  asset,
  onClose,
  update = false,
}: {
  asset: (Pick<AssetRecord, 'id' | 'name'> & Partial<AssetRecord>) | null;
  onClose: () => void;
  update?: boolean;
}) {
  const { pushToast } = useToast();
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const [enrollment, setEnrollment] = useState<AgentEnrollmentResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [domainId, setDomainId] = useState('');
  const canPrepareDomain = hasPermission('asset.verify');
  const domainChoices = useQuery({
    queryKey: ['assets', 'agent-nginx-domains'],
    queryFn: async () => (await apiRequest<AssetRecord[]>('/api/v1/assets'))
      .filter((domain) => domain.asset_type === 'domain' && domain.verification_status === 'verified'
        && !domain.identifier.startsWith('http://')),
    enabled: Boolean(asset) && canPrepareDomain,
  });

  const issueTokenMutation = useMutation({
    mutationFn: async (assetId: string) =>
      apiRequest<AgentEnrollmentResponse>(`/api/v1/assets/${assetId}/agent/${update ? 'update-command' : 'enrollment-token'}`, {
        method: 'POST',
        body: domainId ? { domain_asset_id: domainId } : {},
      }),
    onSuccess: (res) => {
      setEnrollment(res);
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      pushToast({
        variant: 'success',
        title: update ? 'Perintah update siap' : 'Enrollment token issued',
        message: `Perintah berlaku ${Math.round(res.expires_in_seconds / 60)} menit.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: update ? 'Perintah update gagal dibuat' : 'Unable to issue enrollment token',
        message: err instanceof Error ? err.message : 'Authorization failed',
      });
    },
  });

  if (!asset) return null;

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
              {update ? 'Update KawalOps Agent' : 'Enroll KawalOps Agent'} — {asset.name}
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
          <div className="rounded border border-signal/30 bg-signal/5 p-3 text-muted">
            <p className="font-medium text-ink">{update ? 'Identitas dan mode agent dipertahankan' : 'Strict Read-Only Default (`--mode=readonly`)'}</p>
            <p className="mt-1 leading-relaxed">
              The installer verifies binary checksums from Cloudflare R2, enforces outbound-only mTLS,
              and blocks reading sensitive system paths (`/etc/shadow`, `.ssh`, `.env`, keys, DB data).
              Allowlisted remediation can only be opted in locally on the server.
            </p>
          </div>

          {!update && hasPermission('agent.revoke') && <ServerSshPanel key={asset.id} assetId={asset.id} enrollment />}

          {!enrollment && canPrepareDomain && (
            <div className="rounded border border-line bg-elevated p-3">
              <label className="block font-medium text-ink">Siapkan origin Nginx saat menjalankan perintah
                <select value={domainId} onChange={(event) => setDomainId(event.target.value)}
                  disabled={issueTokenMutation.isPending || domainChoices.isPending}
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
            <div className="flex flex-col items-start gap-3 rounded border border-line bg-elevated p-4">
              <p className="leading-relaxed text-muted">
                {update ? 'Perintah update hanya berlaku untuk identitas mTLS agent pada server ini.' : <>Generate a single-use short-lived enrollment token bound to tenant{' '}
                <span className="break-all font-mono text-ink">{asset.tenant_id}</span> and asset{' '}
                <span className="break-all font-mono text-ink">{asset.identifier}</span>.</>}
              </p>
              <button
                type="button"
                disabled={issueTokenMutation.isPending}
                onClick={() => issueTokenMutation.mutate(asset.id)}
                className="inline-flex items-center gap-2 rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {issueTokenMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {update ? 'Buat Perintah Update' : 'Generate Enrollment Command'}
              </button>
            </div>
          ) : (
            <div className="space-y-3">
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
