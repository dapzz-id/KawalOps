import { useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Loader2, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiClientError, apiRequest } from '../lib/api';
import { StatusBadge } from './UiPrimitives';
import type { AgentEnrollmentResponse } from '../types/api';

interface Origin {
  agent_id: string;
  name: string;
  config_fingerprint: string | null;
  binding_id: string | null;
  bound_fingerprint: string | null;
  mode: 'readonly' | 'remediate_allowlisted';
  execute_enabled: boolean;
  key_ready: boolean;
}

interface DomainRemediation {
  hostname: string;
  domain_id?: string;
  setup_servers?: { id: string; name: string }[];
  plan_eligible: boolean;
  finding_actionable: boolean;
  targets: Origin[];
  jobs: { id: string; status: string; public_verification: 'verified' | 'pending' | 'not_confirmed' }[];
}

type Action =
  | { type: 'bind' | 'revoke'; origin: Origin }
  | { type: 'approve'; origin: Origin; requestId: string };

const buttonClass = 'rounded border border-line bg-surface px-3 py-2 font-medium text-ink hover:border-signal disabled:opacity-50';
const fieldClass = 'mt-1 block w-full rounded border border-line bg-elevated px-3 py-2';

export function DomainRemediationPanel({ findingId }: { findingId: string }) {
  const { hasPermission } = useAuth();
  const endpoint = `/api/v1/findings/${findingId}/domain-remediation`;
  const query = useQuery({
    queryKey: ['domain-remediation', findingId],
    queryFn: () => apiRequest<DomainRemediation>(endpoint),
    retry: false,
    refetchInterval: 15_000,
  });
  const [action, setAction] = useState<Action | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [setupCommand, setSetupCommand] = useState('');
  const result = query.data;
  const canApprove = hasPermission('remediation.execute');
  const canBind = canApprove && hasPermission('asset.verify');

  async function prepareOrigin(server: string) {
    if (!result?.domain_id || busy) return;
    setBusy(true);
    setSetupCommand('');
    setError('');
    try {
      const response = await apiRequest<AgentEnrollmentResponse>(`/api/v1/assets/${server}/agent/update-command`, {
        method: 'POST', body: { domain_asset_id: result.domain_id },
      });
      setSetupCommand(response.install.one_line_command);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Perintah persiapan gagal dibuat.');
    } finally {
      setBusy(false);
    }
  }

  function choose(next: Action | null) {
    setError('');
    setAction(next);
  }

  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || !result || busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const mfa_code = String(data.get('mfa_code') ?? '');
    (form.elements.namedItem('mfa_code') as HTMLInputElement).value = '';
    setBusy(true);
    setError('');
    const { origin } = action;
    try {
      if (action.type === 'approve') {
        await apiRequest('/api/v1/remediations', {
          method: 'POST',
          body: {
            finding_id: findingId,
            request_id: action.requestId,
            agent_id: origin.agent_id,
            playbook_id: 'nginx.headers',
            params: {
              finding_id: findingId,
              hostname: result.hostname,
              binding_id: origin.binding_id,
              config_fingerprint: origin.config_fingerprint,
              framing: String(data.get('framing')),
            },
            confirm_pessimistic: true,
            mfa_code,
          },
        });
      } else {
        await apiRequest(endpoint, {
          method: 'PUT',
          body: { agent_id: origin.agent_id, config_fingerprint: action.type === 'bind' ? origin.config_fingerprint : null, mfa_code },
        });
      }
      setAction(null);
      await query.refetch();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Permintaan gagal.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="Perbaikan clickjacking" className="space-y-3 rounded-lg border border-line bg-elevated p-4 text-xs">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
        <ShieldCheck aria-hidden="true" className="h-4 w-4 text-signal" /> Perbaikan clickjacking
      </h3>
      {query.isLoading && <div role="status" aria-label="Memuat origin Nginx" className="h-12 animate-pulse rounded bg-surface" />}
      {query.error instanceof ApiClientError && query.error.status === 404 ? (
        <p className="text-muted">Perbaikan memerlukan Domain HTTPS dengan kepemilikan yang sudah terverifikasi.</p>
      ) : query.isError ? (
        <button type="button" className={buttonClass} onClick={() => void query.refetch()}>Muat ulang origin</button>
      ) : null}
      {result && (
        <>
          <p className="text-muted">Virtual host <span className="font-mono text-ink">{result.hostname}</span></p>
          {!result.plan_eligible && <p className="text-muted">Perbaikan memerlukan paket Standar atau lebih tinggi.</p>}
          {result.targets.length === 0 && <p className="text-muted">Admin server perlu mengizinkan virtual host ini secara lokal.</p>}
          {canBind && hasPermission('agent.enroll') && result.setup_servers?.map(server => (
            <button type="button" key={server.id} className={buttonClass} disabled={busy}
              onClick={() => void prepareOrigin(server.id)}>
              Siapkan origin di {server.name}
            </button>
          ))}
          {!action && error && <p role="alert" className="text-rose-400">{error}</p>}
          {setupCommand && <div className="space-y-2">
            <label className="block">Jalankan perintah di VPS pilihan dan konfirmasi virtual host di terminal.
              <textarea readOnly className={fieldClass} value={setupCommand} />
            </label>
          </div>}
          <ul className="space-y-2">
            {result.targets.map((origin) => {
              const linked = Boolean(origin.binding_id && origin.config_fingerprint && origin.config_fingerprint === origin.bound_fingerprint);
              const ready = linked && origin.mode === 'remediate_allowlisted' && origin.key_ready && origin.execute_enabled;
              return (
                <li key={origin.agent_id} className="space-y-2 rounded border border-line bg-surface p-3">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="font-semibold text-ink">{origin.name}</span>
                    <span className="text-muted">{linked ? 'Origin terhubung' : 'Perlu pengikatan origin'}</span>
                  </div>
                  {!origin.config_fingerprint && <p className="text-muted">Otorisasi lokal hilang atau heartbeat kedaluwarsa.</p>}
                  {!origin.key_ready && <p className="text-muted">Public key remediasi agent belum cocok dengan signer KawalOps.</p>}
                  {origin.mode === 'readonly' && <p className="text-muted">Aktifkan mode remediasi secara lokal di server.</p>}
                  {result.plan_eligible && origin.mode === 'remediate_allowlisted' && origin.key_ready && !origin.execute_enabled && (
                    <p className="text-muted">Aktifkan Execute di halaman detail server.</p>
                  )}
                  {!action && (
                    <div className="flex flex-wrap gap-2">
                      {result.finding_actionable && canBind && !linked && origin.config_fingerprint &&
                        <button type="button" className={buttonClass} onClick={() => choose({ type: 'bind', origin })}>Hubungkan origin</button>}
                      {canBind && origin.binding_id &&
                        <button type="button" className={buttonClass} onClick={() => choose({ type: 'revoke', origin })}>Cabut ikatan</button>}
                      {result.finding_actionable && canApprove && ready && result.plan_eligible &&
                        <button type="button" className={buttonClass} onClick={() => choose({ type: 'approve', origin, requestId: crypto.randomUUID() })}>Siapkan perbaikan</button>}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          {action && (
            <form onSubmit={(event) => void confirm(event)} className="space-y-3 rounded border border-signal/30 bg-surface p-3">
              <p className="font-medium text-ink">
                {action.type === 'approve' ? 'Perbaiki' : action.type === 'bind' ? 'Hubungkan' : 'Cabut ikatan'} {result.hostname} · {action.origin.name}
              </p>
              {action.type === 'approve' && (
                <label className="block">Kebijakan iframe
                  <select name="framing" defaultValue="" required disabled={busy} className={fieldClass}>
                    <option value="" disabled>Pilih kebijakan</option>
                    <option value="DENY">Blokir semua iframe</option>
                    <option value="SAMEORIGIN">Izinkan iframe dari origin yang sama</option>
                  </select>
                </label>
              )}
              <label className="block">Kode MFA baru
                <input name="mfa_code" required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" className={`${fieldClass} max-w-40`} />
              </label>
              <div className="flex flex-wrap gap-2">
                <button type="submit" disabled={busy} className={buttonClass}>
                  {busy && <Loader2 aria-hidden="true" className="mr-1 inline h-3.5 w-3.5 animate-spin" />}
                  {action.type === 'approve' ? 'Setujui perbaikan' : 'Konfirmasi'}
                </button>
                <button type="button" disabled={busy} className={buttonClass} onClick={() => choose(null)}>Batal</button>
              </div>
              {error && <p role="alert" className="text-rose-400">{error}</p>}
            </form>
          )}
          {result.jobs.length > 0 && (
            <div className="space-y-2 border-t border-line pt-3">
              <h4 className="font-semibold text-ink">Hasil perbaikan</h4>
              {result.jobs.map((job) => (
                <div key={job.id} className="flex flex-wrap items-center gap-2">
                  <span>Origin</span><StatusBadge status={job.status} />
                  {job.status === 'completed' && <span className="text-muted">
                    {job.public_verification === 'verified' ? 'URL publik terverifikasi'
                      : job.public_verification === 'not_confirmed' ? 'Proteksi publik belum terkonfirmasi'
                      : 'Jalankan pemindaian web ulang untuk memverifikasi URL publik'}
                  </span>}
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
