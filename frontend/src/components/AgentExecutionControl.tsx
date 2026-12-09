import { useState, type FormEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../lib/api';
import type { AssetTelemetryResponse } from '../types/api';

export function AgentExecutionControl({
  assetId, agent, canChange,
}: {
  assetId: string;
  agent: NonNullable<AssetTelemetryResponse['agent']>;
  canChange: boolean;
}) {
  const queryClient = useQueryClient();
  const [confirm, setConfirm] = useState<boolean | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const eligible = agent.remediation_plan_eligible === true;
  const ready = agent.remediation_local_ready === true;
  const enabled = eligible && agent.remediation_execute_enabled === true;
  const canToggle = canChange && (enabled || (eligible && ready));

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (confirm === null || pending || (confirm && (!eligible || !ready))) return;
    const form = event.currentTarget;
    const mfa_code = String(new FormData(form).get('mfa_code') ?? '');
    form.reset();
    setPending(true);
    setError('');
    try {
      await apiRequest(`/api/v1/assets/${assetId}/agent/execution`, {
        method: 'PUT', body: { enabled: confirm, mfa_code },
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['asset', assetId, 'telemetry'] }),
        queryClient.invalidateQueries({ queryKey: ['domain-remediation'] }),
      ]);
      setConfirm(null);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Gagal mengubah mode agent.');
    } finally {
      setPending(false);
    }
  }

  return (
    <section aria-label="Mode agent" className="space-y-3 rounded-lg border border-line bg-surface p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-ink">Mode agent</h2>
          <p className="mt-1 text-muted">
            {enabled ? 'Execute · Playbook dapat dikirim setelah persetujuan.'
              : !eligible ? 'Read Only · Execute tersedia mulai paket Standar.'
                : !ready ? 'Read Only · Menunggu izin lokal dan public key agent.'
                  : 'Read Only · Server siap menerima persetujuan Execute.'}
          </p>
        </div>
        <button type="button" role="switch" aria-label="Execute" aria-checked={enabled}
          disabled={!canToggle || pending || confirm !== null}
          onClick={() => { setError(''); setConfirm(!enabled); }}
          className="inline-flex items-center gap-2 rounded border border-line bg-elevated px-3 py-2 font-medium text-ink hover:border-signal disabled:opacity-50">
          <span aria-hidden="true" className={`h-2 w-2 rounded-full ${enabled ? 'bg-signal' : 'bg-muted'}`} />
          {enabled ? 'Execute' : 'Read Only'}
        </button>
      </div>
      {confirm !== null && (
        <form onSubmit={(event) => void apply(event)} className="space-y-3 border-t border-line pt-3">
          <label className="block max-w-48 font-medium text-ink">Kode MFA baru
            <input name="mfa_code" required pattern="[0-9]{6}" inputMode="numeric" autoComplete="one-time-code"
              className="mt-1 block w-full rounded border border-line bg-elevated px-3 py-2" />
          </label>
          <button type="submit" disabled={pending || (confirm && (!eligible || !ready))}
            className="rounded border border-line px-3 py-2 font-medium text-ink hover:border-signal disabled:opacity-50">
            {pending ? 'Menyimpan…' : confirm ? 'Aktifkan Execute' : 'Kembali ke Read Only'}
          </button>
          <button type="button" disabled={pending} onClick={() => setConfirm(null)} className="ml-2 rounded px-3 py-2 text-muted">Batal</button>
          {error && <p role="alert" className="text-rose-400">{error}</p>}
        </form>
      )}
    </section>
  );
}
