import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../lib/api';
import { ConfirmActionDialog } from './UiPrimitives';

type Retirement = {
  status: 'pending' | 'cleaned' | 'manual_required';
  result_code: string | null;
};

const path = (id: string) => `/api/v1/assets/${id}/retirement`;

export function ServerRetirementDialog({
  asset, onClose, emergencyOnly = false,
}: {
  asset: { id: string; name: string };
  onClose: () => void;
  emergencyOnly?: boolean;
}) {
  const [action, setAction] = useState<'uninstall' | 'revoke_now'>(emergencyOnly ? 'revoke_now' : 'uninstall');
  const [mfaCode, setMfaCode] = useState('');
  const queries = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => apiRequest<Retirement>(path(asset.id), {
      method: 'POST',
      body: { confirmed: true, action, mfa_code: mfaCode },
    }),
    onSuccess: async (data) => {
      queries.setQueryData(['asset', asset.id, 'retirement'], data);
      await Promise.all([
        queries.invalidateQueries({ queryKey: ['assets'] }),
        queries.invalidateQueries({ queryKey: ['asset', asset.id, 'telemetry'] }),
      ]);
      onClose();
    },
  });

  return (
    <ConfirmActionDialog
      open
      title={`Arsipkan server ${asset.name}`}
      description="KawalOps akan menghentikan pemantauan dan mencabut akses panel SSH. Riwayat dan temuan tetap tersimpan."
      confirmLabel={action === 'uninstall' ? 'Uninstall & Arsipkan' : 'Cabut Akses Sekarang'}
      confirmDisabled={!/^\d{6}$/.test(mfaCode)}
      isPending={mutation.isPending}
      onCancel={onClose}
      onConfirm={() => mutation.mutate()}
    >
      <fieldset className="space-y-3 text-sm" disabled={mutation.isPending}>
        {!emergencyOnly && (
          <label className="block">
            Tindakan
            <select className="mt-1 block w-full rounded border border-line bg-elevated p-2"
              value={action} onChange={(event) => setAction(event.target.value === 'uninstall' ? 'uninstall' : 'revoke_now')}>
              <option value="uninstall">Uninstall &amp; Arsipkan</option>
              <option value="revoke_now">Cabut Akses Sekarang</option>
            </select>
          </label>
        )}
        <p className="text-xs text-muted">
          {action === 'uninstall'
            ? 'Agent yang sudah diizinkan secara lokal punya waktu hingga 15 menit untuk melaporkan hasil pembersihan.'
            : 'Sertifikat agent langsung dicabut. Bersihkan VPS secara lokal.'}
        </p>
        <label className="block">
          Kode MFA
          <input className="mt-1 block w-full rounded border border-line bg-elevated p-2"
            value={mfaCode} inputMode="numeric" autoComplete="one-time-code" maxLength={6}
            onChange={(event) => setMfaCode(event.target.value.replace(/\D/g, ''))} />
        </label>
        {mutation.isError && <p role="alert" className="text-rose-500">{mutation.error.message}</p>}
      </fieldset>
    </ConfirmActionDialog>
  );
}

export function ServerRetirementStatus({ id, onEmergency }: { id: string; onEmergency?: () => void }) {
  const query = useQuery({
    queryKey: ['asset', id, 'retirement'],
    queryFn: () => apiRequest<Retirement | null>(path(id)),
    refetchInterval: (query) => query.state.data?.status === 'pending' ? 5_000 : false,
  });
  const retirement = query.data;
  const message = retirement?.status === 'cleaned'
    ? 'VPS melaporkan pembersihan komponen agent selesai.'
    : retirement?.status === 'pending'
      ? 'Menunggu VPS menerima tugas atau melaporkan hasil pembersihan.'
      : retirement?.result_code === 'managed_files_remain'
        ? 'Akses dicabut. Periksa komponen atau konfigurasi yang memerlukan pemeriksaan manual di VPS.'
        : 'Akses dicabut. Pembersihan di VPS perlu dilakukan atau diverifikasi secara lokal.';

  return (
    <section aria-label="Pembersihan agent" className="rounded border border-line bg-surface p-4">
      {query.isError ? (
        <button type="button" className="text-signal underline" onClick={() => void query.refetch()}>
          Coba muat ulang status pembersihan
        </button>
      ) : (
        <p role="status" className="text-sm">{query.isPending ? 'Memuat status pembersihan…' : message}</p>
      )}
      {retirement?.status === 'pending' && onEmergency && (
        <button type="button" className="mt-2 text-sm text-rose-500 underline" onClick={onEmergency}>
          Cabut Akses Sekarang
        </button>
      )}
    </section>
  );
}
