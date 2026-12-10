import { lazy, Suspense, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../lib/api';
import { AgentOnboardingModal } from './AgentOnboardingModal';
import { ConfirmActionDialog } from './UiPrimitives';

const BrowserSshDialog = lazy(() => import('./BrowserSshDialog'));

type Device = { id: string; created_at: string };
type Connection = { state: 'pending' } | {
  state: 'ready';
  profile: { device_id: string; host_key_fingerprint: string; ca_fingerprint: string };
  ticket: { device_id: string; certificate: string };
};

function downloadProfile(profile: object) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(profile)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'kawalops-server.json';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 3000);
}

export function ManagedSshPanel({ assetId }: { assetId: string }) {
  const [browser, setBrowser] = useState<false | "connect" | "register">(false);
  const [deviceOverride, setDevice] = useState('');
  const [register, setRegister] = useState(false);
  const [revoking, setRevoking] = useState('');
  const [mfa, setMfa] = useState('');
  const queryClient = useQueryClient();
  const path = `/api/v1/assets/${assetId}/ssh/connections`;
  const devices = useQuery({
    queryKey: ['asset', assetId, 'ssh-devices'],
    queryFn: () => apiRequest<{ devices: Device[]; available: boolean; browser_available?: boolean }>(`/api/v1/assets/${assetId}/ssh/devices`),
    refetchInterval: 45_000,
  });
  const availableDevices = devices.data?.devices ?? [];
  const device = availableDevices.some((item) => item.id === deviceOverride) ? deviceOverride : availableDevices[0]?.id ?? '';
  const request = useMutation({
    mutationFn: () => apiRequest<{id: string}>(path, { method:'POST', body:{ device_id: device } }),
  });
  const revoke = useMutation({
    mutationFn: () => apiRequest(`/api/v1/assets/${assetId}/ssh/devices/${revoking}/revoke`, {
      method: 'POST', body: { mfa_code: mfa },
    }),
    onSuccess: async () => {
      setRevoking('');
      setMfa('');
      request.reset();
      await queryClient.invalidateQueries({ queryKey: ['asset', assetId, 'ssh-devices'] });
    },
  });
  const ticket = useQuery({
    queryKey: ['asset', assetId, 'ssh-connection', request.data?.id],
    queryFn: () => apiRequest<Connection>(`${path}/${request.data?.id}`),
    enabled: Boolean(request.data?.id),
    retry: false,
    refetchInterval: (query) => query.state.status === 'error' || query.state.data?.state === 'ready' ? false : 3000,
  });
  if (!devices.data) return null;
  const browserAvailable = devices.data.browser_available === true;
  const value = ticket.data;
  const link = value?.state === 'ready'
    ? `kawalops-ssh://connect/${btoa(JSON.stringify(value.ticket)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')}`
    : undefined;
  return (
    <section className="rounded border border-line bg-surface p-4" aria-label="Akses SSH terkelola">
      <h2 className="text-sm font-semibold">SSH terkelola</h2>
      {!devices.data.available && <p className="mt-2 text-sm text-muted">Menunggu agent dan penerbit SSH siap. Periksa hasil instalasi pada VPS.</p>}
      {device && <label className="mt-2 block text-sm">Perangkat SSH
        <select className="ml-2 rounded border border-line bg-elevated p-1" value={device}
          disabled={request.isPending || (value?.state === 'pending' && !ticket.isError)}
          onChange={(event) => { request.reset(); setDevice(event.target.value); }}>
          {availableDevices.map((item) => <option key={item.id} value={item.id}>{item.id.slice(0, 8)} · {new Date(item.created_at).toLocaleDateString()}</option>)}
        </select>
      </label>}
      <div className="mt-2 flex flex-wrap gap-2">
      {devices.data.available && browserAvailable && <button type="button" className="mt-2 rounded bg-signal px-3 py-1.5 text-sm font-semibold text-slate-950"
        onClick={() => setBrowser('connect')}>Buka SSH</button>}
      {devices.data.available && !browserAvailable && device && <button type="button" className="mt-2 rounded bg-signal px-3 py-1.5 text-sm font-semibold text-slate-950 disabled:opacity-50"
        disabled={request.isPending || (value?.state === 'pending' && !ticket.isError)} onClick={() => request.mutate()}>
        Siapkan koneksi SSH
      </button>}
      <button type="button" className="rounded border border-line px-2 py-1 text-sm"
        disabled={!devices.data.available}
        onClick={() => browserAvailable ? setBrowser('register') : setRegister(true)}>Tambah perangkat</button>
      {device && <button type="button" className="rounded border border-line px-2 py-1 text-sm"
        onClick={() => { revoke.reset(); setMfa(''); setRevoking(device); }}>Cabut perangkat</button>}
      </div>
      {browser && <Suspense fallback={<p role="status">Memuat terminal SSH…</p>}>
        <BrowserSshDialog assetId={assetId} registerNew={browser === 'register'} deviceIds={availableDevices.map(item => item.id)}
          onRegistered={() => { void queryClient.invalidateQueries({ queryKey: ['asset', assetId, 'ssh-devices'] }); }}
          onClose={() => setBrowser(false)} />
      </Suspense>}
      {register && <AgentOnboardingModal asset={{ id: assetId, name: 'Server' }} onClose={() => setRegister(false)} registerManagedDevice />}
      <ConfirmActionDialog open={Boolean(revoking)} title="Cabut perangkat SSH"
        description="Sertifikat yang sudah diterbitkan tetap berlaku sampai masa berlakunya habis."
        confirmLabel="Cabut perangkat" confirmDisabled={!/^\d{6}$/.test(mfa)} isPending={revoke.isPending}
        onConfirm={() => revoke.mutate()} onCancel={() => setRevoking('')}>
        <label className="block text-sm">Kode MFA baru
          <input className="ml-2 rounded border border-line bg-elevated p-1" value={mfa} inputMode="numeric"
            autoComplete="one-time-code" maxLength={6} onChange={(event) => setMfa(event.target.value)} />
        </label>
        {revoke.error && <p role="alert" className="text-sm text-rose-500">{revoke.error.message}</p>}
      </ConfirmActionDialog>
      {request.error && <p role="alert" className="mt-2 text-sm text-rose-500">{request.error.message}</p>}
      {ticket.isError && <p role="alert" className="mt-2 text-sm text-rose-500">Koneksi berakhir atau akses dicabut. Siapkan koneksi baru.</p>}
      {(request.isPending || (request.isSuccess && !ticket.isError && !link)) && <p role="status" className="mt-2 text-sm">Menunggu sertifikat dari server…</p>}
      {value?.state === 'ready' && link && !ticket.isError && (
        <div className="mt-3 flex flex-wrap items-center gap-3 text-sm">
          <a className="font-semibold text-signal underline" href={link}>Buka SSH</a>
          <button type="button" className="text-signal underline" onClick={() => downloadProfile(value.profile)}>
            Unduh profil untuk pendaftaran pertama
          </button>
        </div>
      )}
    </section>
  );
}
