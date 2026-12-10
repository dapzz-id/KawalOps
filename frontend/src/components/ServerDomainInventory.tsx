import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../lib/api';
import { QueryErrorState, TableRowsSkeleton } from './UiPrimitives';

type ProofStatus = 'pending' | 'verified' | 'expired' | 'https_unconfirmed' | 'ambiguous_or_no_https' | 'import_required' | 'limit';

const proofLabels: Record<ProofStatus, string> = {
  pending: 'Menunggu bukti HTTPS',
  verified: 'Terverifikasi via agent',
  expired: 'Bukti kedaluwarsa atau agent berubah',
  https_unconfirmed: 'Bukti HTTPS gagal. Periksa origin atau aturan CDN.',
  ambiguous_or_no_https: 'Periksa virtual host HTTPS port 443',
  import_required: 'Impor domain atau periksa aset duplikat',
  limit: 'Batas bukti aktif agent tercapai',
};

type Inventory = {
  hosts: { hostname: string; server: 'nginx' | 'apache'; port: number; tls: boolean; fingerprint: string }[];
  observed_at: string | null;
  proof_ready: boolean;
  proofs: Record<string, ProofStatus>;
  state: 'reported' | 'stale' | 'unavailable' | 'disconnected';
};

export function ServerDomainInventory({ id, canImport, canVerify }: { id: string; canImport: boolean; canVerify: boolean }) {
  const [selected, setSelected] = useState<string[]>([]);
  const client = useQueryClient();
  const [batch, setBatch] = useState<Record<string, ProofStatus>>({});
  const importDomains = useMutation({
    mutationFn: (hostnames: string[]) => apiRequest<{ created: number; existing: number }>(
      `/api/v1/assets/${id}/domains`, { method: 'POST', body: { hostnames } },
    ),
    onSuccess: () => {
      setSelected([]);
      return client.invalidateQueries({ queryKey: ['assets'] });
    },
  });
  const verifyDomains = useMutation({
    mutationFn: async (hostnames: string[]) => {
      await apiRequest(`/api/v1/assets/${id}/domains`, { method: 'POST', body: { hostnames } });
      return apiRequest<{ results: { hostname: string; status: ProofStatus }[] }>(
        `/api/v1/assets/${id}/domains/verify`, { method: 'POST', body: { hostnames } },
      );
    },
    onSuccess: ({ results }) => {
      setBatch(Object.fromEntries(results.map(({ hostname, status }) => [hostname, status])));
      setSelected([]);
      void client.invalidateQueries({ queryKey: ['assets'] });
      return client.invalidateQueries({ queryKey: ['asset', id, 'domains'] });
    },
  });
  const query = useQuery({
    queryKey: ['asset', id, 'domains'],
    queryFn: () => apiRequest<Inventory>(`/api/v1/assets/${id}/domains`),
    refetchInterval: (current) => Object.values(current.state.data?.proofs ?? {}).includes('pending') ? 5_000 : 60_000,
  });
  const data = query.data;
  const proofs = data?.proofs;
  useEffect(() => {
    if (Object.values(proofs ?? {}).includes('verified')) void client.invalidateQueries({ queryKey: ['assets'] });
  }, [client, proofs]);

  return (
    <section aria-labelledby="server-domains-title" className="rounded border border-line bg-surface p-4">
      <h2 id="server-domains-title" className="text-sm font-semibold text-ink">Domain yang dilaporkan agent</h2>
      {query.isPending && <TableRowsSkeleton rows={2} columns={3} />}
      {query.isError && <QueryErrorState title="Inventaris domain gagal dimuat" error={query.error} onRetry={query.refetch} />}
      {data && (
        <>
          {data.state === 'unavailable' && <p className="mt-2 text-sm text-muted">Agent belum melaporkan domain.</p>}
          {data.state === 'disconnected' && <p className="mt-2 text-sm text-muted">Agent terputus.</p>}
          {data.state === 'stale' && <p className="mt-2 text-sm text-muted">Laporan agent sudah lama.</p>}
          {data.state === 'reported' && data.hosts.length === 0 && (
            <p className="mt-2 text-sm text-muted">Belum ditemukan hostname eksplisit pada konfigurasi yang didukung.</p>
          )}
          {data.observed_at && <p className="mt-2 text-xs text-muted">Dilaporkan {new Date(data.observed_at).toLocaleString()}</p>}
          {canImport && data.state === 'reported' && data.hosts.length > 0 && (
            <form className="my-3 space-y-2" onSubmit={(event) => {
              event.preventDefault();
              if (!selected.length) return;
              if (data.proof_ready && canVerify) verifyDomains.mutate(selected);
              else importDomains.mutate(selected);
            }}>
              {!data.proof_ready && <p className="text-sm text-muted">Aktifkan publikasi bukti HTTPS pada server atau verifikasi aset lewat DNS TXT atau HTTP.</p>}
              <fieldset disabled={importDomains.isPending || verifyDomains.isPending}>
                <legend className="text-sm font-medium">Pilih domain</legend>
                <div className="flex flex-wrap gap-3">
                  {[...new Set(data.hosts.map((host) => host.hostname))].sort().map((name) => (
                    <label key={name} className="flex items-center gap-1.5 text-sm">
                      <input type="checkbox" checked={selected.includes(name)}
                        disabled={!selected.includes(name) && selected.length >= 32}
                        onChange={(event) => setSelected((current) => event.target.checked
                          ? [...current, name] : current.filter((item) => item !== name))} />
                      {name}
                    </label>
                  ))}
                </div>
              </fieldset>
              <button type="submit" disabled={!selected.length || importDomains.isPending || verifyDomains.isPending}
                className="rounded bg-signal px-3 py-1.5 text-sm font-semibold text-slate-950 disabled:opacity-50">
                {importDomains.isPending || verifyDomains.isPending ? 'Memproses…' : data.proof_ready && canVerify ? 'Impor dan verifikasi via agent' : 'Impor domain'}
              </button>
              {importDomains.isSuccess && <p role="status" className="text-sm">{importDomains.data.created} domain diimpor. Domain baru masih perlu diverifikasi.</p>}
              {verifyDomains.isError && <p role="alert" className="text-sm">{verifyDomains.error.message}</p>}
              {Object.entries(batch).filter(([name, status]) => status !== 'pending' && !data.proofs?.[name]).map(([name, status]) => (
                <p key={name} role="status" className="text-sm">{name} · {proofLabels[status]}</p>
              ))}
              {importDomains.isError && <p role="alert" className="text-sm">{importDomains.error.message}</p>}
            </form>
          )}
          {data.hosts.length > 0 && (
            <div className="overflow-x-auto">
              <table className="mt-3 w-full text-left text-sm">
                <thead><tr><th>Hostname</th><th>Layanan</th><th>Port</th><th>Verifikasi</th></tr></thead>
                <tbody>
                  {data.hosts.map((host) => (
                    <tr className="border-t border-line" key={`${host.hostname}/${host.server}/${host.port}/${host.tls}/${host.fingerprint}`}>
                      <td className="py-2">{host.hostname}</td>
                      <td>{host.server === 'nginx' ? 'Nginx' : 'Apache'}</td>
                      <td>{host.tls ? 'HTTPS' : 'HTTP'} {host.port}</td>
                      <td>{proofLabels[data.proofs?.[host.hostname] ?? batch[host.hostname]] ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}
