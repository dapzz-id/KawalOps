import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../lib/api';
import { QueryErrorState, TableRowsSkeleton } from './UiPrimitives';

type Inventory = {
  hosts: { hostname: string; server: 'nginx' | 'apache'; port: number; tls: boolean; fingerprint: string }[];
  observed_at: string | null;
  state: 'reported' | 'stale' | 'unavailable' | 'disconnected';
};

export function ServerDomainInventory({ id, canImport }: { id: string; canImport: boolean }) {
  const [selected, setSelected] = useState<string[]>([]);
  const client = useQueryClient();
  const importDomains = useMutation({
    mutationFn: (hostnames: string[]) => apiRequest<{ created: number; existing: number }>(
      `/api/v1/assets/${id}/domains`, { method: 'POST', body: { hostnames } },
    ),
    onSuccess: () => {
      setSelected([]);
      return client.invalidateQueries({ queryKey: ['assets'] });
    },
  });
  const query = useQuery({
    queryKey: ['asset', id, 'domains'],
    queryFn: () => apiRequest<Inventory>(`/api/v1/assets/${id}/domains`),
    refetchInterval: 60_000,
  });
  const data = query.data;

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
              if (selected.length) importDomains.mutate(selected);
            }}>
              <fieldset disabled={importDomains.isPending}>
                <legend className="text-sm font-medium">Pilih domain untuk diimpor</legend>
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
              <button type="submit" disabled={!selected.length || importDomains.isPending}
                className="rounded bg-signal px-3 py-1.5 text-sm font-semibold text-slate-950 disabled:opacity-50">
                {importDomains.isPending ? 'Mengimpor…' : 'Impor domain'}
              </button>
              {importDomains.isSuccess && <p role="status" className="text-sm">{importDomains.data.created} domain diimpor. Domain baru masih perlu diverifikasi.</p>}
              {importDomains.isError && <p role="alert" className="text-sm">{importDomains.error.message}</p>}
            </form>
          )}
          {data.hosts.length > 0 && (
            <div className="overflow-x-auto">
              <table className="mt-3 w-full text-left text-sm">
                <thead><tr><th>Hostname</th><th>Layanan</th><th>Port</th></tr></thead>
                <tbody>
                  {data.hosts.map((host) => (
                    <tr className="border-t border-line" key={`${host.hostname}/${host.server}/${host.port}/${host.tls}/${host.fingerprint}`}>
                      <td className="py-2">{host.hostname}</td>
                      <td>{host.server === 'nginx' ? 'Nginx' : 'Apache'}</td>
                      <td>{host.tls ? 'HTTPS' : 'HTTP'} {host.port}</td>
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
