import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Cpu, HardDrive, Package, ShieldOff } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useAuthoritativeRevokeAgent } from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import {
  ConfirmActionDialog,
  KpiStripSkeleton,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type { AssetTelemetryResponse } from '../types/api';
import { ServerDomainInventory } from '../components/ServerDomainInventory';
import { ManagedSshPanel } from '../components/ManagedSshPanel';
import { ServerSshPanel } from '../components/ServerSshPanel';
import { AgentOnboardingModal } from '../components/AgentOnboardingModal';
import { AgentExecutionControl } from '../components/AgentExecutionControl';

export function ServerDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { hasPermission } = useAuth();
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [updateOpen, setUpdateOpen] = useState(false);
  const revokeAgent = useAuthoritativeRevokeAgent();

  const telemetryQuery = useQuery({
    queryKey: ['asset', id, 'telemetry'],
    enabled: Boolean(id),
    queryFn: () => apiRequest<AssetTelemetryResponse>(`/api/v1/assets/${id}/telemetry`),
  });

  const data = telemetryQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link
            to="/servers"
            className="rounded border border-line bg-surface p-2 text-muted hover:text-ink"
            aria-label="Back to servers"
          >
            <ArrowLeft className="h-4 w-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-bold tracking-tight text-ink">
                {data?.name ?? 'Metrik server'}
              </h1>
              {data?.status && <StatusBadge status={data.status} />}
            </div>
            <p className="font-mono text-xs text-muted">
              {data?.agent
                ? `Agent ${data.agent.id} • Last heartbeat ${new Date(
                    data.agent.last_heartbeat_at,
                  ).toLocaleString()}`
                : 'No active mTLS agent enrolled'}
            </p>
            {data?.agent && !data.agent.revoked_at && (
              <p className="mt-1 text-xs text-muted">
                Remediasi {data.agent.remediation_mode === 'remediate_allowlisted' ? 'diaktifkan secara lokal' : 'read-only'}
                {' · '}{data.agent.remediation_key_fingerprint ? 'Public key dilaporkan oleh agent' : 'Public key belum dilaporkan'}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
        {data?.agent && !data.agent.revoked_at && hasPermission('agent.enroll') && (
          <button type="button" onClick={() => setUpdateOpen(true)}
            className="rounded-md border border-line bg-surface px-3 py-1.5 text-xs font-semibold text-ink hover:border-signal">
            Update Agent &amp; Siapkan Domain
          </button>
        )}
        {data?.agent && !data.agent.revoked_at && hasPermission('agent.revoke') && (
          <button
            type="button"
            onClick={() => setRevokeOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/20"
          >
            <ShieldOff className="h-3.5 w-3.5" />
            Revoke Agent mTLS
          </button>
        )}
        </div>
      </div>

      {id && data?.agent && !data.agent.revoked_at && updateOpen && hasPermission('agent.enroll') && (
        <AgentOnboardingModal key={id} asset={{ id, name: data.name }} onClose={() => setUpdateOpen(false)} update />
      )}

      {id && data?.agent && !data.agent.revoked_at && hasPermission('agent.enroll') && (
        <>
          <ManagedSshPanel key={id} assetId={id} />
          <ServerSshPanel assetId={id} />
        </>
      )}
      {id && data?.agent && !data.agent.revoked_at && (
        <AgentExecutionControl key={id} assetId={id} agent={data.agent}
          canChange={hasPermission('remediation.execute')} />
      )}

      {id && <ServerDomainInventory key={id} id={id} canImport={hasPermission('asset.write')} />}

      <SectionErrorBoundary sectionName="Host Metrics Summary">
        {telemetryQuery.isLoading ? (
          <KpiStripSkeleton />
        ) : telemetryQuery.isError ? (
          <QueryErrorState
            title="Unable to load host telemetry"
            error={telemetryQuery.error}
            onRetry={() => void telemetryQuery.refetch()}
          />
        ) : data ? (
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-line bg-line md:grid-cols-4">
            <div className="h-28 bg-surface p-4">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-muted">
                <Cpu className="h-3.5 w-3.5 text-signal" />
                CPU Utilization
              </div>
              <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-ink">
                {data.latest ? `${data.latest.cpu_usage_pct.toFixed(1)}%` : '—'}
              </p>
              <p className="mt-1.5 font-mono text-[11px] text-muted">
                Load 1m: {data.latest ? data.latest.load_avg_1m.toFixed(2) : '—'}
              </p>
            </div>

            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-muted">Memory Usage</p>
              <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-ink">
                {data.latest ? `${data.latest.ram_usage_pct.toFixed(1)}%` : '—'}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">
                Services: {data.latest?.services_healthy ? 'Healthy' : 'Check units'}
              </p>
            </div>

            <div className="h-28 bg-surface p-4">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-muted">
                <HardDrive className="h-3.5 w-3.5 text-signal" />
                Disk Utilization
              </div>
              <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-ink">
                {data.latest ? `${data.latest.disk_usage_pct.toFixed(1)}%` : '—'}
              </p>
              <p className="mt-1.5 font-mono text-[11px] text-muted">
                R/W bps: {data.latest ? `${data.latest.disk_read_bps}/${data.latest.disk_write_bps}` : '—'}
              </p>
            </div>

            <div className="h-28 bg-surface p-4">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-muted">
                <Package className="h-3.5 w-3.5 text-signal" />
                SBOM Inventory
              </div>
              <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-ink">
                {data.sbom_package_count}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">Indexed OS packages</p>
            </div>
          </div>
        ) : null}
      </SectionErrorBoundary>

      <SectionErrorBoundary sectionName="Recent Partitioned Telemetry Samples">
        <div className="space-y-3">
          <h2 className="text-sm font-semibold text-ink">Status koneksi terbaru</h2>
          {telemetryQuery.isLoading ? (
            <TableRowsSkeleton rows={5} columns={5} />
          ) : telemetryQuery.isError ? (
            <QueryErrorState
              title="Unable to load heartbeat samples"
              error={telemetryQuery.error}
              onRetry={() => void telemetryQuery.refetch()}
            />
          ) : !data || data.series.length === 0 ? (
            <div className="rounded-lg border border-dashed border-line bg-surface p-6 text-center text-xs text-muted">
              No partitioned server metrics ingested yet for this host.
            </div>
          ) : (
            <div role="region" aria-label="Riwayat koneksi server" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Timestamp</th>
                    <th className="px-4 py-2.5">CPU %</th>
                    <th className="px-4 py-2.5">RAM %</th>
                    <th className="px-4 py-2.5">Disk %</th>
                    <th className="px-4 py-2.5">Load 1m</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line font-mono tabular-nums">
                  {data.series.slice(-15).reverse().map((pt, idx) => (
                    <tr key={idx} className="h-11">
                      <td className="px-4 py-2 text-muted">
                        {new Date(pt.recorded_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2 text-ink">{pt.cpu_usage_pct.toFixed(1)}%</td>
                      <td className="px-4 py-2 text-ink">{pt.ram_usage_pct.toFixed(1)}%</td>
                      <td className="px-4 py-2 text-ink">{pt.disk_usage_pct.toFixed(1)}%</td>
                      <td className="px-4 py-2 text-ink">{pt.load_avg_1m.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </SectionErrorBoundary>

      <ConfirmActionDialog
        open={revokeOpen}
        title="Revoke Server Agent mTLS"
        description="Wait for backend confirmation before treating this host as disconnected. Existing client certificates are invalidated atomically."
        confirmLabel="Confirm Revoke"
        isPending={revokeAgent.isPending}
        onCancel={() => {
          if (!revokeAgent.isPending) setRevokeOpen(false);
        }}
        onConfirm={() => {
          if (!id) return;
          revokeAgent.mutate(id, {
            onSuccess: () => setRevokeOpen(false),
          });
        }}
      />
    </div>
  );
}
