import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Loader2, Plus, Server, ShieldOff, Terminal, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  useAuthoritativeDeleteAsset,
  useAuthoritativeRevokeAgent,
} from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  ActionableEmptyState,
  ConfirmActionDialog,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import { AgentOnboardingModal } from '../components/AgentOnboardingModal';
import type { AssetEnvironment, AssetRecord, AssetType } from '../types/api';

const ENV_FILTERS: ('All' | AssetEnvironment)[] = ['All', 'Production', 'Staging', 'QA'];

export function ServersPage() {
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [envFilter, setEnvFilter] = useState<'All' | AssetEnvironment>('All');
  const [createOpen, setCreateOpen] = useState(false);
  const [assetType, setAssetType] = useState<AssetType>('server');
  const [name, setName] = useState('');
  const [identifier, setIdentifier] = useState('');
  const [environment, setEnvironment] = useState<AssetEnvironment>('Production');
  const [labelsInput, setLabelsInput] = useState('');

  const [onboardingAsset, setOnboardingAsset] = useState<AssetRecord | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<AssetRecord | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AssetRecord | null>(null);

  const revokeAgent = useAuthoritativeRevokeAgent();
  const deleteAsset = useAuthoritativeDeleteAsset();

  const assetsQuery = useQuery({
    queryKey: ['assets', envFilter],
    queryFn: () => {
      const qs = envFilter === 'All' ? '' : `?environment=${encodeURIComponent(envFilter)}`;
      return apiRequest<AssetRecord[]>(`/api/v1/assets${qs}`);
    },
  });

  const createAssetMutation = useMutation({
    mutationFn: async () =>
      apiRequest<AssetRecord>('/api/v1/assets', {
        method: 'POST',
        body: {
          asset_type: assetType,
          name: name.trim(),
          identifier: identifier.trim(),
          environment,
          labels: labelsInput
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        },
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
      setCreateOpen(false);
      setName('');
      setIdentifier('');
      setLabelsInput('');
      pushToast({
        variant: 'success',
        title: 'Asset registered',
        message: `${created.name} added to ${created.environment}.`,
      });
      if (created.asset_type === 'server' && hasPermission('agent.enroll')) {
        setOnboardingAsset(created);
      }
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Unable to create asset',
        message: err instanceof Error ? err.message : 'Quota exceeded or invalid asset fields',
      });
    },
  });

  const assets = assetsQuery.data ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">Server dan aset terpantau</h1>
          <p className="text-xs text-muted">
            Daftarkan agen Linux, periksa metrik server, dan kelola kredensial mTLS.
          </p>
        </div>

        {hasPermission('asset.write') && (
          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90"
          >
            <Plus className="h-3.5 w-3.5" />
            Register Asset
          </button>
        )}
      </div>

      {/* Environment Filter Bar */}
      <div className="flex flex-wrap items-center gap-1.5">
        {ENV_FILTERS.map((env) => (
          <button
            key={env}
            type="button"
            onClick={() => setEnvFilter(env)}
            className={`rounded-md border px-3 py-1 text-xs font-medium ${
              envFilter === env
                ? 'border-signal bg-signal/15 text-signal'
                : 'border-line bg-surface text-muted hover:text-ink'
            }`}
          >
            {env}
          </button>
        ))}
      </div>

      <SectionErrorBoundary sectionName="Assets Inventory">
        {assetsQuery.isLoading ? (
          <TableRowsSkeleton rows={5} columns={6} />
        ) : assetsQuery.isError ? (
          <QueryErrorState
            title="Unable to load monitored assets"
            error={assetsQuery.error}
            onRetry={() => void assetsQuery.refetch()}
          />
        ) : assets.length === 0 ? (
          <ActionableEmptyState
            title="No monitored assets in this filter"
            description="Add a production Linux server or external target domain to track availability and vulnerabilities."
            actionLabel={hasPermission('asset.write') ? 'Add Server Asset' : undefined}
            onAction={hasPermission('asset.write') ? () => setCreateOpen(true) : undefined}
          />
        ) : (
          <div role="region" aria-label="Daftar server dan aset" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-4 py-2.5">Asset</th>
                  <th className="px-4 py-2.5">Type</th>
                  <th className="px-4 py-2.5">Environment</th>
                  <th className="px-4 py-2.5">State</th>
                  <th className="px-4 py-2.5">Labels</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {assets.map((asset) => (
                  <tr key={asset.id} className="h-12 hover:bg-elevated/60">
                    <td className="px-4 py-2">
                      {asset.asset_type === 'server' ? (
                        <Link
                          to={`/servers/${asset.id}`}
                          className="font-semibold text-ink hover:text-signal"
                        >
                          {asset.name}
                        </Link>
                      ) : (
                        <span className="font-semibold text-ink">{asset.name}</span>
                      )}
                      <p className="font-mono text-[11px] text-muted">{asset.identifier}</p>
                    </td>
                    <td className="px-4 py-2 font-mono capitalize text-muted">
                      {asset.asset_type.replace('_', ' ')}
                    </td>
                    <td className="px-4 py-2">{asset.environment}</td>
                    <td className="px-4 py-2">
                      <StatusBadge
                        status={asset.status ?? asset.verification_status ?? 'registered'}
                      />
                    </td>
                    <td className="px-4 py-2">
                      <div className="flex flex-wrap gap-1">
                        {asset.labels.map((lbl) => (
                          <span
                            key={lbl}
                            className="rounded border border-line bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-muted"
                          >
                            {lbl}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-2 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {asset.asset_type === 'server' && hasPermission('agent.enroll') && (
                          <button
                            type="button"
                            onClick={() => setOnboardingAsset(asset)}
                            className="inline-flex items-center gap-1 rounded border border-signal/40 bg-signal/10 px-2 py-1 text-[11px] font-medium text-signal hover:bg-signal/20"
                          >
                            <Terminal className="h-3 w-3" />
                            Enroll
                          </button>
                        )}
                        {asset.asset_type === 'server' &&
                          asset.status === 'active' &&
                          hasPermission('agent.revoke') && (
                            <button
                              type="button"
                              onClick={() => setRevokeTarget(asset)}
                              className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-300 hover:bg-amber-500/20"
                            >
                              <ShieldOff className="h-3 w-3" />
                              Revoke
                            </button>
                          )}
                        {hasPermission('asset.delete') && (
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(asset)}
                            className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-400 hover:bg-rose-500/20"
                            aria-label={`Delete ${asset.name}`}
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionErrorBoundary>

      {/* Register Asset Modal */}
      {createOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createAssetMutation.mutate();
            }}
            className="w-full max-w-md space-y-4 rounded-lg border border-line bg-surface p-5 text-xs shadow-2xl"
          >
            <div className="flex items-center gap-2 border-b border-line pb-3">
              <Server className="h-4 w-4 text-signal" />
              <h2 className="text-sm font-semibold text-ink">Register New Asset</h2>
            </div>

            <div>
              <label htmlFor="asset-type" className="block font-medium text-ink">
                Asset Type
              </label>
              <select
                id="asset-type"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value as AssetType)}
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
              >
                <option value="server">Linux Server (Agent)</option>
                <option value="domain">Domain / Subdomain</option>
                <option value="api_endpoint">API Endpoint</option>
                <option value="mobile_app">Mobile App (.apk / .ipa)</option>
              </select>
            </div>

            <div>
              <label htmlFor="asset-name" className="block font-medium text-ink">
                Display Name
              </label>
              <input
                id="asset-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-api-jkt-01"
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="asset-identifier" className="block font-medium text-ink">
                Hostname / Identifier
              </label>
              <input
                id="asset-identifier"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="10.20.1.15 or api.company.id"
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-ink focus:border-signal focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="asset-env" className="block font-medium text-ink">
                  Environment
                </label>
                <select
                  id="asset-env"
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
                >
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="QA">QA</option>
                </select>
              </div>
              <div>
                <label htmlFor="asset-labels" className="block font-medium text-ink">
                  Labels (comma-separated)
                </label>
                <input
                  id="asset-labels"
                  value={labelsInput}
                  onChange={(e) => setLabelsInput(e.target.value)}
                  placeholder="critical, nginx"
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="rounded-md border border-line bg-elevated px-3 py-1.5 font-medium text-muted hover:text-ink"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={createAssetMutation.isPending}
                className="inline-flex items-center gap-1.5 rounded-md bg-signal px-3.5 py-1.5 font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {createAssetMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Save Asset
              </button>
            </div>
          </form>
        </div>
      )}

      <AgentOnboardingModal key={onboardingAsset?.id ?? 'closed'} asset={onboardingAsset} onClose={() => setOnboardingAsset(null)} />

      {/* Pessimistic Confirmation: Revoke Agent mTLS Credentials */}
      <ConfirmActionDialog
        open={Boolean(revokeTarget)}
        title={`Revoke Agent — ${revokeTarget?.name ?? ''}`}
        description="This immediately invalidates active mTLS certificates and pending enrollment tokens for this server. Telemetry ingest will stop until re-enrolled."
        confirmLabel="Revoke Credentials"
        isPending={revokeAgent.isPending}
        onCancel={() => {
          if (!revokeAgent.isPending) setRevokeTarget(null);
        }}
        onConfirm={() => {
          if (!revokeTarget) return;
          revokeAgent.mutate(revokeTarget.id, {
            onSuccess: () => setRevokeTarget(null),
          });
        }}
      />

      {/* Pessimistic Confirmation: Delete Asset Permanently */}
      <ConfirmActionDialog
        open={Boolean(deleteTarget)}
        title={`Delete Asset — ${deleteTarget?.name ?? ''}`}
        description="Permanently removes this asset from active monitoring and revokes bound agent tokens. Action is recorded in audit logs and waits for Backend confirmation."
        confirmLabel="Delete Permanently"
        isPending={deleteAsset.isPending}
        onCancel={() => {
          if (!deleteAsset.isPending) setDeleteTarget(null);
        }}
        onConfirm={() => {
          if (!deleteTarget) return;
          deleteAsset.mutate(deleteTarget.id, {
            onSuccess: () => setDeleteTarget(null),
          });
        }}
      />
    </div>
  );
}
