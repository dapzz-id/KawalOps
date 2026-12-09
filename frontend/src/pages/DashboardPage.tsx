import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Plus, Server, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import {
  ActionableEmptyState,
  KpiStripSkeleton,
  QueryErrorState,
  SectionErrorBoundary,
  SeverityBadge,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import { AgentOnboardingModal } from '../components/AgentOnboardingModal';
import { FindingDetailDrawer } from '../components/FindingDetailDrawer';
import type {
  AssetRecord,
  DashboardKpiResponse,
  FindingRecord,
  TenantProfileResponse,
} from '../types/api';

export function DashboardPage() {
  const { hasPermission } = useAuth();
  const navigate = useNavigate();
  const [onboardingAsset, setOnboardingAsset] = useState<AssetRecord | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);

  const kpiQuery = useQuery({
    queryKey: ['dashboard', 'kpi'],
    queryFn: () => apiRequest<DashboardKpiResponse>('/api/v1/dashboard/kpi'),
  });

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile'],
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const findingsQuery = useQuery({
    queryKey: ['findings', { limit: 6 }],
    enabled: hasPermission('finding.read'),
    queryFn: () => apiRequest<FindingRecord[]>('/api/v1/findings'),
  });

  const assetsQuery = useQuery({
    queryKey: ['assets', { overview: true }],
    enabled: hasPermission('asset.read'),
    queryFn: () => apiRequest<AssetRecord[]>('/api/v1/assets'),
  });

  const kpi = kpiQuery.data;
  const openFindings = (findingsQuery.data ?? [])
    .filter((f) => f.status === 'open' || f.status === 'in_progress')
    .slice(0, 6);

  const pendingServers = (assetsQuery.data ?? []).filter(
    (a) => a.asset_type === 'server' && a.status === 'pending_enrollment',
  );

  return (
    <div className="operations-dashboard space-y-6">
      <header className="operations-summary flex flex-wrap items-end justify-between gap-4 rounded-xl p-5 sm:p-7">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">Ringkasan keamanan</h1>
          <p className="text-xs">
            Pantau kondisi server dan tinjau risiko yang paling mendesak.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {hasPermission('agent.enroll') && pendingServers[0] && (
            <button
              type="button"
              onClick={() => setOnboardingAsset(pendingServers[0])}
              className="operations-primary inline-flex items-center gap-2 rounded-md px-4 py-2 font-semibold"
            >
              <Plus className="h-3.5 w-3.5" />
              Pasang agen
            </button>
          )}
          <Link
            to="/servers"
            className="operations-secondary inline-flex items-center gap-2 rounded-md border px-4 py-2 font-semibold"
          >
            <Server className="h-4 w-4" />
            Kelola server
          </Link>
        </div>
      </header>

      {/* KPI Strip with fixed-height Skeleton Shimmer */}
      <SectionErrorBoundary sectionName="KPI Telemetry Strip">
        {kpiQuery.isLoading ? (
          <KpiStripSkeleton />
        ) : kpiQuery.isError ? (
          <QueryErrorState
            title="Ringkasan keamanan gagal dimuat"
            error={kpiQuery.error}
            onRetry={() => void kpiQuery.refetch()}
          />
        ) : kpi ? (
          <div className="dashboard-metrics">
            <div className="dashboard-metric dashboard-metric--priority">
              <p className="text-base font-semibold text-ink">
                Temuan terbuka
              </p>
              <div className="mt-2 flex flex-wrap items-baseline gap-x-2 gap-y-1 tabular-nums">
                <span className="text-3xl font-bold text-rose-400">{kpi.findings.critical}</span>
                <span className="text-xs text-muted">Kritis</span>
                <span className="text-2xl font-bold text-orange-400">{kpi.findings.high}</span>
                <span className="text-xs text-muted">Tinggi</span>
              </div>
              <p className="mt-1.5 text-[11px] text-muted">
                {kpi.findings.medium} sedang, {kpi.findings.low} rendah
              </p>
            </div>

            <div className="dashboard-metric">
              <p className="text-base font-semibold text-ink">
                Skor keamanan
              </p>
              <p className="mt-2 text-3xl font-bold tabular-nums text-ink">
                {kpi.has_data ? `${kpi.security_posture_score}` : '—'}
                {kpi.has_data && <span className="ml-1 text-sm font-normal text-muted">/ 100</span>}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">
                {kpi.counted_assets} aset telah dinilai
              </p>
            </div>

            <div className="dashboard-metric">
              <p className="text-base font-semibold text-ink">
                Kuota AI Copilot
              </p>
              <p className="mt-2 text-2xl font-bold tabular-nums text-ink">
                {profileQuery.data
                  ? `${profileQuery.data.quotas.ai_queries_monthly.used} / ${
                      profileQuery.data.quotas.ai_queries_monthly.limit ?? '∞'
                    }`
                  : '—'}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">
                Paket {profileQuery.data?.subscription.plan_name ?? 'Trial'} (
                {profileQuery.data?.quotas.server_agents.used ?? 0}/
                {profileQuery.data?.quotas.server_agents.limit ?? '∞'} agen)
              </p>
            </div>
          </div>
        ) : null}
      </SectionErrorBoundary>

      <div className="operations-detail-grid">
        <SectionErrorBoundary sectionName="Priority Risk Queue">
          <section className="operations-panel min-w-0 space-y-4" aria-labelledby="findings-priority">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-signal" />
                <h2 id="findings-priority" className="font-semibold text-ink">Temuan yang perlu ditinjau</h2>
              </div>
              <Link
                to="/findings"
                className="inline-flex items-center gap-1 text-xs font-medium text-signal hover:underline"
              >
                Lihat semua temuan
                <ArrowRight className="h-3 w-3" />
              </Link>
            </div>

            {findingsQuery.isLoading ? (
              <TableRowsSkeleton rows={5} columns={5} />
            ) : findingsQuery.isError ? (
              <QueryErrorState
                title="Temuan aktif gagal dimuat"
                error={findingsQuery.error}
                onRetry={() => void findingsQuery.refetch()}
              />
            ) : openFindings.length === 0 ? (
              <ActionableEmptyState
                title="Belum ada temuan terbuka"
                description="Daftarkan agen Linux atau verifikasi domain untuk mulai memantau data keamanan dan temuan CVE."
                actionLabel={hasPermission('asset.write') ? 'Daftarkan server' : undefined}
                onAction={
                  hasPermission('asset.write') ? () => navigate('/servers') : undefined
                }
              />
            ) : (
              <div role="region" aria-label="Temuan yang perlu ditinjau" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                    <tr>
                      <th className="px-4 py-2.5">Keparahan</th>
                      <th className="px-4 py-2.5">Temuan</th>
                      <th className="px-4 py-2.5">Risiko</th>
                      <th className="px-4 py-2.5">Status</th>
                      <th className="px-4 py-2.5">Terakhir terlihat</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {openFindings.map((finding) => (
                      <tr
                        key={finding.id}
                        onClick={() => setSelectedFinding(finding)}
                        className="h-12 cursor-pointer transition-colors hover:bg-elevated/70"
                      >
                        <td className="px-4 py-2">
                          <SeverityBadge severity={finding.severity} />
                        </td>
                        <td className="max-w-md px-4 py-2">
                          <button type="button" className="text-left font-semibold text-ink hover:text-signal">
                            {finding.title}
                          </button>
                        </td>
                        <td className="px-4 py-2 font-mono tabular-nums text-ink">
                          {finding.contextual_risk_score.toFixed(1)}
                        </td>
                        <td className="px-4 py-2">
                          <StatusBadge status={finding.status} />
                        </td>
                        <td className="px-4 py-2 font-mono text-muted">
                          {new Date(finding.last_seen_at).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </SectionErrorBoundary>

        <section className="operations-panel min-w-0 space-y-4" aria-labelledby="server-health">
          <div className="flex items-center gap-2.5">
            <Server className="h-5 w-5 shrink-0 text-signal" aria-hidden="true" />
            <h2 id="server-health" className="font-semibold text-ink">Kesehatan server</h2>
          </div>
          {kpi ? (
            <>
              <dl className="operations-server-list">
                <div><dt>Server aktif</dt><dd className="text-emerald-400">{kpi.servers.active}</dd></div>
                <div><dt>Server offline</dt><dd className="text-rose-400">{kpi.servers.offline}</dd></div>
              </dl>
              <p className="text-sm text-muted">Status koneksi agen melalui mTLS.</p>
              {hasPermission('asset.read') && (
                <Link to="/servers" className="inline-flex min-h-11 items-center gap-2 font-semibold text-signal hover:underline">
                  Lihat daftar server <ArrowRight size={16} aria-hidden="true" />
                </Link>
              )}
            </>
          ) : kpiQuery.isLoading ? (
            <div className="skeleton-shimmer h-28 rounded-lg" aria-hidden="true" />
          ) : (
            <p className="text-sm text-muted">Status server belum tersedia.</p>
          )}
        </section>
      </div>

      <AgentOnboardingModal key={onboardingAsset?.id ?? 'closed'} asset={onboardingAsset} onClose={() => setOnboardingAsset(null)} />
      <FindingDetailDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
