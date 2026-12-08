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
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">Security Posture Overview</h1>
          <p className="text-xs text-muted">
            Aggregated telemetry, server readiness, and prioritized risk queue
          </p>
        </div>

        <div className="flex items-center gap-2">
          {hasPermission('agent.enroll') && pendingServers[0] && (
            <button
              type="button"
              onClick={() => setOnboardingAsset(pendingServers[0])}
              className="inline-flex items-center gap-1.5 rounded-md border border-signal/40 bg-signal/15 px-3 py-1.5 text-xs font-semibold text-signal hover:bg-signal/25"
            >
              <Plus className="h-3.5 w-3.5" />
              Install Pending Agent
            </button>
          )}
          <Link
            to="/servers"
            className="inline-flex items-center gap-1.5 rounded-md border border-line bg-elevated px-3 py-1.5 text-xs font-medium text-ink hover:border-signal/50"
          >
            <Server className="h-3.5 w-3.5 text-signal" />
            Manage Assets
          </Link>
        </div>
      </div>

      {/* KPI Strip with fixed-height Skeleton Shimmer */}
      <SectionErrorBoundary sectionName="KPI Telemetry Strip">
        {kpiQuery.isLoading ? (
          <KpiStripSkeleton />
        ) : kpiQuery.isError ? (
          <QueryErrorState
            title="Unable to load security posture KPIs"
            error={kpiQuery.error}
            onRetry={() => void kpiQuery.refetch()}
          />
        ) : kpi ? (
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-line bg-line md:grid-cols-4">
            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Security Posture
              </p>
              <p className="mt-2 font-mono text-3xl font-bold tabular-nums text-ink">
                {kpi.has_data ? `${kpi.security_posture_score}` : '—'}
                {kpi.has_data && <span className="ml-1 text-sm font-normal text-muted">/ 100</span>}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">
                {kpi.counted_assets} assets evaluated
              </p>
            </div>

            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Fleet Servers
              </p>
              <div className="mt-2 flex items-baseline gap-3 font-mono tabular-nums">
                <span className="text-3xl font-bold text-emerald-400">{kpi.servers.active}</span>
                <span className="text-xs text-muted">online</span>
                <span className="text-lg font-semibold text-rose-400">{kpi.servers.offline}</span>
                <span className="text-xs text-muted">offline</span>
              </div>
              <p className="mt-1.5 text-[11px] text-muted">Read-only mTLS heartbeat status</p>
            </div>

            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted">
                Critical & High Open
              </p>
              <div className="mt-2 flex items-baseline gap-3 font-mono tabular-nums">
                <span className="text-3xl font-bold text-rose-400">{kpi.findings.critical}</span>
                <span className="text-xs text-muted">crit</span>
                <span className="text-2xl font-bold text-orange-400">{kpi.findings.high}</span>
                <span className="text-xs text-muted">high</span>
              </div>
              <p className="mt-1.5 text-[11px] text-muted">
                {kpi.findings.medium} medium • {kpi.findings.low} low
              </p>
            </div>

            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-muted">
                AI Copilot Quota
              </p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-ink">
                {profileQuery.data
                  ? `${profileQuery.data.quotas.ai_queries_monthly.used} / ${
                      profileQuery.data.quotas.ai_queries_monthly.limit ?? '∞'
                    }`
                  : '—'}
              </p>
              <p className="mt-1.5 text-[11px] text-muted">
                Plan: {profileQuery.data?.subscription.plan_name ?? 'Trial'} (
                {profileQuery.data?.quotas.server_agents.used ?? 0}/
                {profileQuery.data?.quotas.server_agents.limit ?? '∞'} agents)
              </p>
            </div>
          </div>
        ) : null}
      </SectionErrorBoundary>

      {/* Priority Findings Table */}
      <SectionErrorBoundary sectionName="Priority Risk Queue">
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-signal" />
              <h2 className="text-sm font-semibold text-ink">Top Active Findings</h2>
            </div>
            <Link
              to="/findings"
              className="inline-flex items-center gap-1 text-xs font-medium text-signal hover:underline"
            >
              View full triage board
              <ArrowRight className="h-3 w-3" />
            </Link>
          </div>

          {findingsQuery.isLoading ? (
            <TableRowsSkeleton rows={5} columns={5} />
          ) : findingsQuery.isError ? (
            <QueryErrorState
              title="Unable to load active findings"
              error={findingsQuery.error}
              onRetry={() => void findingsQuery.refetch()}
            />
          ) : openFindings.length === 0 ? (
            <ActionableEmptyState
              title="No active open findings yet"
              description="Enroll a Linux server agent or verify a production domain to start ingesting telemetry and CVE matches."
              actionLabel={hasPermission('asset.write') ? 'Register First Server' : undefined}
              onAction={
                hasPermission('asset.write') ? () => navigate('/servers') : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Finding</th>
                    <th className="px-4 py-2.5">Risk</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Last Seen</th>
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
                      <td className="max-w-md truncate px-4 py-2 font-medium text-ink">
                        {finding.title}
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
        </div>
      </SectionErrorBoundary>

      <AgentOnboardingModal asset={onboardingAsset} onClose={() => setOnboardingAsset(null)} />
      <FindingDetailDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
