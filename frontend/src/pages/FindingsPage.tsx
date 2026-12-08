import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ShieldAlert, Sparkles } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useOptimisticFindingTriage } from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import {
  ActionableEmptyState,
  QueryErrorState,
  SectionErrorBoundary,
  SeverityBadge,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import { FindingDetailDrawer } from '../components/FindingDetailDrawer';
import type {
  FindingRecord,
  FindingSeverity,
  FindingStatus,
  OptimisticFindingStatus,
} from '../types/api';

const STATUS_OPTIONS: ('all' | FindingStatus)[] = [
  'all',
  'open',
  'in_progress',
  'resolved',
  'false_positive',
  'accepted_risk',
];

const SEVERITY_OPTIONS: ('all' | FindingSeverity)[] = [
  'all',
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

const QUICK_TRIAGE_ACTIONS: { status: OptimisticFindingStatus; label: string }[] = [
  { status: 'open', label: 'Open' },
  { status: 'in_progress', label: 'In Progress' },
  { status: 'resolved', label: 'Resolved' },
  { status: 'false_positive', label: 'False Positive' },
];

export function FindingsPage() {
  const { hasPermission } = useAuth();
  const [statusFilter, setStatusFilter] = useState<'all' | FindingStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);

  const optimisticTriage = useOptimisticFindingTriage();

  const findingsQuery = useQuery({
    queryKey: ['findings', { statusFilter, severityFilter }],
    queryFn: () => {
      const params = new URLSearchParams();
      if (statusFilter !== 'all') params.set('status', statusFilter);
      if (severityFilter !== 'all') params.set('severity', severityFilter);
      const qs = params.toString();
      return apiRequest<FindingRecord[]>(`/api/v1/findings${qs ? `?${qs}` : ''}`);
    },
  });

  const canTriage = hasPermission('finding.triage');
  const findings = findingsQuery.data ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">Temuan keamanan</h1>
          <p className="text-xs text-muted">
            Tinjau temuan berdasarkan skor risiko dan perbarui status tindak lanjut.
          </p>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-surface p-3 text-xs">
        <div className="flex items-center gap-2">
          <label htmlFor="filter-status" className="text-muted">
            Status
          </label>
          <select
            id="filter-status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | FindingStatus)}
            className="rounded border border-line bg-elevated px-2.5 py-1 text-ink focus:border-signal focus:outline-none"
          >
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt === 'all' ? 'All Statuses' : opt.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2">
          <label htmlFor="filter-severity" className="text-muted">
            Severity
          </label>
          <select
            id="filter-severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as 'all' | FindingSeverity)}
            className="rounded border border-line bg-elevated px-2.5 py-1 text-ink focus:border-signal focus:outline-none"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt === 'all' ? 'All Severities' : opt}
              </option>
            ))}
          </select>
        </div>

        <div className="ml-auto flex items-center gap-1.5 text-[11px] text-muted">
          <ShieldAlert className="h-3.5 w-3.5 text-signal" />
          <span>
            {findingsQuery.isError ? 'Failed to load findings' : `${findings.length} findings shown`}
          </span>
        </div>
      </div>

      <SectionErrorBoundary sectionName="Findings Triage Table">
        {findingsQuery.isLoading ? (
          <TableRowsSkeleton rows={6} columns={6} />
        ) : findingsQuery.isError ? (
          <QueryErrorState
            title="Unable to load findings"
            error={findingsQuery.error}
            onRetry={() => void findingsQuery.refetch()}
          />
        ) : findings.length === 0 ? (
          <ActionableEmptyState
            title="No findings match current filter"
            description="Adjust severity/status filters or wait for enrolled server agents to submit their next SBOM and CIS check."
            actionLabel={
              statusFilter !== 'all' || severityFilter !== 'all' ? 'Reset Filters' : undefined
            }
            onAction={() => {
              setStatusFilter('all');
              setSeverityFilter('all');
            }}
          />
        ) : (
          <div role="region" aria-label="Daftar temuan keamanan" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Finding</th>
                  <th className="px-4 py-2.5">Risk</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Quick Triage</th>
                  <th className="px-4 py-2.5 text-right">Copilot / Disposition</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {findings.map((finding) => (
                  <tr key={finding.id} className="h-12 hover:bg-elevated/60">
                    <td className="px-4 py-2">
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td className="max-w-sm px-4 py-2">
                      <button
                        type="button"
                        onClick={() => setSelectedFinding(finding)}
                        className="text-left font-semibold text-ink hover:text-signal"
                      >
                        {finding.title}
                      </button>
                      <p className="font-mono text-[11px] text-muted">
                        Exposure: {finding.exposure}
                      </p>
                    </td>
                    <td className="px-4 py-2 font-mono tabular-nums text-ink">
                      {finding.contextual_risk_score.toFixed(1)}
                    </td>
                    <td className="px-4 py-2">
                      <StatusBadge status={finding.status} />
                    </td>
                    <td className="px-4 py-2">
                      {canTriage && finding.status !== 'accepted_risk' ? (
                        <div className="flex flex-wrap gap-1">
                          {QUICK_TRIAGE_ACTIONS.map((act) => (
                            <button
                              key={act.status}
                              type="button"
                              disabled={finding.status === act.status}
                              onClick={() =>
                                optimisticTriage.mutate({
                                  findingId: finding.id,
                                  status: act.status,
                                })
                              }
                              className={`rounded border px-2 py-0.5 text-[11px] font-medium disabled:opacity-45 ${
                                finding.status === act.status
                                  ? 'border-signal bg-signal/15 text-signal'
                                  : 'border-line bg-elevated text-muted hover:border-signal/50 hover:text-ink'
                              }`}
                            >
                              {act.label}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[11px] text-muted">Locked / Read-only</span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedFinding(finding)}
                        className="inline-flex items-center gap-1 rounded border border-line bg-elevated px-2.5 py-1 text-[11px] font-medium text-ink hover:border-signal/50"
                      >
                        <Sparkles className="h-3 w-3 text-signal" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionErrorBoundary>

      <FindingDetailDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
