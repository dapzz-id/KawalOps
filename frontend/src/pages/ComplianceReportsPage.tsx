import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Download,
  FileCheck2,
  FileText,
  Info,
  Loader2,
  Lock,
} from 'lucide-react';
import { apiRequest, formatBytes } from '../lib/api';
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
import type {
  ComplianceDownloadTicket,
  ComplianceFramework,
  ComplianceReportRecord,
  TenantProfileResponse,
} from '../types/api';

const FRAMEWORKS: {
  id: ComplianceFramework;
  label: string;
  minTier: string;
  description: string;
}[] = [
  {
    id: 'technical_summary',
    label: 'Technical Summary',
    minTier: 'Lite+',
    description: 'OS CVE, CIS hardening, external posture, and mobile findings summary (30d+)',
  },
  {
    id: 'executive_technical',
    label: 'Executive & Technical',
    minTier: 'Standar+',
    description: 'Executive risk KPIs paired with prioritized technical exposure mapping (60d+)',
  },
  {
    id: 'uu_pdp',
    label: 'UU PDP Compliance (UU No. 27/2022)',
    minTier: 'Plus+',
    description: 'Pasal 35, 36, 39, 46 personal data protection security control matrix (90d+)',
  },
  {
    id: 'iso_27001',
    label: 'ISO/IEC 27001:2022 Annex A',
    minTier: 'Plus+',
    description: 'Controls A.5.15, A.8.8, A.8.9, A.8.20, A.8.24, A.8.26 mapping (90d+)',
  },
  {
    id: 'ojk_bi',
    label: 'OJK / Bank Indonesia (POJK 11/2022)',
    minTier: 'Pro / Ultra',
    description: 'Pasal 22-26 financial cyber resilience & remediation audit artifact (180d-365d)',
  },
];

function allowedFrameworksForPlan(planCode: string | null | undefined, status: string | undefined): ComplianceFramework[] {
  if (status === 'trial' || !planCode) return [];
  switch (planCode) {
    case 'lite':
      return ['technical_summary'];
    case 'standar':
      return ['technical_summary', 'executive_technical'];
    case 'plus':
      return ['technical_summary', 'executive_technical', 'uu_pdp', 'iso_27001'];
    case 'pro':
    case 'ultra':
      return ['technical_summary', 'executive_technical', 'uu_pdp', 'iso_27001', 'ojk_bi'];
    default:
      return [];
  }
}

export function ComplianceReportsPage() {
  const { me, hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [framework, setFramework] = useState<ComplianceFramework>('uu_pdp');
  const [customTitle, setCustomTitle] = useState('');
  const [confirmGenerateOpen, setConfirmGenerateOpen] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile', me?.active_tenant_id],
    enabled: Boolean(me),
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const reportsQuery = useQuery({
    queryKey: ['compliance-reports'],
    queryFn: () => apiRequest<ComplianceReportRecord[]>('/api/v1/reports'),
    refetchInterval: (query) => {
      const list = query.state.data ?? [];
      return list.some((r) => r.status === 'pending' || r.status === 'rendering') ? 3500 : false;
    },
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      apiRequest<ComplianceReportRecord>('/api/v1/reports', {
        method: 'POST',
        body: {
          framework,
          title: customTitle.trim() || undefined,
        },
      }),
    onSuccess: (created) => {
      setConfirmGenerateOpen(false);
      setCustomTitle('');
      queryClient.invalidateQueries({ queryKey: ['compliance-reports'] });
      pushToast({
        variant: 'success',
        title: 'Compliance PDF queued',
        message: `${created.title} queued for pure-Rust rendering & Cloudflare R2 storage.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Compliance PDF blocked',
        message: err instanceof Error ? err.message : 'Unable to generate report',
      });
    },
  });

  async function handleDownload(report: ComplianceReportRecord) {
    setDownloadingId(report.id);
    try {
      const ticket = await apiRequest<ComplianceDownloadTicket>(
        `/api/v1/reports/${report.id}/download`,
      );
      window.open(ticket.download_url, '_blank', 'noopener,noreferrer');
      pushToast({
        variant: 'success',
        title: 'Presigned R2 URL issued',
        message: `Download expires in ${ticket.expires_in_seconds}s and was recorded in audit logs.`,
      });
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'Download failed',
        message: err instanceof Error ? err.message : 'Report unavailable',
      });
    } finally {
      setDownloadingId(null);
    }
  }

  const profile = profileQuery.data;
  const isTrialLocked = profile?.subscription.status === 'trial';
  const allowed = allowedFrameworksForPlan(
    profile?.subscription.plan_code,
    profile?.subscription.status,
  );
  const canGenerate = hasPermission('report.generate');
  const selectedAllowed = allowed.includes(framework);
  const reports = reportsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">
            Compliance PDF Reports (UU PDP, ISO 27001, OJK/BI)
          </h1>
          <p className="text-xs text-muted">
            Pure-Rust memory-bounded PDF generator offloaded directly to private Cloudflare R2
          </p>
        </div>
        {profile && (
          <span className="rounded border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink">
            Active Tier: {profile.subscription.plan_name}
          </span>
        )}
      </div>

      {/* Explicit PTaaS Scope Disclaimer */}
      <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-4 text-xs">
        <div className="flex items-start gap-2.5">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold text-amber-200">
              Continuous Automated Testing vs Manual PTaaS Disclaimer
            </p>
            <p className="mt-1 leading-relaxed text-ink">
              KawalOps compliance PDFs synthesize continuous automated telemetry, CVE/CIS audits,
              external/API scans, and DLP-redacted mobile findings. They do not substitute for manual
              Penetration Testing as a Service (PTaaS) or formal regulatory certification audits.
            </p>
          </div>
        </div>
      </div>

      {profileQuery.isLoading ? (
        <TableRowsSkeleton rows={3} columns={3} />
      ) : profileQuery.isError ? (
        <QueryErrorState
          title="Unable to verify compliance subscription tier"
          error={profileQuery.error}
          onRetry={() => void profileQuery.refetch()}
        />
      ) : isTrialLocked ? (
        <div className="rounded-lg border border-amber-500/40 bg-surface p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
              <div>
                <h2 className="text-sm font-semibold text-ink">
                  Compliance PDF Export Locked During Free Trial
                </h2>
                <p className="mt-1 text-xs text-muted">
                  Upgrade to Lite (30d), Standar (60d), Plus (90d UU PDP / ISO 27001), or Pro/Ultra
                  (180d-365d OJK/BI) to export audit-ready compliance PDFs.
                </p>
              </div>
            </div>
            <Link
              to="/billing"
              className="rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90"
            >
              View Plans &amp; Checkout
            </Link>
          </div>
        </div>
      ) : (
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4 text-xs">
          <h2 className="flex items-center gap-2 border-b border-line pb-3 text-sm font-semibold text-ink">
            <FileCheck2 className="h-4 w-4 text-signal" />
            Generate New Compliance Artifact
          </h2>

          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
            {FRAMEWORKS.map((fw) => {
              const eligible = allowed.includes(fw.id);
              const selected = framework === fw.id;
              return (
                <button
                  key={fw.id}
                  type="button"
                  disabled={!eligible}
                  onClick={() => setFramework(fw.id)}
                  className={`rounded-lg border p-3.5 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                    selected && eligible
                      ? 'border-signal bg-signal/10'
                      : 'border-line bg-elevated hover:border-muted'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">{fw.label}</span>
                    <span className="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted">
                      {eligible ? fw.minTier : `Requires ${fw.minTier}`}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-muted">{fw.description}</p>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-end gap-3 pt-1">
            <div className="min-w-[240px] flex-1">
              <label htmlFor="report-custom-title" className="block font-medium text-ink">
                Report Title (Optional)
              </label>
              <input
                id="report-custom-title"
                type="text"
                maxLength={200}
                value={customTitle}
                onChange={(e) => setCustomTitle(e.target.value)}
                placeholder="Q4 2026 Regulatory Security Readiness"
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
              />
            </div>
            {canGenerate && (
              <button
                type="button"
                disabled={!selectedAllowed}
                onClick={() => setConfirmGenerateOpen(true)}
                className="inline-flex items-center gap-2 rounded-md bg-signal px-4 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <FileText className="h-3.5 w-3.5" />
                Generate Compliance PDF
              </button>
            )}
          </div>
        </section>
      )}

      <SectionErrorBoundary sectionName="Compliance PDF Archive">
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4">
          <h2 className="text-sm font-semibold text-ink">Generated Compliance PDF Archive</h2>
          {reportsQuery.isLoading ? (
            <TableRowsSkeleton rows={3} columns={4} />
          ) : reportsQuery.isError ? (
            <QueryErrorState
              title="Unable to load compliance reports"
              error={reportsQuery.error}
              onRetry={() => void reportsQuery.refetch()}
            />
          ) : reports.length === 0 ? (
            <ActionableEmptyState
              title="No compliance PDFs generated yet"
              description="Generate a UU PDP, ISO 27001, OJK/BI, Executive, or Technical summary PDF above."
            />
          ) : (
            <div className="divide-y divide-line overflow-hidden rounded-lg border border-line bg-canvas">
              {reports.map((rep) => (
                <div
                  key={rep.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink">{rep.title}</span>
                      <StatusBadge status={rep.status} />
                      <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[10px] text-muted">
                        {rep.framework}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-muted">
                      Plan: {rep.plan_code_snapshot.toUpperCase()} • Retention {rep.retention_days}d
                      {rep.file_size_bytes ? ` • ${formatBytes(rep.file_size_bytes)}` : ''} •
                      Expires {new Date(rep.expires_at).toLocaleDateString()}
                    </p>
                  </div>

                  <button
                    type="button"
                    disabled={rep.status !== 'ready' || downloadingId === rep.id}
                    onClick={() => void handleDownload(rep)}
                    className="inline-flex items-center gap-1.5 rounded border border-signal/40 bg-signal/15 px-3 py-1.5 font-semibold text-signal hover:bg-signal/25 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    {downloadingId === rep.id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Download className="h-3.5 w-3.5" />
                    )}
                    Download PDF (R2)
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </SectionErrorBoundary>

      <ConfirmActionDialog
        open={confirmGenerateOpen}
        title="Confirm Compliance PDF Generation"
        description={`Render DLP-redacted ${framework.toUpperCase()} PDF in pure-Rust memory and store it in private Cloudflare R2 (${customTitle.trim() || framework}).`}
        confirmLabel="Confirm & Render PDF"
        danger={false}
        isPending={generateMutation.isPending}
        onCancel={() => !generateMutation.isPending && setConfirmGenerateOpen(false)}
        onConfirm={() => generateMutation.mutate()}
      />
    </div>
  );
}
