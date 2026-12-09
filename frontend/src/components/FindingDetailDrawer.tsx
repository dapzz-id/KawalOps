import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Loader2, RefreshCw, ShieldAlert, ShieldCheck, Sparkles, X } from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  useAuthoritativeAcceptedRisk,
  useOptimisticFindingTriage,
} from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ConfirmActionDialog, SeverityBadge, StatusBadge, useDialogFocus } from './UiPrimitives';
import { RemediationApprovalModal } from './RemediationApprovalModal';
import { DomainRemediationPanel } from './DomainRemediationPanel';
import type {
  AssetTelemetryResponse,
  CopilotResult,
  FindingRecord,
  OptimisticFindingStatus,
  RemediationJobRecord,
} from '../types/api';

const OPTIMISTIC_STATUSES: { value: OptimisticFindingStatus; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In Progress' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False Positive' },
];

export function FindingDetailDrawer({
  finding,
  onClose,
}: {
  finding: FindingRecord | null;
  onClose: () => void;
}) {
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [locale, setLocale] = useState<'id' | 'en'>('id');
  const [acceptRiskOpen, setAcceptRiskOpen] = useState(false);
  const [acceptReason, setAcceptReason] = useState('');
  const [acceptExpiresAt, setAcceptExpiresAt] = useState('');
  const [snippetCopied, setSnippetCopied] = useState(false);
  const [remediationOpen, setRemediationOpen] = useState(false);

  const optimisticTriage = useOptimisticFindingTriage();
  const authoritativeAcceptRisk = useAuthoritativeAcceptedRisk();

  const detailQuery = useQuery({
    queryKey: ['finding', finding?.id],
    enabled: Boolean(finding?.id),
    initialData: finding ?? undefined,
    queryFn: () => apiRequest<FindingRecord>(`/api/v1/findings/${finding!.id}`),
  });

  const activeFinding = detailQuery.data ?? finding;
  const closeButton = useDialogFocus(Boolean(activeFinding));

  const copilotSavedQuery = useQuery({
    queryKey: ['finding', activeFinding?.id, 'copilot', locale],
    enabled: Boolean(activeFinding?.id),
    retry: false,
    queryFn: async () => {
      try {
        return await apiRequest<CopilotResult>(
          `/api/v1/findings/${activeFinding!.id}/copilot?locale=${locale}`,
        );
      } catch (err) {
        if ((err as { status?: number })?.status === 404) {
          return null;
        }
        throw err;
      }
    },
  });

  const generateCopilotMutation = useMutation({
    mutationFn: async (refresh: boolean) =>
      apiRequest<CopilotResult>(`/api/v1/findings/${activeFinding!.id}/copilot`, {
        method: 'POST',
        body: { locale, refresh },
      }),
    onSuccess: (res) => {
      queryClient.setQueryData(['finding', activeFinding!.id, 'copilot', locale], res);
      queryClient.invalidateQueries({ queryKey: ['tenant', 'profile'] });
      pushToast({
        variant: 'info',
        title: res.cache_hit ? 'AI Copilot loaded from Semantic Cache' : 'AI Copilot guidance ready',
        message: res.quota_charged
          ? '1 monthly AI Copilot query deducted.'
          : 'Zero quota consumed (cache/fallback).',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'AI Copilot failed',
        message: err instanceof Error ? err.message : 'Unable to generate guidance',
      });
    },
  });

  const assetId = activeFinding?.asset_id;
  const domainClickjacking = activeFinding?.fingerprint.startsWith('ext:http:missing-xfo:') === true;
  const telemetryQuery = useQuery({
    queryKey: ['asset', assetId, 'telemetry'],
    enabled: Boolean(assetId) && !domainClickjacking,
    retry: false,
    queryFn: async () => {
      try {
        return await apiRequest<AssetTelemetryResponse>(
          `/api/v1/assets/${assetId}/telemetry`,
        );
      } catch {
        return null;
      }
    },
  });

  const hostAgent = telemetryQuery.data?.agent ?? null;
  const isRemediateOptedIn =
    Boolean(hostAgent) &&
    !hostAgent?.revoked_at &&
    hostAgent?.remediation_mode === 'remediate_allowlisted';
  const canExecuteRemediation =
    hasPermission('remediation.execute') && isRemediateOptedIn && hostAgent?.remediation_execute_enabled === true;

  const remediationsQuery = useQuery({
    queryKey: ['remediations', hostAgent?.id],
    enabled: Boolean(hostAgent?.id) && (hasPermission('remediation.read') || hasPermission('remediation.execute')),
    retry: false,
    queryFn: () =>
      apiRequest<RemediationJobRecord[]>(
        `/api/v1/remediations?agent_id=${encodeURIComponent(hostAgent!.id)}`,
      ),
  });

  if (!activeFinding) return null;

  const canTriage = hasPermission('finding.triage');
  const canAcceptRisk = hasPermission('finding.disposition');
  const copilotData = copilotSavedQuery.data ?? null;
  const agentRemediations = (remediationsQuery.data ?? []).slice(0, 5);

  async function copySnippet(snippet: string) {
    try {
      await navigator.clipboard.writeText(snippet);
      setSnippetCopied(true);
      window.setTimeout(() => setSnippetCopied(false), 1800);
    } catch {
      pushToast({
        variant: 'info',
        title: 'Clipboard blocked',
        message: 'Copy the snippet manually from the drawer.',
      });
    }
  }

  function handleConfirmAcceptedRisk() {
    if (acceptReason.trim().length < 8) return;
    authoritativeAcceptRisk.mutate(
      {
        findingId: activeFinding!.id,
        reason: acceptReason.trim(),
        expiresAt: acceptExpiresAt ? new Date(acceptExpiresAt).toISOString() : undefined,
      },
      {
        onSuccess: () => {
          setAcceptRiskOpen(false);
          setAcceptReason('');
          setAcceptExpiresAt('');
        },
      },
    );
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Finding details for ${activeFinding.title}`}
      className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-sm"
    >
      <div className="finding-panel flex h-full w-full max-w-2xl flex-col border-l border-line bg-surface shadow-2xl">
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-2 border-b border-line px-3 py-3 sm:gap-4 sm:px-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={activeFinding.severity} />
              <StatusBadge status={activeFinding.status} />
              <span className="font-mono text-xs text-muted">
                Risk {activeFinding.contextual_risk_score.toFixed(1)}
              </span>
            </div>
            <h2 className="mt-2 text-base font-semibold text-ink">{activeFinding.title}</h2>
            <p className="mt-1 font-mono text-[11px] text-muted">
              Fingerprint: {activeFinding.fingerprint}
            </p>
          </div>
          <button
            type="button"
            ref={closeButton}
            onClick={onClose}
            className="grid shrink-0 place-items-center rounded-lg text-muted hover:bg-elevated hover:text-ink"
            aria-label="Tutup detail temuan"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-6 overflow-y-auto p-3 sm:p-5">
          {/* Metadata Grid */}
          <dl className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-elevated p-3.5 text-xs sm:grid-cols-4">
            <div>
              <dt className="text-[11px] text-muted">Exposure</dt>
              <dd className="mt-0.5 font-mono font-medium text-ink">{activeFinding.exposure}</dd>
            </div>
            <div>
              <dt className="text-[11px] text-muted">Base CVSS</dt>
              <dd className="mt-0.5 font-mono font-medium text-ink">
                {activeFinding.base_cvss !== null ? activeFinding.base_cvss.toFixed(1) : 'N/A'}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-muted">Source Severity</dt>
              <dd className="mt-0.5 font-medium capitalize text-ink">
                {activeFinding.source_severity}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-muted">Last Seen</dt>
              <dd className="mt-0.5 font-mono text-ink">
                {new Date(activeFinding.last_seen_at).toLocaleDateString()}
              </dd>
            </div>
          </dl>

          {activeFinding.reason && (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 p-3 text-xs">
              <p className="font-semibold text-amber-300">Recorded Disposition Reason</p>
              <p className="mt-1 text-ink">{activeFinding.reason}</p>
            </div>
          )}

          {/* Optimistic Triage Controls + Authoritative Accepted Risk */}
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted">
                Operational Triage
              </h3>
              <span className="text-[11px] text-muted">
                Quick statuses update optimistically; Accepted Risk waits for server confirmation
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              {OPTIMISTIC_STATUSES.map((opt) => {
                const isSelected = activeFinding.status === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    disabled={!canTriage || isSelected}
                    onClick={() =>
                      optimisticTriage.mutate({
                        findingId: activeFinding.id,
                        status: opt.value,
                      })
                    }
                    className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50 ${
                      isSelected
                        ? 'border-signal bg-signal/15 text-signal'
                        : 'border-line bg-elevated text-ink hover:border-signal/50'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}

              {canAcceptRisk && (
                <button
                  type="button"
                  onClick={() => setAcceptRiskOpen(true)}
                  className="ml-auto inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-300 hover:bg-amber-500/20"
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Accepted Risk (Authoritative)
                </button>
              )}
            </div>
          </section>

          {/* AI Security Copilot v1 Panel */}
          <section className="rounded-lg border border-line bg-elevated p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-signal" />
                <h3 className="text-sm font-semibold text-ink">AI Security Copilot</h3>
              </div>

              <div className="flex items-center gap-2">
                <div className="inline-flex rounded border border-line bg-surface p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setLocale('id')}
                    className={`rounded px-2 py-0.5 font-medium ${
                      locale === 'id' ? 'bg-signal text-slate-950' : 'text-muted hover:text-ink'
                    }`}
                  >
                    ID
                  </button>
                  <button
                    type="button"
                    onClick={() => setLocale('en')}
                    className={`rounded px-2 py-0.5 font-medium ${
                      locale === 'en' ? 'bg-signal text-slate-950' : 'text-muted hover:text-ink'
                    }`}
                  >
                    EN
                  </button>
                </div>

                {canTriage && (
                  <button
                    type="button"
                    disabled={generateCopilotMutation.isPending}
                    onClick={() => generateCopilotMutation.mutate(Boolean(copilotData))}
                    className="inline-flex items-center gap-1.5 rounded border border-signal/40 bg-signal/15 px-3 py-1.5 text-xs font-semibold text-signal hover:bg-signal/25 disabled:opacity-50"
                  >
                    {generateCopilotMutation.isPending ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5" />
                    )}
                    {copilotData ? 'Regenerate' : 'Generate Guidance'}
                  </button>
                )}
              </div>
            </div>

            {copilotSavedQuery.isLoading ? (
              <div className="space-y-2 pt-3">
                <div className="skeleton-shimmer h-4 w-3/4 rounded" />
                <div className="skeleton-shimmer h-16 w-full rounded" />
              </div>
            ) : !copilotData ? (
              <div className="pt-4 text-xs text-muted">
                Metadata goes through deterministic DLP redaction before reaching the external LLM.
                Click <span className="font-medium text-ink">Generate Guidance</span> to retrieve or
                compute cached remediation steps.
              </div>
            ) : (
              <div className="mt-3 space-y-3 text-xs">
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted">
                  <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono">
                    {copilotData.provider}/{copilotData.model_name}
                  </span>
                  <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono">
                    {copilotData.cache_hit ? 'Cache Hit (0 quota)' : 'Fresh Inference'}
                  </span>
                  {copilotData.quota && (
                    <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono">
                      Quota: {copilotData.quota.used}/{copilotData.quota.limit ?? '∞'}
                    </span>
                  )}
                  {copilotData.is_fallback && (
                    <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                      Deterministic Fallback
                    </span>
                  )}
                </div>

                <div>
                  <h4 className="font-semibold text-ink">Summary & Priority Reason</h4>
                  <p className="mt-1 leading-relaxed text-ink">{copilotData.guidance.summary}</p>
                  <p className="mt-1 text-muted">{copilotData.guidance.priority_reason}</p>
                </div>

                <div>
                  <h4 className="font-semibold text-ink">Impact Analysis</h4>
                  <p className="mt-1 text-muted">{copilotData.guidance.impact_analysis}</p>
                </div>

                <div>
                  <h4 className="font-semibold text-ink">Remediation Steps</h4>
                  <ol className="mt-1 list-decimal space-y-1 pl-4 text-ink">
                    {copilotData.guidance.remediation_steps.map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ol>
                </div>

                {copilotData.guidance.config_or_patch_snippet && (
                  <div className="relative rounded border border-line bg-canvas p-3">
                    <div className="mb-1.5 flex items-center justify-between">
                      <span className="font-mono text-[11px] text-muted">
                        Suggested Patch / Command
                      </span>
                      <button
                        type="button"
                        onClick={() => void copySnippet(copilotData.guidance.config_or_patch_snippet!)}
                        className="inline-flex items-center gap-1 rounded border border-line bg-elevated px-2 py-0.5 text-[11px] text-ink"
                      >
                        {snippetCopied ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto font-mono text-[11px] text-ink">
                      {copilotData.guidance.config_or_patch_snippet}
                    </pre>
                  </div>
                )}

                <div className="rounded border border-line bg-surface p-2.5 text-[11px] text-muted">
                  <span className="font-semibold text-ink">Verification Hint: </span>
                  {copilotData.guidance.manual_verification_hint}
                  {copilotData.guidance.reference_playbook_id && (
                    <span className="ml-2 font-mono text-signal">
                      [{copilotData.guidance.reference_playbook_id}]
                    </span>
                  )}
                </div>
              </div>
            )}
          </section>

          {/* Safe 1-Click Allowlisted Agent Remediation (Local Opt-In Only + Pessimistic MFA) */}
          {domainClickjacking ? (
            hasPermission('remediation.read') && <DomainRemediationPanel key={activeFinding.id} findingId={activeFinding.id} />
          ) : (
          <section className="rounded-lg border border-line bg-elevated p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-signal" />
                <div>
                  <h3 className="text-sm font-semibold text-ink">Safe 1-Click Agent Remediation</h3>
                  <p className="text-[11px] text-muted">
                    Ed25519 allowlisted playbooks • Host local opt-in + TOTP MFA required
                  </p>
                </div>
              </div>

              <button
                type="button"
                disabled={!canExecuteRemediation}
                onClick={() => setRemediationOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-signal px-3 py-1.5 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Approve Safe Remediation (MFA)
              </button>
            </div>

            <div className="mt-3 space-y-2.5 text-xs">
              {!hostAgent ? (
                <p className="text-[11px] text-muted">
                  Safe remediation applies to enrolled Linux servers with an active{' '}
                  <span className="font-mono">kawalops-agent</span>.
                </p>
              ) : !isRemediateOptedIn ? (
                <div className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                  Agent is currently in <span className="font-mono font-semibold">--mode=readonly</span>{' '}
                  (mode={hostAgent.remediation_mode ?? 'readonly'}). Enable{' '}
                  <span className="font-mono font-semibold">--mode=remediate-allowlisted</span>{' '}
                  locally on the host systemd unit to allow signed remediation jobs.
                </div>
              ) : hostAgent.remediation_execute_enabled !== true ? (
                <p className="text-muted">Agent dalam Read Only. Aktifkan Execute di detail server jika paket dan izin lokal sudah siap.</p>
              ) : !hasPermission('remediation.execute') ? (
                <p className="text-[11px] text-muted">
                  Your current role lacks <span className="font-mono">remediation.execute</span>{' '}
                  (restricted to Owner, Admin, DevOps).
                </p>
              ) : (
                <p className="text-[11px] text-emerald-300">
                  Host agent opted into <span className="font-mono">--mode=remediate-allowlisted</span>.
                  Pessimistic Confirmation &amp; TOTP MFA enforced before dispatch.
                </p>
              )}

              {agentRemediations.length > 0 && (
                <div className="space-y-2 pt-1">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                    Recent Remediation &amp; Rollback History
                  </p>
                  {agentRemediations.map((rem) => (
                    <div
                      key={rem.id}
                      className="rounded border border-line bg-surface p-2.5 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-ink">{rem.playbook_id}</span>
                        <div className="flex items-center gap-1.5">
                          {rem.rollback_performed && (
                            <span className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                              Auto-Rolled Back
                            </span>
                          )}
                          <StatusBadge status={rem.status} />
                        </div>
                      </div>
                      {(rem.before_state || rem.after_state) && (
                        <div className="mt-1.5 grid gap-1 font-mono text-[10px] text-muted sm:grid-cols-2">
                          <div className="truncate">Before: {rem.before_state || '-'}</div>
                          <div className="truncate">After: {rem.after_state || '-'}</div>
                        </div>
                      )}
                      {rem.error_message && (
                        <p className="mt-1 text-[10px] text-rose-300">{rem.error_message}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
          )}
        </div>
      </div>

      {hostAgent && !domainClickjacking && (
        <RemediationApprovalModal
          open={remediationOpen}
          agentId={hostAgent.id}
          finding={activeFinding}
          onClose={() => setRemediationOpen(false)}
        />
      )}

      {/* Authoritative Accepted Risk Modal */}
      <ConfirmActionDialog
        open={acceptRiskOpen}
        title="Confirm Accepted Risk Disposition"
        description="Accepting risk leaves the underlying exposure intact and writes an immutable record to audit logs. UI state will update only after Backend Rust confirms."
        confirmLabel="Record Accepted Risk"
        danger={false}
        isPending={authoritativeAcceptRisk.isPending}
        confirmDisabled={acceptReason.trim().length < 8}
        onCancel={() => {
          if (!authoritativeAcceptRisk.isPending) {
            setAcceptRiskOpen(false);
          }
        }}
        onConfirm={handleConfirmAcceptedRisk}
      >
        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="accept-risk-reason" className="block font-medium text-ink">
              Written Justification (min. 8 characters)
            </label>
            <textarea
              id="accept-risk-reason"
              rows={3}
              value={acceptReason}
              onChange={(e) => setAcceptReason(e.target.value)}
              placeholder="Mitigated via private VPC firewall allowlist until next maintenance window..."
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-xs text-ink focus:border-signal focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="accept-risk-expiry" className="block font-medium text-ink">
              Review Expiry Date (optional)
            </label>
            <input
              id="accept-risk-expiry"
              type="date"
              value={acceptExpiresAt}
              onChange={(e) => setAcceptExpiresAt(e.target.value)}
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-1.5 text-xs text-ink focus:border-signal focus:outline-none"
            />
          </div>
        </div>
      </ConfirmActionDialog>
    </div>
  );
}
