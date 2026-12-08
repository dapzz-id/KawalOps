import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Loader2, ShieldAlert, Terminal, X } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useToast } from '../context/ToastContext';
import type { AgentEnrollmentResponse, AssetRecord } from '../types/api';

export function AgentOnboardingModal({
  asset,
  onClose,
}: {
  asset: AssetRecord | null;
  onClose: () => void;
}) {
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const [enrollment, setEnrollment] = useState<AgentEnrollmentResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const issueTokenMutation = useMutation({
    mutationFn: async (assetId: string) =>
      apiRequest<AgentEnrollmentResponse>(`/api/v1/assets/${assetId}/agent/enrollment-token`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: (res) => {
      setEnrollment(res);
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      pushToast({
        variant: 'success',
        title: 'Enrollment token issued',
        message: `Single-use token valid for ${Math.round(res.expires_in_seconds / 60)} minutes.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Unable to issue enrollment token',
        message: err instanceof Error ? err.message : 'Authorization failed',
      });
    },
  });

  if (!asset) return null;

  async function copyCommand() {
    if (!enrollment) return;
    try {
      await navigator.clipboard.writeText(enrollment.install.one_line_command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      pushToast({
        variant: 'info',
        title: 'Copy manually',
        message: 'Clipboard access blocked by browser permissions.',
      });
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="agent-onboarding-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-xl rounded-lg border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line px-5 py-4">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-signal" />
            <h3 id="agent-onboarding-title" className="text-sm font-semibold text-ink">
              Enroll KawalOps Agent — {asset.name}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-muted hover:text-ink"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          <div className="rounded border border-signal/30 bg-signal/5 p-3 text-muted">
            <p className="font-medium text-ink">Strict Read-Only Default (`--mode=readonly`)</p>
            <p className="mt-1 leading-relaxed">
              The installer verifies binary checksums from Cloudflare R2, enforces outbound-only mTLS,
              and blocks reading sensitive system paths (`/etc/shadow`, `.ssh`, `.env`, keys, DB data).
              Allowlisted remediation can only be opted in locally on the server.
            </p>
          </div>

          {!enrollment ? (
            <div className="flex flex-col items-start gap-3 rounded border border-line bg-elevated p-4">
              <p className="text-muted">
                Generate a single-use short-lived enrollment token bound to tenant{' '}
                <span className="font-mono text-ink">{asset.tenant_id}</span> and asset{' '}
                <span className="font-mono text-ink">{asset.identifier}</span>.
              </p>
              <button
                type="button"
                disabled={issueTokenMutation.isPending}
                onClick={() => issueTokenMutation.mutate(asset.id)}
                className="inline-flex items-center gap-2 rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                {issueTokenMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Generate Enrollment Command
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-muted">Installer origin</span>
                <span className="font-mono text-ink">{enrollment.install.installer_url}</span>
              </div>
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-muted">Mode & Expiry</span>
                <span className="font-mono text-emerald-400">
                  {enrollment.install.mode} • expires in {Math.round(enrollment.expires_in_seconds / 60)}m
                </span>
              </div>

              <div className="relative rounded border border-line bg-canvas p-3">
                <pre className="overflow-x-auto whitespace-pre-wrap break-all pr-16 font-mono text-[11px] leading-relaxed text-ink">
                  {enrollment.install.one_line_command}
                </pre>
                <button
                  type="button"
                  onClick={() => void copyCommand()}
                  className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 rounded border border-line bg-elevated px-2.5 py-1 text-[11px] font-medium text-ink hover:border-signal"
                >
                  {copied ? (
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

              <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-300">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  This enrollment token is single-use and cannot be retrieved again once you close this modal.
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
