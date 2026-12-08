import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Loader2, ShieldCheck, Terminal, X } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useToast } from '../context/ToastContext';
import type {
  AllowlistedPlaybookId,
  FindingRecord,
  RemediationJobRecord,
} from '../types/api';

const PLAYBOOKS: { id: AllowlistedPlaybookId; label: string; description: string }[] = [
  {
    id: 'nginx.headers',
    label: 'nginx.headers',
    description: 'Enforce HSTS, X-Frame-Options, nosniff, and Referrer-Policy via nginx -t',
  },
  {
    id: 'pkg.upgrade',
    label: 'pkg.upgrade',
    description: 'Upgrade allowlisted OS packages via apt-get/dnf without shell execution',
  },
  {
    id: 'ssh.harden',
    label: 'ssh.harden',
    description: 'Disable root login, enforce auth limits, and validate with sshd -t',
  },
  {
    id: 'firewall.rule',
    label: 'firewall.rule',
    description: 'Apply ufw rule (protected against locking active SSH ports)',
  },
  {
    id: 'service.restart',
    label: 'service.restart',
    description: 'Gracefully restart allowlisted daemon (`nginx`, `ssh`, or `sshd`)',
  },
];

function inferDefaultPlaybook(finding: FindingRecord): AllowlistedPlaybookId {
  const fp = finding.fingerprint.toLowerCase();
  const title = finding.title.toLowerCase();
  if (fp.startsWith('cve:') || title.includes('cve-')) return 'pkg.upgrade';
  if (fp.startsWith('ssh.') || title.includes('ssh')) return 'ssh.harden';
  if (fp.startsWith('firewall.') || fp.startsWith('port:')) return 'firewall.rule';
  if (title.includes('restart')) return 'service.restart';
  return 'nginx.headers';
}

export function RemediationApprovalModal({
  open,
  agentId,
  finding,
  onClose,
}: {
  open: boolean;
  agentId: string;
  finding: FindingRecord;
  onClose: () => void;
}) {
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [playbookId, setPlaybookId] = useState<AllowlistedPlaybookId>(
    inferDefaultPlaybook(finding),
  );
  const [packagesCsv, setPackagesCsv] = useState('openssl, openssh-server');
  const [passwordAuth, setPasswordAuth] = useState(false);
  const [maxAuthTries, setMaxAuthTries] = useState('3');
  const [sshPort, setSshPort] = useState('22');

  const [enableHsts, setEnableHsts] = useState(true);
  const [xFrameOptions, setXFrameOptions] = useState<'DENY' | 'SAMEORIGIN'>('SAMEORIGIN');
  const [referrerPolicy, setReferrerPolicy] = useState<
    'strict-origin-when-cross-origin' | 'no-referrer' | 'same-origin'
  >('strict-origin-when-cross-origin');

  const [fwAction, setFwAction] = useState<'allow' | 'deny'>('deny');
  const [fwPort, setFwPort] = useState('8080');
  const [fwProto, setFwProto] = useState<'tcp' | 'udp'>('tcp');

  const [serviceName, setServiceName] = useState<'nginx' | 'ssh' | 'sshd'>('nginx');

  const [confirmedPessimistic, setConfirmedPessimistic] = useState(false);
  const [totpCode, setTotpCode] = useState('');

  useEffect(() => {
    if (open) {
      setPlaybookId(inferDefaultPlaybook(finding));
      setConfirmedPessimistic(false);
      setTotpCode('');
    }
  }, [open, finding]);

  function buildParams(): Record<string, unknown> {
    switch (playbookId) {
      case 'pkg.upgrade':
        return {
          packages: packagesCsv
            .split(',')
            .map((p) => p.trim())
            .filter(Boolean),
        };
      case 'ssh.harden': {
        const parsedPort = Number(sshPort);
        return {
          permit_root_login: false,
          password_authentication: passwordAuth,
          max_auth_tries: Math.min(6, Math.max(1, Number(maxAuthTries) || 3)),
          ssh_port: Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : undefined,
        };
      }
      case 'nginx.headers':
        return {
          enable_hsts: enableHsts,
          x_frame_options: xFrameOptions,
          x_content_type_options: true,
          referrer_policy: referrerPolicy,
        };
      case 'firewall.rule':
        return {
          action: fwAction,
          port: Number(fwPort) || 8080,
          protocol: fwProto,
        };
      case 'service.restart':
        return {
          service_name: serviceName,
        };
    }
  }

  const executeMutation = useMutation({
    mutationFn: async () =>
      apiRequest<RemediationJobRecord>('/api/v1/remediations', {
        method: 'POST',
        body: {
          agent_id: agentId,
          finding_id: finding.id,
          playbook_id: playbookId,
          params: buildParams(),
          totp_code: totpCode.trim(),
          confirm_pessimistic: true,
        },
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['remediations'] });
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['tenant', 'profile'] });
      pushToast({
        variant: 'success',
        title: 'Signed remediation job queued',
        message: `${created.playbook_id} signed with Ed25519 (${created.status}) for agent pickup.`,
      });
      onClose();
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Safe remediation rejected',
        message: err instanceof Error ? err.message : 'Unable to schedule remediation',
      });
    },
  });

  if (!open) return null;

  const validTotp = /^\d{6}$/.test(totpCode.trim());
  const canConfirm =
    confirmedPessimistic && validTotp && !executeMutation.isPending;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="remediation-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
    >
      <div className="flex max-h-[90vh] w-full max-w-lg flex-col rounded-lg border border-line bg-surface shadow-2xl">
        <div className="flex items-start justify-between border-b border-line px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-signal" />
            <div>
              <h3 id="remediation-modal-title" className="text-sm font-semibold text-ink">
                Approve Allowlisted Safe Remediation (MFA)
              </h3>
              <p className="text-[11px] text-muted">
                Signed Ed25519 playbook • Snapshot + dry-run + auto-rollback on failure
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={executeMutation.isPending}
            onClick={onClose}
            className="rounded p-1 text-muted hover:text-ink disabled:opacity-40"
            aria-label="Close remediation modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 overflow-y-auto p-5 text-xs">
          <div>
            <label htmlFor="playbook-select" className="block font-medium text-ink">
              Allowlisted Playbook
            </label>
            <select
              id="playbook-select"
              disabled={executeMutation.isPending}
              value={playbookId}
              onChange={(e) => setPlaybookId(e.target.value as AllowlistedPlaybookId)}
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-xs text-ink focus:border-signal focus:outline-none"
            >
              {PLAYBOOKS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label} — {p.description}
                </option>
              ))}
            </select>
          </div>

          <div className="rounded-lg border border-line bg-elevated p-3.5 space-y-3">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-muted">
              <Terminal className="h-3.5 w-3.5 text-signal" />
              Structured Playbook Parameters (Zero Freeform Shell)
            </div>

            {playbookId === 'pkg.upgrade' && (
              <div>
                <label htmlFor="rem-packages" className="block text-[11px] font-medium text-ink">
                  Package Names (comma-separated, max 10)
                </label>
                <input
                  id="rem-packages"
                  type="text"
                  value={packagesCsv}
                  onChange={(e) => setPackagesCsv(e.target.value)}
                  className="mt-1 w-full rounded border border-line bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                />
              </div>
            )}

            {playbookId === 'ssh.harden' && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <label className="flex items-center gap-2 text-ink">
                  <input
                    type="checkbox"
                    checked={!passwordAuth}
                    onChange={(e) => setPasswordAuth(!e.target.checked)}
                  />
                  Disable SSH password auth
                </label>
                <div>
                  <label htmlFor="rem-max-tries" className="block text-[11px] text-muted">
                    MaxAuthTries (1-6)
                  </label>
                  <input
                    id="rem-max-tries"
                    type="number"
                    min={1}
                    max={6}
                    value={maxAuthTries}
                    onChange={(e) => setMaxAuthTries(e.target.value)}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  />
                </div>
                <div>
                  <label htmlFor="rem-ssh-port" className="block text-[11px] text-muted">
                    SSH Port (22 or &ge; 1024)
                  </label>
                  <input
                    id="rem-ssh-port"
                    type="number"
                    value={sshPort}
                    onChange={(e) => setSshPort(e.target.value)}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  />
                </div>
              </div>
            )}

            {playbookId === 'nginx.headers' && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <label className="flex items-center gap-2 text-ink">
                  <input
                    type="checkbox"
                    checked={enableHsts}
                    onChange={(e) => setEnableHsts(e.target.checked)}
                  />
                  Enable HSTS header
                </label>
                <div>
                  <label htmlFor="rem-xfo" className="block text-[11px] text-muted">
                    X-Frame-Options
                  </label>
                  <select
                    id="rem-xfo"
                    value={xFrameOptions}
                    onChange={(e) => setXFrameOptions(e.target.value as 'DENY' | 'SAMEORIGIN')}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  >
                    <option value="SAMEORIGIN">SAMEORIGIN</option>
                    <option value="DENY">DENY</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label htmlFor="rem-ref" className="block text-[11px] text-muted">
                    Referrer-Policy
                  </label>
                  <select
                    id="rem-ref"
                    value={referrerPolicy}
                    onChange={(e) =>
                      setReferrerPolicy(
                        e.target.value as
                          | 'strict-origin-when-cross-origin'
                          | 'no-referrer'
                          | 'same-origin',
                      )
                    }
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  >
                    <option value="strict-origin-when-cross-origin">
                      strict-origin-when-cross-origin
                    </option>
                    <option value="no-referrer">no-referrer</option>
                    <option value="same-origin">same-origin</option>
                  </select>
                </div>
              </div>
            )}

            {playbookId === 'firewall.rule' && (
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label htmlFor="rem-fw-act" className="block text-[11px] text-muted">
                    Action
                  </label>
                  <select
                    id="rem-fw-act"
                    value={fwAction}
                    onChange={(e) => setFwAction(e.target.value as 'allow' | 'deny')}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  >
                    <option value="deny">deny</option>
                    <option value="allow">allow</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="rem-fw-port" className="block text-[11px] text-muted">
                    Port
                  </label>
                  <input
                    id="rem-fw-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={fwPort}
                    onChange={(e) => setFwPort(e.target.value)}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  />
                </div>
                <div>
                  <label htmlFor="rem-fw-proto" className="block text-[11px] text-muted">
                    Protocol
                  </label>
                  <select
                    id="rem-fw-proto"
                    value={fwProto}
                    onChange={(e) => setFwProto(e.target.value as 'tcp' | 'udp')}
                    className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                  >
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                  </select>
                </div>
              </div>
            )}

            {playbookId === 'service.restart' && (
              <div>
                <label htmlFor="rem-svc" className="block text-[11px] text-muted">
                  Allowlisted Daemon
                </label>
                <select
                  id="rem-svc"
                  value={serviceName}
                  onChange={(e) => setServiceName(e.target.value as 'nginx' | 'ssh' | 'sshd')}
                  className="mt-0.5 w-full rounded border border-line bg-surface px-2 py-1 font-mono text-ink"
                >
                  <option value="nginx">nginx</option>
                  <option value="ssh">ssh</option>
                  <option value="sshd">sshd</option>
                </select>
              </div>
            )}
          </div>

          <label className="flex items-start gap-2.5 rounded border border-amber-500/35 bg-amber-500/10 p-3 text-[11px] text-ink">
            <input
              type="checkbox"
              disabled={executeMutation.isPending}
              checked={confirmedPessimistic}
              onChange={(e) => setConfirmedPessimistic(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              I confirm executing <span className="font-mono font-semibold">{playbookId}</span> on
              agent <span className="font-mono">{agentId.slice(0, 8)}</span>. UI waits strictly
              for authoritative Backend Rust signature &amp; quota verification before dispatching.
            </span>
          </label>

          <div>
            <label htmlFor="remediation-totp" className="block font-medium text-ink">
              Authenticator TOTP MFA Code (6 digits)
            </label>
            <input
              id="remediation-totp"
              type="text"
              inputMode="numeric"
              maxLength={6}
              disabled={executeMutation.isPending}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="123456"
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-sm tracking-widest text-ink focus:border-signal focus:outline-none"
            />
          </div>
        </div>

        <div className="flex justify-end gap-2.5 border-t border-line px-5 py-3.5">
          <button
            type="button"
            disabled={executeMutation.isPending}
            onClick={onClose}
            className="rounded-md border border-line bg-elevated px-3.5 py-2 text-xs font-medium text-ink hover:border-muted disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!canConfirm}
            onClick={() => executeMutation.mutate()}
            className="inline-flex items-center gap-2 rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
          >
            {executeMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Authorize &amp; Dispatch Remediation
          </button>
        </div>
      </div>
    </div>
  );
}
