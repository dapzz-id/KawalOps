import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Crown, History, KeyRound, Loader2, Shield, UserPlus, UserX } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useAuthoritativeChangeRole, useAuthoritativeResetMfa } from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  ConfirmActionDialog,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type { AuditLogEntry, TeamMember, UserRole } from '../types/api';

const ASSIGNABLE_ROLES: UserRole[] = [
  'admin',
  'security_analyst',
  'devops',
  'read_only_auditor',
];

export function GovernancePage() {
  const { me, hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('security_analyst');
  const [roleDialog, setRoleDialog] = useState<{ member: TeamMember; nextRole: UserRole } | null>(
    null,
  );
  const [resetMfaMember, setResetMfaMember] = useState<TeamMember | null>(null);
  const [removeMemberTarget, setRemoveMemberTarget] = useState<TeamMember | null>(null);
  const [transferTarget, setTransferTarget] = useState<TeamMember | null>(null);
  const [formerOwnerRole, setFormerOwnerRole] = useState<'admin' | 'read_only_auditor'>('admin');

  const changeRoleMutation = useAuthoritativeChangeRole();
  const resetMfaMutation = useAuthoritativeResetMfa();

  const membersQuery = useQuery({
    queryKey: ['team', 'members'],
    enabled: hasPermission('team.read'),
    queryFn: () => apiRequest<TeamMember[]>('/api/v1/team/members'),
  });

  const auditLogsQuery = useQuery({
    queryKey: ['audit-logs'],
    enabled: hasPermission('audit.read'),
    queryFn: () => apiRequest<AuditLogEntry[]>('/api/v1/audit-logs'),
  });

  const inviteMutation = useMutation({
    mutationFn: async () =>
      apiRequest('/api/v1/team/members', {
        method: 'POST',
        body: { email: inviteEmail.trim(), role: inviteRole },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['team', 'members'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      setInviteEmail('');
      pushToast({
        variant: 'success',
        title: 'Invitation recorded',
        message: 'Member added to workspace roster.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Invite rejected',
        message: err instanceof Error ? err.message : 'Unable to invite member',
      });
    },
  });

  const removeMutation = useMutation({
    mutationFn: async (userId: string) =>
      apiRequest(`/api/v1/team/members/${userId}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['team', 'members'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      setRemoveMemberTarget(null);
      pushToast({
        variant: 'success',
        title: 'Member removed',
        message: 'Active sessions and mobile tokens were revoked.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Removal failed',
        message: err instanceof Error ? err.message : 'Forbidden action',
      });
    },
  });

  const transferOwnershipMutation = useMutation({
    mutationFn: async (vars: { newOwnerId: string; role: string }) =>
      apiRequest('/api/v1/team/ownership/transfer', {
        method: 'POST',
        body: {
          new_owner_id: vars.newOwnerId,
          former_owner_role: vars.role,
          confirm: true,
        },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['team', 'members'] });
      queryClient.invalidateQueries({ queryKey: ['auth', 'me'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      setTransferTarget(null);
      pushToast({
        variant: 'success',
        title: 'Ownership transferred',
        message: 'Workspace ownership updated atomically.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Ownership transfer denied',
        message: err instanceof Error ? err.message : 'Cannot transfer ownership',
      });
    },
  });

  const isOwner = me?.role === 'owner';
  const canInvite = isOwner || me?.role === 'admin';
  const canResetMfa = hasPermission('team.reset_mfa');
  const canTransfer = hasPermission('organization.transfer');
  const allowedInviteRoles = isOwner
    ? ASSIGNABLE_ROLES
    : ASSIGNABLE_ROLES.filter((r) => r !== 'admin');

  const members = membersQuery.data ?? [];
  const auditLogs = auditLogsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-bold tracking-tight text-ink">Tim dan audit</h1>
        <p className="text-xs text-muted">
          Kelola akses anggota, verifikasi dua langkah (MFA), dan riwayat perubahan.
        </p>
      </div>

      {/* Invite Form (Owner / Admin) */}
      {canInvite && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            inviteMutation.mutate();
          }}
          className="flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-4 text-xs"
        >
          <div className="min-w-[220px] flex-1">
            <label htmlFor="invite-email" className="block font-medium text-ink">
              Team Member Email
            </label>
            <input
              id="invite-email"
              type="email"
              required
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="analyst@company.id"
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="invite-role" className="block font-medium text-ink">
              Assigned Role
            </label>
            <select
              id="invite-role"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as UserRole)}
              className="mt-1 rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
            >
              {allowedInviteRoles.map((r) => (
                <option key={r} value={r}>
                  {r.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            disabled={inviteMutation.isPending}
            className="inline-flex items-center gap-1.5 rounded-md bg-signal px-3.5 py-2 font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
          >
            {inviteMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <UserPlus className="h-3.5 w-3.5" />
            )}
            Invite Member
          </button>
        </form>
      )}

      {/* Team Members Table */}
      <SectionErrorBoundary sectionName="Team Roster">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-signal" />
            <h2 className="text-sm font-semibold text-ink">Workspace Members</h2>
          </div>

          {membersQuery.isLoading ? (
            <TableRowsSkeleton rows={4} columns={4} />
          ) : membersQuery.isError ? (
            <QueryErrorState
              title="Unable to load workspace members"
              error={membersQuery.error}
              onRetry={() => void membersQuery.refetch()}
            />
          ) : (
            <div role="region" aria-label="Daftar anggota" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Member</th>
                    <th className="px-4 py-2.5">Role</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5 text-right">Security Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {members.map((member) => {
                    const isSelf = member.user_id === me?.user_id;
                    const canModifyTarget =
                      member.role !== 'owner' &&
                      !isSelf &&
                      (isOwner || (me?.role === 'admin' && member.role !== 'admin'));
                    return (
                      <tr key={member.user_id} className="h-12">
                        <td className="px-4 py-2">
                          <span className="font-medium text-ink">{member.email}</span>
                          {isSelf && (
                            <span className="ml-2 rounded border border-signal/30 bg-signal/10 px-1.5 py-0.5 font-mono text-[10px] text-signal">
                              you
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2">
                          {canModifyTarget ? (
                            <select
                              aria-label={`Role for ${member.email}`}
                              value={member.role}
                              onChange={(e) =>
                                setRoleDialog({
                                  member,
                                  nextRole: e.target.value as UserRole,
                                })
                              }
                              className="rounded border border-line bg-elevated px-2 py-1 text-xs capitalize text-ink focus:border-signal focus:outline-none"
                            >
                              {allowedInviteRoles.map((r) => (
                                <option key={r} value={r}>
                                  {r.replace(/_/g, ' ')}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <span className="capitalize text-muted">
                              {member.role.replace(/_/g, ' ')}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2">
                          <StatusBadge status={member.status} />
                        </td>
                        <td className="px-4 py-2 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {canResetMfa && member.status === 'active' && !isSelf && (
                              <button
                                type="button"
                                onClick={() => setResetMfaMember(member)}
                                className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-300 hover:bg-amber-500/20"
                              >
                                <KeyRound className="h-3 w-3" />
                                Reset MFA
                              </button>
                            )}
                            {canTransfer && member.status === 'active' && !isSelf && (
                              <button
                                type="button"
                                onClick={() => setTransferTarget(member)}
                                className="inline-flex items-center gap-1 rounded border border-signal/40 bg-signal/10 px-2 py-1 text-[11px] font-medium text-signal hover:bg-signal/20"
                              >
                                <Crown className="h-3 w-3" />
                                Make Owner
                              </button>
                            )}
                            {canModifyTarget && member.status !== 'revoked' && (
                              <button
                                type="button"
                                onClick={() => setRemoveMemberTarget(member)}
                                aria-label={`Remove ${member.email}`}
                                className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-400 hover:bg-rose-500/20"
                              >
                                <UserX className="h-3 w-3" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </SectionErrorBoundary>

      {/* Immutable Audit Log Viewer */}
      {hasPermission('audit.read') && (
        <SectionErrorBoundary sectionName="Audit Log Trail">
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <History className="h-4 w-4 text-signal" />
              <h2 className="text-sm font-semibold text-ink">Immutable Audit Trail</h2>
            </div>
            {auditLogsQuery.isLoading ? (
              <TableRowsSkeleton rows={5} columns={4} />
            ) : auditLogsQuery.isError ? (
              <QueryErrorState
                title="Unable to load audit trail"
                error={auditLogsQuery.error}
                onRetry={() => void auditLogsQuery.refetch()}
              />
            ) : (
              <div role="region" aria-label="Riwayat audit" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                    <tr>
                      <th className="px-4 py-2.5">Timestamp</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5">Target</th>
                      <th className="px-4 py-2.5">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line font-mono text-[11px]">
                    {auditLogs.slice(0, 40).map((entry) => (
                      <tr key={entry.id} className="h-11">
                        <td className="px-4 py-2 text-muted">
                          {new Date(entry.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-2 font-semibold text-signal">{entry.action}</td>
                        <td className="px-4 py-2 text-muted">{entry.target_id ?? '—'}</td>
                        <td className="max-w-md truncate px-4 py-2 text-muted">
                          {JSON.stringify(entry.details)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </SectionErrorBoundary>
      )}

      {/* Pessimistic Role Change Confirmation */}
      <ConfirmActionDialog
        open={Boolean(roleDialog)}
        title="Confirm RBAC Role Change"
        description={
          roleDialog
            ? `Change ${roleDialog.member.email} from ${roleDialog.member.role} to ${roleDialog.nextRole}? Active sessions for this member will be revoked immediately.`
            : ''
        }
        confirmLabel="Apply Role Change"
        danger={false}
        isPending={changeRoleMutation.isPending}
        onCancel={() => {
          if (!changeRoleMutation.isPending) setRoleDialog(null);
        }}
        onConfirm={() => {
          if (!roleDialog) return;
          changeRoleMutation.mutate(
            { userId: roleDialog.member.user_id, role: roleDialog.nextRole },
            { onSuccess: () => setRoleDialog(null) },
          );
        }}
      />

      {/* Pessimistic MFA Reset Confirmation */}
      <ConfirmActionDialog
        open={Boolean(resetMfaMember)}
        title="Confirm Member MFA Reset"
        description={
          resetMfaMember
            ? `Reset authenticator factors for ${resetMfaMember.email}? All active web & mobile sessions are invalidated immediately.`
            : ''
        }
        confirmLabel="Reset MFA"
        isPending={resetMfaMutation.isPending}
        onCancel={() => {
          if (!resetMfaMutation.isPending) setResetMfaMember(null);
        }}
        onConfirm={() => {
          if (!resetMfaMember) return;
          resetMfaMutation.mutate(resetMfaMember.user_id, {
            onSuccess: () => setResetMfaMember(null),
          });
        }}
      />

      {/* Pessimistic Remove Member Confirmation */}
      <ConfirmActionDialog
        open={Boolean(removeMemberTarget)}
        title="Remove Team Member"
        description={
          removeMemberTarget
            ? `Revoke workspace access for ${removeMemberTarget.email}? This immediately kills all JWT sessions and mobile FCM tokens.`
            : ''
        }
        confirmLabel="Remove Member"
        isPending={removeMutation.isPending}
        onCancel={() => {
          if (!removeMutation.isPending) setRemoveMemberTarget(null);
        }}
        onConfirm={() => {
          if (!removeMemberTarget) return;
          removeMutation.mutate(removeMemberTarget.user_id);
        }}
      />

      {/* Pessimistic Ownership Transfer Confirmation */}
      <ConfirmActionDialog
        open={Boolean(transferTarget)}
        title="Transfer Organization Ownership"
        description={
          transferTarget
            ? `Transfer full Owner authority to ${transferTarget.email}. This atomic change cannot be undone without the new owner transferring back.`
            : ''
        }
        confirmLabel="Transfer Ownership"
        isPending={transferOwnershipMutation.isPending}
        onCancel={() => {
          if (!transferOwnershipMutation.isPending) setTransferTarget(null);
        }}
        onConfirm={() => {
          if (!transferTarget) return;
          transferOwnershipMutation.mutate({
            newOwnerId: transferTarget.user_id,
            role: formerOwnerRole,
          });
        }}
      >
        <div className="text-xs">
          <label htmlFor="former-owner-role" className="block font-medium text-ink">
            Your New Role After Transfer
          </label>
          <select
            id="former-owner-role"
            value={formerOwnerRole}
            onChange={(e) => setFormerOwnerRole(e.target.value as 'admin' | 'read_only_auditor')}
            className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
          >
            <option value="admin">Admin</option>
            <option value="read_only_auditor">Read-Only Auditor</option>
          </select>
        </div>
      </ConfirmActionDialog>
    </div>
  );
}
