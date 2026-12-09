import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  apiRequest,
  getStoredMutedAlerts,
  setStoredMutedAlerts,
} from '../lib/api';
import { useToast } from '../context/ToastContext';
import type {
  BillingInvoice,
  CheckoutPreview,
  FindingRecord,
  OptimisticFindingStatus,
  UserRole,
} from '../types/api';

/**
 * OPTIMISTIC UI MUTATION (< 50 ms perceived latency + automatic snapshot rollback + Toast Retry).
 * Deliberately excludes `accepted_risk`, which MUST flow through Pessimistic Confirmation (`useAuthoritativeFindingDisposition`).
 */
export function useOptimisticFindingTriage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (vars: { findingId: string; status: OptimisticFindingStatus; reason?: string }) => {
      if ((vars.status as string) === 'accepted_risk') {
        throw new Error('Accepted Risk requires authoritative pessimistic confirmation');
      }
      return apiRequest<FindingRecord>(`/api/v1/findings/${vars.findingId}/status`, {
        method: 'PATCH',
        body: {
          status: vars.status,
          reason: vars.reason ?? (vars.status === 'false_positive' ? 'Marked false positive from triage' : undefined),
        },
      });
    },
    onMutate: async (vars) => {
      await queryClient.cancelQueries({ queryKey: ['findings'] });
      await queryClient.cancelQueries({ queryKey: ['finding', vars.findingId] });

      const previousLists = queryClient.getQueriesData<FindingRecord[]>({ queryKey: ['findings'] });
      const previousDetail = queryClient.getQueryData<FindingRecord>(['finding', vars.findingId]);

      queryClient.setQueriesData<FindingRecord[]>({ queryKey: ['findings'] }, (old) => {
        if (!old) return old;
        return old.map((item) =>
          item.id === vars.findingId ? { ...item, status: vars.status } : item,
        );
      });

      if (previousDetail) {
        queryClient.setQueryData<FindingRecord>(['finding', vars.findingId], {
          ...previousDetail,
          status: vars.status,
        });
      }

      return { previousLists, previousDetail };
    },
    onError: (error, vars, context) => {
      if (context?.previousLists) {
        for (const [key, data] of context.previousLists) {
          queryClient.setQueryData(key, data);
        }
      }
      if (context?.previousDetail) {
        queryClient.setQueryData(['finding', vars.findingId], context.previousDetail);
      }
      pushToast({
        variant: 'error',
        title: 'Status triage reverted',
        message: error instanceof Error ? error.message : 'Unable to save status change',
        retryLabel: 'Retry update',
        onRetry: () => {
          void apiRequest<FindingRecord>(`/api/v1/findings/${vars.findingId}/status`, {
            method: 'PATCH',
            body: { status: vars.status, reason: vars.reason },
          }).then(() => {
            queryClient.invalidateQueries({ queryKey: ['findings'] });
            queryClient.invalidateQueries({ queryKey: ['finding', vars.findingId] });
            queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
          });
        },
      });
    },
    onSuccess: (updated, vars) => {
      queryClient.setQueryData(['finding', vars.findingId], updated);
      pushToast({
        variant: 'success',
        title: 'Finding status updated',
        message: `Status changed to ${updated.status.replace('_', ' ')}`,
      });
    },
    onSettled: (_data, _err, vars) => {
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['finding', vars.findingId] });
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
    },
  });
}

/**
 * OPTIMISTIC UI MUTATION for local non-destructive alert muting.
 */
export function useOptimisticMuteAlerts(
  onLocalStateSync: (keys: string[]) => void,
) {
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (nextKeys: string[]) => {
      setStoredMutedAlerts(nextKeys);
      return nextKeys;
    },
    onMutate: async (nextKeys) => {
      const prev = getStoredMutedAlerts();
      onLocalStateSync(nextKeys);
      return { prev };
    },
    onError: (err, _vars, ctx) => {
      if (ctx?.prev) {
        onLocalStateSync(ctx.prev);
        setStoredMutedAlerts(ctx.prev);
      }
      pushToast({
        variant: 'error',
        title: 'Unable to save alert mute preference',
        message: err instanceof Error ? err.message : 'Storage rejected update',
      });
    },
  });
}

/**
 * AUTHORITATIVE (PESSIMISTIC CONFIRMATION) MUTATION: Accepted Risk requires server confirmation + written reason.
 * Never mutates cache optimistically prior to authoritative Backend Rust 200 OK.
 */
export function useAuthoritativeAcceptedRisk() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (vars: { findingId: string; reason: string; expiresAt?: string }) =>
      apiRequest<FindingRecord>(`/api/v1/findings/${vars.findingId}/status`, {
        method: 'PATCH',
        body: {
          status: 'accepted_risk',
          reason: vars.reason,
          expires_at: vars.expiresAt || undefined,
        },
      }),
    onSuccess: (updated, vars) => {
      queryClient.setQueryData(['finding', vars.findingId], updated);
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
      pushToast({
        variant: 'success',
        title: 'Accepted Risk recorded',
        message: 'Decision written to immutable audit log.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Accepted Risk rejected',
        message: err instanceof Error ? err.message : 'Verification failed',
      });
    },
  });
}

export function useAuthoritativeRevokeAgent() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (assetId: string) =>
      apiRequest<{ revoked: boolean }>(`/api/v1/assets/${assetId}/agent/revoke`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: (_data, assetId) => {
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      queryClient.invalidateQueries({ queryKey: ['asset', assetId] });
      queryClient.invalidateQueries({ queryKey: ['asset', assetId, 'telemetry'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
      pushToast({
        variant: 'success',
        title: 'Agent certificate revoked',
        message: 'Active mTLS credentials and pending tokens were invalidated.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Revocation failed',
        message: err instanceof Error ? err.message : 'Unable to revoke agent credentials',
      });
    },
  });
}

export function useAuthoritativeDeleteAsset() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (assetId: string) =>
      apiRequest<{ deleted: boolean; id: string }>(`/api/v1/assets/${assetId}`, {
        method: 'DELETE',
        body: { confirm: true },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      queryClient.invalidateQueries({ queryKey: ['findings'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard', 'kpi'] });
      pushToast({
        variant: 'success',
        title: 'Asset deleted permanently',
        message: 'Credentials revoked and active findings archived in audit log.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Asset deletion failed',
        message: err instanceof Error ? err.message : 'Unable to delete asset',
      });
    },
  });
}

export function useAuthoritativeChangeRole() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (vars: { userId: string; role: UserRole }) =>
      apiRequest(`/api/v1/team/members/${vars.userId}/role`, {
        method: 'PATCH',
        body: { role: vars.role },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['team', 'members'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      pushToast({
        variant: 'success',
        title: 'Member role updated',
        message: 'Existing sessions for this user have been invalidated.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Role update rejected',
        message: err instanceof Error ? err.message : 'Authorization denied',
      });
    },
  });
}

export function useAuthoritativeResetMfa() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (userId: string) =>
      apiRequest(`/api/v1/team/members/${userId}/mfa/reset`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['team', 'members'] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
      pushToast({
        variant: 'success',
        title: 'Member MFA reset',
        message: 'All sessions were revoked; user must re-enroll TOTP on next login.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'MFA reset failed',
        message: err instanceof Error ? err.message : 'Operation denied',
      });
    },
  });
}

export interface CreateCheckoutResponse {
  invoice: BillingInvoice;
  subtotal_amount: number;
  admin_fee_amount: number;
  total_payable_amount: number;
  checkout_url: string | null;
  payment_instructions: Record<string, unknown>;
  currency: string;
}

export function useAuthoritativeCheckoutSession() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  return useMutation({
    mutationFn: async (vars: {
      plan_code: string;
      billing_cycle: 'monthly' | 'annual';
      channel_code: string;
      customer_phone?: string;
    }) =>
      apiRequest<CreateCheckoutResponse>('/api/v1/billing/checkout/sessions', {
        method: 'POST',
        body: vars,
      }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['billing', 'invoices'] });
      pushToast({
        variant: 'success',
        title: 'Invoice created',
        message: `Reference ${data.invoice.reference} ready for payment.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Checkout failed',
        message: err instanceof Error ? err.message : 'Unable to create BeliBayar invoice',
      });
    },
  });
}

export async function fetchCheckoutPreview(vars: {
  plan_code: string;
  billing_cycle: 'monthly' | 'annual';
  channel_code: string;
}): Promise<CheckoutPreview> {
  return apiRequest<CheckoutPreview>('/api/v1/billing/checkout/preview', {
    method: 'POST',
    body: vars,
  });
}
