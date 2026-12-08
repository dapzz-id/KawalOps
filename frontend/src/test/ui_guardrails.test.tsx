import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import { FindingsPage } from '../pages/FindingsPage';
import { BillingPage } from '../pages/BillingPage';
import { AppLayout } from '../components/AppLayout';
import { FindingDetailDrawer } from '../components/FindingDetailDrawer';
import type { AuthMeResponse, FindingRecord } from '../types/api';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function extractUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function envelope<T>(data: T) {
  return {
    success: true,
    data,
    meta: { timestamp: '2026-12-08T00:00:00Z' },
  };
}

function createMe(overrides: Partial<AuthMeResponse> = {}): AuthMeResponse {
  return {
    user_id: '00000000-0000-0000-0000-000000000010',
    email: 'secops@kawalops.test',
    active_tenant_id: '00000000-0000-0000-0000-000000000001',
    tenant_name: 'PT Nusantara Sec',
    tenant_slug: 'nusantara-sec',
    role: 'owner',
    mfa: true,
    permissions: [
      'organization.read',
      'billing.manage',
      'team.read',
      'asset.read',
      'asset.write',
      'agent.enroll',
      'agent.revoke',
      'finding.read',
      'finding.triage',
      'finding.disposition',
      'notification.read',
      'audit.read',
    ],
    tenant_locators: ['00000000-0000-0000-0000-000000000001'],
    ...overrides,
  };
}

const sampleFinding: FindingRecord = {
  id: '00000000-0000-0000-0000-00000000f001',
  tenant_id: '00000000-0000-0000-0000-000000000001',
  asset_id: '00000000-0000-0000-0000-00000000a001',
  title: 'CVE-2026-1001 OpenSSL TLS buffer issue',
  base_cvss: 8.8,
  source_severity: 'high',
  exposure: 'internet',
  contextual_risk_score: 9.2,
  severity: 'critical',
  fingerprint: 'fp-openssl-1',
  status: 'open',
  reason: null,
  expires_at: null,
  last_seen_at: '2026-12-08T00:00:00Z',
  created_at: '2026-12-08T00:00:00Z',
  updated_at: '2026-12-08T00:00:00Z',
};

const sampleProfile = {
  tenant_id: '00000000-0000-0000-0000-000000000001',
  tenant_name: 'PT Nusantara Sec',
  tenant_slug: 'nusantara-sec',
  subscription: {
    status: 'trial',
    plan_code: 'standar',
    plan_name: 'Standar',
    billing_cycle: 'monthly',
    trial_ends_at: null,
    current_period_start: null,
    current_period_end: null,
    is_writable: true,
  },
  quotas: {
    server_agents: { used: 1, limit: 3 },
    domains: { used: 1, limit: 3 },
    users: { used: 1, limit: 3 },
    ai_queries_monthly: { used: 0, limit: 150 },
    mobile_scans_monthly: { used: 0, limit: 2 },
    remediations_monthly: { used: 0, limit: 0 },
    metrics_retention_days: 30,
  },
};

function renderWithProviders(ui: React.ReactElement) {
  window.localStorage.setItem('kawalops_web_token', 'test-session-jwt');
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <AuthProvider>
          <MemoryRouter>{ui}</MemoryRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  vi.restoreAllMocks();
});

describe('KawalOps Web SPA UX & Security Guardrails', () => {
  it('optimistically updates finding triage immediately and rolls back with Retry toast on server error', async () => {
    let resolvePatchResponse: ((res: Response) => void) | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.startsWith('/api/v1/findings') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(jsonResponse(envelope([sampleFinding])));
      }
      if (url.endsWith(`/api/v1/findings/${sampleFinding.id}/status`) && init?.method === 'PATCH') {
        return new Promise<Response>((resolve) => {
          resolvePatchResponse = resolve;
        });
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(<FindingsPage />);

    const titleNode = await screen.findByText(sampleFinding.title);
    const row = titleNode.closest('tr')!;
    expect(within(row).getByText('open')).toBeInTheDocument();

    fireEvent.click(within(row).getByRole('button', { name: 'Resolved' }));

    // Optimistic update flips badge before server reply resolves
    await waitFor(() => {
      expect(within(row).getByText('resolved')).toBeInTheDocument();
    });

    // Server replies HTTP 500 -> triggers rollback back to 'open' + Retry toast
    expect(resolvePatchResponse).not.toBeNull();
    resolvePatchResponse!(
      jsonResponse(
        {
          success: false,
          error: { code: 'internal_error', message: 'Simulated database lock failure' },
          meta: { timestamp: '2026-12-08T00:00:00Z' },
        },
        500,
      ),
    );

    await waitFor(() => {
      expect(within(row).getByText('open')).toBeInTheDocument();
    });
    expect(await screen.findByText('Status triage reverted')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry update' })).toBeInTheDocument();
  });

  it('keeps Accepted Risk strictly pessimistic until Backend Rust confirms', async () => {
    let resolvePatch: ((res: Response) => void) | null = null;
    const copilot404 = jsonResponse(
      {
        success: false,
        error: { code: 'not_found', message: 'No saved guidance' },
        meta: { timestamp: '2026-12-08T00:00:00Z' },
      },
      404,
    );

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.includes('/copilot')) {
        return Promise.resolve(copilot404.clone());
      }
      if (url.endsWith(`/api/v1/findings/${sampleFinding.id}`) && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(jsonResponse(envelope(sampleFinding)));
      }
      if (url.endsWith(`/api/v1/findings/${sampleFinding.id}/status`) && init?.method === 'PATCH') {
        return new Promise<Response>((resolve) => {
          resolvePatch = resolve;
        });
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(<FindingDetailDrawer finding={sampleFinding} onClose={() => {}} />);

    const acceptBtn = await screen.findByRole('button', {
      name: /Accepted Risk \(Authoritative\)/i,
    });
    fireEvent.click(acceptBtn);

    const reasonInput = await screen.findByLabelText(/Written Justification/i);
    fireEvent.change(reasonInput, {
      target: { value: 'Compensating control active on internal firewall' },
    });

    const confirmBtn = screen.getByRole('button', { name: 'Record Accepted Risk' });
    fireEvent.click(confirmBtn);

    // While request is pending: modal remains open, confirm button disabled, badge still 'open' (NOT optimistic!)
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Record Accepted Risk' })).toBeDisabled();
    });
    expect(screen.getByText('open')).toBeInTheDocument();
    expect(screen.queryByText('accepted risk')).not.toBeInTheDocument();

    // Backend confirms 200 OK -> badge transitions to accepted risk & dialog closes
    resolvePatch!(
      jsonResponse(
        envelope({
          ...sampleFinding,
          status: 'accepted_risk',
          reason: 'Compensating control active on internal firewall',
        }),
      ),
    );

    await waitFor(() => {
      expect(screen.getByText('accepted risk')).toBeInTheDocument();
    });
    expect(screen.queryByRole('button', { name: 'Record Accepted Risk' })).not.toBeInTheDocument();
  });

  it('displays dynamic BeliBayar Web Checkout fees per channel and sends X-KawalOps-Client: web', async () => {
    const observedHeaders: Record<string, string>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (init?.headers) {
        observedHeaders.push(init.headers as Record<string, string>);
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.endsWith('/api/v1/tenant/profile')) {
        return Promise.resolve(jsonResponse(envelope(sampleProfile)));
      }
      if (url.endsWith('/api/v1/billing/plans')) {
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                code: 'standar',
                name: 'Standar',
                monthly_price_idr: 499000,
                annual_price_idr: 4990000,
                max_server_agents: 3,
                max_domains: 3,
                max_mobile_scans_per_month: 2,
                max_ai_queries_per_month: 150,
                max_users: 3,
                max_remediations_per_month: 0,
                metrics_retention_days: 30,
                features: {},
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/channels')) {
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                code: 'qris',
                name: 'QRIS Dinamis',
                method: 'QRIS',
                logo_url: null,
                fee_percent_ppm: 7000,
                fee_flat_idr: 0,
                fee_mode: 'pass_through',
                is_active: true,
              },
              {
                code: 'briva',
                name: 'BRI Virtual Account',
                method: 'VA',
                logo_url: null,
                fee_percent_ppm: 0,
                fee_flat_idr: 4500,
                fee_mode: 'pass_through',
                is_active: true,
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/invoices')) {
        return Promise.resolve(jsonResponse(envelope([])));
      }
      if (url.endsWith('/api/v1/billing/checkout/preview') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        const isBriva = body.channel_code === 'briva';
        return Promise.resolve(
          jsonResponse(
            envelope({
              plan_code: 'standar',
              plan_name: 'Standar',
              billing_cycle: body.billing_cycle,
              channel_code: body.channel_code,
              channel_name: isBriva ? 'BRI Virtual Account' : 'QRIS Dinamis',
              channel_method: isBriva ? 'VA' : 'QRIS',
              fee_mode: 'pass_through',
              fee_percent_ppm: isBriva ? 0 : 7000,
              fee_flat_idr: isBriva ? 4500 : 0,
              subtotal_amount: 499000,
              admin_fee_amount: isBriva ? 4500 : 3493,
              total_payable_amount: isBriva ? 503500 : 502493,
              currency: 'IDR',
            }),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/checkout/sessions') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(
            envelope({
              invoice: {
                id: 'inv-1',
                reference: 'KWL-INV-20261208',
                plan_code: 'standar',
                billing_cycle: 'monthly',
                channel_code: 'briva',
                subtotal_amount_idr: 499000,
                admin_fee_amount_idr: 4500,
                total_payable_amount_idr: 503500,
                checkout_url: 'https://pay.belibayar.id/checkout/KWL-INV-20261208',
                status: 'pending',
                expires_at: '2026-12-09T00:00:00Z',
                paid_at: null,
                created_at: '2026-12-08T00:00:00Z',
              },
              subtotal_amount: 499000,
              admin_fee_amount: 4500,
              total_payable_amount: 503500,
              checkout_url: 'https://pay.belibayar.id/checkout/KWL-INV-20261208',
              payment_instructions: {},
              currency: 'IDR',
            }),
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(<BillingPage />);

    // Initial preview shows QRIS server-calculated total Rp 502.493
    expect(await screen.findByText(/502\.493/)).toBeInTheDocument();
    expect(screen.getByText(/3\.493/)).toBeInTheDocument();

    // Switch channel to BRI Virtual Account -> preview dynamically refreshes to Rp 503.500
    fireEvent.click(screen.getByRole('button', { name: /BRI Virtual Account/i }));
    expect(await screen.findByText(/503\.500/)).toBeInTheDocument();
    expect(screen.getByText(/4\.500/)).toBeInTheDocument();

    // Proceed through Pessimistic Confirmation modal
    fireEvent.click(screen.getByRole('button', { name: 'Create BeliBayar Invoice' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Proceed to BeliBayar' }));

    const checkoutLink = await screen.findByRole('link', { name: /Open BeliBayar Checkout/i });
    expect(checkoutLink).toHaveAttribute(
      'href',
      'https://pay.belibayar.id/checkout/KWL-INV-20261208',
    );
    expect(observedHeaders.some((h) => h['X-KawalOps-Client'] === 'web')).toBe(true);
  });

  it('hides Billing navigation and blocks Billing view for non-Owner/non-Admin roles', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(
          jsonResponse(
            envelope(
              createMe({
                role: 'security_analyst',
                permissions: ['organization.read', 'finding.read', 'finding.triage'],
              }),
            ),
          ),
        );
      }
      if (url.endsWith('/api/v1/tenant/profile')) {
        return Promise.resolve(jsonResponse(envelope(sampleProfile)));
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(
      <AppLayout>
        <BillingPage />
      </AppLayout>,
    );

    expect(await screen.findByText('Billing Access Restricted')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Billing & Plans/i })).not.toBeInTheDocument();
  });
});
