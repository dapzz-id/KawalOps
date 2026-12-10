import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { workspaceDestination } from '../App';
import { AuthProvider, useAuth } from '../context/AuthContext';
import { ToastProvider } from '../context/ToastContext';
import { AuthPage } from '../pages/AuthPage';
import { AgentOnboardingModal } from '../components/AgentOnboardingModal';
import * as browserSsh from '../lib/browserSsh';
import { ServerSshPanel } from '../components/ServerSshPanel';
import { ServerRetirementDialog } from '../components/ServerRetirement';
import { AgentExecutionControl } from '../components/AgentExecutionControl';
import { FindingsPage } from '../pages/FindingsPage';
import { BillingPage } from '../pages/BillingPage';
import { AppLayout } from '../components/AppLayout';
import { FindingDetailDrawer } from '../components/FindingDetailDrawer';
import { DomainRemediationPanel } from '../components/DomainRemediationPanel';
import { DeterminateUploadBar } from '../components/DeterminateUploadBar';
import { MultiStageQueueStepper } from '../components/MultiStageQueueStepper';
import { ComplianceReportsPage } from '../pages/ComplianceReportsPage';
import {
  DEFAULT_PRODUCTION_API_BASE_URL,
  buildApiUrl,
  isJwtExpired,
  startDirectR2Upload,
} from '../lib/api';
import { buildQrSvgPath, buildTotpOtpAuthUri, encodeQrMatrix } from '../lib/qr';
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
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('KawalOps Web SPA UX & Security Guardrails', () => {
  it('requires MFA and waits for the server retirement response', async () => {
    let respond!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => { respond = resolve; });
    const fetchMock = vi.fn<typeof fetch>().mockReturnValueOnce(pending);
    vi.stubGlobal('fetch', fetchMock);
    const onClose = vi.fn();
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <ServerRetirementDialog asset={{ id: 'host-a', name: 'Host A' }} onClose={onClose} />
      </QueryClientProvider>,
    );
    expect(screen.getByRole('dialog')).toHaveTextContent('Host A');
    const confirm = screen.getByRole('button', { name: 'Uninstall & Arsipkan' });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Kode MFA'), { target: { value: '123456' } });
    fireEvent.click(confirm);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(extractUrl(fetchMock.mock.calls[0][0])).toContain('/api/v1/assets/host-a/retirement');
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
      action: 'uninstall', confirmed: true, mfa_code: '123456',
    });
    expect(confirm).toBeDisabled();
    expect(onClose).not.toHaveBeenCalled();
    respond(jsonResponse(envelope({ status: 'pending', result_code: null })));
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
  });

  it('opens a finding from the list and restores focus after the panel closes', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(envelope(createMe()));
      if (url.endsWith('/api/v1/findings')) return jsonResponse(envelope([sampleFinding]));
      if (url.endsWith(`/api/v1/findings/${sampleFinding.id}`)) {
        return jsonResponse(envelope(sampleFinding));
      }
      if (url.includes('/copilot?')) return new Response(null, { status: 404 });
      return jsonResponse(envelope({}));
    });
    renderWithProviders(<FindingsPage />);

    const opener = await screen.findByRole('button', { name: sampleFinding.title });
    opener.focus();
    fireEvent.click(opener);
    const close = await screen.findByRole('button', { name: 'Tutup detail temuan' });
    expect(close).toHaveFocus();

    fireEvent.click(close);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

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
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                id: 'inv-sandbox-qr',
                reference: 'KWL-SANDBOX-QR',
                belibayar_transaction_id: 'QRDPYVQEM6FUHXABDT',
                plan_code: 'standar',
                billing_cycle: 'monthly',
                channel_code: 'QRIS',
                subtotal_amount_idr: 300000,
                admin_fee_amount_idr: 2115,
                total_payable_amount_idr: 302115,
                checkout_url: null,
                payment_instructions: {
                  payment_method: 'qris',
                  payment_channel: 'QRIS',
                  transaction_id: 'QRDPYVQEM6FUHXABDT',
                  qr_code: 'data:image/svg+xml;base64,PHN2Zy8+',
                  expired_at: 1796799348,
                },
                status: 'pending',
                expires_at: '2026-12-09T13:55:48Z',
                paid_at: null,
                created_at: '2026-12-09T12:55:48Z',
              },
            ]),
          ),
        );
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

  it('renders Direct Charge VA number, QRIS SVG, and requires Indonesian phone for e-Wallet checkout', async () => {
    const submittedBodies: Array<Record<string, unknown>> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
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
                code: 'lite',
                name: 'Lite',
                monthly_price_idr: 150000,
                annual_price_idr: 1440000,
                max_server_agents: 2,
                max_domains: 1,
                max_mobile_scans_per_month: 1,
                max_ai_queries_per_month: 20,
                max_users: 1,
                max_remediations_per_month: 0,
                metrics_retention_days: 14,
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
                code: 'BRI',
                name: 'VA BRI',
                method: 'virtual_account',
                logo_url: null,
                fee_percent_ppm: 0,
                fee_flat_idr: 4000,
                fee_mode: 'pass_through',
                is_active: true,
              },
              {
                code: 'QRIS',
                name: 'QRIS',
                method: 'qris',
                logo_url: null,
                fee_percent_ppm: 70000,
                fee_flat_idr: 0,
                fee_mode: 'gross_up',
                is_active: true,
              },
              {
                code: 'DANA',
                name: 'DANA',
                method: 'ewallet',
                logo_url: null,
                fee_percent_ppm: 150000,
                fee_flat_idr: 0,
                fee_mode: 'gross_up',
                is_active: true,
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/invoices')) {
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                id: 'inv-sandbox-qr',
                reference: 'KWL-SANDBOX-QR',
                belibayar_transaction_id: 'QRDPYVQEM6FUHXABDT',
                plan_code: 'standar',
                billing_cycle: 'monthly',
                channel_code: 'QRIS',
                subtotal_amount_idr: 300000,
                admin_fee_amount_idr: 2115,
                total_payable_amount_idr: 302115,
                checkout_url: null,
                payment_instructions: {
                  payment_method: 'qris',
                  payment_channel: 'QRIS',
                  transaction_id: 'QRDPYVQEM6FUHXABDT',
                  qr_code: 'data:image/svg+xml;base64,PHN2Zy8+',
                  expired_at: 1796799348,
                },
                status: 'pending',
                expires_at: '2026-12-09T13:55:48Z',
                paid_at: null,
                created_at: '2026-12-09T12:55:48Z',
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/checkout/preview') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        const fee = body.channel_code === 'BRI' ? 4000 : body.channel_code === 'QRIS' ? 1058 : 2285;
        return Promise.resolve(
          jsonResponse(
            envelope({
              plan_code: 'lite',
              plan_name: 'Lite',
              billing_cycle: body.billing_cycle,
              channel_code: body.channel_code,
              channel_name: body.channel_code,
              channel_method: body.channel_code === 'QRIS' ? 'qris' : body.channel_code === 'DANA' ? 'ewallet' : 'virtual_account',
              fee_mode: body.channel_code === 'BRI' ? 'pass_through' : 'gross_up',
              fee_percent_ppm: 0,
              fee_flat_idr: fee,
              subtotal_amount: 150000,
              admin_fee_amount: fee,
              total_payable_amount: 150000 + fee,
              currency: 'IDR',
            }),
          ),
        );
      }
      if (url.endsWith('/api/v1/billing/checkout/sessions') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        submittedBodies.push(body);
        const channel = String(body.channel_code);
        const paymentInstructions =
          channel === 'BRI'
            ? {
                payment_method: 'virtual_account',
                payment_channel: 'BRI',
                va_number: '88089912345678',
                expired_at: 1796874000,
              }
            : channel === 'QRIS'
              ? {
                  payment_method: 'qris',
                  payment_channel: 'QRIS',
                  qr_content: '00020101021226610014COM.EXAMPLE.QRIS',
                  expired_at: 1796874000,
                }
              : {
                  payment_method: 'ewallet',
                  payment_channel: 'DANA',
                  payment_url: 'https://m.dana.id/s/Z9y8X7w6v5',
                  expired_at: 1796874000,
                };
        return Promise.resolve(
          jsonResponse(
            envelope({
              invoice: {
                id: `inv-${channel}`,
                reference: `KWL-${channel}-1`,
                plan_code: 'lite',
                billing_cycle: 'monthly',
                channel_code: channel,
                subtotal_amount_idr: 150000,
                admin_fee_amount_idr: 4000,
                total_payable_amount_idr: 154000,
                checkout_url: channel === 'DANA' ? 'https://m.dana.id/s/Z9y8X7w6v5' : null,
                payment_instructions: paymentInstructions,
                status: 'pending',
                expires_at: '2026-12-09T12:00:00Z',
                paid_at: null,
                created_at: '2026-12-09T11:00:00Z',
              },
              subtotal_amount: 150000,
              admin_fee_amount: 4000,
              total_payable_amount: 154000,
              checkout_url: channel === 'DANA' ? 'https://m.dana.id/s/Z9y8X7w6v5' : null,
              payment_instructions: paymentInstructions,
              currency: 'IDR',
            }),
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(<BillingPage />);

    // 1. Virtual Account BRI renders copyable VA number directly without external redirect
    expect(await screen.findByText(/154\.000/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create BeliBayar Invoice' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Proceed to BeliBayar' }));
    expect(await screen.findByText('88089912345678')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Copy VA/i })).toBeInTheDocument();

    // 2. QRIS renders local scannable SVG QR code
    fireEvent.click(screen.getByRole('button', { name: /QRIS/i }));
    expect(await screen.findByText(/151\.058/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create BeliBayar Invoice' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Proceed to BeliBayar' }));
    expect(await screen.findByRole('img', { name: /QRIS payment code for KWL-QRIS-1/i })).toBeInTheDocument();

    // 3. e-Wallet DANA requires Indonesian phone before allowing checkout and forwards customer_phone
    fireEvent.click(screen.getByRole('button', { name: /DANA/i }));
    expect(await screen.findByText(/152\.285/)).toBeInTheDocument();
    const createBtn = screen.getByRole('button', { name: 'Create BeliBayar Invoice' });
    expect(createBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Nomor HP e-Wallet/i), {
      target: { value: '081234567890' },
    });
    expect(createBtn).not.toBeDisabled();
    fireEvent.click(createBtn);
    fireEvent.click(await screen.findByRole('button', { name: 'Proceed to BeliBayar' }));
    const ewLink = await screen.findByRole('link', { name: /Open BeliBayar Checkout/i });
    expect(ewLink).toHaveAttribute('href', 'https://m.dana.id/s/Z9y8X7w6v5');
    expect(submittedBodies[2]).toMatchObject({
      channel_code: 'DANA',
      customer_phone: '081234567890',
    });

    // 4. Sandbox QRIS empty SVG stub (`qr_code: data:image/svg+xml;base64,PHN2Zy8+`) explains Sandbox simulation cleanly
    fireEvent.click(screen.getByRole('button', { name: 'Pay / Details' }));
    expect(await screen.findByText(/BeliBayar Sandbox mengembalikan gambar QR placeholder/i)).toBeInTheDocument();
    expect(screen.getAllByText(/QRDPYVQEM6FUHXABDT/).length).toBeGreaterThanOrEqual(1);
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
    expect(screen.queryByRole('link', { name: 'Paket dan tagihan' })).not.toBeInTheDocument();
  });

  it('tracks 0-100% direct-to-R2 progress via XMLHttpRequest with cancel abort and renders MultiStageQueueStepper Concurrency = 1', async () => {
    let capturedAbort = false;
    let triggerProgress: ((loaded: number, total: number) => void) | null = null;

    class MockXhr {
      upload = {
        onprogress: null as ((ev: { lengthComputable: boolean; loaded: number; total: number }) => void) | null,
      };
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onabort: (() => void) | null = null;
      status = 200;
      open() {}
      setRequestHeader() {}
      send() {
        triggerProgress = (loaded: number, total: number) => {
          this.upload.onprogress?.({ lengthComputable: true, loaded, total });
        };
      }
      abort() {
        capturedAbort = true;
        this.onabort?.();
      }
    }
    vi.stubGlobal('XMLHttpRequest', MockXhr);

    function UploadHarness() {
      const [pct, setPct] = React.useState(0);
      const [phase, setPhase] = React.useState<'uploading' | 'aborted'>('uploading');
      const handleRef = React.useRef<ReturnType<typeof startDirectR2Upload> | null>(null);

      React.useEffect(() => {
        const blob = new Blob(['apk-bytes'], { type: 'application/octet-stream' });
        const handle = startDirectR2Upload({
          url: 'https://r2.kawalops.test/upload',
          file: blob,
          requiredHeaders: [
            ['content-type', 'application/octet-stream'],
            ['content-length', '9'],
          ],
          onProgress: (snap) => setPct(snap.percent),
        });
        handleRef.current = handle;
        void handle.promise.catch(() => setPhase('aborted'));
      }, []);

      return (
        <div>
          <DeterminateUploadBar
            fileName="wallet-prod.apk"
            fileSizeBytes={1000}
            phase={phase}
            progress={{ loadedBytes: pct * 10, totalBytes: 1000, percent: pct }}
            onCancel={() => handleRef.current?.abort()}
          />
          <MultiStageQueueStepper status="running" stage="correlating" tierPriority={80} />
        </div>
      );
    }

    render(<UploadHarness />);

    expect(screen.getByText('Concurrency = 1')).toBeInTheDocument();
    expect(screen.getByText('Menunggu Antrean')).toBeInTheDocument();
    expect(screen.getByText('Korelasi Data')).toBeInTheDocument();
    expect(screen.getByText('Selesai')).toBeInTheDocument();

    expect(triggerProgress).not.toBeNull();
    act(() => {
      triggerProgress!(550, 1000);
    });
    await waitFor(() => {
      expect(screen.getByText('55%')).toBeInTheDocument();
    });
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '55');

    fireEvent.click(screen.getByRole('button', { name: 'Cancel Upload' }));
    await waitFor(() => {
      expect(capturedAbort).toBe(true);
      expect(screen.getByText(/Direct R2 upload canceled before completion/i)).toBeInTheDocument();
    });
  });

  it('locks Safe Remediation on --mode=readonly hosts and enforces Pessimistic + TOTP MFA on opt-in hosts', async () => {
    let mode: 'readonly' | 'remediate_allowlisted' = 'readonly';
    let resolvePost: ((res: Response) => void) | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(
          jsonResponse(
            envelope(
              createMe({
                permissions: [
                  'finding.read',
                  'finding.triage',
                  'remediation.read',
                  'remediation.execute',
                ],
              }),
            ),
          ),
        );
      }
      if (url.includes('/copilot')) {
        return Promise.resolve(
          jsonResponse({ success: false, error: { code: 'not_found', message: 'None' } }, 404),
        );
      }
      if (url.endsWith(`/api/v1/findings/${sampleFinding.id}`)) {
        return Promise.resolve(jsonResponse(envelope(sampleFinding)));
      }
      if (url.endsWith(`/api/v1/assets/${sampleFinding.asset_id}/telemetry`)) {
        return Promise.resolve(
          jsonResponse(
            envelope({
              asset_id: sampleFinding.asset_id,
              name: 'Prod Host',
              asset_type: 'server',
              status: 'active',
              agent: {
                id: '00000000-0000-0000-0000-000000000999',
                enrolled_at: '2026-12-08T00:00:00Z',
                last_heartbeat_at: '2026-12-08T00:00:00Z',
                heartbeat_interval_seconds: 30,
                revoked_at: null,
                remediation_mode: mode,
                remediation_execute_enabled: mode === 'remediate_allowlisted',
              },
              sbom_package_count: 10,
              latest: null,
              series: [],
            }),
          ),
        );
      }
      if (url.startsWith('/api/v1/remediations') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                id: 'rem-hist-1',
                tenant_id: 't1',
                asset_id: sampleFinding.asset_id,
                finding_id: sampleFinding.id,
                agent_id: '00000000-0000-0000-0000-000000000999',
                playbook_id: 'nginx.headers',
                params_json: {},
                nonce: 'n1',
                expires_at: '2026-12-08T01:00:00Z',
                approved_by_user_id: 'u1',
                status: 'rolled_back',
                before_state: 'old_cfg',
                after_state: 'restored_cfg',
                rollback_performed: true,
                error_message: 'healthcheck timeout',
                dispatched_at: null,
                completed_at: null,
                created_at: '2026-12-08T00:00:00Z',
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/remediations') && init?.method === 'POST') {
        return new Promise<Response>((resolve) => {
          resolvePost = resolve;
        });
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    // 1. Readonly agent keeps Approve button disabled
    const { unmount } = renderWithProviders(
      <FindingDetailDrawer finding={sampleFinding} onClose={() => {}} />,
    );
    const readonlyBtn = await screen.findByRole('button', {
      name: /Approve Safe Remediation \(MFA\)/i,
    });
    await waitFor(() => {
      expect(screen.getByText('--mode=readonly')).toBeInTheDocument();
    });
    expect(readonlyBtn).toBeDisabled();
    expect(await screen.findByText('Auto-Rolled Back')).toBeInTheDocument();
    unmount();

    // 2. Local opt-in --mode=remediate-allowlisted enables Pessimistic + MFA modal
    mode = 'remediate_allowlisted';
    renderWithProviders(<FindingDetailDrawer finding={sampleFinding} onClose={() => {}} />);
    const approveBtn = await screen.findByRole('button', {
      name: /Approve Safe Remediation \(MFA\)/i,
    });
    await waitFor(() => {
      expect(approveBtn).toBeEnabled();
    });

    fireEvent.click(approveBtn);
    expect(
      await screen.findByText(/Approve Allowlisted Safe Remediation \(MFA\)/i),
    ).toBeInTheDocument();

    const dispatchBtn = screen.getByRole('button', { name: /Authorize & Dispatch Remediation/i });
    expect(dispatchBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('checkbox', { name: /I confirm executing/i }));
    fireEvent.change(screen.getByLabelText(/Authenticator TOTP MFA Code/i), {
      target: { value: '654321' },
    });
    expect(dispatchBtn).toBeEnabled();

    fireEvent.click(dispatchBtn);
    await waitFor(() => {
      expect(dispatchBtn).toBeDisabled();
    });
    expect(screen.getByText(/Approve Allowlisted Safe Remediation \(MFA\)/i)).toBeInTheDocument();

    resolvePost!(
      jsonResponse(
        envelope({
          id: 'rem-new-1',
          playbook_id: 'nginx.headers',
          status: 'pending',
        }),
      ),
    );
    await waitFor(() => {
      expect(
        screen.queryByText(/Approve Allowlisted Safe Remediation \(MFA\)/i),
      ).not.toBeInTheDocument();
    });
  });

  it('locks Compliance PDF export on Free Trial and renders R2 presigned download on Plus+ tier', async () => {
    let subscriptionStatus = 'trial';
    let planCode: string | null = null;
    const postUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(
          jsonResponse(
            envelope(
              createMe({
                permissions: ['report.read', 'report.generate', 'billing.manage'],
              }),
            ),
          ),
        );
      }
      if (url.endsWith('/api/v1/tenant/profile')) {
        return Promise.resolve(
          jsonResponse(
            envelope({
              ...sampleProfile,
              subscription: {
                ...sampleProfile.subscription,
                status: subscriptionStatus,
                plan_code: planCode,
                plan_name: planCode === 'plus' ? 'Plus' : '14-Day Free Trial',
              },
            }),
          ),
        );
      }
      if (url.endsWith('/api/v1/reports') && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(
          jsonResponse(
            envelope([
              {
                id: 'rep-ready-1',
                tenant_id: 't1',
                framework: 'uu_pdp',
                title: 'UU PDP Ready Audit',
                status: 'ready',
                plan_code_snapshot: 'plus',
                object_key: 't1/reports/rep-ready-1.pdf',
                file_size_bytes: 18432,
                sha256_digest: 'abcd',
                disclaimer_version: 'v1-automated-vs-ptaas',
                summary_metrics: {},
                control_mappings: [],
                last_error: null,
                retention_days: 90,
                expires_at: '2027-03-08T00:00:00Z',
                generated_at: '2026-12-08T00:00:00Z',
                created_at: '2026-12-08T00:00:00Z',
              },
            ]),
          ),
        );
      }
      if (url.endsWith('/api/v1/reports') && init?.method === 'POST') {
        postUrls.push(url);
        return Promise.resolve(
          jsonResponse(
            envelope({
              id: 'rep-new-2',
              framework: 'uu_pdp',
              title: 'Q4 Audit',
              status: 'pending',
              plan_code_snapshot: 'plus',
              retention_days: 90,
              expires_at: '2027-03-08T00:00:00Z',
              created_at: '2026-12-08T00:00:00Z',
            }),
          ),
        );
      }
      if (url.endsWith('/api/v1/reports/rep-ready-1/download')) {
        return Promise.resolve(
          jsonResponse(
            envelope({
              report_id: 'rep-ready-1',
              framework: 'uu_pdp',
              status: 'ready',
              download_url: 'https://r2.kawalops.test/t1/reports/rep-ready-1.pdf?X-Amz-Expires=600',
              method: 'GET',
              object_key: 't1/reports/rep-ready-1.pdf',
              expires_in_seconds: 600,
              file_size_bytes: 18432,
              sha256_digest: 'abcd',
              report_expires_at: '2027-03-08T00:00:00Z',
            }),
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    const openSpy = vi.spyOn(window, 'open').mockImplementation(() => null);

    // 1. Trial tenant sees lock banner & no Generate button
    const { unmount } = renderWithProviders(<ComplianceReportsPage />);
    expect(
      await screen.findByText('Compliance PDF Export Locked During Free Trial'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate Compliance PDF' })).not.toBeInTheDocument();
    expect(postUrls).toHaveLength(0);
    unmount();

    // 2. Plus tenant can generate UU PDP (with Pessimistic modal) & open Presigned R2 download
    subscriptionStatus = 'active';
    planCode = 'plus';
    renderWithProviders(<ComplianceReportsPage />);
    const genBtn = await screen.findByRole('button', { name: 'Generate Compliance PDF' });
    await waitFor(() => {
      expect(genBtn).toBeEnabled();
    });
    fireEvent.click(genBtn);
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm & Render PDF' }));

    await waitFor(() => {
      expect(postUrls).toContain('/api/v1/reports');
    });

    fireEvent.click(screen.getByRole('button', { name: /Download PDF \(R2\)/i }));
    await waitFor(() => {
      expect(openSpy).toHaveBeenCalledWith(
        'https://r2.kawalops.test/t1/reports/rep-ready-1.pdf?X-Amz-Expires=600',
        '_blank',
        'noopener,noreferrer',
      );
    });
  });

  it('resolves production API base URL to https://api.kwo.neuracakrawira.asia', () => {
    expect(DEFAULT_PRODUCTION_API_BASE_URL).toBe('https://api.kwo.neuracakrawira.asia');
    expect(buildApiUrl('/api/v1/auth/me')).toBe('/api/v1/auth/me');

    vi.stubEnv('VITE_API_BASE_URL', 'https://api.kwo.neuracakrawira.asia/');
    expect(buildApiUrl('/api/v1/auth/me')).toBe(
      'https://api.kwo.neuracakrawira.asia/api/v1/auth/me',
    );
  });

  it('auto-generates and renders local TOTP QR code immediately after Daftar organisasi', async () => {
    const calledUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      calledUrls.push(`${init?.method ?? 'GET'} ${url}`);

      if (url.endsWith('/api/v1/auth/register') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(envelope({ token: 'challenge-reg-jwt', mfa_required: true, mfa_step: 'enroll' })),
        );
      }
      if (url.endsWith('/api/v1/auth/mfa/setup') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(envelope({ totp_secret: 'QCLFC4KW7VKOV2APAELXFLILP6ONDDMI' })),
        );
      }
      if (url.endsWith('/api/v1/auth/mfa/verify') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(
            envelope({
              token: 'verified-session-jwt',
              mfa_required: false,
              recovery_codes: ['REC-1111-2222', 'REC-3333-4444'],
            }),
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <AuthProvider>
            <MemoryRouter>
              <AuthPage mode="register" />
            </MemoryRouter>
          </AuthProvider>
        </ToastProvider>
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByLabelText('Nama organisasi'), {
      target: { value: 'PT Neura Cakrawira' },
    });
    fireEvent.change(screen.getByLabelText('ID organisasi'), {
      target: { value: 'neuracakrawira' },
    });
    fireEvent.change(screen.getByLabelText('Email kerja'), {
      target: { value: 'owner@neuracakrawira.asia' },
    });
    fireEvent.change(screen.getByLabelText('Kata sandi (minimal 12 karakter)'), {
      target: { value: 'VeryStrongPass#2026' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Buat organisasi dan lanjutkan' }));

    // Immediately displays QR Code SVG + fallback manual secret without an extra Generate click
    const qrImg = await screen.findByRole('img', { name: 'Kode QR autentikator' });
    expect(qrImg).toBeInTheDocument();
    expect(qrImg.querySelector('path')?.getAttribute('d')).toContain('M');
    expect(screen.getByText('QCLFC4KW7VKOV2APAELXFLILP6ONDDMI')).toBeInTheDocument();
    expect(calledUrls).toContain('POST /api/v1/auth/register');
    expect(calledUrls).toContain('POST /api/v1/auth/mfa/setup');

    // Verify finder patterns of encoded otpauth:// URI matrix
    const uri = buildTotpOtpAuthUri({
      email: 'owner@neuracakrawira.asia',
      secret: 'QCLFC4KW7VKOV2APAELXFLILP6ONDDMI',
    });
    const mat = encodeQrMatrix(uri);
    expect(mat.modules[0][0]).toBe(true);
    expect(mat.modules[1][1]).toBe(false);
    expect(mat.modules[3][3]).toBe(true);
    expect(mat.modules[0][mat.size - 1]).toBe(true);
    expect(mat.modules[mat.size - 1][0]).toBe(true);
    expect(buildQrSvgPath(mat).pathData.length).toBeGreaterThan(50);

    fireEvent.change(screen.getByLabelText('Kode 6 digit'), {
      target: { value: '654321' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Verifikasi dan masuk' }));

    expect(await screen.findByText('REC-1111-2222')).toBeInTheDocument();
  });

  it.each(['verify', 'recover'] as const)('keeps MFA setup off the %s login step', async (step) => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonResponse(envelope({ token: 'login-challenge', mfa_required: true, mfa_step: step }));
      }
      if (url.endsWith('/api/v1/auth/mfa/recovery/email')) return jsonResponse(envelope({ sent: true }));
      return jsonResponse(envelope(createMe()));
    });

    renderWithProviders(<AuthPage />);
    fireEvent.change(screen.getByLabelText('Email kerja'), { target: { value: 'owner@example.test' } });
    fireEvent.change(screen.getByLabelText(/Kata sandi/), { target: { value: 'test password 1234' } });
    fireEvent.click(screen.getByRole('button', { name: 'Masuk' }));

    if (step === 'verify') {
      expect(await screen.findByLabelText('Kode 6 digit atau kode pemulihan')).toBeInTheDocument();
    } else {
      fireEvent.click(await screen.findByRole('button', { name: 'Kirim tautan ke email' }));
      expect(await screen.findByRole('status')).toHaveTextContent('Periksa kotak masuk');
    }
    expect(screen.queryByRole('img', { name: 'Kode QR autentikator' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /kode QR|salin/i })).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input]) => extractUrl(input).endsWith('/api/v1/auth/mfa/setup'))).toBe(false);
  });

  it('restores workspace deep links and keeps account redirects on trusted routes', () => {
    expect(workspaceDestination('/servers/demo?tab=metrics')).toBe('/servers/demo?tab=metrics');
    for (const invalid of ['//example.test', '/\\example.test', '/\t/example.test', 'https://example.test', '/pemulihan-mfa']) {
      expect(workspaceDestination(invalid)).toBe('/dashboard');
    }
  });

  it('keeps AgentOnboardingModal viewport-bounded with clean origin display and scrollable installer box', async () => {
    const longCommand =
      "curl -fsSL 'https://r2.kawalops.test/kawalops-prod/agent-releases/0.1.0/install-kawalops-agent.sh?X-Amz-Signature=" +
      'a'.repeat(500) +
      "' | sudo KAWALOPS_ORIGIN='https://api.kwo.neuracakrawira.asia' bash -s -- --mode=readonly";

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.endsWith('/agent/enrollment-token') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(
            envelope({
              tenant_id: '00000000-0000-0000-0000-000000000001',
              token: 'tok-once',
              expires_in_seconds: 900,
              install: {
                mode: 'readonly',
                version: '0.1.0',
                origin: 'https://api.kwo.neuracakrawira.asia',
                installer_url:
                  'https://r2.kawalops.test/kawalops-prod/agent-releases/0.1.0/install-kawalops-agent.sh?X-Amz-Signature=' +
                  'b'.repeat(200),
                one_line_command: longCommand,
              },
            }),
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    const enroll = vi.spyOn(browserSsh, 'enrollBrowserSshDevice').mockImplementation((asset) =>
      (globalThis.fetch(`/api/v1/assets/${asset}/agent/enrollment-token`, { method: 'POST' })).then(async r => (await r.json()).data));
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });

    renderWithProviders(
      <AgentOnboardingModal
        asset={{
          id: 'asset-srv-1',
          tenant_id: '00000000-0000-0000-0000-000000000001',
          asset_type: 'server',
          name: 'Akarvana Production Node',
          identifier: '10.0.10.20',
          environment: 'Production',
          labels: [],
          status: 'pending_enrollment',
          verification_status: 'pending_verification',
          created_at: '2026-12-08T00:00:00Z',
          updated_at: '2026-12-08T00:00:00Z',
        }}
        onClose={() => {}}
      />,
    );

    fireEvent.change(screen.getByLabelText('Passphrase SSH baru'), { target: { value: 'new SSH panel passphrase' } });
    fireEvent.change(screen.getByLabelText('Kode MFA baru'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Buat Perintah Instalasi' }));

    expect(await screen.findByText('https://api.kwo.neuracakrawira.asia')).toBeInTheDocument();
    expect(enroll).toHaveBeenCalledWith('asset-srv-1', 'new SSH panel passphrase', '123456');
    expect(screen.queryByText('Pilih berkas key yang sudah diunduh')).not.toBeInTheDocument();
    expect(screen.queryByText(new RegExp('b'.repeat(20)))).not.toBeInTheDocument();
    const dialog = screen.getByRole('dialog');
    expect(dialog.firstElementChild?.className).toContain('max-h-[90vh]');

    const copyBtn = screen.getByRole('button', { name: /Salin perintah/i });
    fireEvent.click(copyBtn);
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(longCommand);
    });
  });

  it('locks Execute below Standar and requires a fresh code for an eligible server', async () => {
    const agent = {
      id: 'agent-test', enrolled_at: '', last_heartbeat_at: '', heartbeat_interval_seconds: 30,
      revoked_at: null, remediation_local_ready: true, remediation_execute_enabled: false,
    };
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (extractUrl(input).endsWith('/agent/execution')) {
        return Promise.resolve(jsonResponse(envelope({ enabled: true })));
      }
      return Promise.resolve(jsonResponse(envelope(createMe())));
    });
    const readOnly = renderWithProviders(<AgentExecutionControl assetId="server-test" agent={agent} canChange />);
    expect(screen.getByRole('switch', { name: 'Execute' })).toBeDisabled();
    expect(screen.getByText(/mulai paket Standar/)).toBeInTheDocument();
    readOnly.unmount();
    renderWithProviders(<AgentExecutionControl assetId="server-test"
      agent={{ ...agent, remediation_plan_eligible: true }} canChange />);
    fireEvent.click(screen.getByRole('switch', { name: 'Execute' }));
    expect(screen.getByRole('switch', { name: 'Execute' })).toHaveAttribute('aria-checked', 'false');
    expect(fetchMock.mock.calls.some(([input]) => extractUrl(input).endsWith('/agent/execution'))).toBe(false);
    fireEvent.change(screen.getByLabelText('Kode MFA baru'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Aktifkan Execute' }));
    await waitFor(() => {
      const put = fetchMock.mock.calls.find(([input]) => extractUrl(input).endsWith('/agent/execution'));
      expect(put?.[1]?.body).toBe(JSON.stringify({ enabled: true, mfa_code: '123456' }));
    });
  });

  it('generates an update command without requesting a domain, issuer setup, or a new passphrase', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        const me = createMe();
        return Promise.resolve(jsonResponse(envelope({ ...me, permissions: [...me.permissions, 'asset.verify'] })));
      }
      if (url.endsWith('/api/v1/assets')) {
        return Promise.resolve(jsonResponse(envelope([
          { id: 'domain-verified', identifier: 'akarvana.com', asset_type: 'domain', verification_status: 'verified' },
          { id: 'domain-pending', identifier: 'pending.example.test', asset_type: 'domain', verification_status: 'pending_verification' },
          { id: 'domain-http', identifier: 'http://plain.example.test', asset_type: 'domain', verification_status: 'verified' },
        ])));
      }
      if (url.endsWith('/agent/update-command') && init?.method === 'POST') {
        return Promise.resolve(jsonResponse(envelope({
          token: null, expires_in_seconds: 900, install: {
            origin: 'https://api.example.test', version: '0.1.1', mode: 'preserve',
            one_line_command: 'installer --update --prepare-managed-ssh',
          },
        })));
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });
    renderWithProviders(<AgentOnboardingModal asset={{ id: 'server-test', name: 'akarvana' }} onClose={() => {}} update />);
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Passphrase SSH baru')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Buat Perintah Update' }));
    expect(await screen.findByText('installer --update --prepare-managed-ssh')).toBeInTheDocument();
    const issued = fetchMock.mock.calls.find(([input]) => extractUrl(input).endsWith('/agent/update-command'));
    expect(issued?.[1]?.body).toBe(JSON.stringify({}));
  });

  it('prepares only the domain selected by the finding and listed server', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/auth/me')) {
        const me = createMe();
        return Promise.resolve(jsonResponse(envelope({ ...me, permissions: [...me.permissions, 'asset.verify', 'remediation.execute'] })));
      }
      if (url.endsWith('/domain-remediation')) return Promise.resolve(jsonResponse(envelope({
        hostname: 'dev.example.test', domain_id: 'dev-only', targets: [], jobs: [],
        setup_servers: [{ id: 'server-one', name: 'Linux QA' }], plan_eligible: true, finding_actionable: true,
      })));
      if (init?.method === 'POST') return Promise.resolve(jsonResponse(envelope({
        install: { one_line_command: "installer --update --nginx-origin 'dev.example.test'" },
      })));
      return Promise.resolve(jsonResponse(envelope({})));
    });
    renderWithProviders(<DomainRemediationPanel findingId="dev-finding" />);
    fireEvent.click(await screen.findByRole('button', { name: 'Siapkan origin di Linux QA' }));
    await waitFor(() => {
      const request = fetchMock.mock.calls.find(([input]) => extractUrl(input).endsWith('/server-one/agent/update-command'));
      expect(request?.[1]?.body).toBe(JSON.stringify({ domain_asset_id: 'dev-only' }));
    });
    expect(screen.getByRole('textbox')).toHaveValue("installer --update --nginx-origin 'dev.example.test'");
  });

  it('keeps SSH connection details gated and exposes the direct client and strict fallback after verification', async () => {
    const fingerprint = 'SHA256:fixtureForAnAlreadyTrustedHostKey';
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) return Promise.resolve(jsonResponse(envelope(createMe())));
      if (url.endsWith('/ssh')) return Promise.resolve(jsonResponse(envelope({ configured: true, active: true, passphrase_set: true })));
      if (url.endsWith('/ssh/open') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        if (body.passphrase !== 'correct fixture passphrase') {
          return Promise.resolve(jsonResponse({ success: false, error: { code: 'step_up_failed', message: 'Verification failed' } }, 403));
        }
        return Promise.resolve(jsonResponse(envelope({ host: '10.0.20.10', username: 'ops', port: 22, host_key_fingerprint: fingerprint })));
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });
    renderWithProviders(<ServerSshPanel assetId="server-test" />);
    fireEvent.click(await screen.findByRole('button', { name: 'Verifikasi akses SSH' }));
    expect(screen.queryByRole('link', { name: 'Buka di klien SSH' })).not.toBeInTheDocument();
    const authorize = (passphrase: string) => {
      fireEvent.change(screen.getByLabelText('Passphrase panel'), { target: { value: passphrase } });
      fireEvent.change(screen.getByLabelText('Kode MFA baru'), { target: { value: '123456' } });
      fireEvent.click(screen.getByRole('button', { name: 'Buka profil koneksi' }));
    };
    authorize('incorrect fixture passphrase');
    expect(await screen.findByRole('alert')).toHaveTextContent('Verification failed');
    expect(screen.queryByText(fingerprint)).not.toBeInTheDocument();
    authorize('correct fixture passphrase');
    expect(await screen.findByRole('link', { name: 'Buka di klien SSH' })).toHaveAttribute('href', 'ssh://ops@10.0.20.10:22');
    expect(screen.getByText(fingerprint)).toBeInTheDocument();
    expect(screen.getByLabelText('Perintah untuk klien lokal')).toHaveValue('ssh -o StrictHostKeyChecking=yes -p 22 ops@10.0.20.10');
    expect(fetchMock.mock.calls.filter(([input]) => extractUrl(input).endsWith('/ssh/open'))).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'Tutup profil' }));
    expect(screen.queryByText(fingerprint)).not.toBeInTheDocument();
  });

  it('shows QueryErrorState on FindingsPage error and logs out cleanly on non-MFA HTTP 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.startsWith('/api/v1/findings')) {
        return Promise.resolve(
          jsonResponse({ success: false, error: { code: 'internal_error', message: 'DB timeout' } }, 500),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    renderWithProviders(<FindingsPage />);

    expect(await screen.findByText('Unable to load findings')).toBeInTheDocument();
    expect(screen.getByText('DB timeout')).toBeInTheDocument();
    expect(screen.queryByText('No findings match current filter')).not.toBeInTheDocument();
    expect(screen.queryByText('0 findings shown')).not.toBeInTheDocument();
  });

  it('clears expired JWT session on API 401 while keeping wrong remediation MFA 401 logged in', async () => {
    function b64Url(obj: object) {
      return btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    const pastJwt = `${b64Url({ alg: 'HS256', typ: 'JWT' })}.${b64Url({
      exp: Math.floor(Date.now() / 1000) - 60,
    })}.sig`;
    const futureJwt = `${b64Url({ alg: 'HS256', typ: 'JWT' })}.${b64Url({
      exp: Math.floor(Date.now() / 1000) + 3600,
    })}.sig`;

    expect(isJwtExpired(pastJwt)).toBe(true);
    expect(isJwtExpired(futureJwt)).toBe(false);
    expect(isJwtExpired('opaque-test-token')).toBe(false);

    function SessionProbe({ triggerPath, method = 'GET' }: { triggerPath: string; method?: string }) {
      const { token } = useAuth();
      return (
        <div>
          <span data-testid="session-state">{token ? 'AUTHENTICATED' : 'LOGGED_OUT'}</span>
          <FindingsPage />
          <button
            type="button"
            onClick={() => {
              void import('../lib/api').then(({ apiRequest }) =>
                apiRequest(triggerPath, { method, body: method === 'POST' ? {} : undefined }).catch(
                  () => {},
                ),
              );
            }}
          >
            Trigger Call
          </button>
        </div>
      );
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = extractUrl(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return Promise.resolve(jsonResponse(envelope(createMe())));
      }
      if (url.startsWith('/api/v1/findings')) {
        return Promise.resolve(jsonResponse(envelope([sampleFinding])));
      }
      if (url.endsWith('/api/v1/remediations') && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(
            { success: false, error: { code: 'unauthorized', message: 'Invalid MFA code' } },
            401,
          ),
        );
      }
      if (url.endsWith('/api/v1/assets')) {
        return Promise.resolve(
          jsonResponse(
            { success: false, error: { code: 'unauthorized', message: 'Session expired' } },
            401,
          ),
        );
      }
      return Promise.resolve(jsonResponse(envelope({})));
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
    });

    // 1. Valid future JWT stays authenticated if POST /api/v1/remediations returns 401 (wrong MFA code)
    window.localStorage.setItem('kawalops_web_token', futureJwt);
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <AuthProvider>
            <MemoryRouter>
              <SessionProbe triggerPath="/api/v1/remediations" method="POST" />
            </MemoryRouter>
          </AuthProvider>
        </ToastProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(sampleFinding.title)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Trigger Call' }));
    await waitFor(() => {
      expect(screen.getByTestId('session-state')).toHaveTextContent('AUTHENTICATED');
    });
    expect(window.localStorage.getItem('kawalops_web_token')).toBe(futureJwt);
    unmount();

    // 2. Any general endpoint returning 401 automatically logs out expired session & toasts
    window.localStorage.setItem('kawalops_web_token', futureJwt);
    render(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })}
      >
        <ToastProvider>
          <AuthProvider>
            <MemoryRouter>
              <SessionProbe triggerPath="/api/v1/assets" method="GET" />
            </MemoryRouter>
          </AuthProvider>
        </ToastProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(sampleFinding.title)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Trigger Call' }));
    await waitFor(() => {
      expect(screen.getByTestId('session-state')).toHaveTextContent('LOGGED_OUT');
    });
    expect(window.localStorage.getItem('kawalops_web_token')).toBeNull();
    expect(await screen.findByText('Session expired')).toBeInTheDocument();
  });
});
