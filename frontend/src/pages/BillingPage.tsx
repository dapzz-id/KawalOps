import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Check,
  Copy,
  CreditCard,
  ExternalLink,
  QrCode,
  Receipt,
  RefreshCw,
  ShieldAlert,
  Smartphone,
} from 'lucide-react';
import { apiRequest, formatIdr } from '../lib/api';
import { buildQrSvgPath, encodeQrMatrix } from '../lib/qr';
import {
  fetchCheckoutPreview,
  useAuthoritativeCheckoutSession,
} from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  ActionableEmptyState,
  ConfirmActionDialog,
  KpiStripSkeleton,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type {
  BillingInvoice,
  CheckoutPreview,
  PaymentChannel,
  SubscriptionPlan,
  TenantProfileResponse,
} from '../types/api';

function readStringInstruction(
  instructions: Record<string, unknown> | undefined,
  keys: string[],
): string | null {
  if (!instructions) return null;
  for (const key of keys) {
    const val = instructions[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function readUnixExpiryInstruction(
  instructions: Record<string, unknown> | undefined,
  fallbackIso: string,
): string {
  const raw = instructions?.expired_at;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return new Date(raw * 1000).toLocaleString();
  }
  return new Date(fallbackIso).toLocaleString();
}

function isEwalletChannelMethod(method: string | undefined): boolean {
  const lower = (method ?? '').trim().toLowerCase();
  return lower === 'ewallet' || lower === 'e_wallet' || lower === 'e-wallet';
}

function renderLocalQrisSvg(qrContent: string, reference: string) {
  try {
    const matrix = encodeQrMatrix(qrContent);
    const { viewBoxSize, pathData } = buildQrSvgPath(matrix, 4);
    return (
      <div className="inline-flex rounded-lg border border-line bg-white p-3">
        <svg
          role="img"
          aria-label={`QRIS payment code for ${reference}`}
          viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
          className="h-52 w-52 max-w-full"
        >
          <rect width={viewBoxSize} height={viewBoxSize} fill="#ffffff" />
          <path d={pathData} fill="#0f172a" />
        </svg>
      </div>
    );
  } catch {
    return null;
  }
}

function isSafeImageSrc(raw: string): boolean {
  return (
    /^https?:\/\//i.test(raw) ||
    /^data:image\/(?:png|jpeg|jpg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=]+$/i.test(raw)
  );
}

function isEmptySvgPlaceholderDataUri(raw: string): boolean {
  const prefix = 'data:image/svg+xml;base64,';
  if (!raw.toLowerCase().startsWith(prefix)) return false;
  try {
    const decoded = atob(raw.slice(prefix.length)).trim();
    return decoded.length < 40 && !/<(?:path|rect|circle|polygon|polyline|line|image)\b/i.test(decoded);
  } catch {
    return false;
  }
}

function DirectPaymentInstructionCard({
  invoice,
  isRefreshing,
  onRefresh,
  onClose,
}: {
  invoice: BillingInvoice;
  isRefreshing: boolean;
  onRefresh: () => void;
  onClose: () => void;
}) {
  const [copiedVa, setCopiedVa] = useState(false);
  const instructions = invoice.payment_instructions ?? {};
  const vaNumber = readStringInstruction(instructions, [
    'va_number',
    'virtual_account_number',
    'pay_code',
  ]);
  const explicitQrContent = readStringInstruction(instructions, ['qr_content', 'qr_string']);
  const rawQrField = readStringInstruction(instructions, ['qr_url', 'qr_code']);
  const isStubSvgQr = rawQrField ? isEmptySvgPlaceholderDataUri(rawQrField) : false;
  const qrUrl =
    rawQrField && !isStubSvgQr && isSafeImageSrc(rawQrField) ? rawQrField : null;
  const qrContent =
    explicitQrContent ??
    (rawQrField && !isSafeImageSrc(rawQrField) && !isStubSvgQr ? rawQrField : null);
  const paymentUrl =
    invoice.checkout_url ??
    readStringInstruction(instructions, ['payment_url', 'checkout_url', 'payment_link_url', 'url']);
  const paymentMethod =
    readStringInstruction(instructions, ['payment_method'])?.toLowerCase() ?? '';
  const channelLabel =
    readStringInstruction(instructions, ['payment_channel']) ?? invoice.channel_code;
  const gatewayTxId =
    invoice.belibayar_transaction_id ??
    readStringInstruction(instructions, ['transaction_id', 'trx_id']);
  const expiryLabel = readUnixExpiryInstruction(instructions, invoice.expires_at);
  const isRetail =
    channelLabel.toUpperCase() === 'INDOMARET' || channelLabel.toUpperCase() === 'ALFAMART';
  const isOvoPush =
    paymentMethod === 'ewallet' && channelLabel.toUpperCase() === 'OVO' && !paymentUrl;
  const localQrSvg = qrContent ? renderLocalQrisSvg(qrContent, invoice.reference) : null;

  function handleCopyVa() {
    if (!vaNumber) return;
    void navigator.clipboard?.writeText(vaNumber);
    setCopiedVa(true);
    window.setTimeout(() => setCopiedVa(false), 2000);
  }

  return (
    <section
      aria-label="Active Direct Charge Payment Instructions"
      className="rounded-lg border border-signal/50 bg-surface p-5 text-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-ink">
              Instruksi Pembayaran ({channelLabel})
            </h2>
            <StatusBadge status={invoice.status} />
          </div>
          <p className="font-mono text-xs text-muted">
            Reference: <span className="text-ink">{invoice.reference}</span>
            {gatewayTxId ? (
              <>
                {' '}
                • ID Transaksi: <span className="text-ink">{gatewayTxId}</span>
              </>
            ) : null}{' '}
            • Batas bayar: <span className="text-ink">{expiryLabel}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            className="inline-flex items-center gap-1.5 rounded border border-line bg-elevated px-3 py-1.5 text-xs font-medium text-ink hover:border-signal disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
            Refresh Status
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-line bg-elevated px-3 py-1.5 text-xs font-medium text-muted hover:text-ink"
          >
            Tutup
          </button>
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-5 md:grid-cols-2">
        <dl className="space-y-2.5 rounded-md border border-line bg-elevated p-4">
          <div className="flex justify-between gap-2">
            <dt className="text-muted">Paket</dt>
            <dd className="font-semibold capitalize text-ink">
              {invoice.plan_code} ({invoice.billing_cycle})
            </dd>
          </div>
          <div className="flex justify-between gap-2">
            <dt className="text-muted">Subtotal</dt>
            <dd className="font-mono tabular-nums text-ink">
              {formatIdr(invoice.subtotal_amount_idr)}
            </dd>
          </div>
          <div className="flex justify-between gap-2">
            <dt className="text-muted">Biaya Admin</dt>
            <dd className="font-mono tabular-nums text-amber-300">
              {formatIdr(invoice.admin_fee_amount_idr)}
            </dd>
          </div>
          <div className="flex justify-between gap-2 border-t border-line pt-2.5 text-sm font-bold">
            <dt className="text-ink">Total Bayar</dt>
            <dd className="font-mono tabular-nums text-signal">
              {formatIdr(invoice.total_payable_amount_idr)}
            </dd>
          </div>
        </dl>

        <div className="space-y-3 rounded-md border border-line bg-elevated p-4">
          {invoice.status === 'paid' ? (
            <p className="font-medium text-emerald-300">
              Pembayaran telah diterima dan paket langganan Anda sudah aktif.
            </p>
          ) : (
            <>
              {vaNumber && (
                <div className="space-y-2">
                  <p className="text-[11px] uppercase tracking-wider text-muted">
                    {isRetail ? 'Kode Pembayaran Kasir' : `Nomor Virtual Account (${channelLabel})`}
                  </p>
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-surface px-3 py-2.5">
                    <span className="font-mono text-base font-bold tracking-wider text-ink select-all">
                      {vaNumber}
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyVa}
                      className="inline-flex items-center gap-1.5 rounded bg-signal px-3 py-1.5 text-xs font-semibold text-slate-950 hover:opacity-90"
                    >
                      {copiedVa ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedVa ? 'Copied' : 'Copy VA'}
                    </button>
                  </div>
                  <p className="text-xs leading-relaxed text-muted">
                    {isRetail
                      ? `Tunjukkan kode di atas ke kasir ${channelLabel} dan bayar tepat sebesar ${formatIdr(invoice.total_payable_amount_idr)}.`
                      : `Transfer tepat sebesar ${formatIdr(invoice.total_payable_amount_idr)} ke Nomor VA di atas lewat ATM, Mobile Banking, atau Internet Banking ${channelLabel}.`}
                  </p>
                </div>
              )}

              {(localQrSvg || qrUrl || isStubSvgQr) && (
                <div className="space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                    <QrCode className="h-4 w-4 text-signal" />
                    <span>Scan QRIS Pembayaran</span>
                  </div>
                  {isStubSvgQr && !localQrSvg ? (
                    <div className="rounded border border-amber-500/35 bg-amber-500/10 p-3 text-xs leading-relaxed text-amber-200">
                      BeliBayar Sandbox mengembalikan gambar QR placeholder (<span className="font-mono">qr_code</span> dummy).
                      Pada mode Live, kode QRIS siap pindai akan tampil di sini — di Sandbox, picu pelunasan dari tombol{' '}
                      <strong>Simulasi</strong> pada transaksi {gatewayTxId ? <span className="font-mono">{gatewayTxId}</span> : invoice.reference} di Dashboard BeliBayar.
                    </div>
                  ) : (
                    <div className="flex flex-col items-start gap-3 sm:flex-row sm:items-center">
                      {localQrSvg ?? (
                        <img
                          src={qrUrl ?? undefined}
                          alt={`QRIS payment code for ${invoice.reference}`}
                          className="h-52 w-52 rounded-lg border border-line bg-white p-2 object-contain"
                        />
                      )}
                      <p className="text-xs leading-relaxed text-muted">
                        Scan kode QRIS ini memakai aplikasi bank atau e-Wallet apa saja. Kuota
                        langganan aktif otomatis segera setelah webhook BeliBayar diterima.
                      </p>
                    </div>
                  )}
                </div>
              )}

              {paymentUrl && (
                <div className="space-y-2">
                  <p className="text-xs text-muted">
                    Lanjutkan konfirmasi pembayaran langsung di kanal {channelLabel}:
                  </p>
                  <a
                    href={paymentUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Open BeliBayar Checkout
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </div>
              )}

              {isOvoPush && (
                <div className="flex items-start gap-2 rounded border border-signal/30 bg-surface p-3 text-xs text-ink">
                  <Smartphone className="mt-0.5 h-4 w-4 shrink-0 text-signal" />
                  <p>
                    Cek notifikasi pembayaran di aplikasi <strong>OVO</strong> pada nomor HP yang
                    Anda masukkan dan setujui transaksi sebelum waktu habis.
                  </p>
                </div>
              )}

              {!vaNumber && !localQrSvg && !qrUrl && !isStubSvgQr && !paymentUrl && !isOvoPush && (
                <p className="text-xs text-muted">
                  Invoice berhasil dibuat. Selesaikan pembayaran sesuai kanal {channelLabel} lalu
                  klik <strong>Refresh Status</strong> untuk memverifikasi aktivasi paket.
                </p>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  );
}

export function BillingPage() {
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();

  const [selectedPlan, setSelectedPlan] = useState<string>('standar');
  const [billingCycle, setBillingCycle] = useState<'monthly' | 'annual'>('monthly');
  const [selectedChannel, setSelectedChannel] = useState<string>('');
  const [customerPhone, setCustomerPhone] = useState<string>('');
  const [preview, setPreview] = useState<CheckoutPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [activeInvoice, setActiveInvoice] = useState<BillingInvoice | null>(null);

  const checkoutMutation = useAuthoritativeCheckoutSession();
  const canManageBilling = hasPermission('billing.manage');

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile'],
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const plansQuery = useQuery({
    queryKey: ['billing', 'plans'],
    enabled: canManageBilling,
    queryFn: () => apiRequest<SubscriptionPlan[]>('/api/v1/billing/plans'),
  });

  const channelsQuery = useQuery({
    queryKey: ['billing', 'channels'],
    enabled: canManageBilling,
    queryFn: () => apiRequest<PaymentChannel[]>('/api/v1/billing/channels'),
  });

  const invoicesQuery = useQuery({
    queryKey: ['billing', 'invoices'],
    enabled: canManageBilling,
    refetchInterval: activeInvoice?.status === 'pending' ? 5_000 : false,
    queryFn: () => apiRequest<BillingInvoice[]>('/api/v1/billing/invoices'),
  });

  // Select default active channel when loaded
  useEffect(() => {
    const firstChannel = channelsQuery.data?.[0]?.code;
    if (firstChannel && !selectedChannel) {
      setSelectedChannel(firstChannel);
    }
  }, [channelsQuery.data, selectedChannel]);

  // Keep plan selection aligned cleanly when plans list loads
  useEffect(() => {
    const plans = plansQuery.data;
    if (plans && plans.length > 0 && !plans.some((p) => p.code === selectedPlan)) {
      setSelectedPlan(plans[0].code);
    }
  }, [plansQuery.data, selectedPlan]);

  // Fetch authoritative server-side fee calculation whenever plan, cycle, or channel changes
  useEffect(() => {
    if (!canManageBilling || !selectedPlan || !selectedChannel) return;
    let cancelled = false;
    setPreviewLoading(true);
    void fetchCheckoutPreview({
      plan_code: selectedPlan,
      billing_cycle: billingCycle,
      channel_code: selectedChannel,
    })
      .then((res) => {
        if (!cancelled) setPreview(res);
      })
      .catch((err) => {
        if (!cancelled) {
          setPreview(null);
          pushToast({
            variant: 'error',
            title: 'Unable to calculate fee breakdown',
            message: err instanceof Error ? err.message : 'Checkout preview failed',
          });
        }
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [canManageBilling, selectedPlan, billingCycle, selectedChannel, pushToast]);

  // Keep activeInvoice synced when invoices refetch or when returning from redirect (?invoice=...)
  useEffect(() => {
    const invoiceList = invoicesQuery.data;
    if (!invoiceList || invoiceList.length === 0) return;
    if (activeInvoice) {
      const updated = invoiceList.find((inv) => inv.id === activeInvoice.id);
      if (updated && updated.status !== activeInvoice.status) {
        setActiveInvoice(updated);
        if (updated.status === 'paid') {
          void profileQuery.refetch();
        }
      }
      return;
    }
    const targetId = new URLSearchParams(window.location.search).get('invoice');
    if (targetId) {
      const matched = invoiceList.find((inv) => inv.id === targetId);
      if (matched) setActiveInvoice(matched);
    }
  }, [invoicesQuery.data, activeInvoice]);

  if (!canManageBilling) {
    return (
      <div className="rounded-lg border border-rose-500/30 bg-surface p-6 text-xs">
        <div className="flex items-start gap-3">
          <ShieldAlert className="h-5 w-5 text-rose-400" />
          <div>
            <h1 className="text-sm font-semibold text-ink">Billing Access Restricted</h1>
            <p className="mt-1 text-muted">
              Only tenant Owners and Admins with <code className="font-mono">billing.manage</code>{' '}
              permission can view or execute BeliBayar subscription checkout.
            </p>
          </div>
        </div>
      </div>
    );
  }

  const profile = profileQuery.data;
  const plans = plansQuery.data ?? [];
  const channels = channelsQuery.data ?? [];
  const invoices = invoicesQuery.data ?? [];
  const selectedChannelObj = channels.find((ch) => ch.code === selectedChannel);
  const requiresPhone = isEwalletChannelMethod(selectedChannelObj?.method);
  const missingEwalletPhone = requiresPhone && customerPhone.trim().length === 0;

  function handleConfirmCheckout() {
    if (!preview || missingEwalletPhone) return;
    checkoutMutation.mutate(
      {
        plan_code: selectedPlan,
        billing_cycle: billingCycle,
        channel_code: selectedChannel,
        ...(requiresPhone ? { customer_phone: customerPhone.trim() } : {}),
      },
      {
        onSuccess: (res) => {
          setConfirmOpen(false);
          setActiveInvoice(res.invoice);
        },
      },
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-bold tracking-tight text-ink">Paket dan tagihan</h1>
        <p className="text-xs text-muted">
          Pilih paket dan periksa biaya pembayaran sebelum melanjutkan ke BeliBayar.
        </p>
      </div>

      {/* Active Subscription Summary */}
      <SectionErrorBoundary sectionName="Active Subscription Status">
        {profileQuery.isLoading ? (
          <KpiStripSkeleton />
        ) : profileQuery.isError ? (
          <QueryErrorState
            title="Unable to load subscription profile"
            error={profileQuery.error}
            onRetry={() => void profileQuery.refetch()}
          />
        ) : profile ? (
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-line bg-line md:grid-cols-4">
            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-muted">Active Plan</p>
              <p className="mt-2 text-xl font-bold text-ink">{profile.subscription.plan_name}</p>
              <p className="mt-1 font-mono text-[11px] capitalize text-signal">
                {profile.subscription.status} • {profile.subscription.billing_cycle ?? 'trial'}
              </p>
            </div>
            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-muted">Server Agents Quota</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-ink">
                {profile.quotas.server_agents.used} / {profile.quotas.server_agents.limit ?? '∞'}
              </p>
              <p className="mt-1 text-[11px] text-muted">
                Domains: {profile.quotas.domains.used} / {profile.quotas.domains.limit ?? '∞'}
              </p>
            </div>
            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-muted">AI Copilot Quota</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-ink">
                {profile.quotas.ai_queries_monthly.used} /{' '}
                {profile.quotas.ai_queries_monthly.limit ?? '∞'}
              </p>
              <p className="mt-1 text-[11px] text-muted">Monthly telemetry queries</p>
            </div>
            <div className="h-28 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-muted">Metrics Retention</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-ink">
                {profile.quotas.metrics_retention_days}d
              </p>
              <p className="mt-1 text-[11px] text-muted">Partitioned PostgreSQL telemetry</p>
            </div>
          </div>
        ) : null}
      </SectionErrorBoundary>

      {/* Plan Upgrade + BeliBayar Dynamic Fee Calculator */}
      <SectionErrorBoundary sectionName="Web Checkout Configurator">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-4 rounded-lg border border-line bg-surface p-5 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-ink">1. Select Plan & Billing Cycle</h2>
              <div className="inline-flex rounded border border-line bg-elevated p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setBillingCycle('monthly')}
                  className={`rounded px-3 py-1 font-medium ${
                    billingCycle === 'monthly' ? 'bg-signal text-slate-950' : 'text-muted'
                  }`}
                >
                  Monthly
                </button>
                <button
                  type="button"
                  onClick={() => setBillingCycle('annual')}
                  className={`rounded px-3 py-1 font-medium ${
                    billingCycle === 'annual' ? 'bg-signal text-slate-950' : 'text-muted'
                  }`}
                >
                  Annual (10 mo price)
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {plans.map((plan) => {
                const price =
                  billingCycle === 'annual' ? plan.annual_price_idr : plan.monthly_price_idr;
                const active = selectedPlan === plan.code;
                return (
                  <button
                    key={plan.code}
                    type="button"
                    onClick={() => setSelectedPlan(plan.code)}
                    className={`rounded-lg border p-3.5 text-left transition-colors ${
                      active
                        ? 'border-signal bg-signal/10'
                        : 'border-line bg-elevated hover:border-signal/40'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-ink">{plan.name}</span>
                      <span className="font-mono text-xs font-semibold text-signal">
                        {formatIdr(price)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] text-muted">
                      {plan.max_server_agents} servers • {plan.max_domains} domains •{' '}
                      {plan.max_ai_queries_per_month} AI/mo
                    </p>
                  </button>
                );
              })}
            </div>

            <div className="pt-2">
              <h2 className="mb-2.5 text-sm font-semibold text-ink">
                2. Select BeliBayar Payment Channel
              </h2>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {channels.map((ch) => {
                  const active = selectedChannel === ch.code;
                  return (
                    <button
                      key={ch.code}
                      type="button"
                      onClick={() => setSelectedChannel(ch.code)}
                      className={`flex items-center justify-between rounded border px-3 py-2 text-left text-xs ${
                        active
                          ? 'border-signal bg-signal/10 text-ink'
                          : 'border-line bg-elevated text-muted hover:text-ink'
                      }`}
                    >
                      <span className="font-medium">{ch.name}</span>
                      <span className="font-mono text-[11px] uppercase">{ch.code}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Server-Authoritative Transparent Fee Summary */}
          <div className="flex flex-col justify-between rounded-lg border border-line bg-surface p-5 text-xs">
            <div className="space-y-4">
              <div className="flex items-center gap-2 border-b border-line pb-3">
                <CreditCard className="h-4 w-4 text-signal" />
                <h2 className="text-sm font-semibold text-ink">Transparent Payment Summary</h2>
              </div>

              {previewLoading ? (
                <div className="space-y-2.5">
                  <div className="skeleton-shimmer h-4 w-full rounded" />
                  <div className="skeleton-shimmer h-4 w-3/4 rounded" />
                  <div className="skeleton-shimmer h-6 w-full rounded" />
                </div>
              ) : preview ? (
                <dl className="space-y-2.5">
                  <div className="flex justify-between">
                    <dt className="text-muted">Paket</dt>
                    <dd className="font-semibold text-ink">
                      {preview.plan_name} ({preview.billing_cycle})
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-muted">Subtotal Harga Paket</dt>
                    <dd className="font-mono tabular-nums text-ink">
                      {formatIdr(preview.subtotal_amount)}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-muted">
                      Biaya Admin Kanal Pembayaran{' '}
                      <span className="font-mono text-[10px]">({preview.channel_name})</span>
                    </dt>
                    <dd className="font-mono tabular-nums text-amber-300">
                      {formatIdr(preview.admin_fee_amount)}
                    </dd>
                  </div>
                  <div className="flex justify-between border-t border-line pt-2.5 text-sm font-bold">
                    <dt className="text-ink">Total Bayar</dt>
                    <dd className="font-mono tabular-nums text-signal">
                      {formatIdr(preview.total_payable_amount)}
                    </dd>
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted">
                    Calculated server-side (`{preview.fee_mode}`). 100% of channel admin fee is
                    displayed prior to creating the BeliBayar invoice.
                  </p>
                </dl>
              ) : (
                <p className="text-muted">Select a plan and payment channel to preview total.</p>
              )}
            </div>

            <div className="mt-5 space-y-2.5">
              {requiresPhone && (
                <div className="space-y-1.5 rounded border border-line bg-elevated p-3">
                  <label htmlFor="belibayar-ewallet-phone" className="block text-xs font-medium text-ink">
                    Nomor HP e-Wallet (Wajib)
                  </label>
                  <input
                    id="belibayar-ewallet-phone"
                    type="tel"
                    inputMode="tel"
                    value={customerPhone}
                    onChange={(e) => setCustomerPhone(e.target.value)}
                    placeholder="081234567890"
                    className="w-full rounded border border-line bg-surface px-3 py-2 font-mono text-xs text-ink placeholder:text-muted"
                  />
                  <p className="text-[11px] text-muted">
                    Gunakan nomor Indonesia (08... / +628...) yang terdaftar di {selectedChannelObj?.name ?? 'e-Wallet'}.
                  </p>
                </div>
              )}

              <button
                type="button"
                disabled={!preview || previewLoading || missingEwalletPhone}
                onClick={() => setConfirmOpen(true)}
                className="w-full rounded-md bg-signal px-4 py-2.5 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
              >
                Create BeliBayar Invoice
              </button>
            </div>
          </div>
        </div>
      </SectionErrorBoundary>

      {activeInvoice && (
        <SectionErrorBoundary sectionName="Direct Charge Payment Instructions">
          <DirectPaymentInstructionCard
            invoice={activeInvoice}
            isRefreshing={invoicesQuery.isFetching || profileQuery.isFetching}
            onRefresh={() => {
              void Promise.all([invoicesQuery.refetch(), profileQuery.refetch()]);
            }}
            onClose={() => setActiveInvoice(null)}
          />
        </SectionErrorBoundary>
      )}

      {/* Invoice History */}
      <SectionErrorBoundary sectionName="Billing Invoices">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Receipt className="h-4 w-4 text-signal" />
            <h2 className="text-sm font-semibold text-ink">Invoice History</h2>
          </div>

          {invoicesQuery.isLoading ? (
            <TableRowsSkeleton rows={3} columns={7} />
          ) : invoicesQuery.isError ? (
            <QueryErrorState
              title="Unable to load billing invoices"
              error={invoicesQuery.error}
              onRetry={() => void invoicesQuery.refetch()}
            />
          ) : invoices.length === 0 ? (
            <ActionableEmptyState
              title="No billing invoices yet"
              description="Invoices created via BeliBayar Web Checkout will appear here with itemized admin fees and webhook settlement status."
            />
          ) : (
            <div role="region" aria-label="Riwayat tagihan" tabIndex={0} className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-line bg-elevated text-[11px] uppercase tracking-wider text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Reference</th>
                    <th className="px-4 py-2.5">Plan</th>
                    <th className="px-4 py-2.5">Channel</th>
                    <th className="px-4 py-2.5">Subtotal + Fee</th>
                    <th className="px-4 py-2.5">Total Pay</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {invoices.map((inv) => (
                    <tr key={inv.id} className="h-12">
                      <td className="px-4 py-2 font-mono text-ink">{inv.reference}</td>
                      <td className="px-4 py-2 capitalize">
                        {inv.plan_code} ({inv.billing_cycle})
                      </td>
                      <td className="px-4 py-2 font-mono text-muted">{inv.channel_code}</td>
                      <td className="px-4 py-2 font-mono tabular-nums text-muted">
                        {formatIdr(inv.subtotal_amount_idr)} + {formatIdr(inv.admin_fee_amount_idr)}
                      </td>
                      <td className="px-4 py-2 font-mono font-semibold tabular-nums text-ink">
                        {formatIdr(inv.total_payable_amount_idr)}
                      </td>
                      <td className="px-4 py-2">
                        <StatusBadge status={inv.status} />
                      </td>
                      <td className="px-4 py-2">
                        {inv.status === 'pending' && (
                          <button
                            type="button"
                            onClick={() => setActiveInvoice(inv)}
                            className="rounded border border-line bg-elevated px-2.5 py-1 text-xs font-medium text-ink hover:border-signal"
                          >
                            Pay / Details
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </SectionErrorBoundary>

      <ConfirmActionDialog
        open={confirmOpen}
        title="Confirm Subscription Checkout"
        description={
          preview
            ? `Create BeliBayar invoice for ${preview.plan_name} (${preview.billing_cycle}) via ${preview.channel_name}. Total payable: ${formatIdr(preview.total_payable_amount)}.`
            : ''
        }
        confirmLabel="Proceed to BeliBayar"
        danger={false}
        isPending={checkoutMutation.isPending}
        onCancel={() => {
          if (!checkoutMutation.isPending) setConfirmOpen(false);
        }}
        onConfirm={handleConfirmCheckout}
      />
    </div>
  );
}
