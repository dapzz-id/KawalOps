import React from 'react';
import { useIsFetching, useIsMutating } from '@tanstack/react-query';
import { AlertTriangle, Loader2 } from 'lucide-react';
import type { FindingSeverity, FindingStatus } from '../types/api';

/**
 * Top non-blocking deterministic activity indicator.
 * Replaces legacy full-page blocking spinners across all route transitions & background refetches.
 */
export function TopProgressBar() {
  const isFetching = useIsFetching();
  const isMutating = useIsMutating();
  const active = isFetching + isMutating > 0;

  return (
    <div
      aria-hidden={!active}
      className={`fixed left-0 right-0 top-0 z-50 h-0.5 transition-opacity duration-200 ${
        active ? 'opacity-100' : 'opacity-0'
      }`}
    >
      <div className="h-full w-full animate-pulse bg-signal" />
    </div>
  );
}

/**
 * Modular React Error Boundary isolating pane failures without blanking the entire workspace.
 */
interface BoundaryProps {
  sectionName: string;
  children: React.ReactNode;
}
interface BoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class SectionErrorBoundary extends React.Component<BoundaryProps, BoundaryState> {
  constructor(props: BoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(err: unknown): BoundaryState {
    return {
      hasError: true,
      errorMessage: err instanceof Error ? err.message : 'Unexpected render error',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="rounded-lg border border-rose-500/40 bg-surface p-6">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-500" />
            <div>
              <h3 className="text-sm font-semibold text-ink">
                {this.props.sectionName} could not be rendered
              </h3>
              <p className="mt-1 text-xs text-muted">{this.state.errorMessage}</p>
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, errorMessage: '' })}
                className="mt-3 rounded border border-line bg-elevated px-3 py-1.5 text-xs font-medium text-ink hover:border-signal"
              >
                Reload section
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function SkeletonBox({ className }: { className: string }) {
  return <div className={`skeleton-shimmer rounded ${className}`} aria-hidden="true" />;
}

/**
 * Fixed-height Skeleton Shimmer matching KPI strip dimensions so CLS stays strictly < 0.1.
 */
export function KpiStripSkeleton() {
  return (
    <div className="dashboard-metrics">
      {[0, 1, 2, 3].map((idx) => (
        <div key={idx} className="dashboard-metric">
          <SkeletonBox className="h-3.5 w-28" />
          <SkeletonBox className="mt-3 h-7 w-20" />
          <SkeletonBox className="mt-3 h-3 w-36" />
        </div>
      ))}
    </div>
  );
}

/**
 * Fixed-row Skeleton Shimmer matching operational table height (`h-12`) for zero layout shift.
 */
export function TableRowsSkeleton({ rows = 5, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="divide-y divide-line overflow-hidden rounded-lg border border-line bg-surface">
      {Array.from({ length: rows }).map((_, rowIdx) => (
        <div key={rowIdx} className="flex h-12 items-center gap-4 px-4">
          {Array.from({ length: columns }).map((__, colIdx) => (
            <SkeletonBox
              key={colIdx}
              className={`h-3.5 ${colIdx === 0 ? 'w-48' : 'w-24 flex-1'}`}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

export function ActionableEmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="rounded-lg border border-dashed border-line bg-surface px-6 py-10 text-center">
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="mx-auto mt-1.5 max-w-md text-xs text-muted">{description}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-4 inline-flex items-center rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function QueryErrorState({
  title = 'Unable to load section data',
  error,
  onRetry,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
}) {
  const message =
    error instanceof Error && error.message
      ? error.message
      : 'Request failed or your session needs re-authentication.';
  return (
    <div
      role="alert"
      className="rounded-lg border border-rose-500/40 bg-rose-500/5 px-6 py-6 text-center"
    >
      <div className="mx-auto flex max-w-md flex-col items-center gap-2">
        <AlertTriangle className="h-5 w-5 text-rose-400" />
        <h3 className="text-sm font-semibold text-ink">{title}</h3>
        <p className="text-xs text-muted">{message}</p>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="mt-2 rounded border border-line bg-elevated px-3 py-1.5 text-xs font-medium text-ink hover:border-signal"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  const tone: Record<FindingSeverity, string> = {
    critical: 'border-rose-500/40 bg-rose-500/10 text-rose-400',
    high: 'border-orange-500/40 bg-orange-500/10 text-orange-400',
    medium: 'border-amber-500/40 bg-amber-500/10 text-amber-400',
    low: 'border-sky-500/40 bg-sky-500/10 text-sky-400',
    info: 'border-line bg-elevated text-muted',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium capitalize ${tone[severity]}`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: FindingStatus | string }) {
  const label = status.replace(/_/g, ' ');
  const tone =
    status === 'active' ||
    status === 'resolved' ||
    status === 'paid' ||
    status === 'verified' ||
    status === 'completed' ||
    status === 'ready'
      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
      : status === 'offline' || status === 'revoked' || status === 'failed' || status === 'rejected' || status === 'expired'
        ? 'border-rose-500/40 bg-rose-500/10 text-rose-400'
        : status === 'accepted_risk' || status === 'in_progress' || status === 'rolled_back' || status === 'awaiting_upload'
          ? 'border-amber-500/40 bg-amber-500/10 text-amber-400'
          : status === 'running' ||
              status === 'rendering' ||
              status === 'scanning' ||
              status === 'downloading' ||
              status === 'analyzing' ||
              status === 'verifying' ||
              status === 'correlating' ||
              status === 'dispatched'
            ? 'border-signal/40 bg-signal/15 text-signal'
            : 'border-line bg-elevated text-muted';

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium capitalize ${tone}`}
    >
      {label}
    </span>
  );
}

export function useDialogFocus(open: boolean) {
  const initialFocus = React.useRef<HTMLButtonElement>(null);

  React.useEffect(() => {
    if (!open) return;
    const opener = document.activeElement;
    initialFocus.current?.focus();
    return () => {
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [open]);

  return initialFocus;
}

/**
 * Authoritative Pessimistic Confirmation Modal.
 * Disables interaction and displays explicit loading spinner until Backend Rust confirms.
 */
export function ConfirmActionDialog({
  open,
  title,
  description,
  confirmLabel,
  danger = true,
  isPending,
  onConfirm,
  onCancel,
  children,
  confirmDisabled = false,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  isPending: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: React.ReactNode;
  confirmDisabled?: boolean;
}) {
  const initialFocus = useDialogFocus(open);
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-md rounded-lg border border-line bg-surface p-5 shadow-2xl">
        <h3 id="confirm-dialog-title" className="text-base font-semibold text-ink">
          {title}
        </h3>
        <p className="mt-1.5 text-xs leading-relaxed text-muted">{description}</p>
        {children && <div className="mt-4">{children}</div>}
        <div className="dialog-actions mt-5 flex justify-end gap-2.5 py-2">
          <button
            type="button"
            ref={initialFocus}
            disabled={isPending}
            onClick={onCancel}
            className="rounded-md border border-line bg-elevated px-3.5 py-2 text-xs font-medium text-ink hover:border-muted disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={isPending || confirmDisabled}
            onClick={onConfirm}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-xs font-semibold disabled:opacity-50 ${
              danger
                ? 'bg-rose-700 text-white hover:bg-rose-800'
                : 'bg-signal text-slate-950 hover:opacity-90'
            }`}
          >
            {isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
