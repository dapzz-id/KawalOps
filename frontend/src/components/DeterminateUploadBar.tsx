import { CheckCircle2, FileUp, Loader2, X, XCircle } from 'lucide-react';
import { formatBytes, type UploadProgressSnapshot } from '../lib/api';

export type DirectUploadPhase =
  | 'idle'
  | 'presigning'
  | 'uploading'
  | 'submitting'
  | 'completed'
  | 'aborted'
  | 'failed';

export function DeterminateUploadBar({
  fileName,
  fileSizeBytes,
  phase,
  progress,
  errorMessage,
  onCancel,
}: {
  fileName: string;
  fileSizeBytes: number;
  phase: DirectUploadPhase;
  progress: UploadProgressSnapshot;
  errorMessage?: string | null;
  onCancel?: () => void;
}) {
  if (phase === 'idle') return null;

  const percent =
    phase === 'completed'
      ? 100
      : Math.max(0, Math.min(100, Math.round(progress.percent)));
  const canCancel = Boolean(onCancel && (phase === 'presigning' || phase === 'uploading'));

  const barColor =
    phase === 'completed'
      ? 'bg-emerald-500'
      : phase === 'failed' || phase === 'aborted'
        ? 'bg-rose-500'
        : 'bg-signal';

  const statusText = (() => {
    switch (phase) {
      case 'presigning':
        return 'Requesting short-lived Cloudflare R2 PUT Presigned URL...';
      case 'uploading':
        return `Direct PUT to Cloudflare R2 — ${formatBytes(progress.loadedBytes)} / ${formatBytes(fileSizeBytes)}`;
      case 'submitting':
        return 'Verifying R2 object metadata and queuing worker...';
      case 'completed':
        return `Uploaded ${formatBytes(fileSizeBytes)} directly to Cloudflare R2`;
      case 'aborted':
        return 'Direct R2 upload canceled before completion';
      case 'failed':
        return errorMessage || 'Direct upload to Cloudflare R2 failed';
      default:
        return '';
    }
  })();

  return (
    <div className="rounded-lg border border-line bg-elevated p-3.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {phase === 'completed' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          ) : phase === 'failed' || phase === 'aborted' ? (
            <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
          ) : phase === 'presigning' || phase === 'submitting' ? (
            <Loader2 className="h-4 w-4 shrink-0 animate-spin text-signal" />
          ) : (
            <FileUp className="h-4 w-4 shrink-0 text-signal" />
          )}
          <span className="truncate font-mono font-medium text-ink">{fileName}</span>
          <span className="shrink-0 font-mono text-[11px] text-muted">
            ({formatBytes(fileSizeBytes)})
          </span>
        </div>

        <div className="flex items-center gap-2.5">
          <span className="font-mono font-semibold tabular-nums text-ink">{percent}%</span>
          {canCancel && (
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
            >
              <X className="h-3 w-3" />
              Cancel Upload
            </button>
          )}
        </div>
      </div>

      <div
        role="progressbar"
        aria-label="Direct R2 upload progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-surface"
      >
        <div
          className={`h-full transition-all duration-150 ${barColor}`}
          style={{ width: `${percent}%` }}
        />
      </div>

      <p
        className={`mt-2 text-[11px] ${
          phase === 'failed' || phase === 'aborted' ? 'text-rose-300' : 'text-muted'
        }`}
      >
        {statusText}
      </p>
    </div>
  );
}
