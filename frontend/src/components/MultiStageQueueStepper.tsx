import { Check, Cpu, Loader2, XCircle } from 'lucide-react';

export interface StepperStage {
  key: string;
  label: string;
}

const DEFAULT_STAGES: StepperStage[] = [
  { key: 'queued', label: 'Menunggu Antrean' },
  { key: 'verifying', label: 'Memverifikasi Aset' },
  { key: 'scanning', label: 'Pemindaian Berjalan' },
  { key: 'correlating', label: 'Korelasi Data' },
  { key: 'completed', label: 'Selesai' },
];

export function resolveQueueStageIndex(status: string, stage?: string | null): number {
  const token = (stage || status || 'queued').toLowerCase();
  if (token === 'completed' || token === 'ready') return 4;
  if (token === 'correlating') return 3;
  if (token === 'scanning' || token === 'analyzing' || token === 'running') return 2;
  if (token === 'verifying' || token === 'downloading') return 1;
  return 0;
}

export function MultiStageQueueStepper({
  status,
  stage,
  tierPriority,
  lastError,
  stages = DEFAULT_STAGES,
}: {
  status: string;
  stage?: string | null;
  tierPriority?: number | null;
  lastError?: string | null;
  stages?: StepperStage[];
}) {
  const failed = status === 'failed';
  const activeIdx = resolveQueueStageIndex(status, stage);
  const completedAll = status === 'completed';

  return (
    <div className="rounded-lg border border-line bg-elevated p-3.5 text-xs">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-3.5 w-3.5 text-signal" />
          <span className="font-semibold text-ink">Serial Scanner Pipeline</span>
        </div>
        <div className="flex items-center gap-2">
          {typeof tierPriority === 'number' && (
            <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[11px] text-muted">
              Priority {tierPriority}
            </span>
          )}
          <span className="rounded border border-signal/40 bg-signal/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-signal">
            Concurrency = 1
          </span>
        </div>
      </div>

      <ol className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-5">
        {stages.map((st, idx) => {
          const isDone = completedAll || idx < activeIdx;
          const isCurrent = !completedAll && !failed && idx === activeIdx;
          const isFailedHere = failed && idx === activeIdx;

          return (
            <li
              key={st.key}
              className={`flex items-center gap-2 rounded border px-2.5 py-2 transition-colors ${
                isFailedHere
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                  : isDone
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                    : isCurrent
                      ? 'border-signal/50 bg-signal/10 text-ink'
                      : 'border-line bg-surface text-muted'
              }`}
            >
              <span className="shrink-0">
                {isFailedHere ? (
                  <XCircle className="h-3.5 w-3.5 text-rose-400" />
                ) : isDone ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : isCurrent ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-signal" />
                ) : (
                  <span className="inline-block h-2 w-2 rounded-full bg-line" />
                )}
              </span>
              <span className="text-[11px] font-medium leading-tight">{st.label}</span>
            </li>
          );
        })}
      </ol>

      {failed && lastError && (
        <p className="mt-2.5 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
          {lastError}
        </p>
      )}
    </div>
  );
}
