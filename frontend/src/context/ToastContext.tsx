import React, { createContext, useCallback, useContext, useState } from 'react';
import { X } from 'lucide-react';

export interface ToastMessage {
  id: string;
  variant: 'success' | 'error' | 'info';
  title: string;
  message?: string;
  retryLabel?: string;
  onRetry?: () => void;
}

interface ToastContextValue {
  pushToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback((toast: Omit<ToastMessage, 'id'>) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
    if (toast.variant !== 'error') {
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, 4200);
    }
  }, []);

  return (
    <ToastContext.Provider value={{ pushToast, dismissToast }}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed inset-x-3 top-3 z-50 flex flex-col gap-2.5 sm:inset-x-auto sm:bottom-5 sm:right-5 sm:top-auto sm:w-full sm:max-w-sm"
      >
        {toasts.map((toast) => {
          const borderTone =
            toast.variant === 'error'
              ? 'border-rose-500/40 bg-surface'
              : toast.variant === 'success'
                ? 'border-emerald-500/40 bg-surface'
                : 'border-line bg-surface';
          return (
            <div
              key={toast.id}
              role="status"
              className={`pointer-events-auto flex items-start justify-between gap-3 rounded-lg border px-4 py-3 shadow-lg ${borderTone}`}
            >
              <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                <p className="text-sm font-semibold text-ink">{toast.title}</p>
                {toast.message && (
                  <p className="mt-0.5 text-sm text-muted">{toast.message}</p>
                )}
                {toast.onRetry && (
                  <button
                    type="button"
                    onClick={() => {
                      dismissToast(toast.id);
                      toast.onRetry?.();
                    }}
                    className="mt-2 inline-flex min-h-11 items-center rounded border border-line bg-elevated px-2.5 py-1 text-xs font-medium text-signal hover:border-signal/60"
                  >
                    {toast.retryLabel ?? 'Retry'}
                  </button>
                )}
              </div>
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={() => dismissToast(toast.id)}
                className="grid h-11 w-11 shrink-0 place-items-center rounded text-muted hover:text-ink"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return ctx;
}

export function useOptionalToast(): ToastContextValue | null {
  return useContext(ToastContext);
}
