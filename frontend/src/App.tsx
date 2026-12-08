import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { ApiClientError } from './lib/api';
import { AppLayout } from './components/AppLayout';
import {
  KpiStripSkeleton,
  TableRowsSkeleton,
  TopProgressBar,
} from './components/UiPrimitives';

const AuthPage = lazy(() => import('./pages/AuthPage').then((m) => ({ default: m.AuthPage })));
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const ServersPage = lazy(() =>
  import('./pages/ServersPage').then((m) => ({ default: m.ServersPage })),
);
const ServerDetailPage = lazy(() =>
  import('./pages/ServerDetailPage').then((m) => ({ default: m.ServerDetailPage })),
);
const ExternalScansPage = lazy(() =>
  import('./pages/ExternalScansPage').then((m) => ({ default: m.ExternalScansPage })),
);
const MobileScansPage = lazy(() =>
  import('./pages/MobileScansPage').then((m) => ({ default: m.MobileScansPage })),
);
const ComplianceReportsPage = lazy(() =>
  import('./pages/ComplianceReportsPage').then((m) => ({ default: m.ComplianceReportsPage })),
);
const FindingsPage = lazy(() =>
  import('./pages/FindingsPage').then((m) => ({ default: m.FindingsPage })),
);
const NotificationsPage = lazy(() =>
  import('./pages/NotificationsPage').then((m) => ({ default: m.NotificationsPage })),
);
const BillingPage = lazy(() =>
  import('./pages/BillingPage').then((m) => ({ default: m.BillingPage })),
);
const GovernancePage = lazy(() =>
  import('./pages/GovernancePage').then((m) => ({ default: m.GovernancePage })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      retry: (failureCount, error) => {
        if (error instanceof ApiClientError && (error.status === 401 || error.status === 403)) {
          return false;
        }
        return failureCount < 1;
      },
    },
  },
});

function RouteFallbackSkeleton() {
  return (
    <div className="space-y-6">
      <KpiStripSkeleton />
      <TableRowsSkeleton rows={5} columns={5} />
    </div>
  );
}

function AuthenticatedWorkspace() {
  const { token, me, isLoadingSession } = useAuth();

  if (!token) {
    return (
      <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
        <AuthPage />
      </Suspense>
    );
  }

  if (isLoadingSession || !me) {
    return (
      <div className="min-h-screen bg-canvas p-6">
        <RouteFallbackSkeleton />
      </div>
    );
  }

  return (
    <AppLayout>
      <Suspense fallback={<RouteFallbackSkeleton />}>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/servers" element={<ServersPage />} />
          <Route path="/servers/:id" element={<ServerDetailPage />} />
          <Route path="/external-scans" element={<ExternalScansPage />} />
          <Route path="/mobile-scans" element={<MobileScansPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/reports" element={<ComplianceReportsPage />} />
          <Route path="/notifications" element={<NotificationsPage />} />
          <Route path="/governance" element={<GovernancePage />} />
          <Route path="/billing" element={<BillingPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </AppLayout>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <AuthProvider>
          <TopProgressBar />
          <BrowserRouter>
            <AuthenticatedWorkspace />
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}

export default App;
