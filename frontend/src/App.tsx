import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes, matchPath, useLocation } from 'react-router-dom';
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
const LandingPage = lazy(() => import('./pages/LandingPage').then((m) => ({ default: m.LandingPage })));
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
  const location = useLocation();

  if (!token) {
    return <Navigate to="/masuk" replace state={{ destination: location.pathname + location.search + location.hash }} />;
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
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/servers" element={<ServersPage />} />
          <Route path="/servers/:id" element={<ServerDetailPage />} />
          <Route path="/external-scans" element={<ExternalScansPage />} />
          <Route path="/mobile-scans" element={<MobileScansPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/reports" element={<ComplianceReportsPage />} />
          <Route path="/notifications" element={<NotificationsPage />} />
          <Route path="/governance" element={<GovernancePage />} />
          <Route path="/billing" element={<BillingPage />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Suspense>
    </AppLayout>
  );
}

const workspacePaths = [
  '/dashboard', '/servers', '/servers/:id', '/external-scans', '/mobile-scans', '/findings',
  '/reports', '/notifications', '/governance', '/billing',
];

export function workspaceDestination(destination: unknown): string {
  if (typeof destination !== 'string' || !/^\/(?![\/\\])/.test(destination) || /[\\\u0000-\u001f\u007f]/.test(destination)) {
    return '/dashboard';
  }
  const target = new URL(destination, window.location.origin);
  return target.origin === window.location.origin
    && workspacePaths.some((path) => matchPath(path, target.pathname))
    ? target.pathname + target.search + target.hash
    : '/dashboard';
}

function AccountAccess({ mode }: { mode: 'login' | 'register' | 'recovery' }) {
  const { token } = useAuth();
  const location = useLocation();
  const destination = workspaceDestination(location.state?.destination);
  if (token) return <Navigate to={destination} replace />;
  return <AuthPage key={mode} mode={mode} returnTo={destination} />;
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <AuthProvider>
          <TopProgressBar />
          <BrowserRouter>
            <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
              <Routes>
                <Route path="/" element={<LandingPage />} />
                <Route path="/masuk" element={<AccountAccess mode="login" />} />
                <Route path="/daftar" element={<AccountAccess mode="register" />} />
                <Route path="/pemulihan-mfa" element={<AccountAccess mode="recovery" />} />
                <Route path="*" element={<AuthenticatedWorkspace />} />
              </Routes>
            </Suspense>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}

export default App;
