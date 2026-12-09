import React, { useEffect, useRef, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  AlertOctagon,
  Bell,
  Building2,
  CreditCard,
  FileText,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Server,
  ShieldCheck,
  Smartphone,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { apiRequest } from '../lib/api';
import { SectionErrorBoundary } from './UiPrimitives';
import type { TenantProfileResponse } from '../types/api';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  visible: boolean;
}

export function AppLayout({ children }: { children: React.ReactNode }) {
  const { me, theme, toggleTheme, hasPermission, switchTenant, logout } = useAuth();
  const { pushToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const mobileMenu = useRef<HTMLDialogElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const closeMenuButton = useRef<HTMLButtonElement>(null);
  const [switchingTenant, setSwitchingTenant] = useState(false);

  useEffect(() => {
    const desktop = window.matchMedia?.('(min-width: 1280px)');
    function closeOnDesktop(event: MediaQueryListEvent) {
      if (event.matches) mobileMenu.current?.close();
    }
    desktop?.addEventListener('change', closeOnDesktop);
    return () => desktop?.removeEventListener('change', closeOnDesktop);
  }, []);

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile', me?.active_tenant_id],
    enabled: Boolean(me),
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const navItems: NavItem[] = [
    {
      to: '/dashboard',
      label: 'Ringkasan',
      icon: LayoutDashboard,
      visible: true,
    },
    {
      to: '/servers',
      label: 'Server dan agen',
      icon: Server,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/external-scans',
      label: 'Pemindaian web dan API',
      icon: Globe,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/mobile-scans',
      label: 'Pemindaian aplikasi',
      icon: Smartphone,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/findings',
      label: 'Temuan keamanan',
      icon: AlertOctagon,
      visible: hasPermission('finding.read'),
    },
    {
      to: '/reports',
      label: 'Laporan kepatuhan',
      icon: FileText,
      visible: hasPermission('report.read') || hasPermission('report.read_technical'),
    },
    {
      to: '/notifications',
      label: 'Notifikasi',
      icon: Bell,
      visible: hasPermission('notification.read'),
    },
    {
      to: '/governance',
      label: 'Tim dan audit',
      icon: Users,
      visible: hasPermission('team.read') || hasPermission('audit.read'),
    },
    {
      to: '/billing',
      label: 'Paket dan tagihan',
      icon: CreditCard,
      visible: hasPermission('billing.manage'),
    },
  ].filter((item) => item.visible);

  async function handleTenantChange(nextTenantId: string) {
    if (!nextTenantId || nextTenantId === me?.active_tenant_id) return;
    setSwitchingTenant(true);
    try {
      await switchTenant(nextTenantId);
      pushToast({
        variant: 'info',
        title: 'Organisasi diganti',
        message: 'Data organisasi aktif telah dimuat ulang.',
      });
      navigate('/dashboard');
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'Organisasi gagal diganti',
        message: err instanceof Error ? err.message : 'Tidak dapat mengganti organisasi aktif',
      });
    } finally {
      setSwitchingTenant(false);
      closeMenu();
    }
  }

  const activeSection = navItems.find(
    ({ to }) => location.pathname === to || (to !== '/' && location.pathname.startsWith(to + '/')),
  );

  function closeMenu() {
    if (mobileMenu.current?.open) mobileMenu.current.close();
  }

  function sidebarContent(mobile: boolean) {
    return (
      <div className="workspace-rail flex h-full min-h-0 flex-col border-r border-line bg-surface text-ink">
        <div className="flex items-center justify-between border-b border-line px-4 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-signal/40 bg-signal/10 text-signal">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <p className="text-xl font-bold tracking-tight text-ink">KawalOps</p>
              <p className="text-sm text-muted">Operasi keamanan</p>
            </div>
          </div>
          {mobile && (
            <button
              type="button"
              ref={closeMenuButton}
              onClick={closeMenu}
              className="grid place-items-center rounded-lg text-muted hover:bg-elevated hover:text-ink"
              aria-label="Tutup menu"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        {/* Tenant Selector + Plan Status */}
        <div className="border-b border-line px-3 py-3">
          <p id={mobile ? 'mobile-organization' : 'desktop-organization'} className="flex items-center gap-2 text-sm font-medium text-muted">
            <Building2 className="h-4 w-4" />
            Organisasi
          </p>
          <div className="mt-1.5">
            {me && me.tenant_locators.length > 1 ? (
              <select
                aria-labelledby={mobile ? 'mobile-organization' : 'desktop-organization'}
                disabled={switchingTenant}
                value={me.active_tenant_id}
                onChange={(e) => void handleTenantChange(e.target.value)}
                className="w-full rounded border border-line bg-elevated px-3 py-2 text-sm font-medium text-ink focus:border-signal focus:outline-none"
              >
                {me.tenant_locators.map((id) => (
                  <option key={id} value={id}>
                    {id === me.active_tenant_id ? `${me.tenant_name} (${me.tenant_slug})` : id}
                  </option>
                ))}
              </select>
            ) : (
              <div className="rounded border border-line bg-elevated px-2.5 py-1.5">
                <p className="break-words text-base font-semibold text-ink">{me?.tenant_name ?? 'Workspace'}</p>
                <p className="truncate text-sm text-muted">{me?.tenant_slug ?? '-'}</p>
              </div>
            )}
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 text-sm">
            <span className="text-muted">Paket</span>
            <span className="inline-flex items-center gap-1 rounded border border-signal/30 bg-signal/10 px-2 py-0.5 font-mono font-medium text-signal">
              {profileQuery.data?.subscription.plan_name ?? 'Trial'}
            </span>
          </div>
        </div>

        {/* Primary Rail Links */}
        <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3" aria-label="Navigasi utama">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/dashboard'}
                onClick={mobile ? closeMenu : undefined}
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-base font-medium transition-colors ${
                    isActive
                      ? 'border border-signal/35 bg-signal/10 text-ink'
                      : 'border border-transparent text-muted hover:bg-elevated hover:text-ink'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0 text-signal" />
                <span>{item.label}</span>
              </NavLink>
            );
        })}
      </nav>

      {/* Session & Theme Footer */}
      <div className="border-t border-line p-3">
        <div className="mb-3 rounded border border-line bg-elevated px-2.5 py-2">
          <p className="truncate text-sm font-medium text-ink">{me?.email}</p>
          <div className="mt-1 flex items-center justify-between gap-2 text-sm text-muted">
            <span className="capitalize">{me?.role.replace(/_/g, ' ')}</span>
            <span
              className={`font-mono ${me?.mfa ? 'text-emerald-400' : 'text-amber-400'}`}
            >
              {me?.mfa ? 'MFA aktif' : 'MFA belum aktif'}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={toggleTheme}
            className="flex flex-1 items-center justify-center gap-1.5 rounded border border-line bg-elevated px-3 py-2 text-sm font-medium text-ink hover:border-signal/50"
          >
            {theme === 'dark' ? (
              <>
                <Sun className="h-3.5 w-3.5 text-amber-400" />
                <span>Terang</span>
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5 text-signal" />
                <span>Gelap</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex items-center justify-center gap-1.5 rounded border border-line bg-elevated px-2.5 py-1.5 text-sm font-medium text-muted hover:border-rose-500/40 hover:text-rose-400"
            aria-label="Keluar"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Keluar</span>
          </button>
        </div>
      </div>
    </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      <a href="#workspace-content" className="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:bg-surface focus:p-3">
        Ke konten utama
      </a>
      <aside className="sticky top-0 hidden h-dvh w-72 shrink-0 xl:block">
        {sidebarContent(false)}
      </aside>
      <dialog
        ref={mobileMenu}
        id="workspace-menu"
        aria-label="Menu KawalOps"
        onClose={() => menuButton.current?.focus()}
        onClick={(event) => {
          if (event.target === event.currentTarget) closeMenu();
        }}
        className="workspace-nav-dialog fixed inset-y-0 left-0 right-auto m-0 h-dvh max-h-none w-72 max-w-[90vw] bg-transparent p-0 xl:hidden"
      >
        {sidebarContent(true)}
      </dialog>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="workspace-header border-b border-line bg-surface">
          <div className="mx-auto flex max-w-[96rem] flex-wrap items-center gap-x-5 gap-y-3 px-4 py-3 sm:px-6 xl:px-8">
            <button
              ref={menuButton}
              type="button"
              onClick={() => {
                mobileMenu.current?.showModal();
                closeMenuButton.current?.focus();
              }}
              className="inline-flex items-center gap-2 rounded-lg border border-line bg-elevated px-3 font-semibold text-ink xl:hidden"
              aria-controls="workspace-menu"
              aria-haspopup="dialog"
            >
              <Menu className="h-5 w-5" />
              Menu
            </button>
            <div className="min-w-0 flex-1">
              <p className="line-clamp-2 break-words text-base font-semibold text-ink" title={me?.tenant_name}>
                {me?.tenant_name ?? 'Organisasi'}
              </p>
              <p className="text-sm text-muted">{activeSection?.label ?? 'Ruang kerja'}</p>
            </div>
            {profileQuery.data && !profileQuery.data.subscription.is_writable && (
              <span className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-sm font-medium text-amber-400">
                Langganan dalam mode baca saja
              </span>
            )}
          </div>
        </header>

        <main id="workspace-content" tabIndex={-1} className="workspace-content mx-auto w-full max-w-[96rem] flex-1 px-4 py-6 sm:px-6 xl:px-8">
          <SectionErrorBoundary sectionName="Ruang kerja">{children}</SectionErrorBoundary>
        </main>
      </div>
    </div>
  );
}
