import React, { useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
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
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [switchingTenant, setSwitchingTenant] = useState(false);

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile', me?.active_tenant_id],
    enabled: Boolean(me),
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const navItems: NavItem[] = [
    {
      to: '/',
      label: 'Overview',
      icon: LayoutDashboard,
      visible: true,
    },
    {
      to: '/servers',
      label: 'Servers & Agents',
      icon: Server,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/external-scans',
      label: 'External & API Scans',
      icon: Globe,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/mobile-scans',
      label: 'Mobile Static R2',
      icon: Smartphone,
      visible: hasPermission('asset.read'),
    },
    {
      to: '/findings',
      label: 'Findings & Triage',
      icon: AlertOctagon,
      visible: hasPermission('finding.read'),
    },
    {
      to: '/reports',
      label: 'Compliance PDF',
      icon: FileText,
      visible: hasPermission('report.read') || hasPermission('report.read_technical'),
    },
    {
      to: '/notifications',
      label: 'Alerts & Channels',
      icon: Bell,
      visible: hasPermission('notification.read'),
    },
    {
      to: '/governance',
      label: 'Team & Governance',
      icon: Users,
      visible: hasPermission('team.read') || hasPermission('audit.read'),
    },
    {
      to: '/billing',
      label: 'Billing & Plans',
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
        title: 'Workspace switched',
        message: 'Tenant RLS context and cached views refreshed.',
      });
      navigate('/');
    } catch (err) {
      pushToast({
        variant: 'error',
        title: 'Tenant switch denied',
        message: err instanceof Error ? err.message : 'Unable to switch active organization',
      });
    } finally {
      setSwitchingTenant(false);
    }
  }

  const sidebarContent = (
    <div className="flex h-full flex-col border-r border-line bg-surface">
      <div className="flex items-center justify-between border-b border-line px-4 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-signal/40 bg-signal/10 text-signal">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <p className="text-sm font-bold tracking-tight text-ink">KawalOps</p>
            <p className="font-mono text-[11px] text-muted">Control Plane</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          className="rounded p-1 text-muted hover:text-ink lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Tenant Selector + Plan Status */}
      <div className="border-b border-line px-3 py-3">
        <label htmlFor="tenant-switcher" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-muted">
          <Building2 className="h-3 w-3" />
          Organization
        </label>
        <div className="mt-1.5">
          {me && me.tenant_locators.length > 1 ? (
            <select
              id="tenant-switcher"
              disabled={switchingTenant}
              value={me.active_tenant_id}
              onChange={(e) => void handleTenantChange(e.target.value)}
              className="w-full rounded border border-line bg-elevated px-2.5 py-1.5 text-xs font-medium text-ink focus:border-signal focus:outline-none"
            >
              {me.tenant_locators.map((id) => (
                <option key={id} value={id}>
                  {id === me.active_tenant_id ? `${me.tenant_name} (${me.tenant_slug})` : id}
                </option>
              ))}
            </select>
          ) : (
            <div className="rounded border border-line bg-elevated px-2.5 py-1.5">
              <p className="truncate text-xs font-semibold text-ink">{me?.tenant_name ?? 'Workspace'}</p>
              <p className="truncate font-mono text-[11px] text-muted">{me?.tenant_slug ?? '-'}</p>
            </div>
          )}
        </div>
        <div className="mt-2 flex items-center justify-between text-[11px]">
          <span className="text-muted">Plan</span>
          <span className="inline-flex items-center gap-1 rounded border border-signal/30 bg-signal/10 px-2 py-0.5 font-mono font-medium text-signal">
            {profileQuery.data?.subscription.plan_name ?? 'Trial'}
          </span>
        </div>
      </div>

      {/* Primary Rail Links */}
      <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3" aria-label="Main navigation">
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={() => setMobileNavOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition-colors ${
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
          <p className="truncate text-xs font-medium text-ink">{me?.email}</p>
          <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
            <span className="capitalize">{me?.role.replace(/_/g, ' ')}</span>
            <span
              className={`font-mono ${me?.mfa ? 'text-emerald-400' : 'text-amber-400'}`}
            >
              {me?.mfa ? 'MFA OK' : 'NO MFA'}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={toggleTheme}
            className="flex flex-1 items-center justify-center gap-1.5 rounded border border-line bg-elevated px-2.5 py-1.5 text-xs font-medium text-ink hover:border-signal/50"
          >
            {theme === 'dark' ? (
              <>
                <Sun className="h-3.5 w-3.5 text-amber-400" />
                <span>Light</span>
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5 text-signal" />
                <span>Dark</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex items-center justify-center gap-1.5 rounded border border-line bg-elevated px-2.5 py-1.5 text-xs font-medium text-muted hover:border-rose-500/40 hover:text-rose-400"
            aria-label="Sign out"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Exit</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      {/* Desktop Rail */}
      <aside className="hidden w-60 shrink-0 lg:block">{sidebarContent}</aside>

      {/* Mobile Overlay Rail */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="w-64 max-w-[85vw]">{sidebarContent}</div>
          <div
            className="flex-1 bg-black/60"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      {/* Main Content Workspace */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-line bg-surface px-4 py-3 lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="rounded border border-line bg-elevated p-1.5 text-ink lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-muted">
              <Activity className="h-3.5 w-3.5 text-signal" />
              <span className="font-mono uppercase tracking-wider">
                {location.pathname === '/' ? 'overview' : location.pathname.slice(1)}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs">
            {profileQuery.data && !profileQuery.data.subscription.is_writable && (
              <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-medium text-amber-400">
                Read-Only Subscription Grace State
              </span>
            )}
            <span className="hidden font-mono text-[11px] text-muted sm:inline">
              RLS: {me?.tenant_slug}
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">
          <SectionErrorBoundary sectionName="Workspace view">{children}</SectionErrorBoundary>
        </main>
      </div>
    </div>
  );
}
