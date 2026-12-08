import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, BellOff, Loader2, Mail, Plus, Send, Smartphone, Trash2 } from 'lucide-react';
import { apiRequest, getStoredMutedAlerts } from '../lib/api';
import { useOptimisticMuteAlerts } from '../lib/mutations';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  ActionableEmptyState,
  QueryErrorState,
  SectionErrorBoundary,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type { NotificationChannel } from '../types/api';

interface MobileDeviceSummary {
  id: string;
  platform: string;
  device_name: string | null;
  app_version: string | null;
  last_seen_at: string;
}

const MUTE_CATEGORIES = [
  {
    key: 'low_info_findings',
    label: 'Mute Low & Informational Findings',
    description: 'Suppress noisy non-urgent CVEs in web alert banners (audit log unaffected).',
  },
  {
    key: 'resolved_notices',
    label: 'Mute Auto-Resolved Digests',
    description: 'Hide status notifications when findings close after package upgrades.',
  },
  {
    key: 'agent_heartbeat_recovered',
    label: 'Mute Server Recovery Notices',
    description: 'Keep downtime alerts visible while muting routine reconnection confirmations.',
  },
];

export function NotificationsPage() {
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [channelType, setChannelType] = useState<'email' | 'slack'>('email');
  const [targetValue, setTargetValue] = useState('');
  const [mutedAlerts, setMutedAlerts] = useState<string[]>(() => getStoredMutedAlerts());

  const optimisticMute = useOptimisticMuteAlerts(setMutedAlerts);

  const channelsQuery = useQuery({
    queryKey: ['notification-channels'],
    queryFn: () => apiRequest<NotificationChannel[]>('/api/v1/notification-channels'),
  });

  const mobileDevicesQuery = useQuery({
    queryKey: ['mobile', 'devices'],
    queryFn: () => apiRequest<MobileDeviceSummary[]>('/api/v1/mobile/devices'),
  });

  const createChannelMutation = useMutation({
    mutationFn: async () =>
      apiRequest<NotificationChannel>('/api/v1/notification-channels', {
        method: 'POST',
        body:
          channelType === 'email'
            ? { type: 'email', address: targetValue.trim(), enabled: true }
            : { type: 'slack', webhook_url: targetValue.trim(), enabled: true },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notification-channels'] });
      setTargetValue('');
      pushToast({
        variant: 'success',
        title: 'Notification channel added',
        message: 'Critical findings and server downtime events will route to this channel.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Channel rejected',
        message: err instanceof Error ? err.message : 'Check webhook URL or email format',
      });
    },
  });

  const testChannelMutation = useMutation({
    mutationFn: async (channelId: string) =>
      apiRequest(`/api/v1/notification-channels/${channelId}/test`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: () => {
      pushToast({
        variant: 'success',
        title: 'Test notification queued',
        message: 'Check recipient inbox or Slack channel shortly.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Test dispatch failed',
        message: err instanceof Error ? err.message : 'Channel verification failed',
      });
    },
  });

  const deleteChannelMutation = useMutation({
    mutationFn: async (channelId: string) =>
      apiRequest(`/api/v1/notification-channels/${channelId}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notification-channels'] });
      pushToast({
        variant: 'info',
        title: 'Channel removed',
      });
    },
  });

  function toggleMute(key: string) {
    const exists = mutedAlerts.includes(key);
    const next = exists ? mutedAlerts.filter((item) => item !== key) : [...mutedAlerts, key];
    optimisticMute.mutate(next);
  }

  const canManage = hasPermission('notification.manage');
  const channels = channelsQuery.data ?? [];
  const devices = mobileDevicesQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-bold tracking-tight text-ink">Alerts & Notification Channels</h1>
        <p className="text-xs text-muted">
          Configure Email & Slack routing, view enrolled Android FCM companions, and manage mute preferences
        </p>
      </div>

      {/* Add Channel Form */}
      {canManage && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createChannelMutation.mutate();
          }}
          className="flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-4 text-xs"
        >
          <div>
            <label htmlFor="channel-type" className="block font-medium text-ink">
              Channel Type
            </label>
            <select
              id="channel-type"
              value={channelType}
              onChange={(e) => {
                setChannelType(e.target.value as 'email' | 'slack');
                setTargetValue('');
              }}
              className="mt-1 rounded border border-line bg-elevated px-3 py-2 text-ink focus:border-signal focus:outline-none"
            >
              <option value="email">Email</option>
              <option value="slack">Slack Incoming Webhook</option>
            </select>
          </div>

          <div className="min-w-[240px] flex-1">
            <label htmlFor="channel-target" className="block font-medium text-ink">
              {channelType === 'email' ? 'Recipient Email' : 'Slack Webhook HTTPS URL'}
            </label>
            <input
              id="channel-target"
              type={channelType === 'email' ? 'email' : 'url'}
              required
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
              placeholder={
                channelType === 'email'
                  ? 'soc-oncall@company.id'
                  : 'https://hooks.slack.com/services/T000/B000/XXXX'
              }
              className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 font-mono text-ink focus:border-signal focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={createChannelMutation.isPending}
            className="inline-flex items-center gap-1.5 rounded-md bg-signal px-3.5 py-2 font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
          >
            {createChannelMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Plus className="h-3.5 w-3.5" />
            )}
            Add Channel
          </button>
        </form>
      )}

      {/* Configured Channels */}
      <SectionErrorBoundary sectionName="Notification Channels">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Bell className="h-4 w-4 text-signal" />
            <h2 className="text-sm font-semibold text-ink">Configured Channels</h2>
          </div>

          {channelsQuery.isLoading ? (
            <TableRowsSkeleton rows={3} columns={4} />
          ) : channelsQuery.isError ? (
            <QueryErrorState
              title="Unable to load notification channels"
              error={channelsQuery.error}
              onRetry={() => void channelsQuery.refetch()}
            />
          ) : channels.length === 0 ? (
            <ActionableEmptyState
              title="No external notification channels configured"
              description="Add an Email or Slack webhook above so Critical findings and offline servers alert your on-call team."
            />
          ) : (
            <div className="divide-y divide-line overflow-hidden rounded-lg border border-line bg-surface text-xs">
              {channels.map((ch) => (
                <div key={ch.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="flex items-center gap-3">
                    <Mail className="h-4 w-4 text-signal" />
                    <div>
                      <p className="font-semibold capitalize text-ink">
                        {ch.channel_type}{' '}
                        <span className="font-mono font-normal text-muted">
                          {ch.email_address ?? 'Encrypted Slack Webhook'}
                        </span>
                      </p>
                      <p className="text-[11px] text-muted">
                        Status: {ch.enabled ? 'Enabled' : 'Paused'}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {canManage && (
                      <>
                        <button
                          type="button"
                          onClick={() => testChannelMutation.mutate(ch.id)}
                          className="inline-flex items-center gap-1 rounded border border-line bg-elevated px-2.5 py-1 text-[11px] font-medium text-ink hover:border-signal/50"
                        >
                          <Send className="h-3 w-3 text-signal" />
                          Send Test
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteChannelMutation.mutate(ch.id)}
                          aria-label="Delete channel"
                          className="rounded border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-400 hover:bg-rose-500/20"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </SectionErrorBoundary>

      {/* Optimistic Local Alert Muting */}
      <SectionErrorBoundary sectionName="Alert Mute Preferences">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <BellOff className="h-4 w-4 text-signal" />
            <h2 className="text-sm font-semibold text-ink">Alert Mute Preferences (Optimistic)</h2>
          </div>
          <div className="divide-y divide-line rounded-lg border border-line bg-surface text-xs">
            {MUTE_CATEGORIES.map((cat) => {
              const isMuted = mutedAlerts.includes(cat.key);
              return (
                <label
                  key={cat.key}
                  className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3 hover:bg-elevated/50"
                >
                  <div>
                    <p className="font-medium text-ink">{cat.label}</p>
                    <p className="mt-0.5 text-[11px] text-muted">{cat.description}</p>
                  </div>
                  <input
                    type="checkbox"
                    checked={isMuted}
                    onChange={() => toggleMute(cat.key)}
                    className="h-4 w-4 accent-sky-400"
                  />
                </label>
              );
            })}
          </div>
        </div>
      </SectionErrorBoundary>

      {/* Registered Mobile Companion Devices (Read-Only Inventory) */}
      <SectionErrorBoundary sectionName="Registered Companion Devices">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Smartphone className="h-4 w-4 text-signal" />
            <h2 className="text-sm font-semibold text-ink">Mobile Companion Push Targets</h2>
          </div>

          {mobileDevicesQuery.isLoading ? (
            <TableRowsSkeleton rows={2} columns={4} />
          ) : mobileDevicesQuery.isError ? (
            <QueryErrorState
              title="Unable to load mobile companion devices"
              error={mobileDevicesQuery.error}
              onRetry={() => void mobileDevicesQuery.refetch()}
            />
          ) : devices.length === 0 ? (
            <div className="rounded-lg border border-dashed border-line bg-surface p-5 text-xs text-muted">
              No Android companion devices linked to your user yet. Signing in from the KawalOps
              Android app automatically registers an FCM token.
            </div>
          ) : (
            <div className="divide-y divide-line rounded-lg border border-line bg-surface text-xs">
              {devices.map((dev) => (
                <div key={dev.id} className="flex items-center justify-between px-4 py-3">
                  <div>
                    <p className="font-semibold text-ink">
                      {dev.device_name ?? `${dev.platform} device`}
                    </p>
                    <p className="font-mono text-[11px] text-muted">
                      Platform: {dev.platform} • App {dev.app_version ?? 'v1'}
                    </p>
                  </div>
                  <span className="font-mono text-[11px] text-muted">
                    Seen {new Date(dev.last_seen_at).toLocaleDateString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </SectionErrorBoundary>
    </div>
  );
}
