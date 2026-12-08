import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Lock, Plus, Smartphone, Trash2, Upload } from 'lucide-react';
import {
  apiRequest,
  computeSha256Hex,
  startDirectR2Upload,
  type DirectR2UploadHandle,
  type UploadProgressSnapshot,
} from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  DeterminateUploadBar,
  type DirectUploadPhase,
} from '../components/DeterminateUploadBar';
import {
  MultiStageQueueStepper,
  type StepperStage,
} from '../components/MultiStageQueueStepper';
import {
  ActionableEmptyState,
  ConfirmActionDialog,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type {
  AssetEnvironment,
  AssetRecord,
  MobilePlatform,
  MobileStaticScanRecord,
  PresignMobileScanResponse,
  TenantProfileResponse,
} from '../types/api';

const MOBILE_SCAN_STAGES: StepperStage[] = [
  { key: 'queued', label: 'Menunggu Antrean' },
  { key: 'downloading', label: 'Verifikasi R2' },
  { key: 'analyzing', label: 'Analisis Statis' },
  { key: 'correlating', label: 'Redaksi DLP' },
  { key: 'completed', label: 'Selesai & Purge R2' },
];

export function MobileScansPage() {
  const { me, hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [newName, setNewName] = useState('');
  const [newBundleId, setNewBundleId] = useState('');
  const [newEnv, setNewEnv] = useState<AssetEnvironment>('Production');

  const [platform, setPlatform] = useState<MobilePlatform>('android');
  const [binaryFile, setBinaryFile] = useState<File | null>(null);
  const [confirmUploadOpen, setConfirmUploadOpen] = useState(false);

  const [uploadPhase, setUploadPhase] = useState<DirectUploadPhase>('idle');
  const [uploadProgress, setUploadProgress] = useState<UploadProgressSnapshot>({
    loadedBytes: 0,
    totalBytes: 0,
    percent: 0,
  });
  const [uploadError, setUploadError] = useState<string | null>(null);
  const uploadAbortRef = useRef<DirectR2UploadHandle | null>(null);

  const profileQuery = useQuery({
    queryKey: ['tenant', 'profile', me?.active_tenant_id],
    enabled: Boolean(me),
    queryFn: () => apiRequest<TenantProfileResponse>('/api/v1/tenant/profile'),
  });

  const assetsQuery = useQuery({
    queryKey: ['assets'],
    queryFn: () => apiRequest<AssetRecord[]>('/api/v1/assets'),
  });

  const scansQuery = useQuery({
    queryKey: ['mobile-scans'],
    queryFn: () => apiRequest<MobileStaticScanRecord[]>('/api/v1/mobile-scans'),
    refetchInterval: (query) => {
      const list = query.state.data ?? [];
      return list.some((s) =>
        ['queued', 'downloading', 'analyzing'].includes(s.status),
      )
        ? 4000
        : false;
    },
  });

  const mobileAssets = (assetsQuery.data ?? []).filter((a) => a.asset_type === 'mobile_app');
  const effectiveAsset =
    mobileAssets.find((a) => a.id === selectedAssetId) ?? mobileAssets[0] ?? null;

  const profile = profileQuery.data;
  const isTrialLocked =
    profile?.subscription.status === 'trial' ||
    profile?.quotas.mobile_scans_monthly.limit === 0;

  const createMobileAssetMutation = useMutation({
    mutationFn: () =>
      apiRequest<AssetRecord>('/api/v1/assets', {
        method: 'POST',
        body: {
          asset_type: 'mobile_app',
          name: newName.trim(),
          identifier: newBundleId.trim(),
          environment: newEnv,
          labels: ['mobile'],
        },
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      setSelectedAssetId(created.id);
      setNewName('');
      setNewBundleId('');
      pushToast({
        variant: 'success',
        title: 'Mobile application registered',
        message: `${created.identifier} ready for R2 static analysis.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Unable to register mobile app',
        message: err instanceof Error ? err.message : 'Check plan quota',
      });
    },
  });

  async function handleDirectUploadAndSubmit() {
    if (!effectiveAsset || !binaryFile) return;
    setUploadError(null);
    setUploadPhase('presigning');
    setUploadProgress({ loadedBytes: 0, totalBytes: binaryFile.size, percent: 0 });

    try {
      const contentType =
        platform === 'android'
          ? 'application/vnd.android.package-archive'
          : 'application/octet-stream';

      const presign = await apiRequest<PresignMobileScanResponse>(
        '/api/v1/mobile-scans/presign-upload',
        {
          method: 'POST',
          body: {
            asset_id: effectiveAsset.id,
            platform,
            file_name: binaryFile.name,
            content_type: contentType,
            content_length: binaryFile.size,
          },
        },
      );

      setUploadPhase('uploading');
      const handle = startDirectR2Upload({
        url: presign.upload.url,
        file: binaryFile,
        requiredHeaders: presign.upload.required_headers,
        onProgress: (snap) => setUploadProgress(snap),
      });
      uploadAbortRef.current = handle;
      await handle.promise;
      uploadAbortRef.current = null;

      setUploadPhase('submitting');
      const digest = await computeSha256Hex(binaryFile);
      await apiRequest<MobileStaticScanRecord>(
        `/api/v1/mobile-scans/${presign.scan.id}/submit`,
        {
          method: 'POST',
          body: { sha256_digest: digest },
        },
      );

      setUploadPhase('completed');
      setConfirmUploadOpen(false);
      queryClient.invalidateQueries({ queryKey: ['mobile-scans'] });
      queryClient.invalidateQueries({ queryKey: ['tenant', 'profile'] });
      pushToast({
        variant: 'success',
        title: 'Mobile binary queued for static analysis',
        message: 'Uploaded directly to private Cloudflare R2; auto-purge runs right after analysis.',
      });
    } catch (err) {
      uploadAbortRef.current = null;
      const msg = err instanceof Error ? err.message : 'Mobile upload failed';
      if (msg.toLowerCase().includes('canceled')) {
        setUploadPhase('aborted');
      } else {
        setUploadPhase('failed');
        setUploadError(msg);
      }
      pushToast({ variant: 'error', title: 'Mobile static scan error', message: msg });
    }
  }

  const scans = scansQuery.data ?? [];
  const canWrite = hasPermission('asset.write');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">
            Mobile Static Analyzer (.apk / .ipa via Cloudflare R2)
          </h1>
          <p className="text-xs text-muted">
            Zero-VPS-disk direct R2 upload • Anti-zip-bomb guard • DLP secret masking • Auto-purge
          </p>
        </div>
        {profile && (
          <span className="rounded border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink">
            Monthly Quota: {profile.quotas.mobile_scans_monthly.used}/
            {profile.quotas.mobile_scans_monthly.limit ?? '∞'}
          </span>
        )}
      </div>

      {profileQuery.isLoading ? (
        <TableRowsSkeleton rows={3} columns={3} />
      ) : profileQuery.isError ? (
        <QueryErrorState
          title="Unable to verify mobile scan quota"
          error={profileQuery.error}
          onRetry={() => void profileQuery.refetch()}
        />
      ) : isTrialLocked ? (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
              <div>
                <h2 className="text-sm font-semibold text-amber-200">
                  Mobile Static Analyzer Locked on Free Trial
                </h2>
                <p className="mt-1 text-xs text-ink">
                  Direct-to-R2 APK/IPA analysis requires Lite (1/month) or higher. Backend Rust
                  blocks Trial presigning before any binary upload URL is issued.
                </p>
              </div>
            </div>
            <Link
              to="/billing"
              className="rounded-md bg-signal px-3.5 py-2 text-xs font-semibold text-slate-950 hover:opacity-90"
            >
              Upgrade Plan
            </Link>
          </div>
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-2">
          <section className="rounded-lg border border-line bg-surface p-5 space-y-4 text-xs">
            <h2 className="flex items-center gap-2 border-b border-line pb-3 text-sm font-semibold text-ink">
              <Smartphone className="h-4 w-4 text-signal" />
              1. Mobile Application Asset
            </h2>

            {mobileAssets.length > 0 ? (
              <div>
                <label htmlFor="mob-asset-select" className="block font-medium text-ink">
                  Target App Asset
                </label>
                <select
                  id="mob-asset-select"
                  value={effectiveAsset?.id ?? ''}
                  onChange={(e) => setSelectedAssetId(e.target.value)}
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink"
                >
                  {mobileAssets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.identifier}) — {a.environment}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <ActionableEmptyState
                title="No mobile_app assets registered"
                description="Register your Android package ID or iOS bundle ID below first."
              />
            )}

            {canWrite && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  createMobileAssetMutation.mutate();
                }}
                className="border-t border-line pt-4 space-y-2.5"
              >
                <p className="font-semibold text-ink">Register Mobile App</p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <input
                    type="text"
                    required
                    placeholder="App Name (e.g. KawalPay Mobile)"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    className="rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                  />
                  <input
                    type="text"
                    required
                    placeholder="id.kawalpay.android"
                    value={newBundleId}
                    onChange={(e) => setNewBundleId(e.target.value)}
                    className="rounded border border-line bg-elevated px-2.5 py-1.5 font-mono text-ink"
                  />
                  <select
                    aria-label="Mobile asset environment"
                    value={newEnv}
                    onChange={(e) => setNewEnv(e.target.value as AssetEnvironment)}
                    className="rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                  >
                    <option value="Production">Production</option>
                    <option value="Staging">Staging</option>
                    <option value="QA">QA</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={createMobileAssetMutation.isPending}
                  className="inline-flex items-center gap-1.5 rounded border border-line bg-elevated px-3 py-1.5 font-semibold text-ink hover:border-signal"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Register Mobile App
                </button>
              </form>
            )}
          </section>

          <section className="rounded-lg border border-line bg-surface p-5 space-y-4 text-xs">
            <h2 className="flex items-center gap-2 border-b border-line pb-3 text-sm font-semibold text-ink">
              <Upload className="h-4 w-4 text-signal" />
              2. Direct-to-R2 Binary Upload (Max 150 MiB)
            </h2>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="mob-platform-select" className="block font-medium text-ink">
                  Platform Artifact
                </label>
                <select
                  id="mob-platform-select"
                  value={platform}
                  onChange={(e) => setPlatform(e.target.value as MobilePlatform)}
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink"
                >
                  <option value="android">Android (.apk)</option>
                  <option value="ios">iOS (.ipa)</option>
                </select>
              </div>
              <div>
                <label htmlFor="mob-file-input" className="block font-medium text-ink">
                  Select Build Binary
                </label>
                <input
                  id="mob-file-input"
                  type="file"
                  accept={platform === 'android' ? '.apk' : '.ipa'}
                  onChange={(e) => {
                    setBinaryFile(e.target.files?.[0] ?? null);
                    setUploadPhase('idle');
                  }}
                  className="mt-1 block w-full text-[11px] text-muted file:mr-2 file:rounded file:border file:border-line file:bg-elevated file:px-2.5 file:py-1.5 file:text-xs file:font-medium file:text-ink"
                />
              </div>
            </div>

            {binaryFile && (
              <DeterminateUploadBar
                fileName={binaryFile.name}
                fileSizeBytes={binaryFile.size}
                phase={uploadPhase}
                progress={uploadProgress}
                errorMessage={uploadError}
                onCancel={() => uploadAbortRef.current?.abort()}
              />
            )}

            {canWrite && (
              <button
                type="button"
                disabled={!effectiveAsset || !binaryFile}
                onClick={() => setConfirmUploadOpen(true)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-signal px-4 py-2.5 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Upload className="h-3.5 w-3.5" />
                Upload Binary to R2 &amp; Analyze
              </button>
            )}
          </section>
        </div>
      )}

      <SectionErrorBoundary sectionName="Mobile Static Scans">
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4">
          <h2 className="text-sm font-semibold text-ink">
            Mobile Static Analysis History &amp; Ephemeral R2 Purge Status
          </h2>
          {scansQuery.isLoading ? (
            <TableRowsSkeleton rows={3} columns={4} />
          ) : scansQuery.isError ? (
            <QueryErrorState
              title="Unable to load mobile static scans"
              error={scansQuery.error}
              onRetry={() => void scansQuery.refetch()}
            />
          ) : scans.length === 0 ? (
            <ActionableEmptyState
              title="No mobile static scans recorded"
              description="Upload an .apk or .ipa artifact directly to private Cloudflare R2 to inspect manifest, ATS/cleartext, and DLP-masked secrets."
            />
          ) : (
            <div className="space-y-4">
              {scans.map((scan) => (
                <div key={scan.id} className="space-y-3 rounded-lg border border-line bg-canvas p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-ink">{scan.file_name}</span>
                      <StatusBadge status={scan.status} />
                      {scan.package_identifier && (
                        <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[11px] text-muted">
                          {scan.package_identifier}
                        </span>
                      )}
                      {scan.purged_at && (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                          <Trash2 className="h-3 w-3" />
                          R2 Binary Purged
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-muted">
                      Findings +{scan.findings_created} created
                    </span>
                  </div>
                  <MultiStageQueueStepper
                    status={scan.status}
                    stage={scan.status}
                    stages={MOBILE_SCAN_STAGES}
                    lastError={scan.last_error}
                  />
                </div>
              ))}
            </div>
          )}
        </section>
      </SectionErrorBoundary>

      <ConfirmActionDialog
        open={confirmUploadOpen}
        title="Upload & Analyze Mobile Binary"
        description="Binary streams directly from your browser to private Cloudflare R2 via Presigned PUT URL, is inspected for secrets (DLP-redacted), and is automatically deleted (`DeleteObject`) right after analysis."
        confirmLabel="Upload & Queue Scan"
        danger={false}
        isPending={
          uploadPhase === 'presigning' ||
          uploadPhase === 'uploading' ||
          uploadPhase === 'submitting'
        }
        onCancel={() => {
          uploadAbortRef.current?.abort();
          setConfirmUploadOpen(false);
        }}
        onConfirm={() => void handleDirectUploadAndSubmit()}
      />
    </div>
  );
}
