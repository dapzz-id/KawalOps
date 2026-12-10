import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  Globe,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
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
import { MultiStageQueueStepper } from '../components/MultiStageQueueStepper';
import {
  ActionableEmptyState,
  ConfirmActionDialog,
  QueryErrorState,
  SectionErrorBoundary,
  StatusBadge,
  TableRowsSkeleton,
} from '../components/UiPrimitives';
import type {
  ApiScanSchemaRecord,
  AssetEnvironment,
  AssetRecord,
  AssetVerificationChallenge,
  ExternalScanRun,
  PresignedUploadOutput,
  VerificationMethod,
} from '../types/api';

function httpsOrigin(identifier: string): string | null {
  try {
    const url = new URL(identifier.includes('://') ? identifier : `https://${identifier}`);
    return url.protocol === 'https:' && !url.port ? url.origin : null;
  } catch {
    return null;
  }
}

export function ExternalScansPage() {
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const [selectedAssetId, setSelectedAssetId] = useState<string>('');
  const [newAssetType, setNewAssetType] = useState<'domain' | 'api_endpoint'>('domain');
  const [newName, setNewName] = useState('');
  const [newIdentifier, setNewIdentifier] = useState('');
  const [newEnv, setNewEnv] = useState<AssetEnvironment>('Production');

  const [verifyMethod, setVerifyMethod] = useState<VerificationMethod>('dns_txt');
  const [activeChallenge, setActiveChallenge] = useState<AssetVerificationChallenge | null>(null);
  const [confirmVerifyOpen, setConfirmVerifyOpen] = useState(false);

  const [schemaType, setSchemaType] = useState<'openapi' | 'postman'>('openapi');
  const [schemaFile, setSchemaFile] = useState<File | null>(null);
  const [uploadedSchema, setUploadedSchema] = useState<ApiScanSchemaRecord | null>(null);
  const [uploadPhase, setUploadPhase] = useState<DirectUploadPhase>('idle');
  const [uploadProgress, setUploadProgress] = useState<UploadProgressSnapshot>({
    loadedBytes: 0,
    totalBytes: 0,
    percent: 0,
  });
  const [uploadError, setUploadError] = useState<string | null>(null);
  const uploadAbortRef = useRef<DirectR2UploadHandle | null>(null);

  const [scanScope, setScanScope] = useState<'full' | 'network_tls_http' | 'api_dast'>('full');
  const [confirmScanOpen, setConfirmScanOpen] = useState(false);

  const assetsQuery = useQuery({
    queryKey: ['assets'],
    queryFn: () => apiRequest<AssetRecord[]>('/api/v1/assets'),
  });

  const externalAssets = (assetsQuery.data ?? []).filter(
    (a) => a.asset_type === 'domain' || a.asset_type === 'api_endpoint',
  );
  const effectiveAsset =
    externalAssets.find((a) => a.id === selectedAssetId) ?? externalAssets[0] ?? null;

  const scansQuery = useQuery({
    queryKey: ['external-scans'],
    queryFn: () => apiRequest<ExternalScanRun[]>('/api/v1/external-scans'),
    refetchInterval: (query) => {
      const list = query.state.data ?? [];
      return list.some((r) => r.status === 'pending' || r.status === 'running') ? 4000 : false;
    },
  });

  const createAssetMutation = useMutation({
    mutationFn: () =>
      apiRequest<AssetRecord>('/api/v1/assets', {
        method: 'POST',
        body: {
          asset_type: newAssetType,
          name: newName.trim(),
          identifier: newIdentifier.trim(),
          environment: newEnv,
          labels: ['external'],
        },
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      setSelectedAssetId(created.id);
      setNewName('');
      setNewIdentifier('');
      pushToast({
        variant: 'success',
        title: 'External target registered',
        message: 'Verify domain/API ownership before running scans.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Unable to register target',
        message: err instanceof Error ? err.message : 'Check asset quota or format',
      });
    },
  });

  const challengeMutation = useMutation({
    mutationFn: () =>
      apiRequest<AssetVerificationChallenge>(
        `/api/v1/assets/${effectiveAsset!.id}/verify/challenge`,
        {
          method: 'POST',
          body: { method: verifyMethod },
        },
      ),
    onSuccess: (res) => {
      setActiveChallenge(res);
      pushToast({
        variant: 'info',
        title: 'Verification challenge issued',
        message: `Configure ${res.method.toUpperCase()} token before confirming ownership.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Failed issuing challenge',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const confirmVerifyMutation = useMutation({
    mutationFn: () =>
      apiRequest<AssetVerificationChallenge>(
        `/api/v1/assets/${effectiveAsset!.id}/verify/confirm`,
        {
          method: 'POST',
          body: { verification_id: activeChallenge!.id },
        },
      ),
    onSuccess: () => {
      setConfirmVerifyOpen(false);
      queryClient.invalidateQueries({ queryKey: ['assets'] });
      pushToast({
        variant: 'success',
        title: 'Target ownership verified',
        message: 'External & API DAST scans are now unlocked for this target.',
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Ownership verification failed',
        message: err instanceof Error ? err.message : 'DNS/HTTP token did not match',
      });
    },
  });

  const triggerScanMutation = useMutation({
    mutationFn: () =>
      apiRequest<ExternalScanRun>('/api/v1/external-scans', {
        method: 'POST',
        body: {
          asset_id: effectiveAsset!.id,
          schema_id: uploadedSchema?.id ?? undefined,
          scan_scope: scanScope,
        },
      }),
    onSuccess: (run) => {
      setConfirmScanOpen(false);
      queryClient.invalidateQueries({ queryKey: ['external-scans'] });
      pushToast({
        variant: 'success',
        title: 'External scan queued',
        message: `Run queued with priority ${run.tier_priority} on serial Concurrency = 1 worker.`,
      });
    },
    onError: (err) => {
      pushToast({
        variant: 'error',
        title: 'Scan request rejected',
        message: err instanceof Error ? err.message : 'Verification or quota required',
      });
    },
  });

  async function handleSchemaUpload() {
    if (!effectiveAsset || !schemaFile) return;
    setUploadError(null);
    setUploadPhase('presigning');
    setUploadProgress({ loadedBytes: 0, totalBytes: schemaFile.size, percent: 0 });

    try {
      const contentType =
        schemaFile.name.toLowerCase().endsWith('.yaml') ||
        schemaFile.name.toLowerCase().endsWith('.yml')
          ? 'application/yaml'
          : 'application/json';

      const presigned = await apiRequest<PresignedUploadOutput>(
        '/api/v1/external-scans/schemas/presign',
        {
          method: 'POST',
          body: {
            asset_id: effectiveAsset.id,
            schema_type: schemaType,
            file_name: schemaFile.name,
            content_type: contentType,
            content_length: schemaFile.size,
          },
        },
      );

      setUploadPhase('uploading');
      const handle = startDirectR2Upload({
        url: presigned.url,
        file: schemaFile,
        requiredHeaders: presigned.required_headers,
        onProgress: (snap) => setUploadProgress(snap),
      });
      uploadAbortRef.current = handle;
      await handle.promise;
      uploadAbortRef.current = null;

      setUploadPhase('submitting');
      const digest = await computeSha256Hex(schemaFile);
      const registered = await apiRequest<ApiScanSchemaRecord>('/api/v1/external-scans/schemas', {
        method: 'POST',
        body: {
          asset_id: effectiveAsset.id,
          schema_type: schemaType,
          object_key: presigned.object_key,
          file_size_bytes: schemaFile.size,
          sha256_digest: digest,
        },
      });
      setUploadedSchema(registered);
      setUploadPhase('completed');
      pushToast({
        variant: 'success',
        title: 'API schema stored in Cloudflare R2',
        message: `${schemaType.toUpperCase()} schema ready for DAST scan.`,
      });
    } catch (err) {
      uploadAbortRef.current = null;
      const msg = err instanceof Error ? err.message : 'Schema upload failed';
      if (msg.toLowerCase().includes('canceled')) {
        setUploadPhase('aborted');
      } else {
        setUploadPhase('failed');
        setUploadError(msg);
      }
      pushToast({ variant: 'error', title: 'Schema upload interrupted', message: msg });
    }
  }

  const canVerify = hasPermission('asset.verify');
  const canWrite = hasPermission('asset.write');
  const endpointOrigin = effectiveAsset?.asset_type === 'api_endpoint' && httpsOrigin(effectiveAsset.identifier);
  const isVerifiedThroughAgent = Boolean(endpointOrigin && externalAssets.some((asset) =>
    asset.asset_type === 'domain' && asset.verification_status === 'verified' && asset.verified_via_agent &&
    httpsOrigin(asset.identifier) === endpointOrigin,
  ));
  const isVerified = effectiveAsset?.verification_status === 'verified' || isVerifiedThroughAgent;
  const scans = scansQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-ink">
            Pemindaian web, jaringan, dan API
          </h1>
          <p className="text-xs text-muted">
            Verifikasi kepemilikan aset melalui DNS atau HTTP, lalu pantau antrean pemindaian.
          </p>
        </div>
        <span className="rounded border border-signal/40 bg-signal/10 px-2.5 py-1 font-mono text-xs font-semibold text-signal">
          Concurrency = 1
        </span>
      </div>

      {/* Register & Select Target */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-line pb-3">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Globe className="h-4 w-4 text-signal" />
              1. Target Ownership Verification
            </h2>
            {effectiveAsset && (
              <StatusBadge status={isVerified ? 'verified' : 'pending_verification'} />
            )}
          </div>

          {assetsQuery.isLoading ? (
            <TableRowsSkeleton rows={2} columns={2} />
          ) : assetsQuery.isError ? (
            <QueryErrorState
              title="Unable to load external assets"
              error={assetsQuery.error}
              onRetry={() => void assetsQuery.refetch()}
            />
          ) : externalAssets.length > 0 ? (
            <div className="space-y-3 text-xs">
              <div>
                <label htmlFor="ext-asset-select" className="block font-medium text-ink">
                  Monitored Domain / API Endpoint
                </label>
                <select
                  id="ext-asset-select"
                  value={effectiveAsset?.id ?? ''}
                  onChange={(e) => {
                    setSelectedAssetId(e.target.value);
                    setActiveChallenge(null);
                  }}
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-xs text-ink"
                >
                  {externalAssets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.identifier}) — {a.verification_status}
                    </option>
                  ))}
                </select>
              </div>

              {!isVerified && canVerify && effectiveAsset && (
                <div className="space-y-3 rounded border border-amber-500/35 bg-amber-500/10 p-3">
                  <div className="flex items-start gap-2 text-amber-200">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    <p className="text-[11px]">
                      External scanning is blocked until ownership is proven via DNS TXT, HTTP
                      well-known probe, or an enrolled active Linux agent.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Verification method"
                      value={verifyMethod}
                      onChange={(e) => setVerifyMethod(e.target.value as VerificationMethod)}
                      className="rounded border border-line bg-surface px-2.5 py-1.5 text-xs text-ink"
                    >
                      <option value="dns_txt">DNS TXT (_kawalops-verify)</option>
                      <option value="http_file">HTTP File Probe</option>
                      <option value="agent_host">Active Server Agent</option>
                    </select>
                    <button
                      type="button"
                      disabled={challengeMutation.isPending}
                      onClick={() => challengeMutation.mutate()}
                      className="rounded bg-signal px-3 py-1.5 font-semibold text-slate-950 hover:opacity-90 disabled:opacity-50"
                    >
                      Issue Verification Challenge
                    </button>
                  </div>

                  {activeChallenge && (
                    <div className="space-y-2 rounded border border-line bg-surface p-3 font-mono text-[11px] text-ink">
                      {activeChallenge.txt_record_name && (
                        <div>TXT Record: {activeChallenge.txt_record_name}</div>
                      )}
                      {activeChallenge.http_well_known_path && (
                        <div>HTTP Path: {activeChallenge.http_well_known_path}</div>
                      )}
                      <div className="break-all text-signal">
                        Token: {activeChallenge.expected_token}
                      </div>
                      <button
                        type="button"
                        onClick={() => setConfirmVerifyOpen(true)}
                        className="mt-1 inline-flex items-center gap-1.5 rounded bg-emerald-500 px-3 py-1.5 font-sans text-xs font-semibold text-slate-950 hover:opacity-90"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Verify Ownership Now
                      </button>
                    </div>
                  )}
                </div>
              )}

              {isVerified && (
                <div className="flex items-center gap-2 rounded border border-emerald-500/35 bg-emerald-500/10 p-2.5 text-[11px] text-emerald-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  Target ownership verified. Eligible for on-demand External &amp; API DAST scans.
                </div>
              )}
            </div>
          ) : (
            <ActionableEmptyState
              title="No Domain or API targets yet"
              description="Register a domain or API endpoint below to start DNS/HTTP ownership verification."
            />
          )}

          {canWrite && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                createAssetMutation.mutate();
              }}
              className="border-t border-line pt-4 space-y-2.5 text-xs"
            >
              <p className="font-semibold text-ink">Register New External Target</p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <select
                  aria-label="New asset type"
                  value={newAssetType}
                  onChange={(e) => setNewAssetType(e.target.value as 'domain' | 'api_endpoint')}
                  className="rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                >
                  <option value="domain">Domain / Web</option>
                  <option value="api_endpoint">API Endpoint</option>
                </select>
                <select
                  aria-label="New asset environment"
                  value={newEnv}
                  onChange={(e) => setNewEnv(e.target.value as AssetEnvironment)}
                  className="rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                >
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="QA">QA</option>
                </select>
                <input
                  type="text"
                  required
                  placeholder="Label (e.g. Prod API)"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  className="rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                />
                <input
                  type="text"
                  required
                  placeholder="https://api.example.com"
                  value={newIdentifier}
                  onChange={(e) => setNewIdentifier(e.target.value)}
                  className="rounded border border-line bg-elevated px-2.5 py-1.5 font-mono text-ink"
                />
              </div>
              <button
                type="submit"
                disabled={createAssetMutation.isPending}
                className="inline-flex items-center gap-1.5 rounded border border-line bg-elevated px-3 py-1.5 font-semibold text-ink hover:border-signal disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                Register Target
              </button>
            </form>
          )}
        </section>

        {/* Direct-to-R2 Schema Upload + Trigger Scan */}
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4">
          <div className="border-b border-line pb-3">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Upload className="h-4 w-4 text-signal" />
              2. API Schema Direct-to-R2 &amp; Scan Trigger
            </h2>
          </div>

          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label htmlFor="schema-type-select" className="block font-medium text-ink">
                  Schema Format (Optional)
                </label>
                <select
                  id="schema-type-select"
                  value={schemaType}
                  onChange={(e) => setSchemaType(e.target.value as 'openapi' | 'postman')}
                  className="mt-1 w-full rounded border border-line bg-elevated px-2.5 py-1.5 text-ink"
                >
                  <option value="openapi">OpenAPI 3.x (JSON/YAML)</option>
                  <option value="postman">Postman Collection v2.1</option>
                </select>
              </div>
              <div>
                <label htmlFor="schema-file-input" className="block font-medium text-ink">
                  Schema File (Max 5 MiB Direct to R2)
                </label>
                <input
                  id="schema-file-input"
                  type="file"
                  accept=".json,.yaml,.yml"
                  onChange={(e) => {
                    setSchemaFile(e.target.files?.[0] ?? null);
                    setUploadPhase('idle');
                  }}
                  className="mt-1 block w-full text-[11px] text-muted file:mr-2 file:rounded file:border file:border-line file:bg-elevated file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-ink"
                />
              </div>
            </div>

            {canWrite && (
              <button
                type="button"
                disabled={
                  !effectiveAsset ||
                  !schemaFile ||
                  uploadPhase === 'presigning' ||
                  uploadPhase === 'uploading' ||
                  uploadPhase === 'submitting'
                }
                onClick={() => void handleSchemaUpload()}
                className="inline-flex items-center gap-1.5 rounded border border-signal/40 bg-signal/15 px-3 py-1.5 font-semibold text-signal hover:bg-signal/25 disabled:opacity-45"
              >
                <Upload className="h-3.5 w-3.5" />
                Upload Schema Directly to R2
              </button>
            )}

            {schemaFile && (
              <DeterminateUploadBar
                fileName={schemaFile.name}
                fileSizeBytes={schemaFile.size}
                phase={uploadPhase}
                progress={uploadProgress}
                errorMessage={uploadError}
                onCancel={() => uploadAbortRef.current?.abort()}
              />
            )}

            <div className="border-t border-line pt-4 space-y-3">
              <div>
                <label htmlFor="ext-scan-scope" className="block font-medium text-ink">
                  Scan Scope
                </label>
                <select
                  id="ext-scan-scope"
                  value={scanScope}
                  onChange={(e) =>
                    setScanScope(e.target.value as 'full' | 'network_tls_http' | 'api_dast')
                  }
                  className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2 text-ink"
                >
                  <option value="full">Full (DNS + TLS + HTTP + API DAST)</option>
                  <option value="network_tls_http">Network, TLS &amp; HTTP Security Headers</option>
                  <option value="api_dast">API DAST Only (requires uploaded schema)</option>
                </select>
              </div>

              {canWrite && (
                <button
                  type="button"
                  disabled={
                    !effectiveAsset ||
                    !isVerified ||
                    (scanScope === 'api_dast' && !uploadedSchema)
                  }
                  onClick={() => setConfirmScanOpen(true)}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-signal px-4 py-2.5 text-xs font-semibold text-slate-950 hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Play className="h-3.5 w-3.5" />
                  Launch External &amp; API Scan
                </button>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Scan Runs & Multi-Stage Queue Stepper */}
      <SectionErrorBoundary sectionName="External Scan Queue">
        <section className="rounded-lg border border-line bg-surface p-5 space-y-4">
          <h2 className="text-sm font-semibold text-ink">
            External Scan Queue &amp; Correlation Runs
          </h2>
          {scansQuery.isLoading ? (
            <TableRowsSkeleton rows={3} columns={4} />
          ) : scansQuery.isError ? (
            <QueryErrorState
              title="Unable to load external scan runs"
              error={scansQuery.error}
              onRetry={() => void scansQuery.refetch()}
            />
          ) : scans.length === 0 ? (
            <ActionableEmptyState
              title="No external scans launched yet"
              description="Verify target ownership above and launch a non-destructive external or API scan."
            />
          ) : (
            <div className="space-y-4">
              {scans.map((run) => (
                <div key={run.id} className="space-y-3 rounded-lg border border-line bg-canvas p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-ink">{run.scan_scope}</span>
                      <StatusBadge status={run.status} />
                      <span className="font-mono text-[11px] text-muted">
                        Findings +{run.findings_created} created / {run.findings_updated} updated
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-muted">
                      {new Date(run.created_at).toLocaleString()}
                    </span>
                  </div>
                  <MultiStageQueueStepper
                    status={run.status}
                    stage={run.stage}
                    tierPriority={run.tier_priority}
                    lastError={run.last_error}
                  />
                </div>
              ))}
            </div>
          )}
        </section>
      </SectionErrorBoundary>

      <ConfirmActionDialog
        open={confirmVerifyOpen}
        title="Verify Domain / API Ownership"
        description="Backend Rust will probe your configured DNS TXT record, HTTP file token, or active agent cleanly before unlocking scans."
        confirmLabel="Confirm Ownership Probe"
        danger={false}
        isPending={confirmVerifyMutation.isPending}
        onCancel={() => !confirmVerifyMutation.isPending && setConfirmVerifyOpen(false)}
        onConfirm={() => confirmVerifyMutation.mutate()}
      />

      <ConfirmActionDialog
        open={confirmScanOpen}
        title="Confirm External Security Scan"
        description={`Launch non-destructive SSRF-guarded ${scanScope} assessment for ${effectiveAsset?.identifier ?? 'target'} on the serial Concurrency = 1 VPS queue.`}
        confirmLabel="Start External Scan"
        danger={false}
        isPending={triggerScanMutation.isPending}
        onCancel={() => !triggerScanMutation.isPending && setConfirmScanOpen(false)}
        onConfirm={() => triggerScanMutation.mutate()}
      />
    </div>
  );
}
