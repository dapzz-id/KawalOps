import type { ApiEnvelope } from '../types/api';

const TOKEN_STORAGE_KEY = 'kawalops_web_token';
const THEME_STORAGE_KEY = 'kawalops_web_theme';
const MUTE_STORAGE_KEY = 'kawalops_muted_alerts';

export const DEFAULT_PRODUCTION_API_BASE_URL = 'https://api.kwo.neuracakrawira.asia';

export function getApiBaseUrl(): string {
  const configured = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim();
  if (configured) {
    return configured.replace(/\/+$/, '');
  }
  if (import.meta.env.MODE === 'production' || import.meta.env.PROD) {
    return DEFAULT_PRODUCTION_API_BASE_URL;
  }
  return '';
}

export function buildApiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  const base = getApiBaseUrl();
  if (!base) return path;
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${base}${normalizedPath}`;
}

export class ApiClientError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts
  }
}

export function isJwtExpired(token: string, clockSkewSeconds = 0): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
    const payload = JSON.parse(atob(padded)) as { exp?: unknown };
    return typeof payload.exp === 'number' && payload.exp <= Date.now() / 1000 + clockSkewSeconds;
  } catch {
    return false;
  }
}

type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function subscribeUnauthorizedSession(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

function notifyUnauthorizedSession(): void {
  for (const listener of unauthorizedListeners) {
    listener();
  }
}

export type ThemeMode = 'dark' | 'light';

export function getStoredTheme(): ThemeMode {
  try {
    const val = window.localStorage.getItem(THEME_STORAGE_KEY);
    return val === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export function applyTheme(theme: ThemeMode): void {
  document.documentElement.setAttribute('data-theme', theme);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore
  }
}

export function getStoredMutedAlerts(): string[] {
  try {
    const raw = window.localStorage.getItem(MUTE_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function setStoredMutedAlerts(keys: string[]): void {
  try {
    window.localStorage.setItem(MUTE_STORAGE_KEY, JSON.stringify(keys));
  } catch {
    // Ignore
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    token?: string | null;
    headers?: Record<string, string>;
    signal?: AbortSignal;
  } = {},
): Promise<T> {
  const usedStoredSession = options.token === undefined;
  const token = usedStoredSession ? getStoredToken() : options.token;
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    'X-KawalOps-Client': 'web',
    ...options.headers,
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const response = await fetch(buildApiUrl(path), {
    method,
    headers,
    signal: options.signal,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const json = (await response.json().catch(() => null)) as ApiEnvelope<T> | null;

  if (!response.ok || !json || !json.success) {
    if (response.status === 401 && usedStoredSession && token) {
      const cleanPath = path.split('?')[0];
      const normalizedPath = cleanPath.startsWith('/') ? cleanPath : `/${cleanPath}`;
      // `POST /api/v1/remediations` returns HTTP 401 when the entered 6-digit MFA code is wrong.
      const isMfaChallengeOnly = method === 'POST' && normalizedPath === '/api/v1/remediations';
      if (!isMfaChallengeOnly || isJwtExpired(token)) {
        notifyUnauthorizedSession();
      }
    }
    const code = json?.error?.code ?? `http_${response.status}`;
    const message = json?.error?.message ?? `Request failed (${response.status})`;
    throw new ApiClientError(response.status, code, message);
  }

  return json.data as T;
}

export function formatIdr(amount: number): string {
  return `Rp ${new Intl.NumberFormat('id-ID').format(amount)}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function computeSha256Hex(file: Blob): Promise<string> {
  const buf = await file.arrayBuffer();
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuf = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  throw new Error('WebCrypto SHA-256 unavailable in browser environment');
}

export interface UploadProgressSnapshot {
  loadedBytes: number;
  totalBytes: number;
  percent: number;
}

export interface DirectR2UploadHandle {
  promise: Promise<void>;
  abort: () => void;
}

/**
 * Uploads directly to Cloudflare R2 via XMLHttpRequest PUT Presigned URL
 * so zero large binary payloads pass through Backend Rust RAM, while providing
 * smooth 0-100% determinate progress events and cancellation support.
 */
export function startDirectR2Upload(options: {
  url: string;
  file: Blob;
  requiredHeaders?: [string, string][];
  onProgress?: (progress: UploadProgressSnapshot) => void;
}): DirectR2UploadHandle {
  const xhr = new XMLHttpRequest();

  const promise = new Promise<void>((resolve, reject) => {
    xhr.open('PUT', options.url, true);

    for (const [key, value] of options.requiredHeaders ?? []) {
      const lower = key.toLowerCase();
      // Browser prohibits manual Content-Length / Host headers on XHR
      if (lower === 'content-length' || lower === 'host') continue;
      xhr.setRequestHeader(key, value);
    }

    xhr.upload.onprogress = (evt) => {
      const total = evt.lengthComputable && evt.total > 0 ? evt.total : options.file.size;
      const loaded = Math.min(evt.loaded, total || evt.loaded);
      const percent = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 0;
      options.onProgress?.({ loadedBytes: loaded, totalBytes: total, percent });
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        options.onProgress?.({
          loadedBytes: options.file.size,
          totalBytes: options.file.size,
          percent: 100,
        });
        resolve();
      } else {
        reject(new Error(`Cloudflare R2 upload rejected with HTTP ${xhr.status}`));
      }
    };

    xhr.onerror = () => {
      reject(new Error('Network or CORS failure while uploading directly to Cloudflare R2'));
    };

    xhr.onabort = () => {
      reject(new Error('Upload canceled by operator'));
    };

    xhr.send(options.file);
  });

  return {
    promise,
    abort: () => xhr.abort(),
  };
}
