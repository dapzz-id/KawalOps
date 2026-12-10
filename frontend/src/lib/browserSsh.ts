import { apiRequest, buildApiUrl } from './api';
import type { AgentEnrollmentResponse } from '../types/api';
import { createManagedSshBundle, proveManagedSshBundle, type ManagedSshChallenge } from './managedSshDevice';

type LocalDevice = { id: string; bundle: string };

function openDeviceStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('kawalops-browser-ssh', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('devices');
    request.onerror = () => reject(new Error('Penyimpanan perangkat browser tidak bisa dibuka.'));
    request.onsuccess = () => resolve(request.result);
  });
}

async function deviceTransaction<T>(
  operation: (store: IDBObjectStore) => IDBRequest<T>,
  mode: IDBTransactionMode,
): Promise<T> {
  const db = await openDeviceStore();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction('devices', mode);
      const request = operation(tx.objectStore('devices'));
      tx.oncomplete = () => resolve(request.result);
      tx.onabort = () => reject(new Error('Penyimpanan perangkat browser gagal.'));
      tx.onerror = () => reject(new Error('Penyimpanan perangkat browser gagal.'));
    });
  } finally {
    db.close();
  }
}

export async function readBrowserSshDevice(asset: string, authorizedIds: string[]): Promise<LocalDevice | undefined> {
  const current = await deviceTransaction<LocalDevice | undefined>(store => store.get(asset), 'readonly');
  if (current && authorizedIds.includes(current.id)) return current;
  for (const id of authorizedIds) {
    const candidateKey = `candidate:${asset}:${id}`;
    const candidate = await deviceTransaction<LocalDevice | undefined>(store => store.get(candidateKey), 'readonly');
    if (candidate?.id !== id) continue;
    await deviceTransaction(store => {
      store.put(candidate, asset);
      return store.delete(candidateKey);
    }, 'readwrite');
    return candidate;
  }
  return undefined;
}

async function stageBrowserSshDevice(asset: string, passphrase: string) {
  const bundle = await createManagedSshBundle(passphrase);
  const challenge = await apiRequest<ManagedSshChallenge>(`/api/v1/assets/${asset}/agent/ssh-device-challenge`, { method: 'POST' });
  const proof = await proveManagedSshBundle(bundle, passphrase, challenge);
  const record = { id: proof.device_id, bundle };
  // Keep the existing working key until the backend authorizes the new one.
  await deviceTransaction(store => store.put(record, `candidate:${asset}:${record.id}`), 'readwrite');
  return { proof, record };
}

export async function enrollBrowserSshDevice(asset: string, passphrase: string, mfa: string) {
  const { proof, record } = await stageBrowserSshDevice(asset, passphrase);
  const response = await apiRequest<AgentEnrollmentResponse>(
    `/api/v1/assets/${asset}/agent/enrollment-token`,
    { method: 'POST', body: { mfa_code: mfa, managed_ssh: proof } },
  );
  if (response.managed_ssh_device_id !== record.id) throw new Error('Perangkat tidak cocok dengan pendaftaran.');
  return response;
}

export async function registerBrowserSshDevice(asset: string, passphrase: string, mfa: string): Promise<LocalDevice> {
  const { proof, record } = await stageBrowserSshDevice(asset, passphrase);
  const response = await apiRequest<{ device_id: string }>(`/api/v1/assets/${asset}/ssh/devices`, {
    method: 'POST', body: { mfa_code: mfa, managed_ssh: proof },
  });
  if (response.device_id !== record.id) throw new Error('Perangkat tidak cocok dengan pendaftaran.');
  return readBrowserSshDevice(asset, [record.id]).then(device => device ?? record);
}

type Connection =
  | { state: 'pending' }
  | {
      state: 'ready';
      profile: { host: string; username: string; host_key_fingerprint: string; device_id: string };
      ticket: { certificate: string; device_id: string };
    };

export async function prepareBrowserSsh(asset: string, device: string, signal: AbortSignal) {
  const path = `/api/v1/assets/${asset}/ssh/connections`;
  const request = await apiRequest<{ id: string; expires_at: number }>(path, {
    method: 'POST', body: { device_id: device, browser: true }, signal,
  });
  const deadline = Math.min(request.expires_at * 1000, Date.now() + 120_000);
  while (Date.now() < deadline && !signal.aborted) {
    const result = await apiRequest<Connection>(`${path}/${request.id}`, { signal });
    if (result.state === 'ready') {
      if (result.profile.device_id !== device || result.ticket.device_id !== device) {
        throw new Error('Sertifikat SSH tidak cocok dengan perangkat.');
      }
      const relay = new URL(buildApiUrl(`/api/v1/assets/${asset}/ssh/browser`), window.location.origin);
      relay.protocol = relay.protocol === 'https:' ? 'wss:' : 'ws:';
      return {
        url: relay.href, connectionId: request.id, certificate: result.ticket.certificate,
        username: result.profile.username, host: result.profile.host, hostKeyFingerprint: result.profile.host_key_fingerprint,
      };
    }
    await new Promise(resolve => setTimeout(resolve, 1500));
  }
  throw new Error('Sertifikat SSH belum tersedia. Periksa status agent dan coba lagi.');
}
