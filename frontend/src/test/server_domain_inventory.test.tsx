import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, expect, it, vi } from 'vitest';
import { ServerDomainInventory } from '../components/ServerDomainInventory';
import { apiRequest } from '../lib/api';

vi.mock('../lib/api', () => ({ apiRequest: vi.fn() }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

it('imports detected domains together and waits for the agent HTTPS result', async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const domains = ['akarvana.com', 'dev.kreavana.com'];
  const path = '/api/v1/assets/server/domains';
  let submitted = false;
  vi.mocked(apiRequest).mockImplementation(async (url, options) => {
    if (url === path && options?.method === 'POST') return { created: 1, existing: 1 };
    if (url === path + '/verify') {
      submitted = true;
      return { results: domains.map((hostname) => ({ hostname, status: 'pending' })) };
    }
    return {
      hosts: domains.map((hostname) => ({ hostname, server: 'nginx', port: 443, tls: true, fingerprint: 'fixture' })),
      state: 'reported',
      observed_at: null,
      proof_ready: true,
      proofs: submitted ? { 'akarvana.com': 'verified', 'dev.kreavana.com': 'https_unconfirmed' } : {},
    };
  });
  render(<QueryClientProvider client={client}><ServerDomainInventory id="server" canImport canVerify /></QueryClientProvider>);
  fireEvent.click(await screen.findByRole('checkbox', { name: domains[0] }));
  fireEvent.click(screen.getByRole('checkbox', { name: domains[1] }));
  fireEvent.click(screen.getByRole('button', { name: 'Impor dan verifikasi via agent' }));
  await waitFor(() => expect(apiRequest).toHaveBeenCalledWith(path + '/verify', { method: 'POST', body: { hostnames: domains } }));
  expect(apiRequest).toHaveBeenCalledWith(path, { method: 'POST', body: { hostnames: domains } });
  expect(await screen.findByText('Terverifikasi via agent')).toBeVisible();
  expect(screen.getByText('Bukti HTTPS gagal. Periksa origin atau aturan CDN.')).toBeVisible();
});
