import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import BrowserSshDialog from '../components/BrowserSshDialog';
import { readBrowserSshDevice, registerBrowserSshDevice } from '../lib/browserSsh';

vi.mock('../lib/browserSsh', () => ({
  readBrowserSshDevice: vi.fn(),
  registerBrowserSshDevice: vi.fn(),
  prepareBrowserSsh: vi.fn(),
}));
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    parser = { registerOscHandler() {} };
    loadAddon() {}
    open() {}
    dispose() {}
    onResize() { return { dispose() {} }; }
    onData() { return { dispose() {} }; }
  },
}));
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class {} }));

describe('Browser SSH terminal', () => {
  beforeEach(() => {
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
    Object.defineProperties(HTMLDialogElement.prototype, {
      showModal: { configurable: true, value() { this.open = true; } },
      close: { configurable: true, value() { this.open = false; } },
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('registers the browser with MFA and opens the passphrase form without a file picker', async () => {
    vi.mocked(readBrowserSshDevice).mockResolvedValue(undefined);
    vi.mocked(registerBrowserSshDevice).mockResolvedValue({ id: 'new-device', bundle: 'encrypted' });
    const onRegistered = vi.fn();
    const { container } = render(<BrowserSshDialog assetId="asset" deviceIds={[]} onRegistered={onRegistered} onClose={vi.fn()} />);
    fireEvent.change(await screen.findByLabelText('Passphrase SSH baru'), { target: { value: 'QA fixture passphrase' } });
    fireEvent.change(screen.getByLabelText('Kode MFA baru'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Daftarkan browser' }));
    await waitFor(() => expect(onRegistered).toHaveBeenCalledOnce());
    expect(registerBrowserSshDevice).toHaveBeenCalledWith('asset', 'QA fixture passphrase', '123456');
    expect(screen.getByLabelText('Passphrase SSH')).toHaveValue('');
    expect(container.querySelector('input[type=file]')).toBeNull();
  });

  it('prompts for re-enrollment when the browser key no longer matches an authorized device', async () => {
    vi.mocked(readBrowserSshDevice).mockResolvedValue({ id: 'revoked-device', bundle: 'encrypted' });
    render(<BrowserSshDialog assetId="asset" deviceIds={['another-device']} onRegistered={vi.fn()} onClose={vi.fn()} />);
    expect(await screen.findByRole('button', { name: 'Daftarkan browser' })).toBeVisible();
  });
});
