import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { X } from 'lucide-react';
import '@xterm/xterm/css/xterm.css';
import { getStoredToken, subscribeUnauthorizedSession } from '../lib/api';
import { prepareBrowserSsh, readBrowserSshDevice, registerBrowserSshDevice } from '../lib/browserSsh';

const errors: Record<string, string> = {
  passphrase: 'Passphrase tidak cocok dengan key perangkat browser.',
  client: 'Klien SSH browser tidak dapat dimuat.',
  authorization: 'Izin koneksi berakhir atau tujuan SSH berubah. Siapkan koneksi baru.',
  revoked: 'Sesi ditutup karena izin akses berubah atau akun keluar.',
  capacity: 'Batas koneksi tercapai. Tutup sesi SSH yang lain lalu coba lagi.',
  timeout: 'Sesi SSH mencapai batas waktu.',
  rate: 'Sesi SSH mencapai batas lalu lintas.',
  unreachable: 'Endpoint OpenSSH belum bisa dijangkau.',
  'host-key': 'Fingerprint host berbeda dari profil yang disetujui.',
  closed: 'Terminal SSH ditutup oleh host.',
  disconnected: 'Koneksi SSH terputus.',
};

type WorkerEvent = { type: 'unlocked' | 'ready' } |
  { type: 'output'; chunk: Uint8Array } | { type: 'error'; code: string };

type Device = NonNullable<Awaited<ReturnType<typeof readBrowserSshDevice>>>;

export default function BrowserSshDialog({ assetId, deviceIds, onRegistered, onClose, registerNew = false }: {
  assetId: string; deviceIds: string[]; onRegistered: () => void; onClose: () => void; registerNew?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const host = useRef<HTMLDivElement>(null);
  const terminal = useRef<Terminal | undefined>();
  const worker = useRef<Worker | undefined>();
  const request = useRef<AbortController | undefined>();
  const initialIds = useRef(deviceIds);
  const mounted = useRef(false);
  const [device, setDevice] = useState<Device>();
  const [stage, setStage] = useState<'loading' | 'form' | 'connecting' | 'connected'>('loading');
  const [message, setMessage] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [mfa, setMfa] = useState('');
  const [registering, setRegistering] = useState(false);

  function stop() {
    request.current?.abort();
    worker.current?.terminate();
    worker.current = undefined;
  }

  useEffect(() => {
    mounted.current = true;
    const dialogElement = dialog.current;
    dialogElement?.showModal();
    const fit = new FitAddon();
    const emulator = new Terminal({
      theme: { background: '#101418', foreground: '#e7edf3', cursor: '#e7edf3' },
      allowProposedApi: false,
      cursorBlink: false,
      scrollback: 1500,
    });
    emulator.loadAddon(fit);
    for (const identifier of [8, 52]) emulator.parser.registerOscHandler(identifier, () => true);
    emulator.open(host.current!);
    terminal.current = emulator;
    const input = emulator.onData(text => {
      const chunk = new TextEncoder().encode(text);
      worker.current?.postMessage({ type: 'input', chunk }, [chunk.buffer]);
    });
    const sizes = emulator.onResize(({ rows, cols }) => worker.current?.postMessage({ type: 'resize', rows, cols }));
    const resize = new ResizeObserver(() => {
      if (host.current?.offsetWidth) fit.fit();
    });
    resize.observe(host.current!);
    const unauthorized = subscribeUnauthorizedSession(() => {
      stop();
      setStage('form');
      setMessage(errors.revoked);
    });
    void (registerNew ? Promise.resolve(undefined) : readBrowserSshDevice(assetId, initialIds.current)).then((record) => {
      if (mounted.current && record && initialIds.current.includes(record.id)) setDevice(record);
    }).catch(error => mounted.current && setMessage(error.message)).finally(() => {
      if (mounted.current) setStage('form');
    });
    return () => {
      mounted.current = false;
      stop();
      unauthorized();
      dialogElement?.close();
      input.dispose();
      sizes.dispose();
      resize.disconnect();
      emulator.dispose();
      terminal.current = undefined;
    };
  }, [assetId, registerNew]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage('');
    if (!device) {
      setRegistering(true);
      try {
        const record = await registerBrowserSshDevice(assetId, passphrase, mfa);
        if (mounted.current) {
          setDevice(record);
          setMessage('Perangkat browser terdaftar. Masukkan passphrase untuk membuka SSH.');
          onRegistered();
        }
      } catch (error) {
        if (mounted.current) setMessage(error instanceof Error ? error.message : 'Pendaftaran gagal.');
      } finally {
        if (mounted.current) {
          setRegistering(false);
          setPassphrase('');
          setMfa('');
        }
      }
      return;
    }

    const abort = new AbortController();
    request.current = abort;
    const client = new Worker(new URL('../lib/browserSsh.worker.ts', import.meta.url), { type: 'module' });
    worker.current = client;
    terminal.current?.reset();
    setStage('connecting');
    setMessage('Membuka key perangkat…');
    function fail(message: string) {
      if (!abort.signal.aborted && mounted.current) {
        stop();
        setMessage(message);
        setStage('form');
      }
    }
    client.onerror = () => fail(errors.client);
    client.onmessage = async ({ data }: MessageEvent<WorkerEvent>) => {
      if (abort.signal.aborted) return;
      switch (data.type) {
        case 'unlocked':
          try {
            setMessage('Menunggu sertifikat dari agent…');
            const credentials = await prepareBrowserSsh(assetId, device.id, abort.signal);
            const bearer = getStoredToken();
            if (!bearer) throw new Error('Sesi dashboard berakhir.');
            setMessage('Menyambungkan ke OpenSSH…');
            client.postMessage({ type: 'connect', ...credentials, bearer, assetId,
              rows: terminal.current?.rows ?? 24, cols: terminal.current?.cols ?? 80 });
          } catch (error) {
            fail(error instanceof Error ? error.message : errors.authorization);
          }
          break;
        case 'output':
          terminal.current?.write(data.chunk, () => {
            if (!abort.signal.aborted) client.postMessage({ type: 'ack', bytes: data.chunk.byteLength });
          });
          break;
        case 'ready':
          setStage('connected');
          setMessage('');
          terminal.current?.focus();
          break;
        case 'error':
          fail(errors[data.code] ?? 'OpenSSH menolak sesi terminal.');
          break;
      }
    };
    client.postMessage({ type: 'unlock', bundle: device.bundle, passphrase });
    setPassphrase('');
  }

  return (
    <dialog ref={dialog} aria-labelledby="browser-ssh-title"
      className="m-auto w-[min(60rem,calc(100%-2rem))] rounded-lg border border-line bg-surface text-ink backdrop:bg-black/50"
      onCancel={event => { event.preventDefault(); onClose(); }}>
      <header className="flex items-center justify-between border-b border-line px-5 py-4">
        <h2 id="browser-ssh-title" className="font-semibold">Terminal SSH KawalOps</h2>
        <button type="button" onClick={onClose} aria-label="Tutup terminal SSH" className="rounded p-1 text-muted">
          <X size={19} />
        </button>
      </header>
      <div className="space-y-3 p-5">
        {message && <p role="status" className="text-sm text-muted">{message}</p>}
        {stage === 'loading' && <p role="status" className="text-sm">Memeriksa perangkat browser…</p>}
        <div ref={host} className={stage === 'connected' || stage === 'connecting' ? 'h-[min(60vh,36rem)] overflow-hidden rounded bg-[#101418] p-2' : 'hidden'} />
        {stage === 'form' && (
          <form onSubmit={submit} className="max-w-md space-y-3">
            {!device && <p className="text-sm text-muted">Daftarkan browser ini sekali dengan MFA.</p>}
            <label className="block text-sm">
              {device ? 'Passphrase SSH' : 'Passphrase SSH baru'}
              <input type="password" autoFocus autoComplete={device ? 'current-password' : 'new-password'}
                required minLength={12} maxLength={256} className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2"
                value={passphrase} onChange={event => setPassphrase(event.target.value)} />
            </label>
            {!device && <label className="block text-sm">
              Kode MFA baru
              <input type="text" required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}"
                className="mt-1 w-full rounded border border-line bg-elevated px-3 py-2"
                value={mfa} onChange={event => setMfa(event.target.value)} />
            </label>}
            <button type="submit" disabled={registering} className="rounded bg-signal px-3 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50">
              {registering ? 'Mendaftarkan…' : device ? 'Sambungkan SSH' : 'Daftarkan browser'}
            </button>
          </form>
        )}
      </div>
    </dialog>
  );
}
