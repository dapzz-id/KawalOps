import { unlockManagedSshBundle } from './managedSshDevice';

type Open = {
  type: 'connect';
  url: string;
  bearer: string;
  assetId: string;
  connectionId: string;
  certificate: string;
  host: string;
  hostKeyFingerprint: string;
  username: string;
  rows: number;
  cols: number;
};

type Command = Open
  | { type: 'unlock'; bundle: string; passphrase: string }
  | { type: 'input'; chunk: Uint8Array<ArrayBuffer> }
  | { type: 'resize'; rows: number; cols: number }
  | { type: 'ack'; bytes: number }
  | { type: 'close' };

type Controller = {
  receive(chunk: Uint8Array): void;
  input(chunk: Uint8Array): void;
  resize(rows: number, cols: number): void;
  close(): void;
};

type GoRuntime = { importObject: WebAssembly.Imports; run(instance: WebAssembly.Instance): Promise<void> };
type WorkerGlobals = typeof globalThis & {
  Go: new () => GoRuntime;
  kawalopsSshStart: (options: object) => Controller;
};

const worker = globalThis as WorkerGlobals;
const frameLimit = 32 * 1024;
const encoder = new TextEncoder();
let keyBytes: Uint8Array<ArrayBuffer> | undefined;
let socket: WebSocket | undefined;
let controller: Controller | undefined;
let ended = false;
let pendingOutput = 0;

function close(code?: string) {
  if (ended) return;
  ended = true;
  keyBytes?.fill(0);
  controller?.close();
  socket?.close();
  if (code) self.postMessage({ type: 'error', code });
  self.close();
}

async function initializeClient() {
  const runtimePath = new URL('/browser-ssh/wasm_exec.js', self.location.origin).href;
  await import(/* @vite-ignore */ runtimePath);
  const go = new worker.Go();
  const wasm = await fetch('/browser-ssh/client.wasm');
  if (!wasm.ok) throw new Error('client');
  const { instance } = await WebAssembly.instantiateStreaming(wasm, go.importObject);
  void go.run(instance).catch(() => close('client'));
}

async function connect(command: Open) {
  if (!keyBytes || socket) throw new Error('key');
  const host = new URL(command.url);
  if (host.protocol !== 'wss:' &&
    !(host.protocol === 'ws:' && ['127.0.0.1', 'localhost'].includes(host.hostname))) {
    throw new Error('url');
  }
  const privateKey = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'Ed25519' }, false, ['sign']);
  const proof = encoder.encode(['kawalops-browser-ssh-v1', command.assetId, command.connectionId].join('|'));
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, proof));
  const signatureB64 = btoa(String.fromCharCode(...signature)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  const current = new WebSocket(command.url);
  socket = current;
  current.binaryType = 'arraybuffer';
  current.onopen = () => {
    current.send(JSON.stringify({
      bearer: command.bearer, connection_id: command.connectionId, signature: signatureB64,
    }));
    command.bearer = '';
  };
  const handshakeTimer = setTimeout(() => close('timeout'), 15000);
  current.onmessage = (event) => {
    if (typeof event.data === 'string') {
      const code = (JSON.parse(event.data) as { status?: string }).status;
      if (code !== 'ready' || !keyBytes || controller) {
        close(code ?? 'handshake');
        return;
      }
      controller = worker.kawalopsSshStart({
        ...command,
        pkcs8: keyBytes,
        send(chunk: Uint8Array) {
          if (current.readyState !== WebSocket.OPEN || current.bufferedAmount > 256 * 1024) return false;
          current.send(chunk);
          return true;
        },
        events(eventType: string, detail: Uint8Array<ArrayBuffer> | string) {
          if (eventType === 'output' && detail instanceof Uint8Array) {
            pendingOutput += detail.byteLength;
            if (pendingOutput > 256 * 1024) {
              close('rate');
              return;
            }
            self.postMessage({ type: 'output', chunk: detail }, { transfer: [detail.buffer] });
            return;
          }
          if (eventType === 'ready') {
            clearTimeout(handshakeTimer);
            self.postMessage({ type: 'ready' });
            return;
          }
          close(eventType === 'closed' ? 'closed' : typeof detail === 'string' ? detail : 'session');
        },
      });
      keyBytes.fill(0);
      keyBytes = undefined;
      return;
    }
    if (!controller || !(event.data instanceof ArrayBuffer) || event.data.byteLength > frameLimit) {
      close('handshake');
      return;
    }
    controller.receive(new Uint8Array(event.data));
  };
  current.onclose = () => close('disconnected');
  current.onerror = () => close('disconnected');
}

self.onmessage = async ({ data }: MessageEvent<Command>) => {
  try {
    switch (data.type) {
      case 'unlock': {
        const key = await unlockManagedSshBundle(data.bundle, data.passphrase);
        keyBytes?.fill(0);
        keyBytes = key.pkcs8;
        try { await initializeClient(); } catch { close('client'); return; }
        self.postMessage({ type: 'unlocked' });
        break;
      }
      case 'connect':
        await connect(data);
        break;
      case 'input':
        for (let offset = 0; offset < data.chunk.byteLength; offset += frameLimit) {
          controller?.input(data.chunk.subarray(offset, offset + frameLimit));
        }
        break;
      case 'ack':
        pendingOutput = Math.max(0, pendingOutput - data.bytes);
        break;
      case 'resize':
        controller?.resize(data.rows, data.cols);
        break;
      case 'close':
        close();
    }
  } catch {
    close(data.type === 'unlock' ? 'passphrase' : 'client');
  }
};
