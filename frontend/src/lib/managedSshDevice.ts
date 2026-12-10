const version = 'kawalops-managed-ssh-v1';
const encoder = new TextEncoder();
const algorithm = { name: 'Ed25519' };
const iterations = 600_000;

function encode(bytes: ArrayBuffer | Uint8Array): string {
  const buffer = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return btoa(String.fromCharCode(...buffer)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode(value: string, length: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || !/^[\w-]+$/.test(value)) throw new Error('Format berkas key SSH tidak valid.');
  const result = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0));
  if (result.length !== length || encode(result) !== value) throw new Error('Format berkas key SSH tidak valid.');
  return result;
}

function associatedData(deviceId: string, publicKey: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(`${version}|${deviceId}|${publicKey}`);
}

async function encryptionKey(passphrase: string, salt: BufferSource, usage: KeyUsage): Promise<CryptoKey> {
  if (passphrase.length < 12 || passphrase.length > 256) throw new Error('Gunakan passphrase SSH sepanjang 12 sampai 256 karakter.');
  const bytes = encoder.encode(passphrase);
  try {
    const material = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material,
      { name: 'AES-GCM', length: 256 }, false, [usage]);
  } finally {
    bytes.fill(0);
  }
}

export async function createManagedSshBundle(passphrase: string): Promise<string> {
  const pair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']) as CryptoKeyPair;
  const publicKey = encode(await crypto.subtle.exportKey('raw', pair.publicKey));
  const deviceId = crypto.randomUUID();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await encryptionKey(passphrase, salt, 'encrypt');
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  try {
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: associatedData(deviceId, publicKey) }, key, pkcs8);
    return JSON.stringify({ version, deviceId, publicKey, salt: encode(salt), iv: encode(iv), ciphertext: encode(ciphertext) });
  } finally {
    pkcs8.fill(0);
  }
}

export type ManagedSshChallenge = { id: string; message: string };

export async function unlockManagedSshBundle(contents: string, passphrase: string) {
  if (contents.length > 4096) throw new Error('Ukuran berkas key SSH tidak valid.');
  const bundle = JSON.parse(contents);
  if (bundle?.version !== version || typeof bundle.deviceId !== 'string'
    || !/^[a-f\d]{8}-[a-f\d]{4}-4[a-f\d]{3}-[89ab][a-f\d]{3}-[a-f\d]{12}$/i.test(bundle.deviceId)) {
    throw new Error('Format berkas key SSH tidak valid.');
  }
  const publicKey = await crypto.subtle.importKey('raw', decode(bundle.publicKey, 32), algorithm, false, ['verify']);
  const salt = decode(bundle.salt, 16);
  const iv = decode(bundle.iv, 12);
  const encrypted = decode(bundle.ciphertext, 64);
  const key = await encryptionKey(passphrase, salt, 'decrypt');
  let pkcs8: Uint8Array<ArrayBuffer>;
  try {
    pkcs8 = new Uint8Array(await crypto.subtle.decrypt({
      name: 'AES-GCM', iv, additionalData: associatedData(bundle.deviceId, bundle.publicKey),
    }, key, encrypted));
  } catch {
    throw new Error('Private key SSH gagal dibuka. Periksa passphrase dan berkas key.');
  }
  return { pkcs8, publicKey, deviceId: bundle.deviceId as string, encodedPublicKey: bundle.publicKey as string };
}

export async function proveManagedSshBundle(contents: string, passphrase: string, challenge: ManagedSshChallenge) {
  const { pkcs8, publicKey, deviceId, encodedPublicKey } = await unlockManagedSshBundle(contents, passphrase);
  try {
    const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, algorithm, false, ['sign']);
    const message = encoder.encode(challenge.message + deviceId);
    const signature = await crypto.subtle.sign(algorithm, privateKey, message);
    if (!await crypto.subtle.verify(algorithm, publicKey, signature, message)) throw new Error('Pasangan key SSH tidak cocok.');
    return { challenge_id: challenge.id, device_id: deviceId, public_key: encodedPublicKey, signature: encode(signature) };
  } finally {
    pkcs8.fill(0);
  }
}
