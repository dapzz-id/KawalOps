// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { createManagedSshBundle, proveManagedSshBundle } from '../lib/managedSshDevice';

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0));
}

describe('Managed SSH enrollment key', () => {
  it('recovers an encrypted device key, signs the challenge, and rejects the wrong passphrase', async () => {
    const passphrase = 'fixture device passphrase only';
    const challenge = { id: 'fixture-challenge', message: 'kawalops-enrollment-fixture|' };
    const bundle = await createManagedSshBundle(passphrase);
    expect(bundle).not.toContain(passphrase);
    expect(Object.keys(JSON.parse(bundle)).sort()).toEqual(['ciphertext', 'deviceId', 'iv', 'publicKey', 'salt', 'version']);
    const proof = await proveManagedSshBundle(bundle, passphrase, challenge);
    expect(Object.keys(proof).sort()).toEqual(['challenge_id', 'device_id', 'public_key', 'signature']);
    const publicKey = await crypto.subtle.importKey('raw', fromBase64Url(proof.public_key), { name: 'Ed25519' }, false, ['verify']);
    const signature = fromBase64Url(proof.signature);
    expect(await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signature,
      new TextEncoder().encode(challenge.message + proof.device_id))).toBe(true);
    await expect(proveManagedSshBundle(bundle, 'incorrect fixture passphrase', challenge))
      .rejects.toThrow('Private key SSH gagal dibuka');
  });
});
