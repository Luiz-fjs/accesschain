import { describe, it, expect } from 'vitest';
import {
  generateDIDKey,
  publicKeyToDID,
  didToPublicKey,
  keyPairFromPrivateKey,
} from './did.js';

describe('did.ts', () => {
  it('generateDIDKey() deve gerar par de chaves e DID:key válido', async () => {
    const keyPair = await generateDIDKey();

    expect(keyPair.did).toMatch(/^did:key:z[1-9A-HJ-NP-Za-km-z]+$/);
    expect(keyPair.publicKey).toHaveLength(32);
    expect(keyPair.privateKey).toHaveLength(32);
  });

  it('publicKeyToDID() e didToPublicKey() devem ser inversos', async () => {
    const { publicKey } = await generateDIDKey();
    const did = publicKeyToDID(publicKey);
    const recovered = didToPublicKey(did);

    expect(Buffer.from(recovered)).toEqual(Buffer.from(publicKey));
  });

  it('keyPairFromPrivateKey() deve reconstruir o mesmo DID', async () => {
    const original = await generateDIDKey();
    const recovered = await keyPairFromPrivateKey(original.privateKey);

    expect(recovered.did).toBe(original.did);
    expect(Buffer.from(recovered.publicKey)).toEqual(Buffer.from(original.publicKey));
  });

  it('didToPublicKey() deve rejeitar DID com método inválido', () => {
    expect(() => didToPublicKey('did:web:example.com' as `did:key:${string}`)).toThrow(
      'DID inválido',
    );
  });
});
