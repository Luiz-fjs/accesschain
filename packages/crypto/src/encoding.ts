import bs58 from 'bs58';

/** Prefixo multicodec para chave pública Ed25519 (did:key) */
const ED25519_PUB_MULTICODEC = new Uint8Array([0xed, 0x01]);

/** Converte bytes para base64url (sem padding) */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

/** Converte base64url para bytes */
export function base64UrlToBytes(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, 'base64url'));
}

/** Codifica bytes no formato multibase base58btc (prefixo 'z') */
export function encodeMultibaseBase58Btc(bytes: Uint8Array): string {
  return `z${bs58.encode(bytes)}`;
}

/** Decodifica string multibase base58btc */
export function decodeMultibaseBase58Btc(encoded: string): Uint8Array {
  if (!encoded.startsWith('z')) {
    throw new Error('Codificação multibase não suportada — esperado prefixo "z" (base58btc)');
  }
  return new Uint8Array(bs58.decode(encoded.slice(1)));
}

/** Monta o payload multicodec Ed25519 a partir da chave pública */
export function ed25519PublicKeyToMulticodec(publicKey: Uint8Array): Uint8Array {
  const multicodec = new Uint8Array(ED25519_PUB_MULTICODEC.length + publicKey.length);
  multicodec.set(ED25519_PUB_MULTICODEC);
  multicodec.set(publicKey, ED25519_PUB_MULTICODEC.length);
  return multicodec;
}

/** Extrai a chave pública Ed25519 de um payload multicodec */
export function multicodecToEd25519PublicKey(multicodec: Uint8Array): Uint8Array {
  if (
    multicodec.length < ED25519_PUB_MULTICODEC.length + 32 ||
    multicodec[0] !== 0xed ||
    multicodec[1] !== 0x01
  ) {
    throw new Error('Multicodec inválido — esperado ed25519-pub (0xed01)');
  }
  return multicodec.slice(ED25519_PUB_MULTICODEC.length);
}
