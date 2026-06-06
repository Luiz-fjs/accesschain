import { createHash } from 'node:crypto';
import * as ed from '@noble/ed25519';
import type { DID, KeyPair } from '@accesschain/shared-types';
import {
  bytesToBase64Url,
  decodeMultibaseBase58Btc,
  ed25519PublicKeyToMulticodec,
  encodeMultibaseBase58Btc,
  multicodecToEd25519PublicKey,
} from './encoding.js';

/** Garante compatibilidade do @noble/ed25519 em Node.js (sha512 síncrono) */
ed.etc.sha512Sync = (...messages: Uint8Array[]) => {
  const hash = createHash('sha512');
  for (const msg of messages) hash.update(msg);
  return new Uint8Array(hash.digest());
};

/**
 * Deriva um DID:key a partir de uma chave pública Ed25519 (32 bytes).
 * Segue o método did:key com multicodec ed25519-pub + multibase base58btc.
 */
export function publicKeyToDID(publicKey: Uint8Array): DID {
  if (publicKey.length !== 32) {
    throw new Error('Chave pública Ed25519 deve ter 32 bytes');
  }
  const multicodec = ed25519PublicKeyToMulticodec(publicKey);
  const encoded = encodeMultibaseBase58Btc(multicodec);
  return `did:key:${encoded}`;
}

/**
 * Extrai a chave pública Ed25519 de um DID:key.
 */
export function didToPublicKey(did: DID): Uint8Array {
  if (!did.startsWith('did:key:')) {
    throw new Error(`DID inválido — esperado did:key, recebido: ${did}`);
  }
  const multibase = did.slice('did:key:'.length);
  const multicodec = decodeMultibaseBase58Btc(multibase);
  return multicodecToEd25519PublicKey(multicodec);
}

/**
 * Gera um par de chaves Ed25519 e deriva o DID:key correspondente.
 * Usado por Holders (browser) e Issuers (servidor/seed).
 */
export async function generateDIDKey(): Promise<KeyPair> {
  const privateKey = ed.utils.randomPrivateKey();
  const publicKey = await ed.getPublicKey(privateKey);
  const did = publicKeyToDID(publicKey);

  return { did, publicKey, privateKey };
}

/**
 * Converte chave pública Ed25519 para JWK (formato OKP/Ed25519).
 * Usado internamente pelo jose para assinatura e verificação.
 */
export function publicKeyToJwk(publicKey: Uint8Array): {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
} {
  return {
    kty: 'OKP',
    crv: 'Ed25519',
    x: bytesToBase64Url(publicKey),
  };
}

/**
 * Converte par de chaves Ed25519 para JWK com componente privado.
 * ATENÇÃO: a chave privada do Holder nunca deve ser enviada ao servidor.
 */
export function privateKeyToJwk(
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  d: string;
} {
  return {
    kty: 'OKP',
    crv: 'Ed25519',
    x: bytesToBase64Url(publicKey),
    d: bytesToBase64Url(privateKey),
  };
}

/**
 * Reconstrói par de chaves a partir de um DID:key e chave privada.
 */
export async function keyPairFromPrivateKey(
  privateKey: Uint8Array,
): Promise<KeyPair> {
  const publicKey = await ed.getPublicKey(privateKey);
  const did = publicKeyToDID(publicKey);
  return { did, publicKey, privateKey };
}
