import { importJWK, SignJWT, jwtVerify, type JWK } from 'jose';
import { randomUUID } from 'node:crypto';
import type { DID, VerifiablePresentation } from '@accesschain/shared-types';
import { privateKeyToJwk, publicKeyToJwk } from './did.js';

/** Tempo de expiração da VP apresentada no QR Code (5 minutos) */
export const VP_EXPIRATION_SECONDS = 300;

const VP_CONTEXT = [
  'https://www.w3.org/2018/credentials/v1',
] as const;

export interface CreateVPInput {
  /** JWTs das VCs a incluir na apresentação */
  vcJwts: string[];
  /** DID do Holder */
  holderDid: DID;
  /** Nonce fornecido pelo Verifier (anti-replay) */
  nonce: string;
  /** Tempo de expiração em segundos (padrão: 300 = 5 min) */
  expiresInSeconds?: number;
}

/**
 * Cria e assina uma Verifiable Presentation (VP-JWT).
 * A VP inclui o nonce do Verifier e expira em 5 minutos por padrão.
 * Assinada com a chave privada do Holder (permanece no browser).
 */
export async function createVP(
  input: CreateVPInput,
  holderPrivateKey: Uint8Array,
  holderPublicKey: Uint8Array,
): Promise<string> {
  if (input.vcJwts.length === 0) {
    throw new Error('A VP deve conter ao menos uma credencial');
  }

  const now = new Date();
  const expiresIn = input.expiresInSeconds ?? VP_EXPIRATION_SECONDS;
  const exp = Math.floor(now.getTime() / 1000) + expiresIn;

  const vp: VerifiablePresentation = {
    '@context': [...VP_CONTEXT],
    type: ['VerifiablePresentation'],
    holder: input.holderDid,
    verifiableCredential: input.vcJwts,
  };

  const jwk = privateKeyToJwk(holderPublicKey, holderPrivateKey);
  const privateJwk = await importJWK(jwk as JWK, 'EdDSA');

  return new SignJWT({ vp, nonce: input.nonce })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
    .setIssuer(input.holderDid)
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(`urn:uuid:${randomUUID()}`)
    .sign(privateJwk);
}

export interface VerifyVPResult {
  vp: VerifiablePresentation;
  holderDid: DID;
  nonce: string;
  vcJwts: string[];
}

/**
 * Verifica a assinatura de uma VP-JWT usando a chave pública do Holder.
 * Valida o nonce (anti-replay) e a expiração.
 */
export async function verifyVP(
  vpJwt: string,
  holderPublicKey: Uint8Array,
  expectedNonce?: string,
): Promise<VerifyVPResult> {
  const jwk = publicKeyToJwk(holderPublicKey);
  const publicJwk = await importJWK(jwk as JWK, 'EdDSA');

  const { payload } = await jwtVerify(vpJwt, publicJwk, {
    algorithms: ['EdDSA'],
  });

  const vp = payload.vp as VerifiablePresentation | undefined;
  if (!vp) {
    throw new Error('JWT não contém claim "vp" — formato VP inválido');
  }

  const nonce = payload.nonce as string | undefined;
  if (!nonce) {
    throw new Error('VP não contém nonce — possível ataque de replay');
  }

  if (expectedNonce !== undefined && nonce !== expectedNonce) {
    throw new Error('Nonce da VP não corresponde ao esperado pelo Verifier');
  }

  const holderDid = (typeof payload.iss === 'string' ? payload.iss : vp.holder) as DID;

  const vcJwts = vp.verifiableCredential.map((vc) => {
    if (typeof vc === 'string') return vc;
    throw new Error('VP deve conter VCs no formato JWT compacto');
  });

  return { vp, holderDid, nonce, vcJwts };
}
