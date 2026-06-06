import { importJWK, SignJWT, jwtVerify, type JWK } from 'jose';
import { randomUUID } from 'node:crypto';
import {
  W3C_VC_CONTEXT,
  type DID,
  type VerifiableCredential,
} from '@accesschain/shared-types';
import { privateKeyToJwk, publicKeyToJwk } from './did.js';

/** Duração padrão de validade de uma VC (1 ano) */
const DEFAULT_VC_TTL_SECONDS = 365 * 24 * 60 * 60;

export interface SignVCInput {
  /** DID do emissor (Issuer) */
  issuerDid: DID;
  /** DID do portador (Holder) */
  holderDid: DID;
  /** Tipo da credencial AccessChain */
  credentialType: VerifiableCredential['credentialSubject']['type'];
  /** Dados adicionais do credentialSubject */
  subject?: Record<string, unknown>;
  /** Data de expiração ISO 8601 (opcional) */
  expirationDate?: string;
  /** ID único da credencial (gerado automaticamente se omitido) */
  vcId?: string;
}

export interface SignVCResult {
  /** JWT compacto da VC (formato W3C VC-JWT) */
  vcJwt: string;
  /** ID da credencial */
  vcId: string;
  /** Objeto VC decodificado (sem proof — assinatura está no JWT) */
  vc: VerifiableCredential;
}

/**
 * Assina uma Verifiable Credential no formato JWT (W3C VC Data Model).
 * O Issuer usa sua chave privada Ed25519 — armazenada no servidor, criptografada.
 */
export async function signVC(
  input: SignVCInput,
  issuerPrivateKey: Uint8Array,
  issuerPublicKey: Uint8Array,
): Promise<SignVCResult> {
  const vcId = input.vcId ?? `urn:uuid:${randomUUID()}`;
  const now = new Date();

  const vc: VerifiableCredential = {
    '@context': [...W3C_VC_CONTEXT],
    id: vcId,
    type: ['VerifiableCredential', input.credentialType],
    issuer: input.issuerDid,
    issuanceDate: now.toISOString(),
    ...(input.expirationDate ? { expirationDate: input.expirationDate } : {}),
    credentialSubject: {
      id: input.holderDid,
      type: input.credentialType,
      ...input.subject,
    },
  };

  const jwk = privateKeyToJwk(issuerPublicKey, issuerPrivateKey);
  const privateJwk = await importJWK(jwk as JWK, 'EdDSA');

  const exp = input.expirationDate
    ? Math.floor(new Date(input.expirationDate).getTime() / 1000)
    : Math.floor(now.getTime() / 1000) + DEFAULT_VC_TTL_SECONDS;

  const vcJwt = await new SignJWT({ vc })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
    .setIssuer(input.issuerDid)
    .setSubject(input.holderDid)
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(vcId)
    .sign(privateJwk);

  return { vcJwt, vcId, vc };
}

export interface VerifyVCResult {
  vc: VerifiableCredential;
  issuerDid: DID;
  holderDid: DID;
  vcId: string;
}

/**
 * Verifica a assinatura de uma VC-JWT usando a chave pública do Issuer.
 * Retorna a credencial decodificada se válida.
 */
export async function verifyVC(
  vcJwt: string,
  issuerPublicKey: Uint8Array,
): Promise<VerifyVCResult> {
  const jwk = publicKeyToJwk(issuerPublicKey);
  const publicJwk = await importJWK(jwk as JWK, 'EdDSA');

  const { payload } = await jwtVerify(vcJwt, publicJwk, {
    algorithms: ['EdDSA'],
  });

  const vc = payload.vc as VerifiableCredential | undefined;
  if (!vc) {
    throw new Error('JWT não contém claim "vc" — formato VC inválido');
  }

  const issuerDid = (typeof payload.iss === 'string' ? payload.iss : vc.issuer) as DID;
  const holderDid = (typeof payload.sub === 'string' ? payload.sub : vc.credentialSubject.id) as DID;
  const vcId = (typeof payload.jti === 'string' ? payload.jti : vc.id) as string;

  return { vc, issuerDid, holderDid, vcId };
}
