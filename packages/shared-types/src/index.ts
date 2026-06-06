/** Identificador Descentralizado no formato did:key */
export type DID = `did:key:${string}`;

/** Tipos de credencial do AccessChain */
export type CredentialType =
  | 'Aluno'
  | 'Coordenacao'
  | 'Colaborador'
  | 'Membro'
  | 'Visitante';

/** Dias da semana para regra de acesso de Colaborador */
export type Weekday =
  | 'monday'
  | 'tuesday'
  | 'wednesday'
  | 'thursday'
  | 'friday'
  | 'saturday'
  | 'sunday';

/** Regra de acesso associada a uma credencial */
export interface AccessRule {
  /** Sala permitida (Membro, Colaborador, Visitante) */
  roomId?: string;
  /** Dia da semana permitido (Colaborador) */
  weekday?: Weekday;
  /** Horário de início no formato HH:mm (Colaborador) */
  startTime?: string;
  /** Horário de fim no formato HH:mm (Colaborador) */
  endTime?: string;
  /** Credencial de uso único (Visitante) */
  singleUse?: boolean;
  /** Acesso irrestrito a qualquer sala (Coordenacao) */
  unrestricted?: boolean;
}

/** Contexto W3C padrão para Verifiable Credentials */
export const W3C_VC_CONTEXT = [
  'https://www.w3.org/2018/credentials/v1',
  'https://www.w3.org/2018/credentials/examples/v1',
] as const;

/** Credencial Verificável conforme W3C VC Data Model */
export interface VerifiableCredential {
  '@context': readonly string[];
  id: string;
  type: string[];
  issuer: DID | { id: DID; name?: string };
  issuanceDate: string;
  expirationDate?: string;
  credentialSubject: {
    id: DID;
    type: CredentialType;
    name?: string;
    email?: string;
    accessRule?: AccessRule;
    [key: string]: unknown;
  };
  proof?: {
    type: string;
    created: string;
    proofPurpose: string;
    verificationMethod: string;
    jws?: string;
  };
}

/** Apresentação Verificável conforme W3C VC Data Model */
export interface VerifiablePresentation {
  '@context': readonly string[];
  type: string[];
  holder: DID;
  verifiableCredential: (VerifiableCredential | string)[];
  proof?: {
    type: string;
    created: string;
    proofPurpose: string;
    verificationMethod: string;
    challenge?: string;
    jws?: string;
  };
}

/** Par de chaves Ed25519 com DID derivado */
export interface KeyPair {
  did: DID;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/** Resultado da verificação de acesso no terminal */
export interface AccessVerificationResult {
  granted: boolean;
  reason?: string;
}
