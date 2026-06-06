import {
  IsEmail,
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
} from 'class-validator';
import type { CredentialType, Weekday } from '@accesschain/shared-types';

const CREDENTIAL_TYPES: CredentialType[] = [
  'Aluno',
  'Coordenacao',
  'Colaborador',
  'Membro',
  'Visitante',
];

const WEEKDAYS: Weekday[] = [
  'monday',
  'tuesday',
  'wednesday',
  'thursday',
  'friday',
  'saturday',
  'sunday',
];

export class IssueCredentialDto {
  /** Slug do emissor (ex: unifesp, scitec-jr) */
  @IsString()
  @IsNotEmpty()
  issuerSlug!: string;

  /** DID do portador (Holder) */
  @IsString()
  @Matches(/^did:key:z[1-9A-HJ-NP-Za-km-z]+$/, {
    message: 'holderDid deve ser um DID:key válido',
  })
  holderDid!: string;

  @IsIn(CREDENTIAL_TYPES)
  credentialType!: CredentialType;

  @IsOptional()
  @IsString()
  holderName?: string;

  @IsOptional()
  @IsEmail()
  holderEmail?: string;

  /** UUID da sala (obrigatório para Membro, Colaborador, Visitante) */
  @IsOptional()
  @IsUUID()
  roomId?: string;

  /** Dia da semana permitido (Colaborador) */
  @IsOptional()
  @IsIn(WEEKDAYS)
  weekday?: Weekday;

  /** Horário início HH:mm (Colaborador) */
  @IsOptional()
  @Matches(/^([01]\d|2[0-3]):[0-5]\d$/)
  startTime?: string;

  /** Horário fim HH:mm (Colaborador) */
  @IsOptional()
  @Matches(/^([01]\d|2[0-3]):[0-5]\d$/)
  endTime?: string;

  /** Data de expiração ISO 8601 (Visitante: 24h) */
  @IsOptional()
  @IsString()
  expirationDate?: string;

  /** Campos extras do credentialSubject */
  @IsOptional()
  subject?: Record<string, unknown>;
}
